package vn.vnbyedpi.app.net

import vn.vnbyedpi.app.core.AppState
import vn.vnbyedpi.app.core.Defaults
import vn.vnbyedpi.app.core.DohServer
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Bộ phân giải DNS-over-HTTPS (RFC 8484):
 * - Kết nối trực tiếp tới IP ghim sẵn qua socket đã `protect()` → không bao giờ bị vòng lặp VPN hay đầu độc DNS.
 * - Bộ nhớ đệm TTL (tối đa 1024 mục) + Circuit Breaker tự chuyển máy chủ dự phòng khi máy chủ chính lỗi/chậm.
 * - Tự bỏ qua tên miền nội bộ/LAN (`.local`, `.lan`, tên máy không có dấu chấm...).
 */
class DohResolver(
    primaryIndex: Int,
    private val protectSocket: (Socket) -> Unit = {}
) {
    private val servers: List<DohServer> = Defaults.DOH_SERVERS
    private val order: IntArray
    private val health: Array<ServerHealth>
    private val cache = ConcurrentHashMap<ByteArrayKey, CacheEntry>()
    private val sslFactory: SSLSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory

    init {
        val p = primaryIndex.coerceIn(0, servers.lastIndex)
        order = IntArray(servers.size)
        order[0] = p
        var pos = 1
        for (i in servers.indices) {
            if (i != p) order[pos++] = i
        }
        health = Array(servers.size) { ServerHealth() }
    }

    private class ServerHealth {
        val fails = AtomicInteger(0)
        @Volatile var cooldownUntilMs: Long = 0L

        fun isHealthy(nowMs: Long): Boolean = nowMs >= cooldownUntilMs

        fun recordOk() {
            fails.set(0)
            cooldownUntilMs = 0L
        }

        fun recordFail(nowMs: Long): Boolean {
            val f = fails.incrementAndGet()
            if (f >= FAIL_THRESHOLD) {
                val newly = nowMs >= cooldownUntilMs
                cooldownUntilMs = nowMs + COOLDOWN_MS
                return newly
            }
            return false
        }

        fun reset() = recordOk()
    }

    private data class CacheEntry(val expiresMs: Long, val response: ByteArray)

    private class ByteArrayKey(val data: ByteArray) {
        private val hash = data.contentHashCode()
        override fun hashCode(): Int = hash
        override fun equals(other: Any?): Boolean = other is ByteArrayKey && data.contentEquals(other.data)
    }

    fun resetAfterNetworkChange() {
        cache.clear()
        for (h in health) h.reset()
    }

    fun lookupCached(query: ByteArray): ByteArray? {
        if (query.size < 12) return null
        val key = ByteArrayKey(query.copyOfRange(2, query.size))
        val entry = cache[key] ?: return null
        if (System.currentTimeMillis() >= entry.expiresMs) {
            cache.remove(key)
            return null
        }
        val resp = entry.response.copyOf()
        resp[0] = query[0]
        resp[1] = query[1]
        return resp
    }

    /** Trả về (gói trả lời DNS, trúng cache hay không), hoặc null nếu tất cả DoH thất bại. */
    fun resolve(query: ByteArray): Pair<ByteArray, Boolean>? {
        if (query.size < 12) return null
        lookupCached(query)?.let { return Pair(it, true) }

        val now = System.currentTimeMillis()
        val candidates = ArrayList<Int>(2)
        for (idx in order) {
            if (health[idx].isHealthy(now)) {
                candidates.add(idx)
                if (candidates.size == 2) break
            }
        }
        if (candidates.isEmpty()) {
            candidates.add(order[0])
            if (order.size > 1) candidates.add(order[1])
        }

        val key = ByteArrayKey(query.copyOfRange(2, query.size))
        for (idx in candidates) {
            val ans = queryServer(servers[idx], query)
            if (ans != null && ans.size >= 12) {
                val rcode = ans[3].toInt() and 0x0F
                // SERVFAIL (2) hoặc REFUSED (5) — thường gặp khi tên miền lỗi DNSSEC trên Cloudflare
                // → KHÔNG lưu cache, tiếp tục thử máy chủ DoH khác hoặc rớt về DNS mạng gốc.
                if (rcode == 2 || rcode == 5) {
                    continue
                }
                health[idx].recordOk()
                ans[0] = query[0]
                ans[1] = query[1]
                val ttlSec = if (rcode == 3) {
                    5L // NXDOMAIN chỉ cache ngắn 5 giây
                } else {
                    (minTtl(ans) ?: 60L).coerceIn(30L, 1800L)
                }
                if (cache.size >= MAX_CACHE_ENTRIES) {
                    val t = System.currentTimeMillis()
                    cache.entries.removeIf { it.value.expiresMs <= t }
                    if (cache.size >= MAX_CACHE_ENTRIES) cache.clear()
                }
                cache[key] = CacheEntry(System.currentTimeMillis() + ttlSec * 1000L, ans.copyOf())
                return Pair(ans, false)
            } else {
                if (health[idx].recordFail(System.currentTimeMillis())) {
                    AppState.log("DNS ${servers[idx].name} lỗi/chậm → tạm chuyển dự phòng 60s.")
                }
            }
        }
        return null
    }

    /** Phân giải tên miền sang địa chỉ IPv4 (type A) qua DoH – dùng cho chế độ SOCKS5 và Dò tự động. */
    fun resolveHostIpv4(host: String): InetAddress? {
        val query = buildDnsQueryA(host)
        val (resp, _) = resolve(query) ?: return null
        return extractFirstARecord(resp)
    }

    private fun queryServer(server: DohServer, dnsQuery: ByteArray): ByteArray? {
        for (ip in server.ips) {
            val raw = Socket()
            var ssl: SSLSocket? = null
            try {
                protectSocket(raw)
                raw.tcpNoDelay = true
                raw.connect(InetSocketAddress(InetAddress.getByName(ip), 443), 2500)
                raw.soTimeout = 3800
                ssl = sslFactory.createSocket(raw, server.host, 443, true) as SSLSocket
                ssl.startHandshake()
                if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(server.host, ssl.session)) {
                    throw SecurityException("Hostname mismatch for ${server.host}")
                }
                val reqHeader = buildString {
                    append("POST ").append(server.path).append(" HTTP/1.1\r\n")
                    append("Host: ").append(server.host).append("\r\n")
                    append("Content-Type: application/dns-message\r\n")
                    append("Accept: application/dns-message\r\n")
                    append("Content-Length: ").append(dnsQuery.size).append("\r\n")
                    append("Connection: close\r\n\r\n")
                }.toByteArray(Charsets.US_ASCII)

                val out = ssl.outputStream
                out.write(reqHeader)
                out.write(dnsQuery)
                out.flush()

                val body = readHttpBody(BufferedInputStream(ssl.inputStream, 4096))
                if (body != null && body.size >= 12) return body
            } catch (_: Throwable) {
            } finally {
                try { ssl?.close() } catch (_: Throwable) {}
                try { raw.close() } catch (_: Throwable) {}
            }
        }
        return null
    }

    private fun readHttpBody(inp: InputStream): ByteArray? {
        val headerBuf = ByteArrayOutputStream(512)
        var state = 0
        while (headerBuf.size() < 8192) {
            val b = inp.read()
            if (b < 0) return null
            headerBuf.write(b)
            state = when {
                state == 0 && b == '\r'.code -> 1
                state == 1 && b == '\n'.code -> 2
                state == 2 && b == '\r'.code -> 3
                state == 3 && b == '\n'.code -> 4
                b == '\r'.code -> 1
                else -> 0
            }
            if (state == 4) break
        }
        if (state != 4) return null
        val headerText = headerBuf.toString(Charsets.US_ASCII.name())
        val firstLine = headerText.substringBefore("\r\n")
        if (!firstLine.contains(" 200")) return null

        var contentLength = -1
        var chunked = false
        for (line in headerText.lineSequence().drop(1)) {
            val low = line.lowercase()
            when {
                low.startsWith("content-length:") ->
                    contentLength = low.substringAfter(':').trim().toIntOrNull() ?: -1
                low.startsWith("transfer-encoding:") && low.contains("chunked") ->
                    chunked = true
            }
        }

        return when {
            chunked -> readChunked(inp)
            contentLength in 12..65000 -> {
                val body = ByteArray(contentLength)
                var read = 0
                while (read < contentLength) {
                    val n = inp.read(body, read, contentLength - read)
                    if (n <= 0) break
                    read += n
                }
                if (read == contentLength) body else null
            }
            else -> {
                val out = ByteArrayOutputStream(512)
                val tmp = ByteArray(1024)
                while (out.size() < 65000) {
                    val n = inp.read(tmp)
                    if (n <= 0) break
                    out.write(tmp, 0, n)
                }
                out.toByteArray()
            }
        }
    }

    private fun readChunked(inp: InputStream): ByteArray? {
        val out = ByteArrayOutputStream(512)
        while (out.size() < 65000) {
            val line = readAsciiLine(inp) ?: return null
            val size = line.substringBefore(';').trim().toIntOrNull(16) ?: return null
            if (size == 0) break
            var rem = size
            val buf = ByteArray(minOf(rem, 4096))
            while (rem > 0) {
                val n = inp.read(buf, 0, minOf(rem, buf.size))
                if (n <= 0) return null
                out.write(buf, 0, n)
                rem -= n
            }
            readAsciiLine(inp) // CRLF sau chunk
        }
        return out.toByteArray()
    }

    private fun readAsciiLine(inp: InputStream): String? {
        val sb = StringBuilder()
        while (sb.length < 128) {
            val b = inp.read()
            if (b < 0) return if (sb.isEmpty()) null else sb.toString()
            if (b == '\n'.code) break
            if (b != '\r'.code) sb.append(b.toChar())
        }
        return sb.toString()
    }

    companion object {
        private const val MAX_CACHE_ENTRIES = 1024
        private const val FAIL_THRESHOLD = 2
        private const val COOLDOWN_MS = 60_000L

        private val LOCAL_TLDS = setOf(
            "local", "lan", "home", "arpa", "internal", "localhost", "localdomain", "intranet", "corp"
        )

        /** Trả về true nếu truy vấn DNS dành cho tên miền LAN/nội bộ (cho đi thẳng router cục bộ). */
        fun isLocalDnsQuery(q: ByteArray, off: Int = 0, len: Int = q.size - off): Boolean {
            if (len < 13) return false
            val qd = ((q[off + 4].toInt() and 0xFF) shl 8) or (q[off + 5].toInt() and 0xFF)
            if (qd == 0) return false
            var i = 12
            var labels = 0
            var lastStart = 0
            var lastLen = 0
            while (i < len) {
                val l = q[off + i].toInt() and 0xFF
                if (l == 0) break
                if (l >= 64 || i + 1 + l > len) return false
                lastStart = off + i + 1
                lastLen = l
                labels++
                i += 1 + l
            }
            if (labels == 0) return false
            if (labels == 1) return true
            val tld = String(q, lastStart, lastLen, Charsets.US_ASCII).lowercase()
            return tld in LOCAL_TLDS
        }

        fun buildDnsQueryA(host: String): ByteArray {
            val out = ByteArrayOutputStream(64)
            out.write(byteArrayOf(0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
            for (part in host.trim('.').split('.')) {
                val b = part.toByteArray(Charsets.US_ASCII)
                out.write(b.size)
                out.write(b)
            }
            out.write(byteArrayOf(0x00, 0x00, 0x01, 0x00, 0x01)) // QTYPE=A, QCLASS=IN
            return out.toByteArray()
        }

        fun extractFirstARecord(m: ByteArray): InetAddress? {
            if (m.size < 12) return null
            val qd = u16(m, 4)
            val an = u16(m, 6)
            var i = 12
            repeat(qd) {
                i = skipName(m, i) ?: return null
                i += 4
            }
            repeat(an) {
                i = skipName(m, i) ?: return null
                if (i + 10 > m.size) return null
                val type = u16(m, i)
                val rdLen = u16(m, i + 8)
                i += 10
                if (i + rdLen > m.size) return null
                if (type == 1 && rdLen == 4) {
                    return InetAddress.getByAddress(m.copyOfRange(i, i + 4))
                }
                i += rdLen
            }
            return null
        }

        internal fun minTtl(m: ByteArray): Long? {
            if (m.size < 12) return null
            val rcode = m[3].toInt() and 0x0F
            if (rcode != 0) return 30L
            val qd = u16(m, 4)
            val an = u16(m, 6)
            var i = 12
            repeat(qd) {
                i = skipName(m, i) ?: return null
                i += 4
            }
            var best: Long? = null
            repeat(an) {
                i = skipName(m, i) ?: return null
                if (i + 10 > m.size) return null
                val ttl = ((m[i + 4].toLong() and 0xFF) shl 24) or
                    ((m[i + 5].toLong() and 0xFF) shl 16) or
                    ((m[i + 6].toLong() and 0xFF) shl 8) or
                    (m[i + 7].toLong() and 0xFF)
                val rdLen = u16(m, i + 8)
                i += 10 + rdLen
                best = if (best == null) ttl else minOf(best!!, ttl)
            }
            return best
        }

        private fun u16(m: ByteArray, i: Int): Int =
            ((m[i].toInt() and 0xFF) shl 8) or (m[i + 1].toInt() and 0xFF)

        private fun skipName(m: ByteArray, start: Int): Int? {
            var i = start
            while (i < m.size) {
                val l = m[i].toInt() and 0xFF
                if (l == 0) return i + 1
                if ((l and 0xC0) == 0xC0) return if (i + 2 <= m.size) i + 2 else null
                i += 1 + l
            }
            return null
        }
    }
}
