package vn.vnbyedpi.app.core

import java.io.ByteArrayOutputStream
import java.security.SecureRandom

/**
 * Phân tích TLS ClientHello (tìm SNI), cắt bản ghi TLS (TLS Record Split), tạo ClientHello mồi
 * và xử lý dòng Host của HTTP (cổng 80).
 */
object TlsParser {

    fun isClientHello(p: ByteArray, off: Int = 0, len: Int = p.size - off): Boolean {
        return len >= 6 &&
            p[off].toInt() == 0x16 &&
            p[off + 1].toInt() == 0x03 &&
            p[off + 5].toInt() == 0x01
    }

    /**
     * Nếu `p[off..off+len)` bắt đầu một bản ghi TLS ClientHello hợp lệ, trả về tổng độ dài
     * đầy đủ của bản ghi đó (`5 + recLen`, tối đa 16389 byte); ngược lại trả về -1.
     */
    fun expectedClientHelloRecordLen(p: ByteArray, off: Int = 0, len: Int = p.size - off): Int {
        if (!isClientHello(p, off, len)) return -1
        val recLen = ((p[off + 3].toInt() and 0xFF) shl 8) or (p[off + 4].toInt() and 0xFF)
        if (recLen !in 1..16384) return -1
        return 5 + recLen
    }

    /** Trả về (start, length) tương đối so với `off` của tên miền SNI trong ClientHello. */
    fun findSni(p: ByteArray, off: Int = 0, len: Int = p.size - off): Pair<Int, Int>? {
        if (!isClientHello(p, off, len)) return null
        fun u8(i: Int): Int = if (i in 0 until len) p[off + i].toInt() and 0xFF else -1
        fun u16(i: Int): Int {
            val a = u8(i)
            val b = u8(i + 1)
            return if (a < 0 || b < 0) -1 else (a shl 8) or b
        }

        // record(5) + handshake hdr(4) + version(2) + random(32)
        var i = 5 + 4 + 2 + 32
        val sid = u8(i)
        if (sid < 0) return null
        i += 1 + sid
        val cs = u16(i)
        if (cs < 0) return null
        i += 2 + cs
        val comp = u8(i)
        if (comp < 0) return null
        i += 1 + comp
        val extTotal = u16(i)
        if (extTotal < 0) return null
        i += 2
        val extEnd = minOf(i + extTotal, len)
        while (i + 4 <= extEnd) {
            val typ = u16(i)
            val elen = u16(i + 2)
            if (typ < 0 || elen < 0) return null
            val data = i + 4
            if (typ == 0) {
                val nameType = u8(data + 2)
                val nameLen = u16(data + 3)
                val start = data + 5
                if (nameType != 0 || nameLen <= 0 || start + nameLen > len) return null
                return Pair(start, nameLen)
            }
            i = data + elen
        }
        return null
    }

    fun extractSni(p: ByteArray, off: Int = 0, len: Int = p.size - off): String? {
        val (s, l) = findSni(p, off, len) ?: return null
        return String(p, off + s, l, Charsets.US_ASCII).lowercase()
    }

    /**
     * Cắt bản ghi TLS ClientHello thành nhiều bản ghi TLS hợp lệ (RFC 5246/8446) tại vị trí `cutOffsets`
     * (tính theo offset gói ban đầu, > 5). Trả về (dữ liệu mới, các vị trí ranh giới bản ghi mới).
     */
    fun splitTlsRecord(data: ByteArray, len: Int, cutOffsets: IntArray): Pair<ByteArray, IntArray> {
        if (len < 10 || !isClientHello(data, 0, len)) {
            return Pair(data.copyOf(len), IntArray(0))
        }
        val recLen = ((data[3].toInt() and 0xFF) shl 8) or (data[4].toInt() and 0xFF)
        val totalRecEnd = 5 + recLen
        val recEnd = minOf(totalRecEnd, len)
        if (recEnd <= 6 || recLen > 16384) {
            return Pair(data.copyOf(len), IntArray(0))
        }

        val sorted = cutOffsets.filter { it in 6 until recEnd }.distinct().sorted()
        if (sorted.isEmpty()) {
            return Pair(data.copyOf(len), IntArray(0))
        }

        val vMajor = data[1]
        val vMinor = data[2]
        val out = ByteArrayOutputStream(len + sorted.size * 5)
        val boundaries = IntArray(sorted.size)
        var prev = 5
        for (idx in sorted.indices) {
            val cut = sorted[idx]
            val partLen = cut - prev
            out.write(0x16)
            out.write(vMajor.toInt())
            out.write(vMinor.toInt())
            out.write((partLen ushr 8) and 0xFF)
            out.write(partLen and 0xFF)
            out.write(data, prev, partLen)
            boundaries[idx] = out.size()
            prev = cut
        }
        // Nếu ClientHello trải nhiều mảnh TCP (VD: Chrome Post-Quantum > 1380B),
        // header bản ghi cuối PHẢI ghi tổng độ dài còn lại của bản ghi gốc (totalRecEnd - prev)
        // để các mảnh TCP đến sau nối tiếp hợp lệ, không bao giờ làm hỏng khung TLS!
        val tailHeaderLen = totalRecEnd - prev
        val tailAvailLen = recEnd - prev
        out.write(0x16)
        out.write(vMajor.toInt())
        out.write(vMinor.toInt())
        out.write((tailHeaderLen ushr 8) and 0xFF)
        out.write(tailHeaderLen and 0xFF)
        out.write(data, prev, tailAvailLen)
        if (recEnd < len) {
            out.write(data, recEnd, len - recEnd)
        }
        return Pair(out.toByteArray(), boundaries)
    }

    /** Tạo gói ClientHello TLS 1.3 giả với tên miền tùy chọn làm gói mồi. */
    fun buildFakeClientHello(host: String): ByteArray {
        val rng = SecureRandom()
        val h = host.toByteArray(Charsets.US_ASCII)
        val ext = ByteArrayOutputStream(256)
        fun p16(s: ByteArrayOutputStream, x: Int) {
            s.write((x ushr 8) and 0xFF)
            s.write(x and 0xFF)
        }

        // server_name
        p16(ext, 0x0000)
        p16(ext, h.size + 5)
        p16(ext, h.size + 3)
        ext.write(0)
        p16(ext, h.size)
        ext.write(h)
        // extended_master_secret, renegotiation_info
        ext.write(byteArrayOf(0x00, 0x17, 0x00, 0x00, 0xFF.toByte(), 0x01, 0x00, 0x01, 0x00))
        // supported_groups
        ext.write(byteArrayOf(0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18))
        // ec_point_formats + session_ticket
        ext.write(byteArrayOf(0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, 0x00, 0x23, 0x00, 0x00))
        // ALPN h2, http/1.1
        ext.write(byteArrayOf(0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, 'h'.code.toByte(), '2'.code.toByte(), 0x08))
        ext.write("http/1.1".toByteArray(Charsets.US_ASCII))
        // key_share x25519
        ext.write(byteArrayOf(0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20))
        val key = ByteArray(32).also { rng.nextBytes(it) }
        ext.write(key)
        // psk_key_exchange_modes + supported_versions
        ext.write(byteArrayOf(0x00, 0x2d, 0x00, 0x02, 0x01, 0x01, 0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03))

        val extBytes = ext.toByteArray()
        val body = ByteArrayOutputStream(512)
        body.write(byteArrayOf(0x03, 0x03))
        val rand = ByteArray(32).also { rng.nextBytes(it) }
        body.write(rand)
        body.write(32)
        val sid = ByteArray(32).also { rng.nextBytes(it) }
        body.write(sid)
        val ciphers = intArrayOf(
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014
        )
        p16(body, ciphers.size * 2)
        for (c in ciphers) p16(body, c)
        body.write(byteArrayOf(0x01, 0x00))
        p16(body, extBytes.size)
        body.write(extBytes)

        val bodyBytes = body.toByteArray()
        val hsLen = bodyBytes.size
        val recLen = 4 + hsLen
        val rec = ByteArrayOutputStream(5 + recLen)
        rec.write(byteArrayOf(0x16, 0x03, 0x01))
        p16(rec, recLen)
        rec.write(0x01)
        rec.write((hsLen ushr 16) and 0xFF)
        rec.write((hsLen ushr 8) and 0xFF)
        rec.write(hsLen and 0xFF)
        rec.write(bodyBytes)
        return rec.toByteArray()
    }

    data class HttpResult(val host: String, val payload: ByteArray, val cuts: IntArray)

    fun isHttpRequest(p: ByteArray, len: Int): Boolean {
        if (len < 16) return false
        return matchesPrefix(p, len, "GET ") ||
            matchesPrefix(p, len, "POST") ||
            matchesPrefix(p, len, "HEAD") ||
            matchesPrefix(p, len, "PUT ") ||
            matchesPrefix(p, len, "DELE")
    }

    private fun matchesPrefix(p: ByteArray, len: Int, prefix: String): Boolean {
        if (len < prefix.length) return false
        for (i in prefix.indices) {
            if (p[i].toInt() != prefix[i].code) return false
        }
        return true
    }

    private fun findAsciiIgnoreCase(hay: ByteArray, len: Int, needle: String): Int {
        val nLen = needle.length
        if (len < nLen) return -1
        outer@ for (i in 0..(len - nLen)) {
            for (j in 0 until nLen) {
                val a = hay[i + j].toInt() and 0xFF
                val b = needle[j].code
                if (a != b && asciiLower(a) != asciiLower(b)) continue@outer
            }
            return i
        }
        return -1
    }

    private fun asciiLower(c: Int): Int = if (c in 'A'.code..'Z'.code) c + 32 else c

    fun transformHttp(data: ByteArray, len: Int, s: Strategy): HttpResult? {
        if (!isHttpRequest(data, len)) return null
        val idx = findAsciiIgnoreCase(data, len, "\r\nHost:")
        if (idx < 0) return null
        val vStart = idx + 7
        var vEnd = -1
        for (i in vStart until len - 1) {
            if (data[i].toInt() == '\r'.code && data[i + 1].toInt() == '\n'.code) {
                vEnd = i
                break
            }
        }
        if (vEnd <= vStart) return null
        val rawHost = String(data, vStart, vEnd - vStart, Charsets.US_ASCII).trim().lowercase()
        val hostNoPort = rawHost.substringBefore(':')
        val dropLeadingSpace = s.httpRemoveSpace && data[vStart].toInt() == ' '.code && vEnd > vStart + 1
        val out: ByteArray
        val effectiveVStart: Int
        val effectiveVEnd: Int
        if (dropLeadingSpace) {
            // Bỏ hẳn 1 ký tự khoảng trắng sau "Host:" thay vì đẩy khoảng trắng xuống cuối dòng (tránh HTTP 400)
            out = ByteArray(len - 1)
            System.arraycopy(data, 0, out, 0, vStart)
            System.arraycopy(data, vStart + 1, out, vStart, len - vStart - 1)
            effectiveVStart = vStart
            effectiveVEnd = vEnd - 1
        } else {
            out = data.copyOf(len)
            effectiveVStart = vStart
            effectiveVEnd = vEnd
        }
        if (s.httpHostCase) {
            out[idx + 2] = 'h'.code.toByte()
            out[idx + 3] = 'o'.code.toByte()
            out[idx + 4] = 'S'.code.toByte()
            out[idx + 5] = 't'.code.toByte()
        }
        val cuts = if (s.httpSplit) {
            intArrayOf(idx + 4, effectiveVStart + (effectiveVEnd - effectiveVStart) / 2)
        } else {
            IntArray(0)
        }
        return HttpResult(hostNoPort, out, cuts)
    }
}
