package vn.vnbyedpi.app.core

import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.Int64Ref
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.RandomAccessFile
import java.net.Inet6Address
import java.net.Socket

/**
 * Áp dụng kỹ thuật làm rối DPI trên luồng dữ liệu đầu tiên của kết nối TCP (ClientHello / HTTP)
 * không cần root: TLS Record Split, TCP Segment Split, Low-TTL Disorder, TCP OOB, và Fake sendfile.
 * Hỗ trợ chế độ tự thích ứng (SAFE_SPLIT / PLAIN) khi gặp máy chủ nghiêm ngặt từ chối chia khung TLS.
 */
object DpiDesync {

    enum class ModeOverride {
        DEFAULT,
        SAFE_SPLIT,
        PLAIN
    }

    data class SendResult(
        val modified: Boolean,
        val isTls: Boolean,
        val isHttp: Boolean,
        val host: String?,
        val usedMode: ModeOverride
    )

    data class CompiledRules(
        val strategy: Strategy,
        val httpEnabled: Boolean,
        val onlyListed: Boolean,
        val hosts: List<String>,
        val excludes: List<String>,
        val fakeClientHello: ByteArray
    ) {
        fun shouldProcess(host: String?): Boolean {
            if (host.isNullOrEmpty()) return !onlyListed
            return if (onlyListed) {
                Config.matchesDomain(hosts, host)
            } else {
                !Config.matchesDomain(excludes, host)
            }
        }

        companion object {
            fun from(cfg: Config): CompiledRules {
                val s = cfg.strategy()
                val fakeHost = s.fakeSni.trim().ifEmpty { "www.w3.org" }
                return CompiledRules(
                    strategy = s,
                    httpEnabled = cfg.httpEnabled,
                    onlyListed = cfg.onlyListedDomains,
                    hosts = cfg.parsedHosts(),
                    excludes = cfg.parsedExcludes(),
                    fakeClientHello = TlsParser.buildFakeClientHello(fakeHost)
                )
            }
        }
    }

    /**
     * Gửi gói dữ liệu đầu tiên của kết nối qua `socket`.
     * Trả về thông tin chi tiết (`SendResult`) để `TunVpnEngine` tự thích ứng nếu máy chủ từ chối.
     */
    fun sendFirstPayload(
        socket: Socket,
        data: ByteArray,
        len: Int,
        dstPort: Int,
        rules: CompiledRules,
        cacheDir: File? = null,
        recordStats: Boolean = true,
        modeOverride: ModeOverride = ModeOverride.DEFAULT
    ): SendResult {
        val out = socket.getOutputStream()
        if (len <= 0) return SendResult(false, false, false, null, modeOverride)
        try {
            socket.tcpNoDelay = true
        } catch (_: Throwable) {
        }

        // Không làm rối cổng 853 (DNS-over-TLS / Private DNS của Android) để tránh lỗi xác thực mạng
        if (dstPort != 853 && TlsParser.isClientHello(data, 0, len)) {
            return handleTls(socket, data, len, rules, cacheDir, recordStats, modeOverride)
        }
        if (rules.httpEnabled && dstPort == 80 && TlsParser.isHttpRequest(data, len)) {
            return handleHttp(socket, data, len, rules, recordStats, modeOverride)
        }
        out.write(data, 0, len)
        out.flush()
        return SendResult(false, false, false, null, modeOverride)
    }

    private fun handleTls(
        socket: Socket,
        data: ByteArray,
        len: Int,
        rules: CompiledRules,
        cacheDir: File?,
        recordStats: Boolean,
        modeOverride: ModeOverride
    ): SendResult {
        val out = socket.getOutputStream()
        val sni = TlsParser.findSni(data, 0, len)
        val host = sni?.let { (o, l) -> String(data, o, l, Charsets.US_ASCII).lowercase() }

        // Không có SNI (kết nối TLS thẳng tới địa chỉ IP hoặc giao thức đặc biệt) → đi thẳng, tránh làm hỏng app
        if (sni == null || host == null) {
            out.write(data, 0, len)
            out.flush()
            return SendResult(false, true, false, null, ModeOverride.PLAIN)
        }

        if (modeOverride == ModeOverride.PLAIN || !rules.shouldProcess(host)) {
            out.write(data, 0, len)
            out.flush()
            return SendResult(false, true, false, host, ModeOverride.PLAIN)
        }

        val s = if (modeOverride == ModeOverride.SAFE_SPLIT) {
            // Chế độ an toàn: giữ nguyên 1 bản ghi TLS duy nhất, chỉ tách 1 nhát TCP giữa SNI
            Strategy(
                tlsRecSplit = false,
                splitFirst = 0,
                splitSni = true,
                sniCuts = 1,
                disorder = false,
                oob = false,
                fake = false
            )
        } else {
            rules.strategy
        }

        if (!s.tlsRecSplit && s.splitFirst <= 0 && !s.splitSni && !s.oob && !s.fake) {
            out.write(data, 0, len)
            out.flush()
            return SendResult(false, true, false, host, modeOverride)
        }

        // 1) Tùy chọn: Cắt khung bản ghi TLS (RFC 5246/8446) ngay giữa SNI
        val payload: ByteArray
        val tlsRecBounds: IntArray
        if (s.tlsRecSplit) {
            val recCut = intArrayOf(sni.first + (sni.second / 2).coerceAtLeast(1))
            val (transformed, bounds) = TlsParser.splitTlsRecord(data, len, recCut)
            payload = transformed
            tlsRecBounds = bounds
        } else {
            payload = data.copyOf(len)
            tlsRecBounds = IntArray(0)
        }

        // 2) Tính các vị trí cắt mảnh TCP
        val cuts = ArrayList<Int>(6)
        if (s.splitFirst in 1 until payload.size) {
            cuts.add(s.splitFirst)
        }
        if (s.splitSni) {
            if (tlsRecBounds.isNotEmpty()) {
                for (b in tlsRecBounds) {
                    if (b in 1 until payload.size) cuts.add(b)
                }
                val extra = s.sniCuts.coerceIn(1, 4) - 1
                if (extra > 0) {
                    val baseO = sni.first
                    val step = (sni.second / (extra + 2)).coerceAtLeast(1)
                    for (k in 1..extra) {
                        val pos = baseO + step * k
                        if (pos in 1 until payload.size) cuts.add(pos)
                    }
                }
            } else {
                val n = s.sniCuts.coerceIn(1, 4)
                for (k in 1..n) {
                    val pos = sni.first + (sni.second * k / (n + 1)).coerceAtLeast(1)
                    if (pos in 1 until payload.size) cuts.add(pos)
                }
            }
        }
        val cleanCuts = cuts.distinct().sorted().filter { it in 1 until payload.size }

        if (recordStats) {
            AppState.tlsCount.incrementAndGet()
        }

        // 3) Gửi gói mồi Fake bằng sendfile + TTL thấp (nếu bật và kernel Android hỗ trợ)
        val firstCut = cleanCuts.firstOrNull() ?: payload.size
        var sentPrefix = 0
        if (s.fake && cacheDir != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val fakeLen = minOf(firstCut, rules.fakeClientHello.size, payload.size)
            if (fakeLen > 0 && trySendFakeViaSendfile(socket, rules.fakeClientHello, payload, fakeLen, s.fakeTtl, cacheDir)) {
                sentPrefix = fakeLen
            }
        }

        // 4) Gửi các mảnh còn lại với Disorder (TTL thấp mảnh đầu) và/hoặc OOB
        val segs = buildSegments(payload.size, cleanCuts, sentPrefix)
        for (i in segs.indices) {
            val (start, end) = segs[i]
            val segLen = end - start
            if (segLen <= 0) continue

            val useDisorder = s.disorder && i == 0 && segs.size >= 2 && sentPrefix == 0
            if (useDisorder) {
                val okTtl = setSocketTtl(socket, s.disorderTtl.coerceIn(1, 8))
                try {
                    out.write(payload, start, segLen)
                    out.flush()
                    if (okTtl) {
                        try {
                            Thread.sleep(2)
                        } catch (_: InterruptedException) {
                        }
                    }
                } finally {
                    if (okTtl) {
                        setSocketTtl(socket, 64)
                    }
                }
            } else {
                out.write(payload, start, segLen)
                out.flush()
            }

            if (s.oob && i == 0 && segs.size >= 2) {
                try {
                    socket.sendUrgentData('a'.code)
                } catch (_: Throwable) {
                }
            }

            if (i + 1 < segs.size && !useDisorder) {
                try {
                    Thread.sleep(1)
                } catch (_: InterruptedException) {
                }
            }
        }

        if (recordStats) {
            AppState.noteHost("TLS ", host) {
                buildString {
                    if (modeOverride == ModeOverride.SAFE_SPLIT) {
                        append("tách an toàn $cleanCuts")
                    } else {
                        if (s.tlsRecSplit) append("TLSRec")
                        if (cleanCuts.isNotEmpty()) {
                            if (isNotEmpty()) append(" + ")
                            append("cắt $cleanCuts")
                        }
                        if (s.disorder) append(" + đảo(TTL=${s.disorderTtl})")
                        if (s.oob) append(" + OOB")
                        if (s.fake) append(" + mồi(TTL=${s.fakeTtl})")
                    }
                }
            }
        }
        return SendResult(true, true, false, host, modeOverride)
    }

    private fun handleHttp(
        socket: Socket,
        data: ByteArray,
        len: Int,
        rules: CompiledRules,
        recordStats: Boolean,
        modeOverride: ModeOverride
    ): SendResult {
        val out = socket.getOutputStream()
        val res = TlsParser.transformHttp(data, len, rules.strategy)
        if (res == null || modeOverride == ModeOverride.PLAIN || !rules.shouldProcess(res.host)) {
            out.write(data, 0, len)
            out.flush()
            return SendResult(false, false, true, res?.host, ModeOverride.PLAIN)
        }
        if (recordStats) {
            AppState.httpCount.incrementAndGet()
        }
        val cuts = res.cuts.distinct().sorted().filter { it in 1 until res.payload.size }
        val segs = buildSegments(res.payload.size, cuts, 0)
        for (i in segs.indices) {
            val (start, end) = segs[i]
            out.write(res.payload, start, end - start)
            out.flush()
            if (i + 1 < segs.size) {
                try {
                    Thread.sleep(1)
                } catch (_: InterruptedException) {
                }
            }
        }
        if (recordStats) {
            AppState.noteHost("HTTP", res.host) { "đổi header + cắt" }
        }
        return SendResult(true, false, true, res.host, modeOverride)
    }

    internal fun buildSegments(totalLen: Int, cuts: List<Int>, startAt: Int): List<Pair<Int, Int>> {
        val result = ArrayList<Pair<Int, Int>>(cuts.size + 1)
        var prev = startAt
        for (c in cuts) {
            if (c > prev && c < totalLen) {
                result.add(Pair(prev, c))
                prev = c
            }
        }
        if (prev < totalLen) {
            result.add(Pair(prev, totalLen))
        }
        return result
    }

    private fun setSocketTtl(socket: Socket, ttl: Int): Boolean {
        return try {
            val pfd = ParcelFileDescriptor.fromSocket(socket) ?: return false
            try {
                val fd = pfd.fileDescriptor
                if (socket.inetAddress is Inet6Address) {
                    Os.setsockoptInt(fd, OsConstants.IPPROTO_IPV6, OsConstants.IPV6_UNICAST_HOPS, ttl)
                } else {
                    Os.setsockoptInt(fd, OsConstants.IPPROTO_IP, OsConstants.IP_TTL, ttl)
                }
                true
            } finally {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    pfd.close()
                } else {
                    pfd.detachFd()
                }
            }
        } catch (_: Throwable) {
            false
        }
    }

    private fun trySendFakeViaSendfile(
        socket: Socket,
        fake: ByteArray,
        real: ByteArray,
        count: Int,
        fakeTtl: Int,
        cacheDir: File
    ): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return false
        var tmpFile: File? = null
        return try {
            tmpFile = File.createTempFile("vdpi_", ".tmp", cacheDir)
            RandomAccessFile(tmpFile, "rw").use { raf ->
                raf.write(fake, 0, count)
                val pfd = ParcelFileDescriptor.fromSocket(socket) ?: return false
                try {
                    val sockFd = pfd.fileDescriptor
                    val isV6 = socket.inetAddress is Inet6Address
                    val level = if (isV6) OsConstants.IPPROTO_IPV6 else OsConstants.IPPROTO_IP
                    val opt = if (isV6) OsConstants.IPV6_UNICAST_HOPS else OsConstants.IP_TTL
                    Os.setsockoptInt(sockFd, level, opt, fakeTtl.coerceIn(1, 10))
                    val sent = Os.sendfile(sockFd, raf.fd, Int64Ref(0L), count.toLong())
                    Os.setsockoptInt(sockFd, level, opt, 64)
                    raf.seek(0)
                    raf.write(real, 0, count)
                    sent == count.toLong()
                } finally {
                    pfd.close()
                }
            }
        } catch (_: Throwable) {
            setSocketTtl(socket, 64)
            false
        } finally {
            tmpFile?.delete()
        }
    }
}
