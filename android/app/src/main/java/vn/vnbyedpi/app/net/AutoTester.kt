package vn.vnbyedpi.app.net

import vn.vnbyedpi.app.core.AppState
import vn.vnbyedpi.app.core.Config
import vn.vnbyedpi.app.core.Defaults
import vn.vnbyedpi.app.core.DpiDesync
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class TestResult(
    val name: String,
    val preset: Int?,
    val ok: Int,
    val total: Int,
    val avgMs: Long,
    val note: String
)

data class TestSnapshot(
    val running: Boolean = false,
    val progress: String = "",
    val results: List<TestResult> = emptyList(),
    val best: Int? = null,
    val finished: Boolean = false
)

/**
 * Bộ dò chế độ tự động song song:
 * Tạo cầu nối cục bộ tạm trên loopback cho từng lần thử để dùng chính TLS stack thật của Android
 * (ClientHello thật) đi qua DpiDesync + DoH mà không cần bật/tắt lại quyền VPN.
 */
object AutoTester {
    private val cancelFlag = AtomicBoolean(false)
    private val resultsList = CopyOnWriteArrayList<TestResult>()

    @Volatile
    var snapshot: TestSnapshot = TestSnapshot()
        private set

    fun cancel() {
        cancelFlag.set(true)
    }

    fun start(cfg: Config, cacheDir: File?, onUpdate: () -> Unit) {
        if (!AppState.testing.compareAndSet(false, true)) return
        cancelFlag.set(false)
        resultsList.clear()
        snapshot = TestSnapshot(running = true, progress = "Đang chuẩn bị kiểm tra...")
        onUpdate()

        Thread({
            val probePool = Executors.newFixedThreadPool(4) { r ->
                Thread(r, "vnbyedpi-probe").apply { isDaemon = true }
            }
            try {
                val urls = cfg.testUrls
                    .lineSequence()
                    .map { it.trim() }
                    .filter { it.startsWith("http://") || it.startsWith("https://") }
                    .toList()
                val total = urls.size
                if (total == 0) {
                    snapshot = TestSnapshot(
                        running = false,
                        finished = true,
                        progress = "Hãy nhập ít nhất 1 địa chỉ bắt đầu bằng http/https."
                    )
                    return@Thread
                }

                AppState.log("Bắt đầu dò tự động (${total} trang)...")
                val doh = if (cfg.dnsEnabled) DohResolver(cfg.dnsServer) else null

                // 0) Mạng gốc (không bật vượt chặn, không DoH)
                updateProgress("Đang thử: 0. Mạng gốc (không bật)...", onUpdate)
                val baseRes = probeParallel(probePool, urls, null, null, cacheDir)
                resultsList.add(TestResult("0. Mạng gốc (không bật)", null, baseRes.first, total, baseRes.second, baseRes.third))
                publishRunning(onUpdate)

                // 1..6) Từng chế độ cài sẵn
                var cancelled = false
                for (i in Defaults.PRESETS.indices) {
                    if (cancelFlag.get()) {
                        cancelled = true
                        break
                    }
                    val p = Defaults.PRESETS[i]
                    updateProgress("Đang thử: ${p.name}...", onUpdate)
                    val testCfg = cfg.copy(
                        preset = i,
                        onlyListedDomains = false,
                        excludeList = ""
                    )
                    val rules = DpiDesync.CompiledRules.from(testCfg)
                    val (ok, ms, note) = probeParallel(probePool, urls, rules, doh, cacheDir)
                    resultsList.add(TestResult(p.name, i, ok, total, ms, note))
                    publishRunning(onUpdate)
                }

                val list = resultsList.toList()
                val best = list
                    .filter { it.preset != null && it.ok == it.total && it.total > 0 }
                    .minByOrNull { (it.avgMs / 150L) * 10L + (it.preset ?: 99) }
                    ?.preset
                    ?: list.filter { it.preset != null && it.ok > 0 }
                        .maxWithOrNull(compareBy<TestResult> { it.ok }.thenByDescending { -it.avgMs })
                        ?.preset

                val msg = if (cancelled) {
                    if (best != null) "Đã dừng. Đề xuất tạm: ${Defaults.PRESETS[best].name}" else "Đã dừng kiểm tra."
                } else {
                    if (best != null) "Hoàn tất! Đề xuất: ${Defaults.PRESETS[best].name}"
                    else "Hoàn tất – chưa chế độ nào mở được. Thử đổi máy chủ DNS hoặc bật Chặn QUIC."
                }
                AppState.log(msg)
                snapshot = TestSnapshot(
                    running = false,
                    progress = msg,
                    results = list,
                    best = best,
                    finished = true
                )
            } finally {
                probePool.shutdownNow()
                AppState.testing.set(false)
                onUpdate()
            }
        }, "vnbyedpi-tester").apply {
            isDaemon = true
            start()
        }
    }

    private fun updateProgress(text: String, onUpdate: () -> Unit) {
        snapshot = snapshot.copy(running = true, progress = text, results = resultsList.toList())
        onUpdate()
    }

    private fun publishRunning(onUpdate: () -> Unit) {
        snapshot = snapshot.copy(running = true, results = resultsList.toList())
        onUpdate()
    }

    private fun probeParallel(
        pool: java.util.concurrent.ExecutorService,
        urls: List<String>,
        rules: DpiDesync.CompiledRules?,
        doh: DohResolver?,
        cacheDir: File?
    ): Triple<Int, Long, String> {
        val futures = urls.map { u ->
            pool.submit<Result<Long>> {
                runCatching { probeSingleUrl(u, rules, doh, cacheDir) }
            }
        }
        var ok = 0
        var totalMs = 0L
        val notes = LinkedHashSet<String>()
        for (f in futures) {
            val r = try {
                f.get()
            } catch (e: Throwable) {
                Result.failure(e)
            }
            if (r.isSuccess) {
                ok++
                totalMs += r.getOrThrow()
            } else {
                notes.add(shortErr(r.exceptionOrNull()?.message ?: "lỗi kết nối"))
            }
        }
        val avg = if (ok > 0) totalMs / ok else 0L
        return Triple(ok, avg, notes.joinToString("; "))
    }

    private fun probeSingleUrl(
        urlStr: String,
        rules: DpiDesync.CompiledRules?,
        doh: DohResolver?,
        cacheDir: File?
    ): Long {
        val uri = URI(urlStr)
        val isHttps = uri.scheme.equals("https", ignoreCase = true)
        val host = uri.host ?: throw IllegalArgumentException("URL không hợp lệ")
        val port = if (uri.port > 0) uri.port else if (isHttps) 443 else 80
        val path = (uri.rawPath?.ifEmpty { "/" } ?: "/") + (uri.rawQuery?.let { "?$it" } ?: "")

        val t0 = System.currentTimeMillis()
        val ip = doh?.resolveHostIpv4(host) ?: InetAddress.getByName(host)

        // Cầu nối loopback 1 kết nối để bắt chính xác ClientHello do SSLSocket của Android tạo ra
        val relayServer = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val relayPort = relayServer.localPort
        relayServer.soTimeout = 6000

        val relayThread = Thread({
            var localSide: Socket? = null
            var remoteSide: Socket? = null
            try {
                localSide = relayServer.accept()
                localSide.tcpNoDelay = true
                remoteSide = Socket()
                remoteSide.tcpNoDelay = true
                remoteSide.connect(InetSocketAddress(ip, port), 5000)

                val lIn = localSide.getInputStream()
                val lOut = localSide.getOutputStream()
                val rIn = remoteSide.getInputStream()
                val rOut = remoteSide.getOutputStream()

                val back = Thread({
                    pipe(rIn, lOut)
                    try { localSide.shutdownOutput() } catch (_: Throwable) {}
                }, "vnbyedpi-probe-down").apply {
                    isDaemon = true
                    start()
                }

                val buf = ByteArray(16384)
                var first = true
                while (true) {
                    val n = lIn.read(buf)
                    if (n <= 0) break
                    if (first && rules != null) {
                        first = false
                        DpiDesync.sendFirstPayload(remoteSide, buf, n, port, rules, cacheDir, recordStats = false)
                    } else {
                        first = false
                        rOut.write(buf, 0, n)
                        rOut.flush()
                    }
                }
                try { remoteSide.shutdownOutput() } catch (_: Throwable) {}
                back.join(4000)
            } catch (_: Throwable) {
            } finally {
                try { remoteSide?.close() } catch (_: Throwable) {}
                try { localSide?.close() } catch (_: Throwable) {}
                try { relayServer.close() } catch (_: Throwable) {}
            }
        }, "vnbyedpi-probe-relay").apply {
            isDaemon = true
            start()
        }

        val client = Socket()
        var ssl: SSLSocket? = null
        try {
            client.tcpNoDelay = true
            client.connect(InetSocketAddress("127.0.0.1", relayPort), 5000)
            client.soTimeout = 6500
            val activeSock: Socket = if (isHttps) {
                val sf = SSLSocketFactory.getDefault() as SSLSocketFactory
                val s = sf.createSocket(client, host, port, true) as SSLSocket
                s.soTimeout = 6500
                s.startHandshake()
                if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(host, s.session)) {
                    throw SecurityException("certificate mismatch")
                }
                ssl = s
                s
            } else {
                client
            }

            val req = buildString {
                append("HEAD ").append(path).append(" HTTP/1.1\r\n")
                append("Host: ").append(host).append("\r\n")
                append("User-Agent: Mozilla/5.0 (Linux; Android 14) Chrome/130.0 Mobile\r\n")
                append("Connection: close\r\n\r\n")
            }.toByteArray(Charsets.US_ASCII)
            val out = activeSock.getOutputStream()
            out.write(req)
            out.flush()

            val respBuf = ByteArray(256)
            val n = activeSock.getInputStream().read(respBuf)
            if (n <= 0) throw IllegalStateException("empty response")
            val head = String(respBuf, 0, n, Charsets.US_ASCII)
            if (!head.startsWith("HTTP/")) throw IllegalStateException("invalid HTTP response")
            return (System.currentTimeMillis() - t0).coerceAtLeast(1L)
        } finally {
            try { ssl?.close() } catch (_: Throwable) {}
            try { client.close() } catch (_: Throwable) {}
            try { relayServer.close() } catch (_: Throwable) {}
            relayThread.interrupt()
        }
    }

    private fun pipe(inp: InputStream, out: OutputStream) {
        val buf = ByteArray(8192)
        try {
            while (true) {
                val n = inp.read(buf)
                if (n <= 0) break
                out.write(buf, 0, n)
                out.flush()
            }
        } catch (_: Throwable) {
        }
    }

    private fun shortErr(s: String): String {
        val l = s.lowercase()
        return when {
            "timed out" in l || "timeout" in l -> "hết thời gian chờ"
            "reset" in l || "broken pipe" in l || "closed" in l -> "bị ngắt kết nối (RST)"
            "cert" in l || "trust" in l || "handshake" in l -> "lỗi TLS / chứng chỉ"
            "unresolved" in l || "unknownhost" in l || "dns" in l -> "lỗi phân giải DNS"
            else -> s.take(50)
        }
    }
}
