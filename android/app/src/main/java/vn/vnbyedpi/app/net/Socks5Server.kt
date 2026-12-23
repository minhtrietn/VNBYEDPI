package vn.vnbyedpi.app.net

import vn.vnbyedpi.app.core.AppState
import vn.vnbyedpi.app.core.Config
import vn.vnbyedpi.app.core.DpiDesync
import java.io.DataInputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Máy chủ Proxy SOCKS5 cục bộ (127.0.0.1:<port>) — dùng khi không muốn chiếm khe VPN của Android
 * hoặc dùng riêng trong Telegram / trình duyệt hỗ trợ SOCKS5.
 */
class Socks5Server(
    private val cfg: Config,
    private val cacheDir: File?,
    private val protectSocket: (Socket) -> Unit = {}
) {
    private val rules = DpiDesync.CompiledRules.from(cfg)
    val dohResolver: DohResolver? = if (cfg.dnsEnabled) DohResolver(cfg.dnsServer, protectSocket) else null
    private val running = AtomicBoolean(false)
    private var serverSocket: ServerSocket? = null
    private val pool = Executors.newCachedThreadPool { r ->
        Thread(r, "vnbyedpi-socks").apply { isDaemon = true }
    }

    fun start(): Int {
        if (!running.compareAndSet(false, true)) return serverSocket?.localPort ?: cfg.proxyPort
        val ss = ServerSocket()
        ss.reuseAddress = true
        ss.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), cfg.proxyPort), 64)
        serverSocket = ss
        pool.execute { acceptLoop(ss) }
        return ss.localPort
    }

    fun stop() {
        if (!running.compareAndSet(false, false)) return
        try { serverSocket?.close() } catch (_: Throwable) {}
        serverSocket = null
        pool.shutdownNow()
    }

    fun onNetworkChanged() {
        dohResolver?.resetAfterNetworkChange()
    }

    private fun acceptLoop(ss: ServerSocket) {
        while (running.get()) {
            val client = try {
                ss.accept()
            } catch (_: Throwable) {
                break
            }
            pool.execute { handleClient(client) }
        }
    }

    private fun handleClient(client: Socket) {
        var remote: Socket? = null
        try {
            client.tcpNoDelay = true
            client.soTimeout = 15000
            val inp = DataInputStream(client.getInputStream())
            val out = client.getOutputStream()

            // 1) Greeting: VER(1) NMETHODS(1) METHODS(...)
            val ver = inp.readUnsignedByte()
            if (ver != 5) return
            val nMethods = inp.readUnsignedByte()
            val methods = ByteArray(nMethods)
            inp.readFully(methods)
            out.write(byteArrayOf(0x05, 0x00)) // No-Auth
            out.flush()

            // 2) Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
            val rVer = inp.readUnsignedByte()
            val cmd = inp.readUnsignedByte()
            inp.readUnsignedByte() // RSV
            val atyp = inp.readUnsignedByte()
            if (rVer != 5 || cmd != 1) {
                sendReply(out, 0x07)
                return
            }

            val dstAddr: InetAddress? = when (atyp) {
                1 -> {
                    val b = ByteArray(4)
                    inp.readFully(b)
                    InetAddress.getByAddress(b)
                }
                3 -> {
                    val dLen = inp.readUnsignedByte()
                    val dBytes = ByteArray(dLen)
                    inp.readFully(dBytes)
                    val host = String(dBytes, Charsets.US_ASCII)
                    val resolved = if (dohResolver != null && !host.endsWith(".local") && host.contains('.')) {
                        dohResolver.resolveHostIpv4(host)?.also { AppState.dnsOkCount.incrementAndGet() }
                    } else null
                    resolved ?: InetAddress.getByName(host)
                }
                4 -> {
                    val b = ByteArray(16)
                    inp.readFully(b)
                    InetAddress.getByAddress(b)
                }
                else -> {
                    sendReply(out, 0x08)
                    return
                }
            }
            val dstPort = inp.readUnsignedShort()
            if (dstAddr == null) {
                sendReply(out, 0x04)
                return
            }

            val rem = Socket()
            protectSocket(rem)
            rem.tcpNoDelay = true
            rem.connect(InetSocketAddress(dstAddr, dstPort), 7000)
            remote = rem
            client.soTimeout = 0
            sendReply(out, 0x00)

            // 3) Chuyển tiếp 2 chiều (gói đầu tiên từ client đi qua DpiDesync)
            val down = pool.submit {
                pipeRaw(rem.getInputStream(), out)
                try { client.shutdownOutput() } catch (_: Throwable) {}
            }
            pipeFirstDesync(inp, rem, dstPort)
            try { rem.shutdownOutput() } catch (_: Throwable) {}
            try { down.get() } catch (_: Throwable) {}
        } catch (_: Throwable) {
        } finally {
            try { remote?.close() } catch (_: Throwable) {}
            try { client.close() } catch (_: Throwable) {}
        }
    }

    private fun pipeFirstDesync(clientIn: InputStream, remote: Socket, dstPort: Int) {
        val buf = ByteArray(16384)
        var first = true
        val remOut = remote.getOutputStream()
        try {
            while (running.get()) {
                val n = clientIn.read(buf)
                if (n <= 0) break
                if (first) {
                    first = false
                    var filled = n
                    val expected = vn.vnbyedpi.app.core.TlsParser.expectedClientHelloRecordLen(buf, 0, filled)
                    if (expected in (filled + 1)..buf.size) {
                        // Gom nốt các mảnh còn lại của ClientHello dài (VD: Post-Quantum > 1380B)
                        while (filled < expected && running.get()) {
                            val more = clientIn.read(buf, filled, minOf(expected - filled, buf.size - filled))
                            if (more <= 0) break
                            filled += more
                        }
                    }
                    DpiDesync.sendFirstPayload(remote, buf, filled, dstPort, rules, cacheDir, recordStats = true)
                } else {
                    remOut.write(buf, 0, n)
                    remOut.flush()
                }
            }
        } catch (_: Throwable) {
        }
    }

    private fun pipeRaw(inp: InputStream, out: OutputStream) {
        val buf = ByteArray(16384)
        try {
            while (running.get()) {
                val n = inp.read(buf)
                if (n <= 0) break
                out.write(buf, 0, n)
                out.flush()
            }
        } catch (_: Throwable) {
        }
    }

    private fun sendReply(out: OutputStream, rep: Int) {
        out.write(byteArrayOf(0x05, rep.toByte(), 0x00, 0x01, 0, 0, 0, 0, 0, 0))
        out.flush()
    }
}
