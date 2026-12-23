package vn.vnbyedpi.app.net

import android.os.ParcelFileDescriptor
import vn.vnbyedpi.app.core.AppState
import vn.vnbyedpi.app.core.Config
import vn.vnbyedpi.app.core.DpiDesync
import vn.vnbyedpi.app.core.TlsParser
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.random.Random

/**
 * Lõi xử lý gói tin cho VPN cục bộ (VpnService TUN, không cần root):
 * - TCP (IPv4/IPv6): kết nối không chặn, thương lượng Window Scale (RFC 7323),
 *   bộ đệm gửi lại (Fast Retransmit + RTO), điều khiển cửa sổ 1 khóa (không deadlock),
 *   gom đủ ClientHello dài (Chrome Post-Quantum > 1380B), và tự thích ứng trong suốt
 *   (TLSRecSplit → tách an toàn → đi thẳng) khi gặp máy chủ/WAF từ chối tách khung.
 * - DNS (UDP/53 + TCP/53 qua IP ảo 10.10.10.1): DoH có bộ nhớ đệm + tự vượt lỗi DNSSEC
 *   + chuyển thẳng tên miền LAN tới DNS mạng gốc + từ chối nhanh DoT:853 ảo.
 * - QUIC (UDP/443): chỉ chặn gói khởi tạo QUIC Initial để ép trình duyệt sang TCP.
 * - UDP khác: chuyển tiếp trực tiếp qua socket đã protect() với bảng NAT tự dọn sau 45 giây nghỉ.
 */
class TunVpnEngine(
    private val tunFd: ParcelFileDescriptor,
    private val cfg: Config,
    private val cacheDir: File?,
    private val systemDnsServers: List<InetAddress> = emptyList(),
    private val protectSocket: (Socket) -> Unit,
    private val protectDatagram: (DatagramSocket) -> Unit
) {
    private val rules = DpiDesync.CompiledRules.from(cfg)
    val dohResolver: DohResolver? = if (cfg.dnsEnabled) DohResolver(cfg.dnsServer, protectSocket) else null

    private val running = AtomicBoolean(false)
    private val tunWriteLock = Any()
    private val tunIn = FileInputStream(tunFd.fileDescriptor)
    private val tunOut = FileOutputStream(tunFd.fileDescriptor)

    private val tcpSessions = ConcurrentHashMap<FlowKey, TcpSession>()
    private val udpSessions = ConcurrentHashMap<UdpKey, UdpSession>()

    // Bộ nhớ tự thích ứng theo tên miền (TTL 30 phút): lưu lại chế độ đã hoạt động ổn định
    // với các máy chủ/WAF nghiêm ngặt từ chối chia khung TLS hoặc sửa header HTTP.
    private data class AdaptedHost(val mode: DpiDesync.ModeOverride, val expiresMs: Long)
    private val hostAdaptCache = ConcurrentHashMap<String, AdaptedHost>()

    private val ioPool = Executors.newCachedThreadPool { r ->
        Thread(r, "vnbyedpi-io").apply { isDaemon = true }
    }
    private val dnsPool = Executors.newFixedThreadPool(8) { r ->
        Thread(r, "vnbyedpi-dns").apply { isDaemon = true }
    }
    private val timer: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "vnbyedpi-timer").apply { isDaemon = true }
    }
    private var tunThread: Thread? = null
    private var timerTick = 0

    private data class FlowKey(
        val ipv6: Boolean,
        val clientIp: ByteArray,
        val clientPort: Int,
        val remoteIp: ByteArray,
        val remotePort: Int
    ) {
        private val hc: Int = run {
            var h = if (ipv6) 1 else 0
            h = 31 * h + clientIp.contentHashCode()
            h = 31 * h + clientPort
            h = 31 * h + remoteIp.contentHashCode()
            h = 31 * h + remotePort
            h
        }

        override fun hashCode(): Int = hc
        override fun equals(other: Any?): Boolean {
            return other is FlowKey &&
                ipv6 == other.ipv6 &&
                clientPort == other.clientPort &&
                remotePort == other.remotePort &&
                clientIp.contentEquals(other.clientIp) &&
                remoteIp.contentEquals(other.remoteIp)
        }
    }

    private data class UdpKey(
        val ipv6: Boolean,
        val clientIp: ByteArray,
        val clientPort: Int
    ) {
        private val hc: Int = (if (ipv6) 1 else 0) * 31 * 31 + clientIp.contentHashCode() * 31 + clientPort
        override fun hashCode(): Int = hc
        override fun equals(other: Any?): Boolean {
            return other is UdpKey &&
                ipv6 == other.ipv6 &&
                clientPort == other.clientPort &&
                clientIp.contentEquals(other.clientIp)
        }
    }

    private class SentSegment(
        var seq: Long,
        var data: ByteArray,
        var psh: Boolean,
        var sentAtMs: Long,
        var retries: Int = 0
    )

    fun start() {
        if (!running.compareAndSet(false, true)) return
        timer.scheduleAtFixedRate({ onTimerTick() }, 200, 200, TimeUnit.MILLISECONDS)
        tunThread = Thread({ tunReadLoop() }, "vnbyedpi-tun").apply {
            priority = Thread.NORM_PRIORITY + 1
            isDaemon = true
            start()
        }
    }

    fun stop() {
        if (!running.compareAndSet(false, false)) return
        timer.shutdownNow()
        for (s in tcpSessions.values) s.close(sendRst = false)
        tcpSessions.clear()
        for (u in udpSessions.values) u.close()
        udpSessions.clear()
        hostAdaptCache.clear()
        try { tunIn.close() } catch (_: Throwable) {}
        try { tunOut.close() } catch (_: Throwable) {}
        dnsPool.shutdownNow()
        ioPool.shutdownNow()
        tunThread?.interrupt()
    }

    fun onNetworkChanged() {
        dohResolver?.resetAfterNetworkChange()
        hostAdaptCache.clear()
        AppState.log("Mạng thay đổi — đã làm mới bộ đệm DNS và bảng thích ứng.")
    }

    private fun lookupAdaptedMode(host: String?): DpiDesync.ModeOverride {
        if (host.isNullOrEmpty()) return DpiDesync.ModeOverride.DEFAULT
        val entry = hostAdaptCache[host] ?: return DpiDesync.ModeOverride.DEFAULT
        if (System.currentTimeMillis() >= entry.expiresMs) {
            hostAdaptCache.remove(host, entry)
            return DpiDesync.ModeOverride.DEFAULT
        }
        return entry.mode
    }

    private fun recordAdaptedMode(host: String?, mode: DpiDesync.ModeOverride) {
        if (host.isNullOrEmpty() || mode == DpiDesync.ModeOverride.DEFAULT) return
        if (hostAdaptCache.size >= MAX_ADAPT_CACHE) {
            val now = System.currentTimeMillis()
            hostAdaptCache.entries.removeIf { it.value.expiresMs <= now }
            if (hostAdaptCache.size >= MAX_ADAPT_CACHE) hostAdaptCache.clear()
        }
        val prev = hostAdaptCache.put(host, AdaptedHost(mode, System.currentTimeMillis() + ADAPT_TTL_MS))
        if (prev?.mode != mode) {
            val label = if (mode == DpiDesync.ModeOverride.SAFE_SPLIT) {
                "tách gói an toàn (máy chủ không hỗ trợ chia khung TLS)"
            } else {
                "đi thẳng (máy chủ không tương thích tách gói)"
            }
            AppState.log("Tự thích ứng $host → $label")
        }
    }

    private fun onTimerTick() {
        if (!running.get()) return
        val now = System.currentTimeMillis()
        for ((k, s) in tcpSessions) {
            if (!s.closed) {
                s.checkFirstResponseTimeout(now)
                if (!s.checkRetransmit(now)) {
                    if (tcpSessions.remove(k, s)) s.close(sendRst = true)
                }
            }
        }
        timerTick++
        if (timerTick >= 75) { // ~15 giây
            timerTick = 0
            reapIdleSessions(now)
        }
    }

    private fun writeTun(pkt: ByteArray) {
        if (!running.get()) return
        synchronized(tunWriteLock) {
            try {
                tunOut.write(pkt)
            } catch (_: Throwable) {
            }
        }
    }

    private fun tunReadLoop() {
        val buf = ByteArray(32768)
        while (running.get()) {
            val n = try {
                tunIn.read(buf)
            } catch (_: Throwable) {
                if (!running.get()) break
                continue
            }
            if (n <= 0) {
                if (!running.get()) break
                continue
            }
            try {
                val p = IpPacket.parse(buf, n) ?: continue
                when (p.proto) {
                    IpPacket.PROTO_TCP -> handleTcpPacket(p, buf)
                    IpPacket.PROTO_UDP -> handleUdpPacket(p, buf)
                }
            } catch (_: Throwable) {
            }
        }
    }

    // =========================================================================
    // TCP
    // =========================================================================

    private fun sendRstForPacket(p: IpPacket.Parsed) {
        val isAck = (p.tcpFlags and IpPacket.TCP_ACK) != 0
        val isSyn = (p.tcpFlags and IpPacket.TCP_SYN) != 0
        val isFin = (p.tcpFlags and IpPacket.TCP_FIN) != 0
        val rstSeq = if (isAck) p.tcpAck else 0L
        val consume = p.payloadLen + (if (isSyn) 1 else 0) + (if (isFin) 1 else 0)
        val rstAck = (p.tcpSeq + consume) and 0xFFFFFFFFL
        val rstFlags = if (isAck) IpPacket.TCP_RST else (IpPacket.TCP_RST or IpPacket.TCP_ACK)
        writeTun(
            IpPacket.buildTcpPacket(
                p.ipv6, p.dstIp, p.srcIp, p.dstPort, p.srcPort, rstSeq, rstAck, rstFlags, 0
            )
        )
    }

    private fun handleTcpPacket(p: IpPacket.Parsed, raw: ByteArray) {
        val key = FlowKey(p.ipv6, p.srcIp, p.srcPort, p.dstIp, p.dstPort)
        val flags = p.tcpFlags
        val isSyn = (flags and IpPacket.TCP_SYN) != 0
        val isAck = (flags and IpPacket.TCP_ACK) != 0
        val isRst = (flags and IpPacket.TCP_RST) != 0

        if (isSyn && !isAck) {
            // Từ chối tức thì mọi cổng khác 53 tới DNS ảo (đặc biệt DoT:853 của Private DNS tự động)
            if (isVirtualDns(p.dstIp) && p.dstPort != 53) {
                sendRstForPacket(p)
                return
            }

            val existing = tcpSessions[key]
            if (existing != null && !existing.closed) {
                if (existing.matchesClientIsn(p.tcpSeq)) {
                    existing.onDuplicateSyn()
                    return
                }
                tcpSessions.remove(key, existing)
                existing.close(sendRst = false)
            }

            val session = TcpSession(key, p.tcpSeq, p.tcpWindow, p.tcpWindowScale)
            tcpSessions[key] = session
            session.startConnect()
            return
        }

        val session = tcpSessions[key]
        if (session == null) {
            if (!isRst) {
                sendRstForPacket(p)
            }
            return
        }

        if (isRst) {
            tcpSessions.remove(key, session)
            session.close(sendRst = false)
            return
        }

        session.onClientPacket(p, raw)
    }

    private inner class TcpSession(
        val key: FlowKey,
        private val clientIsn: Long,
        initialPeerWindow: Int,
        clientWScale: Int
    ) {
        @Volatile var lastActiveMs = System.currentTimeMillis()
        @Volatile var closed = false
        @Volatile var connected = false
        @Volatile var remoteSocket: Socket? = null

        // Dùng DUY NHẤT 1 khóa stateLock (dùng wait/notifyAll) → tuyệt đối không thể xảy ra deadlock AB-BA.
        private val stateLock = Object()

        // Thương lượng RFC 7323 Window Scale nếu client gửi tùy chọn WScale trong SYN
        private val wscaleNegotiated: Boolean = clientWScale >= 0
        private val peerWindowScale: Int = if (wscaleNegotiated) clientWScale.coerceIn(0, 14) else 0
        private val ourWindowScale: Int = if (wscaleNegotiated) OUR_WSCALE else 0

        private val serverIsn: Long = Random.nextLong(100_000L, 0x7FFF_0000L)
        private var rcvNext: Long = (clientIsn + 1L) and 0xFFFFFFFFL
        private var sndSeq: Long = serverIsn
        private var sndUna: Long = serverIsn
        private var peerWindowBytes: Long = initialPeerWindow.toLong().coerceAtLeast(16384L)
        private var lastPeerRawWindow: Int = initialPeerWindow
        private var lastAdvertisedRawWin: Int = 65535
        private var dupAckCount: Int = 0
        private var clientFinReceived = false
        private var serverFinSent = false
        private var serverFinSeq: Long = 0L
        private var serverFinSentAtMs: Long = 0L
        private var serverFinRetries: Int = 0
        private var synAckSentAtMs: Long = 0L
        private var synAckRetries: Int = 0

        // Trạng thái tự thích ứng trong suốt khi máy chủ từ chối tách khung TLS / đổi HTTP header
        @Volatile private var savedFirstPayload: ByteArray? = null
        @Volatile private var savedFirstResult: DpiDesync.SendResult? = null
        @Volatile private var firstPayloadSentAtMs: Long = 0L
        @Volatile private var receivedAnyValidDownstream: Boolean = false
        @Volatile private var sentSubsequentChunk: Boolean = false
        @Volatile private var retryingFirstPayload: Boolean = false

        // Hàng đợi dữ liệu đã gửi nhưng chưa được phía client ACK (dùng cho Fast Retransmit & RTO)
        private val unacked = ArrayDeque<SentSegment>()

        private val outboundQueue = ConcurrentLinkedQueue<ByteArray>()
        private val queuedBytes = AtomicInteger(0)
        private val draining = AtomicBoolean(false)
        private var firstPayloadSent = false

        fun matchesClientIsn(isn: Long): Boolean = clientIsn == isn

        fun isClosing(): Boolean = synchronized(stateLock) { clientFinReceived || serverFinSent }

        private fun targetRemoteAddress(): InetSocketAddress {
            val targetIp = if (isVirtualDns(key.remoteIp) && key.remotePort == 53) {
                fallbackDnsAddress(key.ipv6)
            } else {
                InetAddress.getByAddress(key.remoteIp)
            }
            return InetSocketAddress(targetIp, key.remotePort)
        }

        private fun buildSynAckLocked(): ByteArray {
            val rawWin = 65535
            lastAdvertisedRawWin = rawWin
            return IpPacket.buildTcpPacket(
                ipv6 = key.ipv6,
                srcIp = key.remoteIp,
                dstIp = key.clientIp,
                srcPort = key.remotePort,
                dstPort = key.clientPort,
                seq = serverIsn,
                ack = rcvNext,
                flags = IpPacket.TCP_SYN or IpPacket.TCP_ACK,
                window = rawWin,
                mssOption = TCP_MSS,
                wscaleOption = if (wscaleNegotiated) ourWindowScale else -1
            )
        }

        private fun buildDataPacketLocked(seg: SentSegment): ByteArray {
            val f = IpPacket.TCP_ACK or if (seg.psh) IpPacket.TCP_PSH else 0
            val rawWin = advertisedRawWindow()
            lastAdvertisedRawWin = rawWin
            return IpPacket.buildTcpPacket(
                ipv6 = key.ipv6,
                srcIp = key.remoteIp,
                dstIp = key.clientIp,
                srcPort = key.remotePort,
                dstPort = key.clientPort,
                seq = seg.seq,
                ack = rcvNext,
                flags = f,
                window = rawWin,
                payload = seg.data,
                payloadOff = 0,
                payloadLen = seg.data.size
            )
        }

        fun onDuplicateSyn() {
            lastActiveMs = System.currentTimeMillis()
            val resend = synchronized(stateLock) {
                if (!closed && connected && sndUna == serverIsn) {
                    synAckSentAtMs = System.currentTimeMillis()
                    buildSynAckLocked()
                } else {
                    null
                }
            }
            if (resend != null) {
                writeTun(resend)
            }
        }

        /**
         * Nếu máy chủ im lặng > 4.5 giây sau gói đầu tiên đã bị tách (blackhole), đóng socket cũ
         * để `downstreamLoop` tự động thử lại ngay bằng chế độ an toàn / đi thẳng.
         */
        fun checkFirstResponseTimeout(now: Long) {
            if (closed || !connected || receivedAnyValidDownstream || retryingFirstPayload) return
            val sentAt = firstPayloadSentAtMs
            if (sentAt <= 0L || savedFirstPayload == null || savedFirstResult?.modified != true) return
            if (now - sentAt >= FIRST_RESP_TIMEOUT_MS) {
                firstPayloadSentAtMs = 0L
                try { remoteSocket?.close() } catch (_: Throwable) {}
            }
        }

        /** Kiểm tra gửi lại gói chưa được ACK (RTO). Trả về false nếu phiên quá số lần thử lại. */
        fun checkRetransmit(now: Long): Boolean {
            var pktToSend: ByteArray? = null
            var alive = true
            synchronized(stateLock) {
                if (closed || !connected) return true

                if (sndUna == serverIsn && synAckSentAtMs > 0L) {
                    val rto = 500L shl synAckRetries.coerceAtMost(3)
                    if (now - synAckSentAtMs >= rto) {
                        if (synAckRetries >= 6) {
                            alive = false
                        } else {
                            synAckRetries++
                            synAckSentAtMs = now
                            pktToSend = buildSynAckLocked()
                        }
                    }
                    return@synchronized
                }

                val head = unacked.firstOrNull()
                if (head != null) {
                    val rto = 250L shl head.retries.coerceAtMost(4)
                    if (now - head.sentAtMs >= rto) {
                        if (head.retries >= 10) {
                            alive = false
                        } else {
                            head.retries++
                            head.sentAtMs = now
                            pktToSend = buildDataPacketLocked(head)
                        }
                    }
                    return@synchronized
                }

                if (serverFinSent && sndUna != sndSeq && serverFinSentAtMs > 0L) {
                    val rto = 400L shl serverFinRetries.coerceAtMost(3)
                    if (now - serverFinSentAtMs >= rto) {
                        if (serverFinRetries >= 6) {
                            alive = false
                        } else {
                            serverFinRetries++
                            serverFinSentAtMs = now
                            val rawWin = advertisedRawWindow()
                            lastAdvertisedRawWin = rawWin
                            pktToSend = IpPacket.buildTcpPacket(
                                ipv6 = key.ipv6,
                                srcIp = key.remoteIp,
                                dstIp = key.clientIp,
                                srcPort = key.remotePort,
                                dstPort = key.clientPort,
                                seq = serverFinSeq,
                                ack = rcvNext,
                                flags = IpPacket.TCP_FIN or IpPacket.TCP_ACK,
                                window = rawWin
                            )
                        }
                    }
                }
            }
            if (!alive) return false
            if (pktToSend != null) {
                writeTun(pktToSend!!)
            }
            return true
        }

        fun startConnect() {
            ioPool.execute {
                val sock = Socket()
                try {
                    protectSocket(sock)
                    sock.tcpNoDelay = true
                    sock.soTimeout = 0
                    sock.connect(targetRemoteAddress(), 7000)
                    if (closed || !running.get()) {
                        try { sock.close() } catch (_: Throwable) {}
                        return@execute
                    }

                    val synAck: ByteArray
                    synchronized(stateLock) {
                        if (closed || !running.get()) {
                            try { sock.close() } catch (_: Throwable) {}
                            return@execute
                        }
                        remoteSocket = sock
                        connected = true
                        val now = System.currentTimeMillis()
                        lastActiveMs = now
                        synAckSentAtMs = now
                        synAck = buildSynAckLocked()
                        sndSeq = (serverIsn + 1L) and 0xFFFFFFFFL
                    }
                    writeTun(synAck)
                    downstreamLoop(sock)
                } catch (_: Throwable) {
                    tcpSessions.remove(key, this)
                    close(sendRst = true)
                }
            }
        }

        fun onClientPacket(p: IpPacket.Parsed, raw: ByteArray) {
            val now = System.currentTimeMillis()
            lastActiveMs = now
            val flags = p.tcpFlags
            val isAck = (flags and IpPacket.TCP_ACK) != 0
            val isFin = (flags and IpPacket.TCP_FIN) != 0
            var shouldAck = false
            var needDrain = false
            var shouldRemove = false
            var fastRetransmitPkt: ByteArray? = null

            synchronized(stateLock) {
                if (closed) return

                if (isAck) {
                    val ackDiff = (p.tcpAck - sndUna) and 0xFFFFFFFFL
                    val inFlight = (sndSeq - sndUna) and 0xFFFFFFFFL
                    val newPeerWinBytes = p.tcpWindow.toLong() shl peerWindowScale

                    if (ackDiff in 1..inFlight) {
                        sndUna = p.tcpAck
                        dupAckCount = 0
                        while (unacked.isNotEmpty()) {
                            val seg = unacked.first()
                            val segEnd = (seg.seq + seg.data.size) and 0xFFFFFFFFL
                            val segUnacked = (segEnd - sndUna).toInt()
                            if (segUnacked <= 0) {
                                unacked.removeFirst()
                            } else {
                                val ackedPart = seg.data.size - segUnacked
                                if (ackedPart > 0) {
                                    seg.data = seg.data.copyOfRange(ackedPart, seg.data.size)
                                    seg.seq = sndUna
                                }
                                break
                            }
                        }
                    } else if (
                        ackDiff == 0L &&
                        p.payloadLen == 0 &&
                        !isFin &&
                        inFlight > 0L &&
                        p.tcpWindow == lastPeerRawWindow
                    ) {
                        dupAckCount++
                        if (dupAckCount == 3) {
                            val head = unacked.firstOrNull()
                            if (head != null) {
                                head.sentAtMs = now
                                head.retries++
                                fastRetransmitPkt = buildDataPacketLocked(head)
                            }
                        }
                    }

                    lastPeerRawWindow = p.tcpWindow
                    peerWindowBytes = newPeerWinBytes
                    stateLock.notifyAll()
                }

                if (p.payloadLen > 0) {
                    val delta = (p.tcpSeq - rcvNext).toInt()
                    if (delta == 0) {
                        val copy = ByteArray(p.payloadLen)
                        System.arraycopy(raw, p.payloadOffset, copy, 0, p.payloadLen)
                        outboundQueue.add(copy)
                        queuedBytes.addAndGet(copy.size)
                        rcvNext = (rcvNext + p.payloadLen) and 0xFFFFFFFFL
                        shouldAck = true
                        needDrain = true
                        stateLock.notifyAll()
                    } else if (delta < 0 && -delta < p.payloadLen) {
                        val skip = -delta
                        val take = p.payloadLen - skip
                        val copy = ByteArray(take)
                        System.arraycopy(raw, p.payloadOffset + skip, copy, 0, take)
                        outboundQueue.add(copy)
                        queuedBytes.addAndGet(copy.size)
                        rcvNext = (rcvNext + take) and 0xFFFFFFFFL
                        shouldAck = true
                        needDrain = true
                        stateLock.notifyAll()
                    } else {
                        shouldAck = true
                    }
                } else if (!isFin && p.tcpSeq != rcvNext) {
                    // Gói thăm dò TCP Keep-Alive (seq == rcvNext - 1) → phản hồi ACK giữ kết nối bền
                    shouldAck = true
                }

                if (isFin && !clientFinReceived) {
                    val finSeq = (p.tcpSeq + p.payloadLen) and 0xFFFFFFFFL
                    if (finSeq == rcvNext) {
                        clientFinReceived = true
                        rcvNext = (rcvNext + 1L) and 0xFFFFFFFFL
                        shouldAck = true
                        needDrain = true
                        stateLock.notifyAll()
                    }
                }

                if (serverFinSent && clientFinReceived && sndUna == sndSeq) {
                    shouldRemove = true
                }
            }

            if (fastRetransmitPkt != null) {
                writeTun(fastRetransmitPkt!!)
            }
            if (shouldAck) {
                sendAck()
            }
            if (needDrain && connected) {
                scheduleOutboundDrain()
            }
            if (shouldRemove) {
                tcpSessions.remove(key, this)
                close(sendRst = false)
            }
        }

        private fun pollFirstPayloadAssembled(firstChunk: ByteArray): ByteArray {
            val expected = TlsParser.expectedClientHelloRecordLen(firstChunk, 0, firstChunk.size)
            if (expected !in (firstChunk.size + 1)..MAX_CLIENT_HELLO_ASSEMBLY) {
                return firstChunk
            }
            val assembled = ByteArrayOutputStream(expected)
            assembled.write(firstChunk)
            val deadline = System.currentTimeMillis() + 80L
            while (!closed && running.get() && assembled.size() < expected) {
                val next = outboundQueue.poll()
                if (next != null) {
                    queuedBytes.addAndGet(-next.size)
                    assembled.write(next)
                    if (assembled.size() >= MAX_CLIENT_HELLO_ASSEMBLY) break
                    continue
                }
                val rem = deadline - System.currentTimeMillis()
                if (rem <= 0L) break
                synchronized(stateLock) {
                    if (closed || clientFinReceived || outboundQueue.isNotEmpty()) return@synchronized
                    try {
                        stateLock.wait(minOf(20L, rem))
                    } catch (_: InterruptedException) {
                        return assembled.toByteArray()
                    }
                }
                if (clientFinReceived && outboundQueue.isEmpty()) break
            }
            return assembled.toByteArray()
        }

        private fun extractHostForAdaptation(payload: ByteArray): String? {
            if (key.remotePort != 853 && TlsParser.isClientHello(payload, 0, payload.size)) {
                return TlsParser.extractSni(payload, 0, payload.size)
            }
            if (rules.httpEnabled && key.remotePort == 80 && TlsParser.isHttpRequest(payload, payload.size)) {
                return TlsParser.transformHttp(payload, payload.size, rules.strategy)?.host
            }
            return null
        }

        private fun scheduleOutboundDrain() {
            if (!draining.compareAndSet(false, true)) return
            ioPool.execute {
                try {
                    while (!closed && running.get()) {
                        if (retryingFirstPayload) break
                        val sock = remoteSocket ?: break
                        val chunk = outboundQueue.poll() ?: break
                        queuedBytes.addAndGet(-chunk.size)
                        lastActiveMs = System.currentTimeMillis()
                        if (!firstPayloadSent) {
                            firstPayloadSent = true
                            val fullFirst = pollFirstPayloadAssembled(chunk)
                            val host = extractHostForAdaptation(fullFirst)
                            val initialMode = lookupAdaptedMode(host)
                            if (fullFirst.size <= MAX_CLIENT_HELLO_ASSEMBLY) {
                                savedFirstPayload = fullFirst
                            }
                            firstPayloadSentAtMs = System.currentTimeMillis()
                            val res = DpiDesync.sendFirstPayload(
                                socket = sock,
                                data = fullFirst,
                                len = fullFirst.size,
                                dstPort = key.remotePort,
                                rules = rules,
                                cacheDir = cacheDir,
                                recordStats = true,
                                modeOverride = initialMode
                            )
                            savedFirstResult = res
                            if (!res.modified) {
                                savedFirstPayload = null
                            }
                        } else {
                            sentSubsequentChunk = true
                            val out = sock.getOutputStream()
                            out.write(chunk)
                            out.flush()
                        }
                    }

                    val needWinUpdate = synchronized(stateLock) {
                        val curBytes = advertisedWindowBytes()
                        val prevBytes = lastAdvertisedRawWin.toLong() shl ourWindowScale
                        !closed && prevBytes <= 16384L && curBytes >= 65536L
                    }
                    if (needWinUpdate) {
                        sendAck()
                    }

                    if (clientFinReceived && outboundQueue.isEmpty() && !closed && !retryingFirstPayload) {
                        try { remoteSocket?.shutdownOutput() } catch (_: Throwable) {}
                    }
                } catch (_: Throwable) {
                    // Nếu lỗi xảy ra trong lúc thử lại gói đầu tiên, để downstreamLoop tự xử lý fallback
                    if (!retryingFirstPayload && (receivedAnyValidDownstream || savedFirstPayload == null || sentSubsequentChunk)) {
                        tcpSessions.remove(key, this)
                        close(sendRst = true)
                    }
                } finally {
                    draining.set(false)
                    if (!closed && !retryingFirstPayload && outboundQueue.isNotEmpty() && connected) {
                        scheduleOutboundDrain()
                    }
                }
            }
        }

        private fun nextFallbackMode(): DpiDesync.ModeOverride? {
            val res = savedFirstResult ?: return null
            if (!res.modified) return null
            if (res.isTls) {
                return when (res.usedMode) {
                    DpiDesync.ModeOverride.DEFAULT -> {
                        val s = rules.strategy
                        val canUseSafeSplit = s.tlsRecSplit || s.disorder || s.oob || s.fake || s.splitFirst > 0
                        if (canUseSafeSplit) DpiDesync.ModeOverride.SAFE_SPLIT else DpiDesync.ModeOverride.PLAIN
                    }
                    DpiDesync.ModeOverride.SAFE_SPLIT -> DpiDesync.ModeOverride.PLAIN
                    DpiDesync.ModeOverride.PLAIN -> null
                }
            }
            if (res.isHttp) {
                return if (res.usedMode != DpiDesync.ModeOverride.PLAIN) DpiDesync.ModeOverride.PLAIN else null
            }
            return null
        }

        private fun isImmediateDesyncRejection(buf: ByteArray, n: Int): Boolean {
            val res = savedFirstResult ?: return false
            if (!res.modified) return false
            if (res.isTls) {
                // Phản hồi đầu tiên là bản ghi TLS Alert (0x15 0x03 ..) → máy chủ từ chối ClientHello bị chia khung
                return n >= 2 && (buf[0].toInt() and 0xFF) == 0x15 && (buf[1].toInt() and 0xFF) == 0x03
            }
            if (res.isHttp) {
                return isHttp400Response(buf, n)
            }
            return false
        }

        private fun reconnectAndRetryFirst(oldSock: Socket, nextMode: DpiDesync.ModeOverride): Socket? {
            val payload = savedFirstPayload ?: return null
            retryingFirstPayload = true
            try {
                try { oldSock.close() } catch (_: Throwable) {}
                if (closed || !running.get()) return null

                val newSock = Socket()
                protectSocket(newSock)
                newSock.tcpNoDelay = true
                newSock.soTimeout = 0
                newSock.connect(targetRemoteAddress(), 5000)
                if (closed || !running.get()) {
                    try { newSock.close() } catch (_: Throwable) {}
                    return null
                }

                synchronized(stateLock) {
                    if (closed || !running.get()) {
                        try { newSock.close() } catch (_: Throwable) {}
                        return null
                    }
                    remoteSocket = newSock
                }

                firstPayloadSentAtMs = System.currentTimeMillis()
                val res = DpiDesync.sendFirstPayload(
                    socket = newSock,
                    data = payload,
                    len = payload.size,
                    dstPort = key.remotePort,
                    rules = rules,
                    cacheDir = cacheDir,
                    recordStats = false,
                    modeOverride = nextMode
                )
                savedFirstResult = res
                retryingFirstPayload = false
                if (!closed && outboundQueue.isNotEmpty()) {
                    scheduleOutboundDrain()
                }
                return newSock
            } catch (_: Throwable) {
                retryingFirstPayload = false
                return null
            }
        }

        private fun onFirstValidDownstream() {
            val res = savedFirstResult
            if (res != null && res.usedMode != DpiDesync.ModeOverride.DEFAULT) {
                recordAdaptedMode(res.host, res.usedMode)
            }
        }

        private fun forwardDownstreamChunk(buf: ByteArray, n: Int) {
            var off = 0
            while (off < n && !closed && running.get()) {
                val chunkLen = waitForSendWindow(minOf(TCP_MSS, n - off))
                if (chunkLen <= 0 || closed || !running.get()) return
                val pkt: ByteArray
                synchronized(stateLock) {
                    if (closed) return
                    val isLast = (off + chunkLen) >= n
                    val segData = ByteArray(chunkLen)
                    System.arraycopy(buf, off, segData, 0, chunkLen)
                    val seg = SentSegment(
                        seq = sndSeq,
                        data = segData,
                        psh = isLast,
                        sentAtMs = System.currentTimeMillis()
                    )
                    unacked.addLast(seg)
                    pkt = buildDataPacketLocked(seg)
                    sndSeq = (sndSeq + chunkLen) and 0xFFFFFFFFL
                }
                writeTun(pkt)
                off += chunkLen
            }
        }

        private fun downstreamLoop(initialSock: Socket) {
            val buf = ByteArray(32768)
            var currentSock = initialSock
            var retryBudget = 2
            while (!closed && running.get()) {
                var retryMode: DpiDesync.ModeOverride? = null
                try {
                    val inp = currentSock.getInputStream()
                    val n = inp.read(buf)
                    if (n < 0) {
                        val next = if (!receivedAnyValidDownstream && !sentSubsequentChunk && retryBudget > 0) {
                            nextFallbackMode()
                        } else {
                            null
                        }
                        if (next != null) {
                            retryMode = next
                        } else {
                            break
                        }
                    } else if (n == 0) {
                        continue
                    } else {
                        lastActiveMs = System.currentTimeMillis()
                        if (!receivedAnyValidDownstream && !sentSubsequentChunk && retryBudget > 0 && isImmediateDesyncRejection(buf, n)) {
                            val next = nextFallbackMode()
                            if (next != null) {
                                retryMode = next
                            } else {
                                receivedAnyValidDownstream = true
                                savedFirstPayload = null
                                forwardDownstreamChunk(buf, n)
                            }
                        } else {
                            if (!receivedAnyValidDownstream) {
                                receivedAnyValidDownstream = true
                                onFirstValidDownstream()
                                savedFirstPayload = null
                            }
                            forwardDownstreamChunk(buf, n)
                        }
                    }
                } catch (_: Throwable) {
                    if (closed || !running.get()) return
                    val next = if (!receivedAnyValidDownstream && !sentSubsequentChunk && retryBudget > 0) {
                        nextFallbackMode()
                    } else {
                        null
                    }
                    if (next != null) {
                        retryMode = next
                    } else {
                        tcpSessions.remove(key, this)
                        close(sendRst = true)
                        return
                    }
                }

                if (retryMode != null) {
                    retryBudget--
                    val newSock = reconnectAndRetryFirst(currentSock, retryMode)
                    if (newSock == null) {
                        tcpSessions.remove(key, this)
                        close(sendRst = true)
                        return
                    }
                    currentSock = newSock
                }
            }
            if (!closed && running.get()) {
                sendFin()
            }
        }

        private fun waitForSendWindow(maxWanted: Int): Int {
            var zeroWinWaitStart = 0L
            synchronized(stateLock) {
                while (!closed && running.get()) {
                    val inFlight = (sndSeq - sndUna) and 0xFFFFFFFFL
                    val effectiveLimit = minOf(peerWindowBytes, MAX_IN_FLIGHT_BYTES)
                    val avail = effectiveLimit - inFlight
                    if (avail > 0L) {
                        return minOf(maxWanted.toLong(), avail).toInt()
                    }
                    if (peerWindowBytes == 0L && inFlight == 0L) {
                        val now = System.currentTimeMillis()
                        if (zeroWinWaitStart == 0L) {
                            zeroWinWaitStart = now
                        } else if (now - zeroWinWaitStart >= 1500L) {
                            return 1
                        }
                    } else {
                        zeroWinWaitStart = 0L
                    }
                    try {
                        stateLock.wait(50L)
                    } catch (_: InterruptedException) {
                        return 0
                    }
                }
            }
            return 0
        }

        private fun advertisedWindowBytes(): Long {
            val maxBytes = if (wscaleNegotiated) MAX_RCV_WINDOW_SCALED else 65535L
            val q = queuedBytes.get().toLong()
            return (maxBytes - q).coerceIn(4096L, maxBytes)
        }

        private fun advertisedRawWindow(): Int {
            val bytes = advertisedWindowBytes()
            return (bytes ushr ourWindowScale).toInt().coerceIn(1, 65535)
        }

        private fun sendAck() {
            val pkt: ByteArray
            synchronized(stateLock) {
                if (closed) return
                val rawWin = advertisedRawWindow()
                lastAdvertisedRawWin = rawWin
                pkt = IpPacket.buildTcpPacket(
                    ipv6 = key.ipv6,
                    srcIp = key.remoteIp,
                    dstIp = key.clientIp,
                    srcPort = key.remotePort,
                    dstPort = key.clientPort,
                    seq = sndSeq,
                    ack = rcvNext,
                    flags = IpPacket.TCP_ACK,
                    window = rawWin
                )
            }
            writeTun(pkt)
        }

        private fun sendFin() {
            val pkt: ByteArray
            synchronized(stateLock) {
                if (closed || serverFinSent) return
                serverFinSent = true
                serverFinSeq = sndSeq
                serverFinSentAtMs = System.currentTimeMillis()
                val rawWin = advertisedRawWindow()
                lastAdvertisedRawWin = rawWin
                pkt = IpPacket.buildTcpPacket(
                    ipv6 = key.ipv6,
                    srcIp = key.remoteIp,
                    dstIp = key.clientIp,
                    srcPort = key.remotePort,
                    dstPort = key.clientPort,
                    seq = sndSeq,
                    ack = rcvNext,
                    flags = IpPacket.TCP_FIN or IpPacket.TCP_ACK,
                    window = rawWin
                )
                sndSeq = (sndSeq + 1L) and 0xFFFFFFFFL
            }
            writeTun(pkt)
        }

        fun close(sendRst: Boolean) {
            val rstPkt: ByteArray?
            synchronized(stateLock) {
                if (closed) return
                closed = true
                unacked.clear()
                savedFirstPayload = null
                stateLock.notifyAll()
                rstPkt = if (sendRst && running.get()) {
                    IpPacket.buildTcpPacket(
                        ipv6 = key.ipv6,
                        srcIp = key.remoteIp,
                        dstIp = key.clientIp,
                        srcPort = key.remotePort,
                        dstPort = key.clientPort,
                        seq = sndSeq,
                        ack = rcvNext,
                        flags = IpPacket.TCP_RST or IpPacket.TCP_ACK,
                        window = 0
                    )
                } else {
                    null
                }
            }
            if (rstPkt != null) {
                writeTun(rstPkt)
            }
            try { remoteSocket?.close() } catch (_: Throwable) {}
            remoteSocket = null
            outboundQueue.clear()
        }
    }

    // =========================================================================
    // UDP (DoH, QUIC Initial block, General UDP relay)
    // =========================================================================

    private fun handleUdpPacket(p: IpPacket.Parsed, raw: ByteArray) {
        if (p.payloadLen <= 0) return

        // 1) Chặn QUIC/HTTP3 Initial có chọn lọc (UDP:443, >= 1200 byte, long header)
        if (p.dstPort == 443 && cfg.quicBlock && IpPacket.isQuicInitial(raw, p.payloadOffset, p.payloadLen)) {
            AppState.quicCount.incrementAndGet()
            return
        }

        // 2) Mã hóa DNS (DoH) cho cổng 53 (tự chuyển tên miền LAN / DNSSEC lỗi qua DNS mạng gốc)
        if (p.dstPort == 53 && p.payloadLen > 12) {
            val query = raw.copyOfRange(p.payloadOffset, p.totalLen)
            val isLocal = DohResolver.isLocalDnsQuery(query)
            if (dohResolver != null && !isLocal) {
                val cached = dohResolver.lookupCached(query)
                if (cached != null) {
                    AppState.dnsCachedCount.incrementAndGet()
                    writeTun(IpPacket.buildUdpPacket(p.ipv6, p.dstIp, p.srcIp, p.dstPort, p.srcPort, cached))
                    return
                }
                dnsPool.execute {
                    val res = dohResolver.resolve(query)
                    if (res != null) {
                        val (ans, wasCached) = res
                        if (wasCached) AppState.dnsCachedCount.incrementAndGet() else AppState.dnsOkCount.incrementAndGet()
                        writeTun(IpPacket.buildUdpPacket(p.ipv6, p.dstIp, p.srcIp, p.dstPort, p.srcPort, ans))
                    } else {
                        AppState.dnsFailCount.incrementAndGet()
                        relayDnsFallbackUdp(p, query, preferSystemDns = true)
                    }
                }
                return
            }

            if (isVirtualDns(p.dstIp)) {
                dnsPool.execute {
                    relayDnsFallbackUdp(p, query, preferSystemDns = isLocal)
                }
                return
            }
        }

        val payload = raw.copyOfRange(p.payloadOffset, p.totalLen)
        relayUdp(p, payload)
    }

    /** Chuyển tiếp dự phòng DNS qua UDP đã protect và viết lại địa chỉ nguồn về đúng IP DNS mà Android đã hỏi. */
    private fun relayDnsFallbackUdp(p: IpPacket.Parsed, query: ByteArray, preferSystemDns: Boolean) {
        val candidates = ArrayList<InetAddress>(4)
        if (preferSystemDns) {
            for (dns in systemDnsServers) {
                if (!isVirtualDns(dns.address)) candidates.add(dns)
            }
        }
        if (!isVirtualDns(p.dstIp)) {
            runCatching { candidates.add(InetAddress.getByAddress(p.dstIp)) }
        }
        candidates.add(fallbackDnsAddress(p.ipv6))
        if (!p.ipv6) {
            runCatching { candidates.add(InetAddress.getByAddress(byteArrayOf(8, 8, 8, 8))) }
        }

        for (target in candidates) {
            var s: DatagramSocket? = null
            try {
                s = DatagramSocket()
                protectDatagram(s)
                s.soTimeout = 2200
                s.send(DatagramPacket(query, query.size, target, 53))
                val respBuf = ByteArray(4096)
                val respPkt = DatagramPacket(respBuf, respBuf.size)
                s.receive(respPkt)
                if (respPkt.length >= 12) {
                    writeTun(
                        IpPacket.buildUdpPacket(
                            ipv6 = p.ipv6,
                            srcIp = p.dstIp,
                            dstIp = p.srcIp,
                            srcPort = p.dstPort,
                            dstPort = p.srcPort,
                            payload = respBuf,
                            payloadOff = 0,
                            payloadLen = respPkt.length
                        )
                    )
                    return
                }
            } catch (_: Throwable) {
            } finally {
                try { s?.close() } catch (_: Throwable) {}
            }
        }
    }

    private fun fallbackDnsAddress(ipv6: Boolean): InetAddress {
        for (dns in systemDnsServers) {
            if (ipv6 && dns is Inet6Address && !isVirtualDns(dns.address)) return dns
            if (!ipv6 && dns is Inet4Address && !isVirtualDns(dns.address)) return dns
        }
        return if (ipv6) {
            InetAddress.getByAddress(
                byteArrayOf(0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11)
            )
        } else {
            InetAddress.getByAddress(byteArrayOf(1, 1, 1, 1))
        }
    }

    private fun relayUdp(p: IpPacket.Parsed, payload: ByteArray) {
        val key = UdpKey(p.ipv6, p.srcIp, p.srcPort)
        val session = udpSessions.computeIfAbsent(key) { k ->
            UdpSession(k).also { it.start() }
        }
        session.send(p.dstIp, p.dstPort, payload)
    }

    private inner class UdpSession(val key: UdpKey) {
        @Volatile var lastActiveMs = System.currentTimeMillis()
        @Volatile var closed = false
        private var socket: DatagramSocket? = null

        fun start() {
            try {
                val s = DatagramSocket()
                protectDatagram(s)
                s.soTimeout = 0
                socket = s
                ioPool.execute { receiveLoop(s) }
            } catch (_: Throwable) {
                udpSessions.remove(key, this)
                close()
            }
        }

        fun send(dstIp: ByteArray, dstPort: Int, data: ByteArray) {
            lastActiveMs = System.currentTimeMillis()
            val s = socket ?: return
            try {
                val dp = DatagramPacket(data, data.size, InetAddress.getByAddress(dstIp), dstPort)
                s.send(dp)
            } catch (_: Throwable) {
            }
        }

        private fun receiveLoop(s: DatagramSocket) {
            val buf = ByteArray(16384)
            val dp = DatagramPacket(buf, buf.size)
            while (!closed && running.get()) {
                try {
                    s.receive(dp)
                    lastActiveMs = System.currentTimeMillis()
                    val remoteBytes = dp.address.address
                    val remoteIsV6 = remoteBytes.size == 16
                    if (remoteIsV6 == key.ipv6) {
                        val reply = IpPacket.buildUdpPacket(
                            ipv6 = key.ipv6,
                            srcIp = remoteBytes,
                            dstIp = key.clientIp,
                            srcPort = dp.port,
                            dstPort = key.clientPort,
                            payload = buf,
                            payloadOff = 0,
                            payloadLen = dp.length
                        )
                        writeTun(reply)
                    }
                } catch (_: Throwable) {
                    if (closed || !running.get()) break
                }
            }
        }

        fun close() {
            if (closed) return
            closed = true
            try { socket?.close() } catch (_: Throwable) {}
            socket = null
        }
    }

    private fun reapIdleSessions(now: Long) {
        for ((k, s) in tcpSessions) {
            val limit = if (s.isClosing()) TCP_CLOSING_TIMEOUT_MS else TCP_IDLE_TIMEOUT_MS
            if (s.closed || now - s.lastActiveMs > limit) {
                if (tcpSessions.remove(k, s)) s.close(sendRst = false)
            }
        }
        for ((k, u) in udpSessions) {
            if (u.closed || now - u.lastActiveMs > UDP_IDLE_TIMEOUT_MS) {
                if (udpSessions.remove(k, u)) u.close()
            }
        }
    }

    companion object {
        const val VIRTUAL_DNS_V4_STR = "10.10.10.1"
        const val VIRTUAL_DNS_V6_STR = "fd00:10:10::1"

        private val VIRTUAL_DNS_V4 = byteArrayOf(10, 10, 10, 1)
        private val VIRTUAL_DNS_V6 = byteArrayOf(
            0xfd.toByte(), 0x00, 0x00, 0x10, 0x00, 0x10, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 1
        )

        private const val TCP_MSS = 1380
        private const val OUR_WSCALE = 6
        private const val MAX_RCV_WINDOW_SCALED = 262_144L
        private const val MAX_IN_FLIGHT_BYTES = 262_144L
        private const val MAX_CLIENT_HELLO_ASSEMBLY = 16384
        private const val FIRST_RESP_TIMEOUT_MS = 4_500L
        private const val ADAPT_TTL_MS = 30 * 60_000L
        private const val MAX_ADAPT_CACHE = 512
        private const val TCP_IDLE_TIMEOUT_MS = 180_000L
        private const val TCP_CLOSING_TIMEOUT_MS = 30_000L
        private const val UDP_IDLE_TIMEOUT_MS = 45_000L

        internal fun isVirtualDns(ip: ByteArray): Boolean {
            return (ip.size == 4 && ip.contentEquals(VIRTUAL_DNS_V4)) ||
                (ip.size == 16 && ip.contentEquals(VIRTUAL_DNS_V6))
        }

        internal fun isHttp400Response(buf: ByteArray, len: Int): Boolean {
            if (len < 12) return false
            val head = String(buf, 0, minOf(len, 16), Charsets.US_ASCII)
            return head.startsWith("HTTP/1.1 400") || head.startsWith("HTTP/1.0 400")
        }
    }
}
