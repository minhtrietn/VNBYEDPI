package vn.vnbyedpi.app.net

import java.net.InetAddress

/**
 * Phân tích và dựng gói IPv4/IPv6 + TCP/UDP (kèm tính tổng kiểm tra RFC 1071) cho giao diện TUN.
 */
object IpPacket {
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17

    const val TCP_FIN = 0x01
    const val TCP_SYN = 0x02
    const val TCP_RST = 0x04
    const val TCP_PSH = 0x08
    const val TCP_ACK = 0x10

    data class Parsed(
        val ipv6: Boolean,
        val proto: Int,
        val srcIp: ByteArray,
        val dstIp: ByteArray,
        val srcPort: Int,
        val dstPort: Int,
        val l4Offset: Int,
        val payloadOffset: Int,
        val totalLen: Int,
        val tcpSeq: Long,
        val tcpAck: Long,
        val tcpFlags: Int,
        val tcpWindow: Int,
        val tcpWindowScale: Int = -1
    ) {
        val payloadLen: Int get() = totalLen - payloadOffset

        fun dstInetAddress(): InetAddress = InetAddress.getByAddress(dstIp)
    }

    fun parse(buf: ByteArray, len: Int): Parsed? {
        if (len < 20) return null
        val version = (buf[0].toInt() ushr 4) and 0x0F
        val ipv6: Boolean
        val proto: Int
        val l4Off: Int
        val total: Int
        val srcIp: ByteArray
        val dstIp: ByteArray

        when (version) {
            4 -> {
                val ihl = (buf[0].toInt() and 0x0F) * 4
                total = u16(buf, 2)
                if (ihl < 20 || total > len || total < ihl) return null
                // bỏ qua gói phân mảnh IP
                if ((u16(buf, 6) and 0x3FFF) != 0) return null
                ipv6 = false
                proto = buf[9].toInt() and 0xFF
                l4Off = ihl
                srcIp = buf.copyOfRange(12, 16)
                dstIp = buf.copyOfRange(16, 20)
            }
            6 -> {
                if (len < 40) return null
                val pLen = u16(buf, 4)
                total = 40 + pLen
                if (total > len) return null
                ipv6 = true
                proto = buf[6].toInt() and 0xFF
                l4Off = 40
                srcIp = buf.copyOfRange(8, 24)
                dstIp = buf.copyOfRange(24, 40)
            }
            else -> return null
        }

        return when (proto) {
            PROTO_TCP -> {
                if (total < l4Off + 20) return null
                val doff = ((buf[l4Off + 12].toInt() ushr 4) and 0x0F) * 4
                if (doff < 20 || l4Off + doff > total) return null
                val flags = buf[l4Off + 13].toInt() and 0xFF
                var wscale = -1
                if ((flags and TCP_SYN) != 0 && doff > 20) {
                    var opt = l4Off + 20
                    val optEnd = l4Off + doff
                    while (opt < optEnd) {
                        val kind = buf[opt].toInt() and 0xFF
                        if (kind == 0) break
                        if (kind == 1) {
                            opt++
                            continue
                        }
                        if (opt + 1 >= optEnd) break
                        val optLen = buf[opt + 1].toInt() and 0xFF
                        if (optLen < 2 || opt + optLen > optEnd) break
                        if (kind == 3 && optLen == 3) {
                            wscale = (buf[opt + 2].toInt() and 0xFF).coerceAtMost(14)
                        }
                        opt += optLen
                    }
                }
                Parsed(
                    ipv6 = ipv6,
                    proto = PROTO_TCP,
                    srcIp = srcIp,
                    dstIp = dstIp,
                    srcPort = u16(buf, l4Off),
                    dstPort = u16(buf, l4Off + 2),
                    l4Offset = l4Off,
                    payloadOffset = l4Off + doff,
                    totalLen = total,
                    tcpSeq = u32(buf, l4Off + 4),
                    tcpAck = u32(buf, l4Off + 8),
                    tcpFlags = flags,
                    tcpWindow = u16(buf, l4Off + 14),
                    tcpWindowScale = wscale
                )
            }
            PROTO_UDP -> {
                if (total < l4Off + 8) return null
                Parsed(
                    ipv6 = ipv6,
                    proto = PROTO_UDP,
                    srcIp = srcIp,
                    dstIp = dstIp,
                    srcPort = u16(buf, l4Off),
                    dstPort = u16(buf, l4Off + 2),
                    l4Offset = l4Off,
                    payloadOffset = l4Off + 8,
                    totalLen = total,
                    tcpSeq = 0L,
                    tcpAck = 0L,
                    tcpFlags = 0,
                    tcpWindow = 0
                )
            }
            else -> null
        }
    }

    /** Dựng gói TCP gửi ngược vào TUN (địa chỉ src = máy chủ từ xa, dst = thiết bị). */
    fun buildTcpPacket(
        ipv6: Boolean,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        window: Int,
        payload: ByteArray? = null,
        payloadOff: Int = 0,
        payloadLen: Int = 0,
        mssOption: Int = 0,
        wscaleOption: Int = -1
    ): ByteArray {
        val ipHdrLen = if (ipv6) 40 else 20
        val optLen = when {
            mssOption > 0 && wscaleOption >= 0 -> 8 // MSS(4) + NOP(1) + WScale(3)
            mssOption > 0 -> 4                      // MSS(4)
            wscaleOption >= 0 -> 4                  // NOP(1) + WScale(3)
            else -> 0
        }
        val tcpHdrLen = 20 + optLen
        val totalLen = ipHdrLen + tcpHdrLen + payloadLen
        val pkt = ByteArray(totalLen)

        writeIpHeader(pkt, ipv6, PROTO_TCP, srcIp, dstIp, tcpHdrLen + payloadLen)

        put16(pkt, ipHdrLen, srcPort)
        put16(pkt, ipHdrLen + 2, dstPort)
        put32(pkt, ipHdrLen + 4, seq)
        put32(pkt, ipHdrLen + 8, ack)
        pkt[ipHdrLen + 12] = ((tcpHdrLen / 4) shl 4).toByte()
        pkt[ipHdrLen + 13] = flags.toByte()
        put16(pkt, ipHdrLen + 14, window.coerceIn(0, 65535))
        var optPos = ipHdrLen + 20
        if (mssOption > 0) {
            pkt[optPos] = 2 // Kind = MSS
            pkt[optPos + 1] = 4 // Len = 4
            put16(pkt, optPos + 2, mssOption)
            optPos += 4
        }
        if (wscaleOption >= 0) {
            pkt[optPos] = 1 // NOP padding
            pkt[optPos + 1] = 3 // Kind = Window Scale
            pkt[optPos + 2] = 3 // Len = 3
            pkt[optPos + 3] = wscaleOption.coerceIn(0, 14).toByte()
        }
        if (payload != null && payloadLen > 0) {
            System.arraycopy(payload, payloadOff, pkt, ipHdrLen + tcpHdrLen, payloadLen)
        }

        val csum = transportChecksum(ipv6, PROTO_TCP, srcIp, dstIp, pkt, ipHdrLen, tcpHdrLen + payloadLen)
        put16(pkt, ipHdrLen + 16, csum)
        return pkt
    }

    /** Dựng gói UDP gửi ngược vào TUN. */
    fun buildUdpPacket(
        ipv6: Boolean,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
        payloadOff: Int = 0,
        payloadLen: Int = payload.size
    ): ByteArray {
        val ipHdrLen = if (ipv6) 40 else 20
        val udpLen = 8 + payloadLen
        val pkt = ByteArray(ipHdrLen + udpLen)

        writeIpHeader(pkt, ipv6, PROTO_UDP, srcIp, dstIp, udpLen)
        put16(pkt, ipHdrLen, srcPort)
        put16(pkt, ipHdrLen + 2, dstPort)
        put16(pkt, ipHdrLen + 4, udpLen)
        System.arraycopy(payload, payloadOff, pkt, ipHdrLen + 8, payloadLen)

        var csum = transportChecksum(ipv6, PROTO_UDP, srcIp, dstIp, pkt, ipHdrLen, udpLen)
        if (csum == 0) csum = 0xFFFF
        put16(pkt, ipHdrLen + 6, csum)
        return pkt
    }

    /** Kiểm tra xem gói UDP:443 có phải gói khởi tạo QUIC/HTTP3 (Initial v1/v2) không. */
    fun isQuicInitial(buf: ByteArray, payloadOff: Int, payloadLen: Int): Boolean {
        if (payloadLen < 1200) return false
        val first = buf[payloadOff].toInt() and 0xFF
        return first in 0xC0..0xDF
    }

    private fun writeIpHeader(
        pkt: ByteArray,
        ipv6: Boolean,
        proto: Int,
        srcIp: ByteArray,
        dstIp: ByteArray,
        l4TotalLen: Int
    ) {
        if (ipv6) {
            pkt[0] = 0x60.toByte()
            put16(pkt, 4, l4TotalLen)
            pkt[6] = proto.toByte()
            pkt[7] = 64
            System.arraycopy(srcIp, 0, pkt, 8, 16)
            System.arraycopy(dstIp, 0, pkt, 24, 16)
        } else {
            pkt[0] = 0x45.toByte()
            put16(pkt, 2, 20 + l4TotalLen)
            pkt[6] = 0x40.toByte() // Don't Fragment
            pkt[8] = 64
            pkt[9] = proto.toByte()
            System.arraycopy(srcIp, 0, pkt, 12, 4)
            System.arraycopy(dstIp, 0, pkt, 16, 4)
            put16(pkt, 10, ipv4HeaderChecksum(pkt))
        }
    }

    internal fun ipv4HeaderChecksum(pkt: ByteArray): Int {
        var sum = 0L
        var i = 0
        while (i < 20) {
            if (i != 10) {
                sum += u16(pkt, i)
            }
            i += 2
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    internal fun transportChecksum(
        ipv6: Boolean,
        proto: Int,
        srcIp: ByteArray,
        dstIp: ByteArray,
        pkt: ByteArray,
        l4Off: Int,
        l4Len: Int
    ): Int {
        var sum = 0L
        var i = 0
        while (i < srcIp.size) {
            sum += u16(srcIp, i)
            sum += u16(dstIp, i)
            i += 2
        }
        sum += proto.toLong()
        if (ipv6) {
            sum += (l4Len ushr 16).toLong()
            sum += (l4Len and 0xFFFF).toLong()
        } else {
            sum += l4Len.toLong()
        }

        var pos = l4Off
        val end = l4Off + l4Len
        while (pos + 1 < end) {
            sum += u16(pkt, pos)
            pos += 2
        }
        if (pos < end) {
            sum += ((pkt[pos].toInt() and 0xFF) shl 8).toLong()
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    fun u16(b: ByteArray, i: Int): Int =
        ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)

    fun u32(b: ByteArray, i: Int): Long =
        ((b[i].toLong() and 0xFF) shl 24) or
            ((b[i + 1].toLong() and 0xFF) shl 16) or
            ((b[i + 2].toLong() and 0xFF) shl 8) or
            (b[i + 3].toLong() and 0xFF)

    fun put16(b: ByteArray, i: Int, v: Int) {
        b[i] = ((v ushr 8) and 0xFF).toByte()
        b[i + 1] = (v and 0xFF).toByte()
    }

    fun put32(b: ByteArray, i: Int, v: Long) {
        b[i] = ((v ushr 24) and 0xFF).toByte()
        b[i + 1] = ((v ushr 16) and 0xFF).toByte()
        b[i + 2] = ((v ushr 8) and 0xFF).toByte()
        b[i + 3] = (v and 0xFF).toByte()
    }
}
