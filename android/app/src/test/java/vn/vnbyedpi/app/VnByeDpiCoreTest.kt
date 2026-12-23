package vn.vnbyedpi.app

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import vn.vnbyedpi.app.core.Config
import vn.vnbyedpi.app.core.ConfigStore
import vn.vnbyedpi.app.core.Defaults
import vn.vnbyedpi.app.core.DpiDesync
import vn.vnbyedpi.app.core.Strategy
import vn.vnbyedpi.app.core.TlsParser
import vn.vnbyedpi.app.net.DohResolver
import vn.vnbyedpi.app.net.IpPacket
import vn.vnbyedpi.app.net.TunVpnEngine
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.net.Socket

class VnByeDpiCoreTest {

    @Test
    fun tlsClientHelloFindSniAndRecordSplit() {
        val ch = TlsParser.buildFakeClientHello("store.steampowered.com")
        assertTrue(TlsParser.isClientHello(ch))
        val sni = TlsParser.findSni(ch)
        assertNotNull(sni)
        assertEquals("store.steampowered.com", TlsParser.extractSni(ch))

        val mid = sni!!.first + sni.second / 2
        val (splitBytes, bounds) = TlsParser.splitTlsRecord(ch, ch.size, intArrayOf(mid))
        assertEquals(1, bounds.size)
        assertEquals(ch.size + 5, splitBytes.size) // thêm đúng 1 header TLS 5 byte

        // Ghép lại phần thân của 2 bản ghi TLS phải khớp hệt phần thân gốc
        val r1Len = ((splitBytes[3].toInt() and 0xFF) shl 8) or (splitBytes[4].toInt() and 0xFF)
        val b2 = bounds[0]
        assertEquals(5 + r1Len, b2)
        assertEquals(0x16, splitBytes[b2].toInt() and 0xFF)
        val r2Len = ((splitBytes[b2 + 3].toInt() and 0xFF) shl 8) or (splitBytes[b2 + 4].toInt() and 0xFF)
        assertEquals(splitBytes.size, b2 + 5 + r2Len)

        val reassembled = ByteArrayOutputStream()
        reassembled.write(splitBytes, 5, r1Len)
        reassembled.write(splitBytes, b2 + 5, r2Len)
        assertArrayEquals(ch.copyOfRange(5, ch.size), reassembled.toByteArray())
    }

    @Test
    fun httpTransformRemovesSpaceCleanlyWithoutTrailingWhitespace() {
        val req = "GET / HTTP/1.1\r\nHost: store.steampowered.com\r\nUser-Agent: test\r\n\r\n".toByteArray()
        val res = TlsParser.transformHttp(req, req.size, Strategy())
        assertNotNull(res)
        assertEquals("store.steampowered.com", res!!.host)
        assertEquals(req.size - 1, res.payload.size)
        val txt = String(res.payload, Charsets.US_ASCII)
        assertTrue(txt.contains("hoSt:store.steampowered.com\r\n"))
        assertFalse(txt.contains("store.steampowered.com \r\n"))
        assertEquals(2, res.cuts.size)
    }

    @Test
    fun ipPacketIpv4AndIpv6TcpUdpRoundtrip() {
        val src4 = byteArrayOf(10, 10, 10, 2)
        val dst4 = byteArrayOf(1, 1, 1, 1)
        val payload = "hello-vnbyedpi".toByteArray()

        val tcp4 = IpPacket.buildTcpPacket(
            ipv6 = false,
            srcIp = src4,
            dstIp = dst4,
            srcPort = 54321,
            dstPort = 443,
            seq = 1000L,
            ack = 2000L,
            flags = IpPacket.TCP_ACK or IpPacket.TCP_PSH,
            window = 65535,
            payload = payload,
            payloadOff = 0,
            payloadLen = payload.size
        )
        val p4 = IpPacket.parse(tcp4, tcp4.size)
        assertNotNull(p4)
        assertFalse(p4!!.ipv6)
        assertEquals(IpPacket.PROTO_TCP, p4.proto)
        assertEquals(54321, p4.srcPort)
        assertEquals(443, p4.dstPort)
        assertEquals(1000L, p4.tcpSeq)
        assertEquals(2000L, p4.tcpAck)
        assertEquals(payload.size, p4.payloadLen)
        assertArrayEquals(payload, tcp4.copyOfRange(p4.payloadOffset, p4.totalLen))

        val src6 = ByteArray(16).apply { this[0] = 0xfd.toByte(); this[15] = 2 }
        val dst6 = ByteArray(16).apply { this[0] = 0x26; this[15] = 1 }
        val udp6 = IpPacket.buildUdpPacket(true, src6, dst6, 53, 55555, payload)
        val p6 = IpPacket.parse(udp6, udp6.size)
        assertNotNull(p6)
        assertTrue(p6!!.ipv6)
        assertEquals(IpPacket.PROTO_UDP, p6.proto)
        assertEquals(53, p6.srcPort)
        assertEquals(55555, p6.dstPort)
        assertArrayEquals(payload, udp6.copyOfRange(p6.payloadOffset, p6.totalLen))
    }

    @Test
    fun quicInitialDetectionSelective() {
        val quicInit = ByteArray(1250).apply { this[0] = 0xC3.toByte() }
        val shortUdp = ByteArray(64).apply { this[0] = 0xC3.toByte() }
        val nonQuic = ByteArray(1250).apply { this[0] = 0x40.toByte() }
        assertTrue(IpPacket.isQuicInitial(quicInit, 0, quicInit.size))
        assertFalse(IpPacket.isQuicInitial(shortUdp, 0, shortUdp.size))
        assertFalse(IpPacket.isQuicInitial(nonQuic, 0, nonQuic.size))
    }

    @Test
    fun localDnsDetectionAndDomainExclusions() {
        assertTrue(DohResolver.isLocalDnsQuery(DohResolver.buildDnsQueryA("router")))
        assertTrue(DohResolver.isLocalDnsQuery(DohResolver.buildDnsQueryA("printer.local")))
        assertTrue(DohResolver.isLocalDnsQuery(DohResolver.buildDnsQueryA("nas.lan")))
        assertFalse(DohResolver.isLocalDnsQuery(DohResolver.buildDnsQueryA("store.steampowered.com")))
        assertFalse(DohResolver.isLocalDnsQuery(DohResolver.buildDnsQueryA("discord.com")))

        val cfg = Config()
        val hosts = cfg.parsedHosts()
        val excludes = cfg.parsedExcludes()
        assertFalse(cfg.shouldProcessHost("vcbdigibank.vietcombank.com.vn", hosts, excludes))
        assertFalse(cfg.shouldProcessHost("dichvucong.gov.vn", hosts, excludes))
        assertTrue(cfg.shouldProcessHost("store.steampowered.com", hosts, excludes))

        val onlyCfg = cfg.copy(onlyListedDomains = true)
        assertTrue(onlyCfg.shouldProcessHost("store.steampowered.com", hosts, excludes))
        assertFalse(onlyCfg.shouldProcessHost("example.com", hosts, excludes))
    }

    @Test
    fun desyncSegmentsOrderAndBounds() {
        val segs = DpiDesync.buildSegments(200, listOf(1, 70, 110), 0)
        assertEquals(listOf(Pair(0, 1), Pair(1, 70), Pair(70, 110), Pair(110, 200)), segs)
    }

    @Test
    fun splitTlsRecordPreservesRemainingLengthOnMultiSegmentClientHello() {
        val fullCh = TlsParser.buildFakeClientHello("store.steampowered.com")
        // Mô phỏng Chrome Post-Quantum ClientHello bị cắt qua 2 mảnh TCP (mảnh 1 < 5 + recLen)
        val firstSegLen = fullCh.size - 40
        assertEquals(fullCh.size, TlsParser.expectedClientHelloRecordLen(fullCh, 0, firstSegLen))

        val sni = TlsParser.findSni(fullCh, 0, firstSegLen)
        assertNotNull(sni)
        val mid = sni!!.first + sni.second / 2

        val (splitSeg1, bounds) = TlsParser.splitTlsRecord(fullCh, firstSegLen, intArrayOf(mid))
        assertEquals(1, bounds.size)

        // Ghép phần thân mảnh 1 đã tách + mảnh 2 gửi tiếp sau đó
        val combined = ByteArrayOutputStream()
        combined.write(splitSeg1)
        combined.write(fullCh, firstSegLen, fullCh.size - firstSegLen)
        val wire = combined.toByteArray()

        val r1Len = ((wire[3].toInt() and 0xFF) shl 8) or (wire[4].toInt() and 0xFF)
        val b2 = bounds[0]
        assertEquals(5 + r1Len, b2)
        assertEquals(0x16, wire[b2].toInt() and 0xFF)
        val r2Len = ((wire[b2 + 3].toInt() and 0xFF) shl 8) or (wire[b2 + 4].toInt() and 0xFF)
        // Tổng chiều dài bản ghi 2 phải khớp chính xác tới tận byte cuối của mảnh 2
        assertEquals(wire.size, b2 + 5 + r2Len)

        val reassembled = ByteArrayOutputStream()
        reassembled.write(wire, 5, r1Len)
        reassembled.write(wire, b2 + 5, r2Len)
        assertArrayEquals(fullCh.copyOfRange(5, fullCh.size), reassembled.toByteArray())
    }

    @Test
    fun ipPacketChecksumsValidateOddPayloads() {
        val src4 = byteArrayOf(142.toByte(), 251.toByte(), 147.toByte(), 7)
        val dst4 = byteArrayOf(10, 10, 10, 2)
        val oddPayload = "abcde12345X".toByteArray() // 11 bytes (odd)
        val pkt = IpPacket.buildTcpPacket(
            ipv6 = false,
            srcIp = src4,
            dstIp = dst4,
            srcPort = 443,
            dstPort = 49152,
            seq = 0xFFFFFFF0L,
            ack = 123456L,
            flags = IpPacket.TCP_ACK or IpPacket.TCP_PSH,
            window = 65535,
            payload = oddPayload,
            payloadOff = 0,
            payloadLen = oddPayload.size
        )
        // RFC 1071 verification: summing header/transport including checksum yields 0xFFFF -> complement == 0
        val ipCheck = IpPacket.ipv4HeaderChecksum(pkt)
        assertEquals(IpPacket.u16(pkt, 10), ipCheck)
        val tcpVerify = IpPacket.transportChecksum(false, IpPacket.PROTO_TCP, src4, dst4, pkt, 20, pkt.size - 20)
        assertEquals(0, tcpVerify)
    }

    @Test
    fun synAckWithMssAndWScaleRoundtrips() {
        val src4 = byteArrayOf(1, 1, 1, 1)
        val dst4 = byteArrayOf(10, 10, 10, 2)
        val synAck = IpPacket.buildTcpPacket(
            ipv6 = false,
            srcIp = src4,
            dstIp = dst4,
            srcPort = 443,
            dstPort = 51000,
            seq = 1000L,
            ack = 2000L,
            flags = IpPacket.TCP_SYN or IpPacket.TCP_ACK,
            window = 65535,
            mssOption = 1380,
            wscaleOption = 6
        )
        assertEquals(20 + 28, synAck.size)
        val parsed = IpPacket.parse(synAck, synAck.size)
        assertNotNull(parsed)
        assertEquals(6, parsed!!.tcpWindowScale)
        assertEquals(65535, parsed.tcpWindow)
        assertEquals(0, IpPacket.transportChecksum(false, IpPacket.PROTO_TCP, src4, dst4, synAck, 20, 28))
    }

    @Test
    fun desyncSafeSplitKeepsSingleTlsRecordAndSkipsPort853() {
        val ch = TlsParser.buildFakeClientHello("api.g5comic.com")
        val rules = DpiDesync.CompiledRules.from(Config())

        val safeWrites = ArrayList<ByteArray>()
        val safeSock = object : Socket() {
            override fun setTcpNoDelay(on: Boolean) {}
            override fun getOutputStream(): OutputStream = object : OutputStream() {
                override fun write(b: Int) { safeWrites.add(byteArrayOf(b.toByte())) }
                override fun write(b: ByteArray, off: Int, len: Int) {
                    safeWrites.add(b.copyOfRange(off, off + len))
                }
            }
        }
        val resSafe = DpiDesync.sendFirstPayload(
            safeSock, ch, ch.size, 443, rules, recordStats = false, modeOverride = DpiDesync.ModeOverride.SAFE_SPLIT
        )
        assertTrue(resSafe.modified)
        assertEquals(DpiDesync.ModeOverride.SAFE_SPLIT, resSafe.usedMode)
        assertEquals(2, safeWrites.size)
        val joined = ByteArrayOutputStream().apply { safeWrites.forEach { write(it) } }.toByteArray()
        // SAFE_SPLIT giữ nguyên 1 bản ghi TLS gốc byte-for-byte, chỉ cắt TCP ở giữa SNI
        assertArrayEquals(ch, joined)

        val dotWrites = ArrayList<ByteArray>()
        val dotSock = object : Socket() {
            override fun setTcpNoDelay(on: Boolean) {}
            override fun getOutputStream(): OutputStream = object : OutputStream() {
                override fun write(b: Int) { dotWrites.add(byteArrayOf(b.toByte())) }
                override fun write(b: ByteArray, off: Int, len: Int) {
                    dotWrites.add(b.copyOfRange(off, off + len))
                }
            }
        }
        val resDot = DpiDesync.sendFirstPayload(dotSock, ch, ch.size, 853, rules, recordStats = false)
        assertFalse(resDot.modified)
        assertEquals(1, dotWrites.size)
        assertArrayEquals(ch, dotWrites[0])
    }

    @Test
    fun http400DetectionAndConfigExcludedAppsMigration() {
        val b400 = "HTTP/1.1 400 Bad Request\r\n\r\n".toByteArray()
        val b200 = "HTTP/1.1 200 OK\r\n\r\n".toByteArray()
        assertTrue(TunVpnEngine.isHttp400Response(b400, b400.size))
        assertFalse(TunVpnEngine.isHttp400Response(b200, b200.size))

        // Nâng cấp từ schema cũ (schemaVer=1, excludedApps rỗng) → tự điền danh sách app kén VPN
        val migrated = ConfigStore.migrateExcludedApps(1, emptySet())
        assertTrue(migrated.contains("com.goldenfive.thegioitruyentranh"))
        assertTrue(migrated.containsAll(Defaults.DEFAULT_EXCLUDED_APPS))

        // Schema v2 mà người dùng chủ động bỏ chọn hết → tôn trọng lựa chọn rỗng
        val explicitEmpty = ConfigStore.migrateExcludedApps(2, emptySet())
        assertTrue(explicitEmpty.isEmpty())
    }
}
