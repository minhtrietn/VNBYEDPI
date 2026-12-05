//! Phân tích và dựng lại gói IPv4/IPv6 + TCP/UDP.

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

#[derive(Clone, Copy, Debug)]
pub struct Parsed {
    pub ipv6: bool,
    pub proto: u8,
    pub l4_off: usize,
    pub payload_off: usize,
    pub end: usize,
}

#[inline]
pub fn be16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}
#[inline]
pub fn be32(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}
#[inline]
pub fn put16(b: &mut [u8], i: usize, v: u16) {
    b[i..i + 2].copy_from_slice(&v.to_be_bytes());
}
#[inline]
pub fn put32(b: &mut [u8], i: usize, v: u32) {
    b[i..i + 4].copy_from_slice(&v.to_be_bytes());
}

pub fn parse(p: &[u8]) -> Option<Parsed> {
    if p.len() < 20 {
        return None;
    }
    let ver = p[0] >> 4;
    let (ipv6, proto, l4_off, end) = match ver {
        4 => {
            let ihl = ((p[0] & 0x0f) as usize) * 4;
            let total = be16(p, 2) as usize;
            // bỏ qua gói bị phân mảnh IP
            let frag = be16(p, 6) & 0x3fff;
            if ihl < 20 || total > p.len() || total < ihl || frag != 0 {
                return None;
            }
            (false, p[9], ihl, total)
        }
        6 => {
            if p.len() < 40 {
                return None;
            }
            let plen = be16(p, 4) as usize;
            let end = 40 + plen;
            if end > p.len() {
                return None;
            }
            (true, p[6], 40, end)
        }
        _ => return None,
    };
    let payload_off = match proto {
        PROTO_TCP => {
            if end < l4_off + 20 {
                return None;
            }
            let doff = ((p[l4_off + 12] >> 4) as usize) * 4;
            if doff < 20 || l4_off + doff > end {
                return None;
            }
            l4_off + doff
        }
        PROTO_UDP => {
            if end < l4_off + 8 {
                return None;
            }
            l4_off + 8
        }
        _ => return None,
    };
    Some(Parsed { ipv6, proto, l4_off, payload_off, end })
}

impl Parsed {
    pub fn payload<'a>(&self, p: &'a [u8]) -> &'a [u8] {
        &p[self.payload_off..self.end]
    }
    pub fn tcp_seq(&self, p: &[u8]) -> u32 {
        be32(p, self.l4_off + 4)
    }
    pub fn src_port(&self, p: &[u8]) -> u16 {
        be16(p, self.l4_off)
    }
    pub fn dst_port(&self, p: &[u8]) -> u16 {
        be16(p, self.l4_off + 2)
    }
}

/// Dựng gói TCP mới vào buffer tái sử dụng `out` (0 cấp phát heap trên hot path).
pub fn write_tcp(out: &mut Vec<u8>, orig: &[u8], ps: &Parsed, payload: &[u8], seq: u32, ip_id_add: u16) {
    out.clear();
    out.reserve(ps.payload_off + payload.len());
    out.extend_from_slice(&orig[..ps.payload_off]);
    out.extend_from_slice(payload);
    let total = out.len();
    if ps.ipv6 {
        put16(out, 4, (total - 40) as u16);
    } else {
        put16(out, 2, total as u16);
        let id = be16(out, 4).wrapping_add(ip_id_add);
        put16(out, 4, id);
    }
    put32(out, ps.l4_off + 4, seq);
}

/// Dựng gói TCP mới từ header của gói gốc + payload mới + seq mới.
#[allow(dead_code)]
pub fn build_tcp(orig: &[u8], ps: &Parsed, payload: &[u8], seq: u32, ip_id_add: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(ps.payload_off + payload.len());
    write_tcp(&mut out, orig, ps, payload, seq, ip_id_add);
    out
}

pub fn set_ttl(pkt: &mut [u8], ipv6: bool, ttl: u8) {
    if ipv6 {
        pkt[7] = ttl;
    } else {
        pkt[8] = ttl;
    }
}

pub fn corrupt_tcp_checksum(pkt: &mut [u8], ps: &Parsed) {
    let i = ps.l4_off + 16;
    let v = be16(pkt, i).wrapping_sub(1);
    put16(pkt, i, v);
}

pub fn clear_psh(pkt: &mut [u8], ps: &Parsed) {
    pkt[ps.l4_off + 13] &= !0x08;
}

/// Dựng gói UDP trả lời (đảo địa chỉ/cổng) vào buffer tái sử dụng `out` (0 cấp phát heap).
pub fn write_udp_reply(out: &mut Vec<u8>, orig: &[u8], ps: &Parsed, payload: &[u8]) {
    let sport = ps.dst_port(orig);
    let dport = ps.src_port(orig);
    let l4 = if ps.ipv6 { 40 } else { 20 };
    let total = l4 + 8 + payload.len();
    out.clear();
    out.resize(l4 + 8, 0);
    if ps.ipv6 {
        out[0] = 0x60;
        put16(out, 4, (8 + payload.len()) as u16);
        out[6] = PROTO_UDP;
        out[7] = 64;
        out[8..24].copy_from_slice(&orig[24..40]); // src = dst gốc
        out[24..40].copy_from_slice(&orig[8..24]); // dst = src gốc
    } else {
        out[0] = 0x45;
        put16(out, 2, total as u16);
        put16(out, 4, be16(orig, 4));
        out[8] = 64;
        out[9] = PROTO_UDP;
        out[12..16].copy_from_slice(&orig[16..20]);
        out[16..20].copy_from_slice(&orig[12..16]);
    }
    put16(out, l4, sport);
    put16(out, l4 + 2, dport);
    put16(out, l4 + 4, (8 + payload.len()) as u16);
    out.extend_from_slice(payload);
}

/// Dựng gói UDP trả lời (đảo địa chỉ/cổng) với payload cho trước.
#[allow(dead_code)]
pub fn build_udp_reply(orig: &[u8], ps: &Parsed, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity((if ps.ipv6 { 40 } else { 20 }) + 8 + payload.len());
    write_udp_reply(&mut out, orig, ps, payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4_tcp(payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 20 + 20];
        p[0] = 0x45;
        p[8] = 128;
        p[9] = PROTO_TCP;
        p[12..16].copy_from_slice(&[192, 168, 1, 2]);
        p[16..20].copy_from_slice(&[23, 1, 2, 3]);
        put16(&mut p, 20, 50000);
        put16(&mut p, 22, 443);
        put32(&mut p, 24, 1000);
        p[32] = 0x50;
        p[33] = 0x18;
        p.extend_from_slice(payload);
        let t = p.len() as u16;
        put16(&mut p, 2, t);
        p
    }

    #[test]
    fn split_keeps_seq() {
        let fake = crate::tls::build_fake_client_hello("store.steampowered.com");
        let pkt = v4_tcp(&fake);
        let ps = parse(&pkt).unwrap();
        assert_eq!(ps.payload(&pkt), &fake[..]);
        let (o, l) = crate::tls::find_sni(ps.payload(&pkt)).unwrap();
        assert_eq!(&fake[o..o + l], b"store.steampowered.com");
        let cut = o + l / 2;
        let a = build_tcp(&pkt, &ps, &fake[..cut], 1000, 0);
        let b = build_tcp(&pkt, &ps, &fake[cut..], 1000 + cut as u32, 1);
        let pa = parse(&a).unwrap();
        let pb = parse(&b).unwrap();
        assert_eq!(pa.tcp_seq(&a), 1000);
        assert_eq!(pb.tcp_seq(&b), 1000 + cut as u32);
        assert_eq!(be16(&a, 2) as usize, a.len());
        let mut joined = pa.payload(&a).to_vec();
        joined.extend_from_slice(pb.payload(&b));
        assert_eq!(joined, fake);
    }

    #[test]
    fn udp_reply_swaps() {
        let mut q = vec![0u8; 28];
        q[0] = 0x45;
        q[9] = PROTO_UDP;
        q[12..16].copy_from_slice(&[10, 0, 0, 5]);
        q[16..20].copy_from_slice(&[10, 0, 0, 1]);
        put16(&mut q, 20, 55555);
        put16(&mut q, 22, 53);
        q.extend_from_slice(&[0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        let t = q.len() as u16;
        put16(&mut q, 2, t);
        put16(&mut q, 24, t - 20);
        let ps = parse(&q).unwrap();
        let r = build_udp_reply(&q, &ps, &[1, 2, 3]);
        let pr = parse(&r).unwrap();
        assert_eq!(&r[12..16], &[10, 0, 0, 1]);
        assert_eq!(&r[16..20], &[10, 0, 0, 5]);
        assert_eq!(pr.src_port(&r), 53);
        assert_eq!(pr.dst_port(&r), 55555);
        assert_eq!(pr.payload(&r), &[1, 2, 3]);
    }
}
