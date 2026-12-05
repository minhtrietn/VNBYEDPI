//! Phân tích TLS ClientHello (tìm SNI) và tạo ClientHello giả (fake).

pub fn is_client_hello(p: &[u8]) -> bool {
    p.len() >= 6 && p[0] == 0x16 && p[1] == 0x03 && p[5] == 0x01
}

/// Trả về (offset, độ dài) của hostname SNI trong payload TCP (nếu nằm trọn trong gói).
pub fn find_sni(p: &[u8]) -> Option<(usize, usize)> {
    if !is_client_hello(p) {
        return None;
    }
    let n = p.len();
    let rd = |i: usize| -> Option<u8> { p.get(i).copied() };
    let rd16 = |i: usize| -> Option<usize> { Some(((rd(i)? as usize) << 8) | rd(i + 1)? as usize) };
    // record(5) + handshake hdr(4) + version(2) + random(32)
    let mut i = 5 + 4 + 2 + 32;
    let sid = rd(i)? as usize;
    i += 1 + sid;
    let cs = rd16(i)?;
    i += 2 + cs;
    let comp = rd(i)? as usize;
    i += 1 + comp;
    let ext_total = rd16(i)?;
    i += 2;
    let ext_end = (i + ext_total).min(n);
    while i + 4 <= ext_end {
        let typ = rd16(i)?;
        let len = rd16(i + 2)?;
        let data = i + 4;
        if typ == 0 {
            // server_name: list_len(2) type(1) name_len(2) name
            let name_type = rd(data + 2)?;
            let name_len = rd16(data + 3)?;
            let off = data + 5;
            if name_type != 0 || off + name_len > n || name_len == 0 {
                return None;
            }
            return Some((off, name_len));
        }
        i = data + len;
    }
    None
}

#[allow(dead_code)]
pub fn sni_string(p: &[u8]) -> Option<String> {
    let (o, l) = find_sni(p)?;
    std::str::from_utf8(&p[o..o + l]).ok().map(|s| s.to_ascii_lowercase())
}

struct Rng(u64);
impl Rng {
    fn new() -> Self {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x1234_5678);
        Rng(t ^ 0x9E37_79B9_7F4A_7C15)
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn fill(&mut self, b: &mut [u8]) {
        for x in b.iter_mut() {
            *x = self.next() as u8;
        }
    }
}

fn p16(v: &mut Vec<u8>, x: usize) {
    v.extend_from_slice(&(x as u16).to_be_bytes());
}

/// ClientHello TLS 1.3 hợp lệ về cấu trúc với SNI tùy ý – dùng làm gói mồi.
pub fn build_fake_client_hello(host: &str) -> Vec<u8> {
    build_client_hello(host, 0)
}

/// `pad` > 0: thêm extension padding để mô phỏng ClientHello to của Chrome (Kyber).
pub fn build_client_hello(host: &str, pad: usize) -> Vec<u8> {
    let mut rng = Rng::new();
    let h = host.as_bytes();
    let mut ext = Vec::new();
    // server_name
    p16(&mut ext, 0x0000);
    p16(&mut ext, h.len() + 5);
    p16(&mut ext, h.len() + 3);
    ext.push(0);
    p16(&mut ext, h.len());
    ext.extend_from_slice(h);
    // extended_master_secret, renegotiation_info
    ext.extend_from_slice(&[0x00, 0x17, 0x00, 0x00, 0xff, 0x01, 0x00, 0x01, 0x00]);
    // supported_groups
    ext.extend_from_slice(&[0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]);
    // ec_point_formats
    ext.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // session_ticket
    ext.extend_from_slice(&[0x00, 0x23, 0x00, 0x00]);
    // ALPN h2, http/1.1
    ext.extend_from_slice(&[0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, b'h', b'2', 0x08]);
    ext.extend_from_slice(b"http/1.1");
    // signature_algorithms
    ext.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x12, 0x00, 0x10, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01,
        0x08, 0x06, 0x06, 0x01,
    ]);
    // key_share x25519
    ext.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    let mut key = [0u8; 32];
    rng.fill(&mut key);
    ext.extend_from_slice(&key);
    // psk_key_exchange_modes
    ext.extend_from_slice(&[0x00, 0x2d, 0x00, 0x02, 0x01, 0x01]);
    // supported_versions 1.3, 1.2
    ext.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
    if pad > 0 {
        p16(&mut ext, 0x0015);
        p16(&mut ext, pad);
        ext.extend(std::iter::repeat(0u8).take(pad));
    }

    let mut body = vec![0x03, 0x03];
    let mut random = [0u8; 32];
    rng.fill(&mut random);
    body.extend_from_slice(&random);
    body.push(32);
    let mut sid = [0u8; 32];
    rng.fill(&mut sid);
    body.extend_from_slice(&sid);
    let ciphers: [u16; 15] = [
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f,
        0x0035,
    ];
    p16(&mut body, ciphers.len() * 2);
    for c in ciphers {
        p16(&mut body, c as usize);
    }
    body.extend_from_slice(&[0x01, 0x00]);
    p16(&mut body, ext.len());
    body.extend_from_slice(&ext);

    let mut hs = vec![0x01];
    let l = body.len();
    hs.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
    hs.extend_from_slice(&body);

    let mut rec = vec![0x16, 0x03, 0x01];
    p16(&mut rec, hs.len());
    rec.extend_from_slice(&hs);
    rec
}

pub fn build_fake_http(host: &str) -> Vec<u8> {
    format!("GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fake_roundtrip() {
        let f = build_fake_client_hello("www.w3.org");
        assert_eq!(sni_string(&f).as_deref(), Some("www.w3.org"));
    }

    /// Gửi ClientHello nguyên khối vs cắt đôi giữa SNI tới cùng 1 IP – xem DPI có chặn theo SNI không.
    #[test]
    #[ignore]
    fn probe_sni_split() {
        use std::io::{Read, Write};
        use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
        use std::time::{Duration, Instant};
        let ip = std::env::var("PROBE_IP").unwrap_or_else(|_| "104.84.150.181".into());
        let pad: usize = std::env::var("PROBE_PAD").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
        let snis = std::env::var("PROBE_SNI").unwrap_or_else(|_| {
            "community.akamai.steamstatic.com,steamcommunity-a.akamaihd.net,steamstore-a.akamaihd.net,steamcdn-a.akamaihd.net".into()
        });
        let addr: SocketAddr = if ip.contains(':') { format!("[{ip}]:443") } else { format!("{ip}:443") }.to_socket_addrs().unwrap().next().unwrap();
        for sni in snis.split(',') {
            for split in [false, true] {
                let ch = build_client_hello(sni, pad);
                let t = Instant::now();
                let res = (|| -> Result<String, String> {
                    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|e| e.to_string())?;
                    s.set_nodelay(true).ok();
                    s.set_read_timeout(Some(Duration::from_secs(6))).ok();
                    if split {
                        let (o, l) = find_sni(&ch).unwrap();
                        let cut = o + l / 2;
                        s.write_all(&ch[..1]).map_err(|e| e.to_string())?;
                        std::thread::sleep(Duration::from_millis(30));
                        s.write_all(&ch[1..cut]).map_err(|e| e.to_string())?;
                        std::thread::sleep(Duration::from_millis(30));
                        s.write_all(&ch[cut..]).map_err(|e| e.to_string())?;
                    } else {
                        s.write_all(&ch).map_err(|e| e.to_string())?;
                    }
                    let mut b = [0u8; 6];
                    s.read_exact(&mut b).map_err(|e| e.to_string())?;
                    Ok(match (b[0], b[5]) {
                        (0x16, 0x02) => "ServerHello OK".into(),
                        (0x15, _) => "TLS alert (server reached)".into(),
                        _ => format!("other {:02x?}", b),
                    })
                })();
                println!("{:<28} pad={:<5} len={:<5} {:<6} -> {:?} ({} ms)", sni, pad, ch.len(), if split { "SPLIT" } else { "whole" }, res, t.elapsed().as_millis());
            }
        }
    }
}
