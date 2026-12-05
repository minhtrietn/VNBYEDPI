//! DNS-over-HTTPS: chặn truy vấn DNS UDP/53 của hệ thống và trả lời bằng DoH.
//! Nhà mạng không thể đầu độc/chặn DNS vì truy vấn được mã hóa trong HTTPS.

use crate::config::DOH_SERVERS;
use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_CACHE_ENTRIES: usize = 1024;

pub struct DnsResolver {
    agent: ureq::Agent,
    order: Vec<usize>,
    cache: Mutex<HashMap<Box<[u8]>, (Instant, Box<[u8]>)>>,
}

impl DnsResolver {
    pub fn new(primary: usize) -> Result<DnsResolver, String> {
        let tls = native_tls::TlsConnector::new().map_err(|e| format!("TLS: {e}"))?;
        let agent = ureq::AgentBuilder::new()
            .tls_connector(Arc::new(tls))
            .resolver(|netloc: &str| -> std::io::Result<Vec<SocketAddr>> {
                let host = netloc.rsplit_once(':').map(|(h, _)| h).unwrap_or(netloc);
                for s in DOH_SERVERS {
                    if s.host == host {
                        return Ok(s
                            .ips
                            .iter()
                            .filter_map(|ip| ip.parse::<IpAddr>().ok())
                            .map(|ip| SocketAddr::new(ip, 443))
                            .collect());
                    }
                }
                Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unknown DoH host"))
            })
            .timeout_connect(Duration::from_secs(3))
            .timeout(Duration::from_secs(5))
            .max_idle_connections(4)
            .max_idle_connections_per_host(2)
            .build();
        let primary = primary.min(DOH_SERVERS.len() - 1);
        let mut order = vec![primary];
        order.extend((0..DOH_SERVERS.len()).filter(|&i| i != primary));
        Ok(DnsResolver { agent, order, cache: Mutex::new(HashMap::new()) })
    }

    fn query_server_into(&self, idx: usize, q: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
        let s = &DOH_SERVERS[idx];
        let url = format!("https://{}{}", s.host, s.path);
        let resp = self
            .agent
            .post(&url)
            .set("Content-Type", "application/dns-message")
            .set("Accept", "application/dns-message")
            .send_bytes(q)
            .map_err(|e| e.to_string())?;
        out.clear();
        resp.into_reader().take(65000).read_to_end(out).map_err(|e| e.to_string())?;
        if out.len() < 12 {
            return Err(format!("short answer {}", out.len()));
        }
        Ok(())
    }

    /// Tra cứu cache trực tiếp (0 cấp phát heap) vào buffer `out`. Trả về `true` nếu trúng cache.
    pub fn lookup_cached(&self, q: &[u8], out: &mut Vec<u8>) -> bool {
        if q.len() < 12 {
            return false;
        }
        if let Ok(c) = self.cache.lock() {
            if let Some((exp, r)) = c.get(&q[2..]) {
                if Instant::now() < *exp {
                    out.clear();
                    out.extend_from_slice(r);
                    out[0] = q[0];
                    out[1] = q[1];
                    return true;
                }
            }
        }
        false
    }

    /// Phân giải DNS (kiểm tra cache trước, hụt mới gọi DoH) và ghi kết quả vào `out`.
    /// Trả về `Some(cached)` nếu thành công.
    pub fn resolve_into(&self, q: &[u8], out: &mut Vec<u8>) -> Option<bool> {
        if q.len() < 12 {
            return None;
        }
        if self.lookup_cached(q, out) {
            return Some(true);
        }
        // chỉ thử tối đa 2 máy chủ để không làm treo truy vấn quá lâu
        for &i in self.order.iter().take(2) {
            if self.query_server_into(i, q, out).is_ok() {
                out[0] = q[0];
                out[1] = q[1];
                let ttl = min_ttl(out).unwrap_or(60).clamp(30, 1800);
                if let Ok(mut c) = self.cache.lock() {
                    if c.len() >= MAX_CACHE_ENTRIES {
                        let now = Instant::now();
                        c.retain(|_, v| v.0 > now);
                        if c.len() >= MAX_CACHE_ENTRIES {
                            c.clear();
                        }
                    }
                    c.insert(
                        q[2..].to_vec().into_boxed_slice(),
                        (Instant::now() + Duration::from_secs(ttl as u64), out.as_slice().to_vec().into_boxed_slice()),
                    );
                }
                return Some(false);
            }
        }
        None
    }
}

fn skip_name(m: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let l = *m.get(i)? as usize;
        if l == 0 {
            return Some(i + 1);
        }
        if l & 0xC0 == 0xC0 {
            return Some(i + 2);
        }
        i += 1 + l;
    }
}

fn min_ttl(m: &[u8]) -> Option<u32> {
    let rd16 = |i: usize| -> Option<usize> { Some(((*m.get(i)? as usize) << 8) | *m.get(i + 1)? as usize) };
    let rcode = m.get(3)? & 0x0f;
    if rcode != 0 {
        return Some(30);
    }
    let qd = rd16(4)?;
    let an = rd16(6)?;
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(m, i)? + 4;
    }
    let mut best: Option<u32> = None;
    for _ in 0..an {
        i = skip_name(m, i)?;
        let ttl = u32::from_be_bytes([*m.get(i + 4)?, *m.get(i + 5)?, *m.get(i + 6)?, *m.get(i + 7)?]);
        let rdlen = rd16(i + 8)?;
        i += 10 + rdlen;
        best = Some(best.map_or(ttl, |b| b.min(ttl)));
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for part in name.split('.') {
            q.push(part.len() as u8);
            q.extend_from_slice(part.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        q
    }

    #[test]
    #[ignore]
    fn doh_live() {
        let mut buf = Vec::with_capacity(512);
        for i in 0..DOH_SERVERS.len() {
            let r = DnsResolver::new(i).unwrap();
            let t = Instant::now();
            let ans = r.query_server_into(i, &query("store.steampowered.com"), &mut buf);
            println!("{} -> {:?} ({} B) in {:?}", DOH_SERVERS[i].name, ans, buf.len(), t.elapsed());
            if ans.is_err() {
                continue;
            }
            assert!(u16::from_be_bytes([buf[6], buf[7]]) > 0, "no answers");
        }
        let r = DnsResolver::new(0).unwrap();
        let cached = r.resolve_into(&query("steamcommunity.com"), &mut buf).unwrap();
        assert!(!cached && buf[0] == 0x12 && buf[1] == 0x34);
        let cached = r.resolve_into(&query("steamcommunity.com"), &mut buf).unwrap();
        assert!(cached);
        println!("min_ttl = {:?}", min_ttl(&buf));
    }
}
