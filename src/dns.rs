//! DNS-over-HTTPS có tự động chuyển dự phòng (circuit breaker) khi máy chủ chính chậm/lỗi.
//! Nhà mạng không thể đầu độc/chặn DNS vì truy vấn được mã hóa trong HTTPS.

use crate::config::DOH_SERVERS;
use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_CACHE_ENTRIES: usize = 1024;
const FAIL_THRESHOLD: u32 = 2;
const COOLDOWN: Duration = Duration::from_secs(60);

struct ServerHealth {
    fails: AtomicU32,
    cooldown_until: Mutex<Option<Instant>>,
}

impl ServerHealth {
    fn new() -> Self {
        ServerHealth {
            fails: AtomicU32::new(0),
            cooldown_until: Mutex::new(None),
        }
    }

    fn is_healthy(&self, now: Instant) -> bool {
        if let Ok(g) = self.cooldown_until.lock() {
            if let Some(until) = *g {
                return now >= until;
            }
        }
        true
    }

    fn record_ok(&self) {
        self.fails.store(0, Ordering::Relaxed);
        if let Ok(mut g) = self.cooldown_until.lock() {
            *g = None;
        }
    }

    /// Trả về `true` nếu máy chủ vừa bị tạm cách ly (circuit open).
    fn record_fail(&self) -> bool {
        let f = self.fails.fetch_add(1, Ordering::Relaxed) + 1;
        if f >= FAIL_THRESHOLD {
            if let Ok(mut g) = self.cooldown_until.lock() {
                let newly_tripped = g.map_or(true, |u| Instant::now() >= u);
                *g = Some(Instant::now() + COOLDOWN);
                return newly_tripped;
            }
        }
        false
    }

    fn reset(&self) {
        self.record_ok();
    }
}

pub struct DnsResolver {
    agent: ureq::Agent,
    order: Vec<usize>,
    health: Vec<ServerHealth>,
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
            .timeout_connect(Duration::from_millis(2500))
            .timeout(Duration::from_secs(4))
            .max_idle_connections(4)
            .max_idle_connections_per_host(2)
            .build();
        let primary = primary.min(DOH_SERVERS.len() - 1);
        let mut order = vec![primary];
        order.extend((0..DOH_SERVERS.len()).filter(|&i| i != primary));
        let health = (0..DOH_SERVERS.len()).map(|_| ServerHealth::new()).collect();
        Ok(DnsResolver {
            agent,
            order,
            health,
            cache: Mutex::new(HashMap::new()),
        })
    }

    /// Xóa cache cũ và đặt lại trạng thái máy chủ (dùng khi máy vừa thức dậy sau chế độ ngủ).
    pub fn reset_after_resume(&self) {
        if let Ok(mut c) = self.cache.lock() {
            c.clear();
        }
        for h in &self.health {
            h.reset();
        }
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

    /// Phân giải DNS (ưu tiên máy chủ khỏe mạnh; tự chuyển dự phòng nếu máy chủ chính lỗi liên tiếp).
    /// Trả về `Some((cached, failover_log))` nếu thành công.
    pub fn resolve_into(&self, q: &[u8], out: &mut Vec<u8>) -> Option<(bool, Option<String>)> {
        if q.len() < 12 {
            return None;
        }
        if self.lookup_cached(q, out) {
            return Some((true, None));
        }

        let now = Instant::now();
        // Chọn tối đa 2 máy chủ đang khỏe mạnh; nếu tất cả đang cooldown (mạng vừa rớt) thì thử lại từ máy chủ chính
        let mut candidates = [0usize; 3];
        let mut n_cand = 0usize;
        for &i in &self.order {
            if self.health[i].is_healthy(now) {
                candidates[n_cand] = i;
                n_cand += 1;
                if n_cand == 2 {
                    break;
                }
            }
        }
        if n_cand == 0 {
            candidates[0] = self.order[0];
            n_cand = 1;
            if self.order.len() > 1 {
                candidates[1] = self.order[1];
                n_cand = 2;
            }
        }

        let mut note: Option<String> = None;
        for &i in &candidates[..n_cand] {
            if self.query_server_into(i, q, out).is_ok() {
                self.health[i].record_ok();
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
                return Some((false, note));
            } else if self.health[i].record_fail() {
                note = Some(format!(
                    "DNS {} phản hồi chậm/lỗi → tạm chuyển sang máy chủ dự phòng 60s.",
                    DOH_SERVERS[i].name
                ));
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
    fn circuit_breaker_trips_and_recovers() {
        let h = ServerHealth::new();
        assert!(h.is_healthy(Instant::now()));
        assert!(!h.record_fail());
        assert!(h.is_healthy(Instant::now()));
        assert!(h.record_fail());
        assert!(!h.is_healthy(Instant::now()));
        h.reset();
        assert!(h.is_healthy(Instant::now()));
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
        let (cached, _) = r.resolve_into(&query("steamcommunity.com"), &mut buf).unwrap();
        assert!(!cached && buf[0] == 0x12 && buf[1] == 0x34);
        let (cached, _) = r.resolve_into(&query("steamcommunity.com"), &mut buf).unwrap();
        assert!(cached);
        println!("min_ttl = {:?}", min_ttl(&buf));
    }
}
