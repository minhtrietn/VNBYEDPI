//! Lõi xử lý gói tin: bắt ClientHello TLS / request HTTP / DNS bằng WinDivert,
//! áp dụng kỹ thuật làm rối DPI rồi trả gói về mạng.
//!
//! Chỉ những gói "mở kết nối" mới bị chuyển lên user-mode (ClientHello, dòng đầu HTTP,
//! DNS). Mọi gói khác – đặc biệt là UDP của game – đi thẳng trong kernel nên KHÔNG tăng ping.

use crate::config::{presets, Config, Strategy, CUSTOM_INDEX, DOH_SERVERS};
use crate::dns::DnsResolver;
use crate::packet::{self, Parsed, PROTO_TCP, PROTO_UDP};
use crate::sys;
use crate::tls;
use crate::windivert::{Address, Api, Handle};
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const MAX_LOG_LINES: usize = 200;
const MAX_SEEN_HOSTS: usize = 512;
const DNS_QUEUE_CAP: usize = 64;
const DNS_WORKERS: usize = 3;

#[derive(Default)]
pub struct Stats {
    pub tls: AtomicU64,
    pub http: AtomicU64,
    pub dns_ok: AtomicU64,
    pub dns_cached: AtomicU64,
    pub dns_fail: AtomicU64,
    pub quic: AtomicU64,
}

impl Stats {
    pub fn reset(&self) {
        for a in [&self.tls, &self.http, &self.dns_ok, &self.dns_cached, &self.dns_fail, &self.quic] {
            a.store(0, Ordering::Relaxed);
        }
    }
}

#[derive(Default)]
pub struct Shared {
    pub stats: Stats,
    pub log: Mutex<VecDeque<String>>,
    pub log_seq: AtomicU64,
}

impl Shared {
    pub fn log(&self, s: impl AsRef<str>) {
        if let Ok(mut l) = self.log.lock() {
            if l.len() >= MAX_LOG_LINES {
                l.pop_front();
            }
            l.push_back(format!("[{}] {}", sys::local_time(), s.as_ref()));
            self.log_seq.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn clear_log(&self) {
        if let Ok(mut l) = self.log.lock() {
            l.clear();
            self.log_seq.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub struct CoreState {
    pub cfg: Config,
    pub applied: Option<Config>,
    pub engine: Option<Engine>,
    pub started: Option<Instant>,
    pub error: Option<String>,
    pub testing: bool,
}

/// Bộ điều phối dùng chung giữa giao diện (gui) và khay hệ thống (tray).
/// Giúp chế độ `--startup` chạy hoàn toàn không cần mở OpenGL/GUI, và menu khay bật/tắt trực tiếp.
pub struct Core {
    pub shared: Arc<Shared>,
    pub state: Mutex<CoreState>,
}

impl Core {
    pub fn new(cfg: Config) -> Arc<Self> {
        let shared = Arc::new(Shared::default());
        shared.log("VNBYEDPI sẵn sàng.");
        Arc::new(Core {
            shared,
            state: Mutex::new(CoreState {
                cfg,
                applied: None,
                engine: None,
                started: None,
                error: None,
                testing: false,
            }),
        })
    }

    pub fn is_running(&self) -> bool {
        self.state.lock().map(|s| s.engine.is_some()).unwrap_or(false)
    }

    pub fn config(&self) -> Config {
        self.state.lock().map(|s| s.cfg.clone()).unwrap_or_default()
    }

    pub fn set_config(&self, cfg: Config) {
        cfg.save();
        if let Ok(mut st) = self.state.lock() {
            st.cfg = cfg;
        }
    }

    pub fn set_error(&self, err: Option<String>) {
        if let Ok(mut st) = self.state.lock() {
            st.error = err;
        }
    }

    pub fn set_testing(&self, testing: bool) {
        if let Ok(mut st) = self.state.lock() {
            st.testing = testing;
        }
    }

    pub fn start(&self) -> Result<(), String> {
        self.stop();
        let cfg = self.config();
        self.shared.stats.reset();
        match Engine::start(&cfg, self.shared.clone(), true) {
            Ok(e) => {
                let sname = strategy_name(&cfg);
                let filter = build_filter(&cfg);
                if let Ok(mut st) = self.state.lock() {
                    st.engine = Some(e);
                    st.applied = Some(cfg);
                    st.started = Some(Instant::now());
                    st.error = None;
                }
                crate::tray::set_running(true);
                self.shared.log(format!("Chiến lược: {sname}"));
                self.shared.log(format!("Bộ lọc: {filter}"));
                Ok(())
            }
            Err(e) => {
                self.shared.log(format!("LỖI: {e}"));
                if let Ok(mut st) = self.state.lock() {
                    st.error = Some(e.clone());
                }
                crate::tray::set_running(false);
                Err(e)
            }
        }
    }

    /// Khởi động lúc vừa đăng nhập Windows: nếu dịch vụ BFE chưa kịp lên (mã 1753), tự thử lại sau 2 giây.
    pub fn start_for_startup(self: &Arc<Self>) -> Result<(), String> {
        match self.start() {
            Ok(()) => Ok(()),
            Err(e) if e.contains("1753") => {
                let core = self.clone();
                let _ = std::thread::Builder::new()
                    .name("vnbyedpi-retry".into())
                    .stack_size(256 * 1024)
                    .spawn(move || {
                        std::thread::sleep(Duration::from_secs(2));
                        if !core.is_running() {
                            if let Err(err) = core.start() {
                                crate::tray::balloon("VNBYEDPI – Không bật được", &err);
                            }
                        }
                    });
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    pub fn stop(&self) {
        let eng = self.state.lock().ok().and_then(|mut st| {
            st.applied = None;
            st.started = None;
            st.engine.take()
        });
        if let Some(e) = eng {
            e.stop();
        }
        crate::tray::set_running(false);
    }

    /// Bật/tắt trực tiếp (dùng cho menu chuột phải trên khay mà không cần mở cửa sổ GUI).
    pub fn toggle(&self) -> Result<bool, String> {
        let (testing, running) = self
            .state
            .lock()
            .map(|st| (st.testing, st.engine.is_some()))
            .unwrap_or((false, false));
        if testing {
            return Ok(running);
        }
        if running {
            self.stop();
            Ok(false)
        } else {
            self.start().map(|_| true)
        }
    }
}

pub fn strategy_name(cfg: &Config) -> &'static str {
    if cfg.preset >= CUSTOM_INDEX {
        "6. Tự thiết lập (Nâng cao)"
    } else {
        presets().get(cfg.preset).map(|p| p.name).unwrap_or("")
    }
}

struct Ctx {
    handle: Arc<Handle>,
    shared: Arc<Shared>,
    resolver: Option<Arc<DnsResolver>>,
    s: Strategy,
    only_listed: bool,
    hosts: Vec<String>,
    http_enabled: bool,
    quic_block: bool,
    fake_tls: Vec<u8>,
    fake_http: Vec<u8>,
    seen: Mutex<HashSet<Box<str>>>,
}

impl Ctx {
    /// So khớp tên miền (không phân biệt hoa/thường, 0 cấp phát heap).
    fn matches_ci(&self, h: &str) -> bool {
        let hb = h.as_bytes();
        self.hosts.iter().any(|d| {
            let db = d.as_bytes();
            if hb.len() == db.len() {
                hb.eq_ignore_ascii_case(db)
            } else if hb.len() > db.len() {
                let split = hb.len() - db.len();
                hb[split - 1] == b'.' && hb[split..].eq_ignore_ascii_case(db)
            } else {
                false
            }
        })
    }

    fn note_host(&self, kind: &str, host: &str, detail: impl FnOnce() -> String) {
        let mut stack = [0u8; 256];
        let lower: &str = if host.len() <= stack.len() && host.is_ascii() {
            for (dst, &src) in stack.iter_mut().zip(host.as_bytes()) {
                *dst = src.to_ascii_lowercase();
            }
            std::str::from_utf8(&stack[..host.len()]).unwrap_or(host)
        } else {
            host
        };
        let is_new = if let Ok(mut s) = self.seen.lock() {
            if s.contains(lower) {
                false
            } else {
                if s.len() >= MAX_SEEN_HOSTS {
                    s.clear();
                }
                s.insert(lower.into());
                true
            }
        } else {
            false
        };
        if is_new {
            self.shared.log(format!("{kind} {lower}  →  {}", detail()));
        }
    }

    fn send(&self, p: &[u8], a: &Address) {
        self.handle.send(p, a);
    }
}

pub struct DnsJob {
    pkt: Vec<u8>,
    addr: Address,
}

pub struct Engine {
    handle: Arc<Handle>,
    running: Arc<AtomicBool>,
    recv_thread: Option<JoinHandle<()>>,
    dns_tx: Option<SyncSender<DnsJob>>,
    shared: Arc<Shared>,
}

pub fn build_filter(cfg: &Config) -> String {
    let mut parts: Vec<&str> = vec![
        // ClientHello TLS trên mọi cổng
        "(tcp and tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x01)",
    ];
    if cfg.http_enabled {
        // "GET ", "POST", "HEAD" tới cổng 80
        parts.push("(tcp.DstPort == 80 and tcp.PayloadLength > 16 and (tcp.Payload32[0] == 0x47455420 or tcp.Payload32[0] == 0x504F5354 or tcp.Payload32[0] == 0x48454144))");
    }
    if cfg.dns_enabled {
        parts.push("(udp.DstPort == 53 and udp.PayloadLength > 12)");
    }
    if cfg.quic_block {
        parts.push("(udp.DstPort == 443)");
    }
    format!("outbound and !loopback and ({})", parts.join(" or "))
}

pub fn flush_dns() {
    use std::os::windows::process::CommandExt;
    let _ = std::process::Command::new("ipconfig").arg("/flushdns").creation_flags(0x0800_0000).status();
}

impl Engine {
    pub fn start(cfg: &Config, shared: Arc<Shared>, flush: bool) -> Result<Engine, String> {
        let api = Api::load()?;
        let filter = build_filter(cfg);
        let handle = Arc::new(Handle::open(api, &filter, 0)?);
        let mut s = cfg.strategy();
        if s.fake && !s.fake_badsum && !s.fake_badseq && s.fake_ttl == 0 {
            s.fake_badseq = true; // tránh gói mồi tới được máy chủ thật
        }
        let fake_host = if s.fake_sni.trim().is_empty() { "www.w3.org" } else { s.fake_sni.trim() };
        let resolver = if cfg.dns_enabled { Some(Arc::new(DnsResolver::new(cfg.dns_server)?)) } else { None };
        let ctx = Arc::new(Ctx {
            handle: handle.clone(),
            shared: shared.clone(),
            resolver: resolver.clone(),
            fake_tls: tls::build_fake_client_hello(fake_host),
            fake_http: tls::build_fake_http(fake_host),
            s,
            only_listed: cfg.only_listed,
            hosts: cfg.hosts(),
            http_enabled: cfg.http_enabled,
            quic_block: cfg.quic_block,
            seen: Mutex::new(HashSet::new()),
        });

        let mut dns_tx = None;
        if let Some(resolver) = resolver {
            let (tx, rx) = sync_channel::<DnsJob>(DNS_QUEUE_CAP);
            let rx = Arc::new(Mutex::new(rx));
            for i in 0..DNS_WORKERS {
                let rx = rx.clone();
                let resolver = resolver.clone();
                let ctx = ctx.clone();
                let _ = std::thread::Builder::new()
                    .name(format!("vnbyedpi-dns-{i}"))
                    .stack_size(512 * 1024)
                    .spawn(move || dns_worker(rx, resolver, ctx));
            }
            dns_tx = Some(tx);
        }

        let running = Arc::new(AtomicBool::new(true));
        let r2 = running.clone();
        let tx2 = dns_tx.clone();
        let ctx2 = ctx.clone();
        let recv_thread = std::thread::Builder::new()
            .name("vnbyedpi-recv".into())
            .stack_size(512 * 1024)
            .spawn(move || recv_loop(ctx2, r2, tx2))
            .map_err(|e| e.to_string())?;

        if flush {
            let _ = std::thread::Builder::new()
                .name("vnbyedpi-flush".into())
                .stack_size(256 * 1024)
                .spawn(flush_dns);
        }
        shared.log(format!(
            "Đã bật. DNS mã hóa: {}, HTTP: {}, chặn QUIC: {}",
            if cfg.dns_enabled { DOH_SERVERS[cfg.dns_server.min(DOH_SERVERS.len() - 1)].name } else { "tắt" },
            if cfg.http_enabled { "bật" } else { "tắt" },
            if cfg.quic_block { "bật" } else { "tắt" }
        ));
        Ok(Engine { handle, running, recv_thread: Some(recv_thread), dns_tx, shared })
    }

    pub fn stop(mut self) {
        self.do_stop();
    }

    fn do_stop(&mut self) {
        if !self.running.swap(false, Ordering::SeqCst) {
            return;
        }
        self.handle.shutdown_recv();
        if let Some(t) = self.recv_thread.take() {
            let _ = t.join();
        }
        self.dns_tx = None;
        self.shared.log("Đã tắt.");
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.do_stop();
    }
}

/// Bộ đệm tái sử dụng trên luồng `recv_loop` → 0 cấp phát heap cho TLS, HTTP và DNS trúng cache.
struct Scratch {
    pkt: Vec<u8>,
    dns: Vec<u8>,
    http: Vec<u8>,
}

impl Scratch {
    fn new() -> Self {
        Scratch {
            pkt: Vec::with_capacity(2048),
            dns: Vec::with_capacity(512),
            http: Vec::new(),
        }
    }
}

fn recv_loop(ctx: Arc<Ctx>, running: Arc<AtomicBool>, dns_tx: Option<SyncSender<DnsJob>>) {
    sys::boost_current_thread();
    let mut buf = vec![0u8; 65575];
    let mut scratch = Scratch::new();
    let mut addr = Address::default();
    while running.load(Ordering::Relaxed) {
        match ctx.handle.recv(&mut buf, &mut addr) {
            Ok(n) => {
                let pkt = &buf[..n];
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    process(&ctx, pkt, &addr, dns_tx.as_ref(), &mut scratch)
                }));
                if res.is_err() {
                    ctx.send(pkt, &addr);
                }
            }
            Err(122) => continue, // buffer nhỏ (không xảy ra)
            Err(_) => {
                if !running.load(Ordering::Relaxed) {
                    break;
                }
                // ERROR_NO_DATA sau shutdown hoặc lỗi tạm thời
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

fn process(ctx: &Ctx, pkt: &[u8], addr: &Address, dns_tx: Option<&SyncSender<DnsJob>>, sc: &mut Scratch) {
    let Some(ps) = packet::parse(pkt) else {
        ctx.send(pkt, addr);
        return;
    };
    match ps.proto {
        PROTO_UDP => {
            let dport = ps.dst_port(pkt);
            if dport == 443 && ctx.quic_block {
                ctx.shared.stats.quic.fetch_add(1, Ordering::Relaxed);
                return; // bỏ gói QUIC -> trình duyệt tự chuyển sang TCP
            }
            if dport == 53 {
                // Đường nhanh: trúng cache DNS thì trả lời ngay tại chỗ (0 alloc, 0 chuyển luồng)
                if let Some(resolver) = &ctx.resolver {
                    let q = ps.payload(pkt);
                    if resolver.lookup_cached(q, &mut sc.dns) {
                        packet::write_udp_reply(&mut sc.pkt, pkt, &ps, &sc.dns);
                        let mut a = *addr;
                        a.set_outbound(false);
                        ctx.handle.api().calc_checksums(&mut sc.pkt, &mut a);
                        ctx.send(&sc.pkt, &a);
                        ctx.shared.stats.dns_cached.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                }
                if let Some(tx) = dns_tx {
                    match tx.try_send(DnsJob { pkt: pkt.to_vec(), addr: *addr }) {
                        Ok(()) => return,
                        Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {}
                    }
                }
            }
            ctx.send(pkt, addr);
        }
        PROTO_TCP => {
            let payload = ps.payload(pkt);
            let handled = if tls::is_client_hello(payload) {
                handle_tls(ctx, pkt, &ps, addr, &mut sc.pkt)
            } else if ctx.http_enabled && ps.dst_port(pkt) == 80 {
                handle_http(ctx, pkt, &ps, addr, &mut sc.pkt, &mut sc.http)
            } else {
                false
            };
            if !handled {
                ctx.send(pkt, addr);
            }
        }
        _ => ctx.send(pkt, addr),
    }
}

fn send_fakes(ctx: &Ctx, pkt: &[u8], ps: &Parsed, addr: &Address, fake: &[u8], seq: u32, scratch: &mut Vec<u8>) {
    let s = &ctx.s;
    for i in 0..s.fake_count.clamp(1, 5) {
        let fseq = if s.fake_badseq { seq.wrapping_sub(10000 + i as u32 * 1000) } else { seq };
        packet::write_tcp(scratch, pkt, ps, fake, fseq, 0);
        if s.fake_ttl > 0 {
            packet::set_ttl(scratch, ps.ipv6, s.fake_ttl);
        }
        let mut a = *addr;
        ctx.handle.api().calc_checksums(scratch, &mut a);
        if s.fake_badsum {
            packet::corrupt_tcp_checksum(scratch, ps);
        }
        ctx.send(scratch, &a);
    }
}

/// Tính các mốc cắt hợp lệ trên stack (0 cấp phát heap). Trả về số phần tử của `bounds`.
fn compute_bounds(cuts: &mut [usize], len: usize, bounds: &mut [usize; 10]) -> usize {
    cuts.sort_unstable();
    bounds[0] = 0;
    let mut n = 1usize;
    for &c in cuts.iter() {
        if c > bounds[n - 1] && c < len && n < bounds.len() - 1 {
            bounds[n] = c;
            n += 1;
        }
    }
    bounds[n] = len;
    n + 1
}

/// Gửi payload thành nhiều mảnh TCP theo các vị trí cắt (0 cấp phát heap). Trả về số mốc trong `bounds`.
fn send_segments(
    ctx: &Ctx,
    pkt: &[u8],
    ps: &Parsed,
    addr: &Address,
    payload: &[u8],
    cuts: &mut [usize],
    bounds: &mut [usize; 10],
    scratch: &mut Vec<u8>,
) -> usize {
    let len = payload.len();
    let b_len = compute_bounds(cuts, len, bounds);
    let num_segs = b_len - 1;
    let seq = ps.tcp_seq(pkt);
    let send_one = |i: usize, scratch: &mut Vec<u8>| {
        let start = bounds[i];
        let end = bounds[i + 1];
        packet::write_tcp(scratch, pkt, ps, &payload[start..end], seq.wrapping_add(start as u32), i as u16);
        if end != len {
            packet::clear_psh(scratch, ps);
        }
        let mut a = *addr;
        ctx.handle.api().calc_checksums(scratch, &mut a);
        ctx.send(scratch, &a);
    };
    if ctx.s.disorder && num_segs > 1 {
        for i in (0..num_segs).rev() {
            send_one(i, scratch);
        }
    } else {
        for i in 0..num_segs {
            send_one(i, scratch);
        }
    }
    b_len
}

fn handle_tls(ctx: &Ctx, pkt: &[u8], ps: &Parsed, addr: &Address, scratch: &mut Vec<u8>) -> bool {
    let payload = ps.payload(pkt);
    let sni = tls::find_sni(payload);
    let host = sni.and_then(|(o, l)| std::str::from_utf8(&payload[o..o + l]).ok());
    if ctx.only_listed {
        if let Some(h) = host {
            if !ctx.matches_ci(h) {
                return false;
            }
        }
    }
    let s = &ctx.s;
    let mut cuts = [0usize; 6];
    let mut cuts_len = 0usize;
    if s.split_first > 0 {
        cuts[cuts_len] = s.split_first;
        cuts_len += 1;
    }
    if s.split_sni {
        match sni {
            Some((o, l)) => {
                let n = s.sni_cuts.clamp(1, 4) as usize;
                for k in 1..=n {
                    cuts[cuts_len] = o + (l * k / (n + 1)).max(1);
                    cuts_len += 1;
                }
            }
            None => {
                cuts[cuts_len] = payload.len() / 2;
                cuts_len += 1;
            }
        }
    }
    if cuts_len == 0 && !s.fake {
        return false;
    }
    ctx.shared.stats.tls.fetch_add(1, Ordering::Relaxed);
    if s.fake {
        send_fakes(ctx, pkt, ps, addr, &ctx.fake_tls, ps.tcp_seq(pkt), scratch);
    }
    let mut bounds = [0usize; 10];
    let b_len = send_segments(ctx, pkt, ps, addr, payload, &mut cuts[..cuts_len], &mut bounds, scratch);
    if let Some(h) = host {
        let applied_cuts = &bounds[1..b_len - 1];
        ctx.note_host("TLS ", h, || {
            format!("cắt {:?}{}{}", applied_cuts, if s.fake { " + mồi" } else { "" }, if s.disorder { " + đảo" } else { "" })
        });
    }
    true
}

fn find_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w.eq_ignore_ascii_case(needle))
}

fn handle_http(
    ctx: &Ctx,
    pkt: &[u8],
    ps: &Parsed,
    addr: &Address,
    scratch: &mut Vec<u8>,
    http_buf: &mut Vec<u8>,
) -> bool {
    let payload = ps.payload(pkt);
    let Some(idx) = find_ci(payload, b"\r\nHost:") else { return false };
    let vstart0 = idx + 7;
    let Some(rel_end) = payload[vstart0..].windows(2).position(|w| w == b"\r\n") else { return false };
    let vend = vstart0 + rel_end;
    let host_raw = std::str::from_utf8(&payload[vstart0..vend]).unwrap_or("").trim();
    let host_nport = host_raw.split(':').next().unwrap_or("");
    if ctx.only_listed && !ctx.matches_ci(host_nport) {
        return false;
    }
    let s = &ctx.s;
    http_buf.clear();
    http_buf.extend_from_slice(payload);
    let mut modified = false;
    if s.http_host_case {
        http_buf[idx + 2..idx + 6].copy_from_slice(b"hoSt");
        modified = true;
    }
    if s.http_remove_space && http_buf.get(vstart0) == Some(&b' ') && vend > vstart0 + 1 {
        // "Host: a.com\r\n" -> "Host:a.com \r\n" (giữ nguyên độ dài)
        http_buf.copy_within(vstart0 + 1..vend, vstart0);
        http_buf[vend - 1] = b' ';
        modified = true;
    }
    let mut cuts = [0usize; 4];
    let mut cuts_len = 0usize;
    if s.http_split {
        cuts[0] = idx + 4;
        cuts[1] = vstart0 + (vend - vstart0) / 2;
        cuts_len = 2;
    }
    if cuts_len == 0 && !s.fake && !modified {
        return false;
    }
    ctx.shared.stats.http.fetch_add(1, Ordering::Relaxed);
    if s.fake {
        send_fakes(ctx, pkt, ps, addr, &ctx.fake_http, ps.tcp_seq(pkt), scratch);
    }
    let mut bounds = [0usize; 10];
    send_segments(ctx, pkt, ps, addr, http_buf, &mut cuts[..cuts_len], &mut bounds, scratch);
    ctx.note_host("HTTP", host_nport, || "đổi header + cắt".into());
    true
}

fn dns_worker(rx: Arc<Mutex<Receiver<DnsJob>>>, resolver: Arc<DnsResolver>, ctx: Arc<Ctx>) {
    let mut dns_buf = Vec::with_capacity(512);
    let mut reply_buf = Vec::with_capacity(600);
    loop {
        let job = match rx.lock() {
            Ok(r) => r.recv(),
            Err(_) => break,
        };
        let Ok(job) = job else { break };
        let Some(ps) = packet::parse(&job.pkt) else {
            ctx.send(&job.pkt, &job.addr);
            continue;
        };
        let q = ps.payload(&job.pkt);
        match resolver.resolve_into(q, &mut dns_buf) {
            Some(cached) => {
                packet::write_udp_reply(&mut reply_buf, &job.pkt, &ps, &dns_buf);
                let mut a = job.addr;
                a.set_outbound(false);
                ctx.handle.api().calc_checksums(&mut reply_buf, &mut a);
                ctx.send(&reply_buf, &a);
                let st = &ctx.shared.stats;
                if cached {
                    st.dns_cached.fetch_add(1, Ordering::Relaxed);
                } else {
                    st.dns_ok.fetch_add(1, Ordering::Relaxed);
                }
            }
            None => {
                // DoH lỗi -> cho truy vấn gốc đi tiếp để không mất mạng
                ctx.shared.stats.dns_fail.fetch_add(1, Ordering::Relaxed);
                ctx.send(&job.pkt, &job.addr);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_dedup_and_filter() {
        let mut cuts = [70, 0, 1, 70, 500];
        let mut bounds = [0usize; 10];
        let n = compute_bounds(&mut cuts, 200, &mut bounds);
        assert_eq!(&bounds[..n], &[0, 1, 70, 200]);

        let mut empty: [usize; 0] = [];
        let n = compute_bounds(&mut empty, 200, &mut bounds);
        assert_eq!(&bounds[..n], &[0, 200]);
    }
}
