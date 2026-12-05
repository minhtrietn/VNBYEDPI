//! Tự động thử từng chiến lược với các trang bị chặn, chọn chiến lược tốt nhất.

use crate::config::{presets, Config};
use crate::engine::{flush_dns, Core, Engine};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Serialize, Deserialize)]
pub struct TestResult {
    pub name: String,
    pub preset: Option<usize>,
    pub ok: usize,
    pub total: usize,
    pub avg_ms: u128,
    pub note: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct TestState {
    pub running: bool,
    pub progress: String,
    pub results: Vec<TestResult>,
    pub best: Option<usize>,
    pub finished: bool,
}

fn fetch(url: &str) -> Result<u128, String> {
    let tls = native_tls::TlsConnector::new().map_err(|e| e.to_string())?;
    let agent = ureq::AgentBuilder::new()
        .tls_connector(Arc::new(tls))
        .timeout_connect(Duration::from_secs(6))
        .timeout(Duration::from_secs(9))
        .redirects(0)
        .build();
    let t = Instant::now();
    let r = agent
        .get(url)
        .set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36")
        .call();
    match r {
        Ok(resp) | Err(ureq::Error::Status(_, resp)) => {
            let mut b = Vec::new();
            let _ = resp.into_reader().take(32 * 1024).read_to_end(&mut b);
            Ok(t.elapsed().as_millis())
        }
        Err(e) => Err(short_err(&e.to_string())),
    }
}

fn short_err(s: &str) -> String {
    let l = s.to_lowercase();
    if l.contains("timed out") || l.contains("timeout") {
        "hết thời gian chờ".into()
    } else if l.contains("reset") || l.contains("10054") || l.contains("forcibly") {
        "bị ngắt kết nối (RST)".into()
    } else if l.contains("certificate") || l.contains("cert") {
        "chứng chỉ sai (DNS bị đầu độc?)".into()
    } else if l.contains("dns") || l.contains("resolve") || l.contains("no such host") {
        "lỗi phân giải DNS".into()
    } else {
        s.chars().take(60).collect()
    }
}

fn run_urls(urls: &[String], state: &Arc<Mutex<TestState>>, label: &str) -> (usize, u128, String) {
    let mut ok = 0;
    let mut total_ms = 0;
    let mut notes = Vec::new();
    for u in urls {
        if let Ok(mut s) = state.lock() {
            s.progress = format!("{label}: {u}");
        }
        match fetch(u) {
            Ok(ms) => {
                ok += 1;
                total_ms += ms;
            }
            Err(e) => notes.push(e),
        }
    }
    notes.dedup();
    (ok, if ok > 0 { total_ms / ok as u128 } else { 0 }, notes.join("; "))
}

struct TestingGuard(Arc<Core>);
impl Drop for TestingGuard {
    fn drop(&mut self) {
        self.0.set_testing(false);
    }
}

pub fn spawn(cfg: Config, core: Arc<Core>, state: Arc<Mutex<TestState>>) {
    {
        let mut s = state.lock().unwrap();
        *s = TestState { running: true, ..Default::default() };
    }
    core.set_testing(true);
    let shared = core.shared.clone();
    let _ = std::thread::Builder::new()
        .name("vnbyedpi-test".into())
        .stack_size(512 * 1024)
        .spawn(move || {
            let _guard = TestingGuard(core);
        let urls: Vec<String> = cfg
            .test_urls
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| l.starts_with("http"))
            .collect();
        let total = urls.len();
        shared.log("Bắt đầu dò tự động...");

        // 1) Không bật gì – xem mạng có chặn không
        flush_dns();
        let (ok, ms, note) = run_urls(&urls, &state, "Không bật (mạng gốc)");
        push(&state, TestResult { name: "0. Mạng gốc (không bật)".into(), preset: None, ok, total, avg_ms: ms, note });

        // 2) Từng preset
        for (i, p) in presets().iter().enumerate() {
            let mut c = cfg.clone();
            c.preset = i;
            c.only_listed = false;
            let engine = match Engine::start(&c, shared.clone(), false) {
                Ok(e) => e,
                Err(e) => {
                    push(&state, TestResult { name: p.name.into(), preset: Some(i), ok: 0, total, avg_ms: 0, note: e });
                    break;
                }
            };
            flush_dns();
            std::thread::sleep(Duration::from_millis(300));
            let (ok, ms, note) = run_urls(&urls, &state, p.name);
            engine.stop();
            push(&state, TestResult { name: p.name.into(), preset: Some(i), ok, total, avg_ms: ms, note });
        }
        flush_dns();

        let mut s = state.lock().unwrap();
        // ưu tiên preset nhẹ nhất mở được tất cả; nếu không có thì preset mở được nhiều nhất
        let best = s
            .results
            .iter()
            .filter(|r| r.preset.is_some() && r.ok == r.total && r.total > 0)
            .min_by_key(|r| r.preset)
            .or_else(|| s.results.iter().filter(|r| r.preset.is_some() && r.ok > 0).max_by_key(|r| (r.ok, u128::MAX - r.avg_ms)))
            .and_then(|r| r.preset);
        s.best = best;
        s.running = false;
        s.finished = true;
        s.progress = match best {
            Some(b) => format!("Hoàn tất! Đề xuất: {}", presets()[b].name),
            None => "Hoàn tất – chưa chế độ nào mở được. Thử đổi máy chủ DNS hoặc bật Chặn QUIC.".into(),
        };
        shared.log(&s.progress);
    });
}

fn push(state: &Arc<Mutex<TestState>>, r: TestResult) {
    if let Ok(mut s) = state.lock() {
        s.results.push(r);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore]
    fn fetch_live() {
        for u in crate::config::Config::default().test_urls.lines() {
            println!("{u} -> {:?}", super::fetch(u.trim()));
        }
    }
}
