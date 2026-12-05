//! Giao tiếp nội bộ giữa tiến trình nền (service + khay hệ thống) và tiến trình cửa sổ (`--gui`)
//! qua cặp ống dẫn ẩn danh stdin/stdout.
//!
//! Nhờ tách tiến trình cửa sổ:
//! - Khi bấm X đóng cửa sổ, tiến trình `--gui` thoát hẳn → trả lại 100% RAM OpenGL/GPU (~95-140 MB)
//!   và loại bỏ hoàn toàn lỗi vòng lặp CPU khi ẩn cửa sổ winit/eframe trên Windows.
//! - Tiến trình nền chỉ giữ lõi WinDivert + khay hệ thống (~0.5–3 MB RAM, 0% GPU, 0.0% CPU khi nghỉ).

use crate::config::Config;
use crate::engine::Core;
use crate::tester::{self, TestState};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::{self, BufRead, BufReader, Write};
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::ptr::null;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Graphics::Gdi::InvalidateRect;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, IsIconic, PostMessageW, SetForegroundWindow, ShowWindow, WM_CLOSE, SW_RESTORE, SW_SHOW,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// Ký tự đánh dấu đầu mỗi gói JSON để bỏ qua mọi dòng nhiễu (nếu driver OpenGL in ra stdout).
const MARK: u8 = 0x1E;

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Snapshot {
    pub cfg: Option<Config>,
    pub running: bool,
    pub uptime_secs: u64,
    pub applied: Option<Config>,
    pub error: Option<String>,
    /// [tls, http, dns_ok, dns_cached, dns_fail, quic, rst_dropped]
    pub stats: [u64; 7],
    pub log_seq: u64,
    pub logs: Option<Vec<String>>,
    pub test: TestState,
}

#[derive(Serialize, Deserialize)]
pub enum Req {
    Hello { hwnd: isize },
    Status { since_log: u64 },
    SaveConfig(Config),
    Start(Config),
    Stop,
    StartTest(Config),
    StopTest,
    ClearLog,
    SetError(Option<String>),
    Log(String),
    CloseToTrayHint,
    Quit,
}

fn write_frame<T: Serialize>(w: &mut impl Write, v: &T) -> io::Result<()> {
    let mut line = Vec::with_capacity(256);
    line.push(MARK);
    serde_json::to_writer(&mut line, v).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    line.push(b'\n');
    w.write_all(&line)?;
    w.flush()
}

fn read_frame<T: DeserializeOwned>(r: &mut impl BufRead) -> Option<T> {
    let mut buf = Vec::with_capacity(512);
    loop {
        buf.clear();
        let n = r.read_until(b'\n', &mut buf).ok()?;
        if n == 0 {
            return None;
        }
        if buf.first() == Some(&MARK) {
            if let Ok(v) = serde_json::from_slice(&buf[1..]) {
                return Some(v);
            }
        }
    }
}

fn snapshot(core: &Core, test: &Mutex<TestState>, since_log: u64, include_cfg: bool) -> Snapshot {
    let (cfg, running, uptime_secs, applied, error) = {
        let st = core.state.lock().unwrap();
        (
            if include_cfg { Some(st.cfg.clone()) } else { None },
            st.engine.is_some(),
            st.started.map(|s| s.elapsed().as_secs()).unwrap_or(0),
            st.applied.clone(),
            st.error.clone(),
        )
    };
    let s = &core.shared.stats;
    let stats = [
        s.tls.load(Ordering::Relaxed),
        s.http.load(Ordering::Relaxed),
        s.dns_ok.load(Ordering::Relaxed),
        s.dns_cached.load(Ordering::Relaxed),
        s.dns_fail.load(Ordering::Relaxed),
        s.quic.load(Ordering::Relaxed),
        s.rst_dropped.load(Ordering::Relaxed),
    ];
    let log_seq = core.shared.log_seq.load(Ordering::Relaxed);
    let logs = if log_seq != since_log {
        core.shared.log.lock().ok().map(|l| l.iter().cloned().collect())
    } else {
        None
    };
    let test = test.lock().map(|t| t.clone()).unwrap_or_default();
    Snapshot { cfg, running, uptime_secs, applied, error, stats, log_seq, logs, test }
}

// ============================================================================
// Phía tiến trình nền (quản lý vòng đời tiến trình con `--gui`)
// ============================================================================

struct ActiveGui {
    child: Child,
    spawned: Instant,
}

static GUI_SLOT: Mutex<Option<ActiveGui>> = Mutex::new(None);
static GUI_HWND: AtomicIsize = AtomicIsize::new(0);
static TRAY_HINTED: AtomicBool = AtomicBool::new(false);

/// Yêu cầu cửa sổ `--gui` (nếu đang mở) vẽ lại ngay sau khi trạng thái thay đổi từ khay.
pub fn nudge_gui() {
    let h = GUI_HWND.load(Ordering::Relaxed);
    if h != 0 {
        unsafe {
            InvalidateRect(h as HWND, null(), 0);
        }
    }
}

/// Đóng tiến trình `--gui` nếu đang mở (dùng khi người dùng chọn "Thoát hẳn" hoặc tắt máy).
pub fn close_gui() {
    let h = GUI_HWND.swap(0, Ordering::Relaxed);
    if h != 0 {
        unsafe {
            PostMessageW(h as HWND, WM_CLOSE, 0, 0);
        }
    }
    if let Ok(mut g) = GUI_SLOT.lock() {
        if let Some(mut a) = g.take() {
            let _ = a.child.kill();
            let _ = a.child.wait();
        }
    }
}

/// Nếu cửa sổ `--gui` đang mở thì đưa nó lên trước; nếu chưa mở thì khởi chạy tiến trình `--gui` mới.
pub fn spawn_or_focus_gui(core: Arc<Core>, test: Arc<Mutex<TestState>>) {
    let mut slot = GUI_SLOT.lock().unwrap();
    if let Some(active) = slot.as_mut() {
        match active.child.try_wait() {
            Ok(None) => {
                // Cửa sổ con vẫn đang chạy
                let h = GUI_HWND.load(Ordering::Relaxed);
                if h != 0 {
                    unsafe {
                        let hwnd = h as HWND;
                        if IsIconic(hwnd) != 0 {
                            ShowWindow(hwnd, SW_RESTORE);
                        } else {
                            ShowWindow(hwnd, SW_SHOW);
                        }
                        SetForegroundWindow(hwnd);
                    }
                    return;
                }
                if active.spawned.elapsed() < Duration::from_secs(4) {
                    return; // đang khởi tạo cửa sổ
                }
            }
            _ => {
                *slot = None;
                GUI_HWND.store(0, Ordering::Relaxed);
            }
        }
    }

    let Ok(exe) = std::env::current_exe() else { return };
    let Ok(mut child) = Command::new(&exe)
        .arg("--gui")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
    else {
        return;
    };
    unsafe {
        AllowSetForegroundWindow(child.id());
    }
    let Some(mut child_in) = child.stdin.take() else { return };
    let Some(child_out) = child.stdout.take() else { return };
    GUI_HWND.store(0, Ordering::Relaxed);
    *slot = Some(ActiveGui { child, spawned: Instant::now() });
    drop(slot);

    let _ = std::thread::Builder::new()
        .name("vnbyedpi-ipc".into())
        .stack_size(256 * 1024)
        .spawn(move || {
            let mut reader = BufReader::new(child_out);
            let mut quit_requested = false;
            while let Some(req) = read_frame::<Req>(&mut reader) {
                let mut since = u64::MAX;
                let mut include_cfg = false;
                match req {
                    Req::Hello { hwnd } => {
                        GUI_HWND.store(hwnd, Ordering::Relaxed);
                        include_cfg = true;
                    }
                    Req::Status { since_log } => {
                        since = since_log;
                    }
                    Req::SaveConfig(cfg) => {
                        core.set_config(cfg);
                    }
                    Req::Start(cfg) => {
                        core.set_config(cfg);
                        let _ = core.start();
                    }
                    Req::Stop => {
                        core.stop();
                    }
                    Req::StartTest(cfg) => {
                        core.set_config(cfg.clone());
                        core.stop();
                        tester::spawn(cfg, core.clone(), test.clone());
                    }
                    Req::StopTest => {
                        tester::cancel();
                    }
                    Req::ClearLog => {
                        core.shared.clear_log();
                    }
                    Req::SetError(e) => {
                        core.set_error(e);
                    }
                    Req::Log(msg) => {
                        core.shared.log(msg);
                    }
                    Req::CloseToTrayHint => {
                        if !TRAY_HINTED.swap(true, Ordering::Relaxed) {
                            crate::tray::balloon("VNBYEDPI", "Phần mềm đang được chạy ngầm.");
                        }
                    }
                    Req::Quit => {
                        quit_requested = true;
                        let snap = snapshot(&core, &test, u64::MAX, false);
                        let _ = write_frame(&mut child_in, &snap);
                        break;
                    }
                }
                let snap = snapshot(&core, &test, since, include_cfg);
                if write_frame(&mut child_in, &snap).is_err() {
                    break;
                }
            }
            drop(child_in);
            GUI_HWND.store(0, Ordering::Relaxed);
            if let Ok(mut g) = GUI_SLOT.lock() {
                if let Some(mut a) = g.take() {
                    let _ = a.child.wait();
                }
            }
            if quit_requested {
                crate::tray::quit();
            } else {
                crate::sys::trim_memory();
            }
        });
}

// ============================================================================
// Phía tiến trình cửa sổ (`--gui`)
// ============================================================================

pub struct Client {
    io: Mutex<(BufReader<io::Stdin>, io::Stdout)>,
}

impl Client {
    pub fn new() -> Self {
        Client {
            io: Mutex::new((BufReader::new(io::stdin()), io::stdout())),
        }
    }

    pub fn call(&self, req: &Req) -> Option<Snapshot> {
        let mut g = self.io.lock().ok()?;
        write_frame(&mut g.1, req).ok()?;
        read_frame(&mut g.0)
    }
}
