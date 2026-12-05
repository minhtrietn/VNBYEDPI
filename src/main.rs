#![windows_subsystem = "windows"]

mod config;
mod dns;
mod engine;
mod gui;
mod ipc;
mod packet;
mod sys;
mod tester;
mod tls;
mod tray;
mod windivert;

use std::ffi::OsString;
use std::sync::{Arc, Mutex, OnceLock};

static TRACE_PATH: OnceLock<Option<OsString>> = OnceLock::new();

fn trace_path() -> Option<&'static OsString> {
    TRACE_PATH.get_or_init(|| std::env::var_os("VNBYEDPI_TRACE")).as_ref()
}

pub fn trace_enabled() -> bool {
    trace_path().is_some()
}

pub fn trace(s: &str) {
    if let Some(p) = trace_path() {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
            let _ = writeln!(f, "{s}");
        }
    }
}

fn main() {
    trace("main start");

    // Tiến trình con chỉ làm nhiệm vụ vẽ cửa sổ egui; khi đóng cửa sổ nó thoát hẳn để trả 100% RAM/GPU.
    if std::env::args().any(|a| a == "--gui") {
        trace("gui child start");
        if let Err(e) = gui::run() {
            sys::msgbox(&format!("Không mở được giao diện: {e}"));
        }
        return;
    }

    let preview = std::env::var_os("VNBYEDPI_UI_PREVIEW").is_some();
    let startup = std::env::args().any(|a| a == "--startup" || a == "--minimized");

    // Đã có tiến trình nền đang chạy → đánh thức nó mở (hoặc đưa lên trước) cửa sổ, không hỏi lại quyền Admin
    if !startup && tray::signal_existing() {
        return;
    }
    if !preview && !sys::is_admin() {
        if !sys::relaunch_as_admin() {
            sys::msgbox("VNBYEDPI cần quyền Administrator để xử lý gói tin mạng.\nHãy bấm 'Yes' khi Windows hỏi.");
        }
        return;
    }
    if !sys::single_instance() {
        if !startup {
            sys::msgbox("VNBYEDPI đang chạy rồi (xem khay hệ thống ở góc phải thanh tác vụ).");
        }
        return;
    }
    if sys::is_admin() {
        // Nếu người dùng di chuyển thư mục VNBYEDPI, tự đồng bộ đường dẫn trong Task Scheduler
        let _ = std::thread::Builder::new()
            .name("vnbyedpi-sync".into())
            .stack_size(256 * 1024)
            .spawn(sys::sync_startup_path);
    }

    let core = engine::Core::new(config::Config::load());
    let test = Arc::new(Mutex::new(tester::TestState::default()));

    let startup_err = if startup {
        trace("startup service mode");
        if preview { None } else { core.start_for_startup().err() }
    } else {
        None
    };

    tray::run_loop(core, test, !startup, startup_err);
}
