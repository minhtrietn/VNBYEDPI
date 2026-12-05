//! Biểu tượng khay hệ thống (system tray) chạy trên luồng chính của tiến trình nền.
//! Không nạp OpenGL/egui → tiến trình nền chỉ tốn ~1–3 MB RAM, 0% GPU, 0.0% CPU khi nghỉ.

use crate::engine::Core;
use crate::tester::TestState;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_USER, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const CLASS: &str = "VNBYEDPI_Tray";
const WM_TRAY: u32 = WM_APP + 1;
const WM_EXIT_APP: u32 = WM_APP + 2;
const ID_OPEN: usize = 1;
const ID_TOGGLE: usize = 2;
const ID_QUIT: usize = 3;

static TRAY_HWND: AtomicIsize = AtomicIsize::new(0);
static ICON_ON: AtomicIsize = AtomicIsize::new(0);
static ICON_OFF: AtomicIsize = AtomicIsize::new(0);
static RUNNING: AtomicBool = AtomicBool::new(false);
static QUITTING: AtomicBool = AtomicBool::new(false);
static MSG_TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);
static MSG_SHOW: AtomicU32 = AtomicU32::new(0);
static CORE: OnceLock<Arc<Core>> = OnceLock::new();
static TEST: OnceLock<Arc<Mutex<TestState>>> = OnceLock::new();

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn copy_wstr(dst: &mut [u16], s: &str) {
    let n = dst.len() - 1;
    for (i, c) in s.encode_utf16().take(n).enumerate() {
        dst[i] = c;
    }
}

fn show_msg_id() -> u32 {
    let id = MSG_SHOW.load(Ordering::Relaxed);
    if id != 0 {
        return id;
    }
    let name = wide("VNBYEDPI_ShowWindow");
    let id = unsafe { RegisterWindowMessageW(name.as_ptr()) };
    MSG_SHOW.store(id, Ordering::Relaxed);
    id
}

/// Nếu đã có tiến trình nền VNBYEDPI đang chạy thì bảo nó mở (hoặc đưa lên trước) cửa sổ GUI.
pub fn signal_existing() -> bool {
    let class = wide(CLASS);
    let h = unsafe { FindWindowW(class.as_ptr(), null()) };
    if h.is_null() {
        return false;
    }
    unsafe { PostMessageW(h, show_msg_id(), 0, 0) };
    true
}

/// Đỉnh ngôi sao 5 cánh chuẩn (tỉ lệ vàng, đỉnh trên hướng thẳng lên).
pub fn star_vertices(cx: f32, cy: f32, outer_r: f32) -> [(f32, f32); 10] {
    let inner_r = outer_r * 0.381_966;
    let mut pts = [(0.0f32, 0.0f32); 10];
    for (k, pt) in pts.iter_mut().enumerate() {
        let a = -std::f32::consts::FRAC_PI_2 + (k as f32) * std::f32::consts::PI / 5.0;
        let r = if k % 2 == 0 { outer_r } else { inner_r };
        *pt = (cx + r * a.cos(), cy + r * a.sin());
    }
    pts
}

fn in_polygon(px: f32, py: f32, poly: &[(f32, f32); 10]) -> bool {
    let mut inside = false;
    let mut j = poly.len() - 1;
    for i in 0..poly.len() {
        let (xi, yi) = poly[i];
        let (xj, yj) = poly[j];
        if ((yi > py) != (yj > py)) && (px < (xj - xi) * (py - yi) / (yj - yi) + xi) {
            inside = !inside;
        }
        j = i;
    }
    inside
}

/// Biểu tượng tròn VNBYEDPI khử răng cưa 4×4: nền tròn đỏ + sao vàng phẳng (không chi tiết bên trong) khi bật, xám-bạc khi tắt.
pub fn icon_rgba(n: u32, on: bool) -> Vec<u8> {
    let mut rgba = vec![0u8; (n * n * 4) as usize];
    let c = n as f32 * 0.5;
    let rad = c - (n as f32 * 0.03).max(0.75);
    let rim = (n as f32 * 0.04).max(1.0);
    let star = star_vertices(0.0, rad * 0.03, rad * 0.66);
    for y in 0..n {
        for x in 0..n {
            let mut acc = [0.0f32; 4];
            for sy in 0..4 {
                for sx in 0..4 {
                    let dx = x as f32 + (sx as f32 + 0.5) * 0.25 - c;
                    let dy = y as f32 + (sy as f32 + 0.5) * 0.25 - c;
                    let d = (dx * dx + dy * dy).sqrt();
                    if d <= rad {
                        let t = ((dy / rad) * 0.5 + 0.5).clamp(0.0, 1.0);
                        let col = if in_polygon(dx, dy, &star) {
                            if on {
                                [255.0, 221.0, 0.0] // sao vàng phẳng hoàn toàn, không chi tiết bên trong
                            } else {
                                [196.0, 203.0, 214.0]
                            }
                        } else if d > rad - rim {
                            if on {
                                [160.0, 22.0, 26.0]
                            } else {
                                [46.0, 52.0, 66.0]
                            }
                        } else if on {
                            [228.0 - 38.0 * t, 42.0 - 16.0 * t, 40.0 - 14.0 * t]
                        } else {
                            [72.0 - 16.0 * t, 79.0 - 16.0 * t, 96.0 - 16.0 * t]
                        };
                        acc[0] += col[0];
                        acc[1] += col[1];
                        acc[2] += col[2];
                        acc[3] += 255.0;
                    }
                }
            }
            let i = ((y * n + x) * 4) as usize;
            let a = acc[3] / 16.0;
            if a > 0.5 {
                let w = acc[3] / 255.0;
                rgba[i] = (acc[0] / w).round().clamp(0.0, 255.0) as u8;
                rgba[i + 1] = (acc[1] / w).round().clamp(0.0, 255.0) as u8;
                rgba[i + 2] = (acc[2] / w).round().clamp(0.0, 255.0) as u8;
                rgba[i + 3] = a.round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    rgba
}

fn make_hicon(on: bool) -> isize {
    let n = 32u32;
    let mut bgra = icon_rgba(n, on);
    for px in bgra.chunks_exact_mut(4) {
        px.swap(0, 2);
    }
    let and_mask = vec![0u8; (n * n / 8) as usize];
    unsafe {
        CreateIcon(GetModuleHandleW(null()), n as i32, n as i32, 1, 32, and_mask.as_ptr(), bgra.as_ptr()) as isize
    }
}

fn base_nid() -> NOTIFYICONDATAW {
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = TRAY_HWND.load(Ordering::Relaxed) as HWND;
    nid.uID = 1;
    nid
}

fn status_tip(on: bool) -> &'static str {
    if on {
        "VNBYEDPI – Đang bật"
    } else {
        "VNBYEDPI – Đang tắt"
    }
}

fn add_icon() {
    let on = RUNNING.load(Ordering::Relaxed);
    let mut nid = base_nid();
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_TRAY;
    nid.hIcon = (if on { ICON_ON.load(Ordering::Relaxed) } else { ICON_OFF.load(Ordering::Relaxed) }) as HICON;
    copy_wstr(&mut nid.szTip, status_tip(on));
    unsafe { Shell_NotifyIconW(NIM_ADD, &nid) };
}

fn active() -> bool {
    TRAY_HWND.load(Ordering::Relaxed) != 0
}

/// Cập nhật icon + chữ khi di chuột theo trạng thái bật/tắt.
pub fn set_running(on: bool) {
    if RUNNING.swap(on, Ordering::Relaxed) == on || !active() {
        return;
    }
    let mut nid = base_nid();
    nid.uFlags = NIF_ICON | NIF_TIP;
    nid.hIcon = (if on { ICON_ON.load(Ordering::Relaxed) } else { ICON_OFF.load(Ordering::Relaxed) }) as HICON;
    copy_wstr(&mut nid.szTip, status_tip(on));
    unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) };
}

/// Hiện thông báo nhỏ cạnh khay hệ thống (kèm biểu tượng VNBYEDPI).
pub fn balloon(title: &str, text: &str) {
    if !active() {
        return;
    }
    let mut nid = base_nid();
    nid.uFlags = NIF_INFO;
    nid.dwInfoFlags = NIIF_USER;
    nid.hBalloonIcon = ICON_ON.load(Ordering::Relaxed) as HICON;
    copy_wstr(&mut nid.szInfoTitle, title);
    copy_wstr(&mut nid.szInfo, text);
    unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) };
}

pub fn remove() {
    if active() {
        let nid = base_nid();
        unsafe { Shell_NotifyIconW(NIM_DELETE, &nid) };
    }
}

fn open_gui() {
    if let (Some(core), Some(test)) = (CORE.get(), TEST.get()) {
        crate::ipc::spawn_or_focus_gui(core.clone(), test.clone());
    }
}

/// Thoát hẳn: đóng cửa sổ con (nếu đang mở), tắt bộ xử lý gói tin, gỡ icon khay và thoát vòng lặp chính.
pub fn quit() {
    if QUITTING.swap(true, Ordering::SeqCst) {
        return;
    }
    crate::ipc::close_gui();
    if let Some(core) = CORE.get() {
        core.stop();
    }
    remove();
    let th = TRAY_HWND.load(Ordering::Relaxed);
    if th != 0 {
        unsafe { PostMessageW(th as HWND, WM_EXIT_APP, 0, 0) };
    }
}

fn show_menu(hwnd: HWND) {
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        let open = wide("Mở VNBYEDPI");
        let toggle = wide(if RUNNING.load(Ordering::Relaxed) { "Tắt" } else { "Bật" });
        let quit_s = wide("Thoát");
        AppendMenuW(menu, MF_STRING, ID_OPEN, open.as_ptr());
        AppendMenuW(menu, MF_STRING, ID_TOGGLE, toggle.as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, null());
        AppendMenuW(menu, MF_STRING, ID_QUIT, quit_s.as_ptr());
        SetMenuDefaultItem(menu, ID_OPEN as u32, 0);
        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        // Bắt buộc để menu tự đóng khi bấm ra ngoài
        SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, null());
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(menu);
        handle_cmd(cmd as usize);
    }
}

fn handle_cmd(cmd: usize) {
    match cmd {
        ID_OPEN => open_gui(),
        ID_TOGGLE => {
            if let Some(core) = CORE.get() {
                if let Err(e) = core.toggle() {
                    balloon("VNBYEDPI – Không bật được", &e);
                }
                crate::ipc::nudge_gui();
            }
        }
        ID_QUIT => quit(),
        _ => {}
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if msg == WM_TRAY {
        match lp as u32 {
            WM_LBUTTONUP | WM_LBUTTONDBLCLK => open_gui(),
            WM_RBUTTONUP | WM_CONTEXTMENU => show_menu(hwnd),
            _ => {}
        }
        return 0;
    }
    if msg == WM_EXIT_APP {
        PostQuitMessage(0);
        return 0;
    }
    if msg == WM_QUERYENDSESSION {
        return 1;
    }
    if msg == WM_ENDSESSION {
        if wp != 0 {
            crate::ipc::close_gui();
            if let Some(core) = CORE.get() {
                core.stop();
            }
            remove();
        }
        return 0;
    }
    if msg == WM_POWERBROADCAST && wp as u32 == PBT_APMRESUMEAUTOMATIC {
        if let Some(core) = CORE.get().cloned() {
            let _ = std::thread::Builder::new()
                .name("vnbyedpi-resume".into())
                .stack_size(256 * 1024)
                .spawn(move || core.on_system_resume());
        }
        return 1;
    }
    let tb = MSG_TASKBAR_CREATED.load(Ordering::Relaxed);
    if tb != 0 && msg == tb {
        // Explorer khởi động lại → thêm lại icon
        add_icon();
        return 0;
    }
    let sm = MSG_SHOW.load(Ordering::Relaxed);
    if sm != 0 && msg == sm {
        open_gui();
        return 0;
    }
    DefWindowProcW(hwnd, msg, wp, lp)
}

/// Chạy vòng lặp khay hệ thống trên luồng chính cho tới khi thoát hẳn.
pub fn run_loop(core: Arc<Core>, test: Arc<Mutex<TestState>>, open_now: bool, startup_err: Option<String>) {
    let _ = CORE.set(core.clone());
    let _ = TEST.set(test);
    RUNNING.store(core.is_running(), Ordering::Relaxed);
    unsafe {
        let hinst = GetModuleHandleW(null());
        let class = wide(CLASS);
        let mut wc: WNDCLASSW = std::mem::zeroed();
        wc.lpfnWndProc = Some(wndproc);
        wc.hInstance = hinst;
        wc.lpszClassName = class.as_ptr();
        RegisterClassW(&wc);
        let title = wide("VNBYEDPI tray");
        // Cửa sổ top-level ẩn (không phải message-only) để nhận "TaskbarCreated" và "WM_ENDSESSION"
        let hwnd = CreateWindowExW(0, class.as_ptr(), title.as_ptr(), 0, 0, 0, 0, 0, null_mut(), null_mut(), hinst, null());
        if hwnd.is_null() {
            return;
        }
        let tbname = wide("TaskbarCreated");
        let tb = RegisterWindowMessageW(tbname.as_ptr());
        MSG_TASKBAR_CREATED.store(tb, Ordering::Relaxed);
        let sm = show_msg_id();
        // Tiến trình chạy quyền Admin: cho phép Explorer / phiên bản thường gửi 2 message này tới
        ChangeWindowMessageFilterEx(hwnd, tb, MSGFLT_ALLOW, null_mut());
        ChangeWindowMessageFilterEx(hwnd, sm, MSGFLT_ALLOW, null_mut());
        ICON_ON.store(make_hicon(true), Ordering::Relaxed);
        ICON_OFF.store(make_hicon(false), Ordering::Relaxed);
        TRAY_HWND.store(hwnd as isize, Ordering::Relaxed);
        add_icon();

        if let Some(e) = startup_err {
            balloon("VNBYEDPI – Không bật được", &e);
        }
        if open_now {
            open_gui();
        }
        crate::sys::trim_memory();

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        remove();
    }
}
