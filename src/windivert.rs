//! Bindings tối giản cho WinDivert 2.2 (nạp động WinDivert.dll cạnh file exe).

use libloading::Library;
use std::ffi::{c_void, CString};
use std::path::PathBuf;
use std::sync::Arc;

pub const LAYER_NETWORK: i32 = 0;
pub const SHUTDOWN_RECV: i32 = 1;
const INVALID_HANDLE: isize = -1;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Address {
    pub timestamp: i64,
    pub bits: u32,
    pub reserved2: u32,
    pub data: [u8; 64],
}

impl Default for Address {
    fn default() -> Self {
        Address { timestamp: 0, bits: 0, reserved2: 0, data: [0; 64] }
    }
}

impl Address {
    const OUTBOUND: u32 = 1 << 17;
    pub fn set_outbound(&mut self, v: bool) {
        if v {
            self.bits |= Self::OUTBOUND
        } else {
            self.bits &= !Self::OUTBOUND
        }
    }
}

type OpenFn = unsafe extern "C" fn(*const i8, i32, i16, u64) -> isize;
type RecvFn = unsafe extern "C" fn(isize, *mut c_void, u32, *mut u32, *mut Address) -> i32;
type SendFn = unsafe extern "C" fn(isize, *const c_void, u32, *mut u32, *const Address) -> i32;
type ShutdownFn = unsafe extern "C" fn(isize, i32) -> i32;
type CloseFn = unsafe extern "C" fn(isize) -> i32;
type CalcFn = unsafe extern "C" fn(*mut c_void, u32, *mut Address, u64) -> i32;

pub struct Api {
    _lib: Library,
    open: OpenFn,
    recv: RecvFn,
    send: SendFn,
    shutdown: ShutdownFn,
    close: CloseFn,
    calc: CalcFn,
}

impl Api {
    pub fn load() -> Result<Arc<Api>, String> {
        let dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));
        let dll = dir.join("WinDivert.dll");
        if !dll.exists() {
            return Err(format!("Không tìm thấy {} (cần đặt WinDivert.dll và WinDivert64.sys cạnh file exe)", dll.display()));
        }
        unsafe {
            let lib = Library::new(&dll).map_err(|e| format!("Không nạp được WinDivert.dll: {e}"))?;
            macro_rules! sym {
                ($name:literal, $t:ty) => {
                    *lib.get::<$t>($name).map_err(|e| format!("WinDivert.dll thiếu hàm: {e}"))?
                };
            }
            let open = sym!(b"WinDivertOpen\0", OpenFn);
            let recv = sym!(b"WinDivertRecv\0", RecvFn);
            let send = sym!(b"WinDivertSend\0", SendFn);
            let shutdown = sym!(b"WinDivertShutdown\0", ShutdownFn);
            let close = sym!(b"WinDivertClose\0", CloseFn);
            let calc = sym!(b"WinDivertHelperCalcChecksums\0", CalcFn);
            Ok(Arc::new(Api { _lib: lib, open, recv, send, shutdown, close, calc }))
        }
    }

    pub fn calc_checksums(&self, pkt: &mut [u8], addr: &mut Address) {
        unsafe {
            (self.calc)(pkt.as_mut_ptr() as *mut c_void, pkt.len() as u32, addr as *mut Address, 0);
        }
    }
}

pub struct Handle {
    api: Arc<Api>,
    h: isize,
}

unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

fn explain(code: i32) -> String {
    match code {
        2 => "Thiếu file driver WinDivert64.sys cạnh exe (mã 2)".into(),
        5 => "Bị từ chối quyền – hãy chạy bằng quyền Administrator (mã 5)".into(),
        87 => "Bộ lọc gói tin không hợp lệ (mã 87)".into(),
        577 => "Windows không chấp nhận chữ ký driver (mã 577). Tắt Secure Boot-check hoặc dùng bản WinDivert gốc".into(),
        1275 => "Driver bị chặn – có thể do antivirus/Memory Integrity hoặc phần mềm khác (mã 1275)".into(),
        1753 => "Dịch vụ Base Filtering Engine (BFE) đang tắt (mã 1753)".into(),
        654 => "Đang có phiên bản WinDivert khác (không tương thích) đang chạy – hãy tắt GoodbyeDPI/zapret trước (mã 654)".into(),
        c => format!("Lỗi WinDivert mã {c}"),
    }
}

impl Handle {
    pub fn open(api: Arc<Api>, filter: &str, priority: i16) -> Result<Handle, String> {
        let f = CString::new(filter).map_err(|_| "filter lỗi".to_string())?;
        let h = unsafe { (api.open)(f.as_ptr(), LAYER_NETWORK, priority, 0) };
        if h == INVALID_HANDLE || h == 0 {
            let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            return Err(explain(code));
        }
        Ok(Handle { api, h })
    }

    pub fn api(&self) -> &Api {
        &self.api
    }

    /// Trả về số byte nhận được, hoặc mã lỗi Windows.
    pub fn recv(&self, buf: &mut [u8], addr: &mut Address) -> Result<usize, i32> {
        let mut len: u32 = 0;
        let ok = unsafe { (self.api.recv)(self.h, buf.as_mut_ptr() as *mut c_void, buf.len() as u32, &mut len, addr) };
        if ok == 0 {
            Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
        } else {
            Ok(len as usize)
        }
    }

    pub fn send(&self, pkt: &[u8], addr: &Address) -> bool {
        let mut len: u32 = 0;
        unsafe { (self.api.send)(self.h, pkt.as_ptr() as *const c_void, pkt.len() as u32, &mut len, addr) != 0 }
    }

    pub fn shutdown_recv(&self) {
        unsafe {
            (self.api.shutdown)(self.h, SHUTDOWN_RECV);
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            (self.api.close)(self.h);
        }
    }
}
