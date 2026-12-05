//! Tiện ích Windows: quyền admin, chạy 1 phiên bản, hộp thoại, giờ địa phương,
//! khởi động cùng Windows (Task Scheduler) và tối ưu tài nguyên.

use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, LocalFree, ERROR_ALREADY_EXISTS, SYSTEMTIME};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::System::SystemInformation::GetLocalTime;
use windows_sys::Win32::System::Threading::{
    CreateMutexW, GetCurrentProcess, GetCurrentThread, OpenProcessToken, SetProcessWorkingSetSize, SetThreadPriority,
    THREAD_PRIORITY_ABOVE_NORMAL,
};
use windows_sys::Win32::UI::Shell::{IsUserAnAdmin, ShellExecuteW};
use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK, SW_SHOWNORMAL};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const TASK_NAME: &str = "VNBYEDPI";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn is_admin() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

/// Mở lại chính chương trình với quyền admin (hiện UAC), giữ nguyên tham số dòng lệnh.
pub fn relaunch_as_admin() -> bool {
    let Ok(exe) = std::env::current_exe() else { return false };
    let exe = wide(&exe.to_string_lossy());
    let verb = wide("runas");
    let args: Vec<String> = std::env::args().skip(1).collect();
    let params = if args.is_empty() {
        None
    } else {
        Some(wide(
            &args
                .iter()
                .map(|a| if a.contains(' ') { format!("\"{a}\"") } else { a.clone() })
                .collect::<Vec<_>>()
                .join(" "),
        ))
    };
    let p_ptr = params.as_ref().map_or(null(), |v| v.as_ptr());
    let r = unsafe { ShellExecuteW(null_mut(), verb.as_ptr(), exe.as_ptr(), p_ptr, null(), SW_SHOWNORMAL) };
    (r as isize) > 32
}

pub fn msgbox(text: &str) {
    let t = wide(text);
    let c = wide("VNBYEDPI");
    unsafe {
        MessageBoxW(null_mut(), t.as_ptr(), c.as_ptr(), MB_OK | MB_ICONERROR);
    }
}

pub fn single_instance() -> bool {
    let name = wide("Global\\VNBYEDPI_SingleInstance");
    unsafe {
        let h = CreateMutexW(null(), 0, name.as_ptr());
        if h.is_null() {
            return true;
        }
        GetLastError() != ERROR_ALREADY_EXISTS
    }
}

pub fn local_time() -> String {
    let mut st: SYSTEMTIME = unsafe { std::mem::zeroed() };
    unsafe { GetLocalTime(&mut st) };
    format!("{:02}:{:02}:{:02}", st.wHour, st.wMinute, st.wSecond)
}

/// Giải phóng các trang RAM không dùng (giao diện/OpenGL) về cho Windows khi ẩn xuống khay.
pub fn trim_memory() {
    unsafe {
        SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX);
    }
}

/// Nâng nhẹ ưu tiên luồng bắt gói tin để không bị trễ khi game ăn 100% CPU (khi nghỉ vẫn 0% CPU).
pub fn boost_current_thread() {
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    }
}

/// Lấy SID của tài khoản Windows hiện tại (vd. "S-1-5-21-..."), hoạt động với mọi loại tài khoản & tên tiếng Việt.
fn current_user_id() -> Option<String> {
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return fallback_user_id();
        }
        let mut needed: u32 = 0;
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed);
        let mut sid_str = None;
        if needed > 0 {
            let mut buf = vec![0u8; needed as usize];
            if GetTokenInformation(token, TokenUser, buf.as_mut_ptr() as *mut _, needed, &mut needed) != 0 {
                let tu = &*(buf.as_ptr() as *const TOKEN_USER);
                let mut raw: *mut u16 = null_mut();
                if ConvertSidToStringSidW(tu.User.Sid, &mut raw) != 0 && !raw.is_null() {
                    let mut len = 0usize;
                    while *raw.add(len) != 0 {
                        len += 1;
                    }
                    let slice = std::slice::from_raw_parts(raw, len);
                    sid_str = Some(String::from_utf16_lossy(slice));
                    LocalFree(raw as *mut _);
                }
            }
        }
        CloseHandle(token);
        sid_str.or_else(fallback_user_id)
    }
}

fn fallback_user_id() -> Option<String> {
    let user = std::env::var("USERNAME").ok()?;
    match std::env::var("USERDOMAIN") {
        Ok(dom) if !dom.is_empty() => Some(format!("{dom}\\{user}")),
        _ => Some(user),
    }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

fn build_startup_xml(exe: &Path, dir: &Path, user_id: &str) -> String {
    let exe_esc = xml_escape(&exe.to_string_lossy());
    let dir_esc = xml_escape(&dir.to_string_lossy());
    let uid_esc = xml_escape(user_id);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
  <RegistrationInfo>\r\n\
    <Description>VNBYEDPI - Vuot chan mang Viet Nam khong can VPN</Description>\r\n\
  </RegistrationInfo>\r\n\
  <Triggers>\r\n\
    <LogonTrigger>\r\n\
      <Enabled>true</Enabled>\r\n\
      <UserId>{uid_esc}</UserId>\r\n\
      <Delay>PT2S</Delay>\r\n\
    </LogonTrigger>\r\n\
  </Triggers>\r\n\
  <Principals>\r\n\
    <Principal id=\"Author\">\r\n\
      <UserId>{uid_esc}</UserId>\r\n\
      <LogonType>InteractiveToken</LogonType>\r\n\
      <RunLevel>HighestAvailable</RunLevel>\r\n\
    </Principal>\r\n\
  </Principals>\r\n\
  <Settings>\r\n\
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n\
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n\
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n\
    <AllowHardTerminate>false</AllowHardTerminate>\r\n\
    <StartWhenAvailable>false</StartWhenAvailable>\r\n\
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n\
    <IdleSettings>\r\n\
      <StopOnIdleEnd>false</StopOnIdleEnd>\r\n\
      <RestartOnIdle>false</RestartOnIdle>\r\n\
    </IdleSettings>\r\n\
    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n\
    <Enabled>true</Enabled>\r\n\
    <Hidden>false</Hidden>\r\n\
    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n\
    <WakeToRun>false</WakeToRun>\r\n\
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n\
    <Priority>6</Priority>\r\n\
  </Settings>\r\n\
  <Actions Context=\"Author\">\r\n\
    <Exec>\r\n\
      <Command>\"{exe_esc}\"</Command>\r\n\
      <Arguments>--startup</Arguments>\r\n\
      <WorkingDirectory>{dir_esc}</WorkingDirectory>\r\n\
    </Exec>\r\n\
  </Actions>\r\n\
</Task>\r\n"
    )
}

fn to_utf16le_bom(s: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(2 + s.len() * 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    for u in s.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    bytes
}

/// Kiểm tra tác vụ khởi động cùng Windows trong Task Scheduler.
pub fn is_startup_enabled() -> bool {
    Command::new("schtasks")
        .args(["/Query", "/TN", TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Bật/tắt khởi động cùng Windows qua Task Scheduler (chạy quyền Admin không hỏi lại UAC, ẩn dưới khay).
pub fn set_startup(enable: bool) -> Result<(), String> {
    if !enable {
        let out = Command::new("schtasks")
            .args(["/Delete", "/TN", TASK_NAME, "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Không chạy được schtasks: {e}"))?;
        if out.status.success() || !is_startup_enabled() {
            return Ok(());
        }
        let msg = String::from_utf8_lossy(&out.stderr);
        return Err(format!("Không tắt được khởi động cùng Windows: {}", msg.trim()));
    }

    let exe = std::env::current_exe().map_err(|e| format!("Không lấy được đường dẫn exe: {e}"))?;
    let dir = exe.parent().unwrap_or_else(|| Path::new("."));
    let uid = current_user_id().ok_or_else(|| "Không xác định được tài khoản Windows hiện tại".to_string())?;
    let xml = build_startup_xml(&exe, dir, &uid);

    let tmp = std::env::temp_dir().join(format!("vnbyedpi_task_{}.xml", std::process::id()));
    std::fs::write(&tmp, to_utf16le_bom(&xml)).map_err(|e| format!("Không ghi được file cấu hình tác vụ: {e}"))?;
    let res = Command::new("schtasks")
        .arg("/Create")
        .arg("/TN")
        .arg(TASK_NAME)
        .arg("/XML")
        .arg(&tmp)
        .arg("/F")
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = std::fs::remove_file(&tmp);

    let out = res.map_err(|e| format!("Không chạy được schtasks: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        let msg = if err.trim().is_empty() {
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        } else {
            err.trim().to_string()
        };
        Err(format!("Không bật được khởi động cùng Windows (cần quyền Admin): {msg}"))
    }
}

/// Nếu người dùng đã bật khởi động cùng Windows rồi di chuyển thư mục VNBYEDPI, tự cập nhật lại đường dẫn.
pub fn sync_startup_path() {
    let Ok(out) = Command::new("schtasks")
        .args(["/Query", "/TN", TASK_NAME, "/XML"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return;
    };
    if !out.status.success() {
        return;
    }
    let Ok(exe) = std::env::current_exe() else { return };
    let xml = decode_console_xml(&out.stdout).to_lowercase();
    let exe_low = xml_escape(&exe.to_string_lossy()).to_lowercase();
    let expected = format!("<command>\"{exe_low}\"</command>");
    let expected_plain = format!("<command>{exe_low}</command>");
    if !xml.contains(&expected) && !xml.contains(&expected_plain) {
        let _ = set_startup(true);
    }
}

fn decode_console_xml(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_xml_escapes_and_orders_correctly() {
        let xml = build_startup_xml(
            Path::new(r"C:\Users\Huỳnh & Test\VNBYEDPI.exe"),
            Path::new(r"C:\Users\Huỳnh & Test"),
            "S-1-5-21-1234",
        );
        assert!(xml.contains("&amp;"));
        assert!(xml.contains("<Arguments>--startup</Arguments>"));
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        // Thứ tự chuẩn XSD của LogonTrigger: Enabled -> UserId -> Delay
        let i_en = xml.find("<Enabled>true</Enabled>").unwrap();
        let i_uid = xml.find("<UserId>S-1-5-21-1234</UserId>").unwrap();
        let i_del = xml.find("<Delay>PT2S</Delay>").unwrap();
        assert!(i_en < i_uid && i_uid < i_del);
        let bytes = to_utf16le_bom(&xml);
        assert_eq!(&bytes[..2], &[0xFF, 0xFE]);
    }

    #[test]
    fn user_sid_resolves() {
        let id = current_user_id().expect("should get current user id");
        assert!(!id.is_empty());
    }
}
