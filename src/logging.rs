use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use windows::core::PCWSTR;
use windows::Win32::System::Diagnostics::Debug::OutputDebugStringW;
use windows::Win32::System::SystemInformation::GetLocalTime;

const MAX_LOG_BYTES: u64 = 512 * 1024;

static FILE_LOG_ENABLED: AtomicBool = AtomicBool::new(false);
static LOG_FILE_MUTEX: Mutex<()> = Mutex::new(());

pub fn init(enable_file_log: bool) {
    FILE_LOG_ENABLED.store(enable_file_log, Ordering::Release);
    if enable_file_log {
        if let Some(parent) = log_file_path().parent() {
            let _ = fs::create_dir_all(parent);
        }
    }
}

pub fn local_hms() -> String {
    let st = unsafe { GetLocalTime() };
    format!("{:02}:{:02}:{:02}", st.wHour, st.wMinute, st.wSecond)
}

pub fn log_info(msg: &str) {
    write_log("INFO", msg);
}

pub fn log_error(msg: &str) {
    write_log("ERROR", msg);
}

pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "unknown panic payload".to_string()
        };
        let location = info
            .location()
            .map(|loc| format!("{}:{}:{}", loc.file(), loc.line(), loc.column()))
            .unwrap_or_else(|| "unknown location".to_string());
        log_error(&format!("PANIC at {location}: {payload}"));
    }));
}

fn write_log(level: &str, msg: &str) {
    let hms = local_hms();
    let line = format!("[vpn-tray {hms} {level}] {msg}\n");

    let wide = to_wide_null(&line);
    unsafe {
        OutputDebugStringW(PCWSTR(wide.as_ptr()));
    }

    if FILE_LOG_ENABLED.load(Ordering::Acquire) {
        let _guard = LOG_FILE_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let path = log_file_path();
        append_log_line_to(&path, &line, MAX_LOG_BYTES);
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn log_file_path() -> PathBuf {
    resolve_log_path(
        std::env::var_os("APPDATA").as_deref(),
        std::env::current_exe().ok().as_deref(),
    )
}

fn resolve_log_path(appdata: Option<&std::ffi::OsStr>, exe_path: Option<&Path>) -> PathBuf {
    if let Some(dir) = appdata.filter(|v| !v.is_empty()) {
        return PathBuf::from(dir).join("vpn-tray").join("vpn-tray.log");
    }
    if let Some(parent) = exe_path.and_then(|p| p.parent()) {
        return parent.join("vpn-tray.log");
    }
    std::env::temp_dir().join("vpn-tray").join("vpn-tray.log")
}

fn append_log_line_to(path: &Path, line: &str, max_bytes: u64) {
    if let Some(parent) = path.parent() {
        if fs::create_dir_all(parent).is_err() {
            return;
        }
    }

    let current_size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let mut truncate = false;

    if current_size > 0 && current_size.saturating_add(line.len() as u64) > max_bytes {
        let old_path = path.with_extension("log.old");
        let _ = fs::remove_file(&old_path);
        if fs::rename(path, &old_path).is_err() {
            truncate = true;
        }
    }

    let open_res = if truncate {
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
    } else {
        OpenOptions::new().create(true).append(true).open(path)
    };

    if let Ok(mut file) = open_res {
        let _ = file.write_all(line.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn local_hms_has_valid_format() {
        let hms = local_hms();
        let bytes = hms.as_bytes();
        assert_eq!(bytes.len(), 8);
        assert_eq!(bytes[2], b':');
        assert_eq!(bytes[5], b':');
        let h: u32 = hms[0..2].parse().unwrap();
        let m: u32 = hms[3..5].parse().unwrap();
        let s: u32 = hms[6..8].parse().unwrap();
        assert!(h < 24);
        assert!(m < 60);
        assert!(s < 60);
    }

    #[test]
    fn wide_null_terminates_cleanly() {
        let wide = to_wide_null("A\u{1F680}");
        assert_eq!(*wide.last().unwrap(), 0);
        assert_eq!(wide.len(), 4);
    }

    #[test]
    fn resolve_log_path_prefers_appdata_and_falls_back_to_exe_dir() {
        let p = resolve_log_path(Some(OsStr::new(r"C:\Users\Test\AppData\Roaming")), None);
        assert_eq!(p, PathBuf::from(r"C:\Users\Test\AppData\Roaming\vpn-tray\vpn-tray.log"));

        let p2 = resolve_log_path(
            Some(OsStr::new("")),
            Some(Path::new(r"C:\Apps\vpn-tray\vpn-tray.exe")),
        );
        assert_eq!(p2, PathBuf::from(r"C:\Apps\vpn-tray\vpn-tray.log"));
    }

    #[test]
    fn log_rotates_to_old_when_cap_exceeded() {
        let dir = std::env::temp_dir().join(format!(
            "vpn_tray_log_test_{}_{}",
            std::process::id(),
            local_hms().replace(':', "")
        ));
        let _ = fs::remove_dir_all(&dir);
        let log_path = dir.join("vpn-tray.log");
        let old_path = dir.join("vpn-tray.log.old");

        append_log_line_to(&log_path, "first-line\n", 20);
        append_log_line_to(&log_path, "second-line\n", 20);

        assert!(old_path.exists());
        assert_eq!(fs::read_to_string(&old_path).unwrap(), "first-line\n");
        assert_eq!(fs::read_to_string(&log_path).unwrap(), "second-line\n");

        let _ = fs::remove_dir_all(&dir);
    }
}
