use std::path::Path;

use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_EXPAND_SZ,
    REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE,
};

const RUN_SUBKEY: PCWSTR = w!(r"Software\Microsoft\Windows\CurrentVersion\Run");
const VALUE_NAME: PCWSTR = w!("VpnTrayMonitor");

struct RegKeyGuard(HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

pub fn format_run_value(exe_path: &Path) -> String {
    format!("\"{}\"", exe_path.display())
}

pub fn is_enabled() -> bool {
    let Ok(current_exe) = std::env::current_exe() else {
        return false;
    };
    let Some(raw_value) = read_run_value() else {
        return false;
    };
    matches_exe_path(&raw_value, &current_exe)
}

pub fn set_enabled(enable: bool) -> Result<(), String> {
    if enable {
        let exe = std::env::current_exe()
            .map_err(|e| format!("Failed to resolve current_exe: {e}"))?;
        let formatted = format_run_value(&exe);
        let wide: Vec<u16> = formatted.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes = unsafe {
            std::slice::from_raw_parts(wide.as_ptr() as *const u8, wide.len() * 2)
        };

        let mut hkey = HKEY::default();
        let open_err = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                RUN_SUBKEY,
                0,
                None,
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                None,
                &mut hkey,
                None,
            )
        };
        if open_err != ERROR_SUCCESS {
            return Err(format!("RegCreateKeyExW failed with error {}", open_err.0));
        }
        let _guard = RegKeyGuard(hkey);

        let set_err = unsafe { RegSetValueExW(hkey, VALUE_NAME, 0, REG_SZ, Some(bytes)) };
        if set_err != ERROR_SUCCESS {
            return Err(format!("RegSetValueExW failed with error {}", set_err.0));
        }
        Ok(())
    } else {
        let mut hkey = HKEY::default();
        let open_err =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, RUN_SUBKEY, 0, KEY_SET_VALUE, &mut hkey) };
        if open_err == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        if open_err != ERROR_SUCCESS {
            return Err(format!("RegOpenKeyExW failed with error {}", open_err.0));
        }
        let _guard = RegKeyGuard(hkey);

        let del_err = unsafe { RegDeleteValueW(hkey, VALUE_NAME) };
        if del_err == ERROR_SUCCESS || del_err == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(format!("RegDeleteValueW failed with error {}", del_err.0))
        }
    }
}

fn read_run_value() -> Option<String> {
    let mut hkey = HKEY::default();
    let open_err = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, RUN_SUBKEY, 0, KEY_READ, &mut hkey) };
    if open_err != ERROR_SUCCESS {
        return None;
    }
    let _guard = RegKeyGuard(hkey);

    let mut reg_type = REG_VALUE_TYPE::default();
    let mut byte_len: u32 = 0;
    let size_err = unsafe {
        RegQueryValueExW(
            hkey,
            VALUE_NAME,
            None,
            Some(&mut reg_type),
            None,
            Some(&mut byte_len),
        )
    };
    if size_err != ERROR_SUCCESS && size_err != ERROR_MORE_DATA {
        return None;
    }
    if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
        return None;
    }
    if byte_len == 0 {
        return Some(String::new());
    }

    let mut buf = vec![0u8; byte_len as usize];
    let query_err = unsafe {
        RegQueryValueExW(
            hkey,
            VALUE_NAME,
            None,
            Some(&mut reg_type),
            Some(buf.as_mut_ptr()),
            Some(&mut byte_len),
        )
    };
    if query_err != ERROR_SUCCESS {
        return None;
    }

    let u16_len = (byte_len as usize).min(buf.len()) / 2;
    let mut wide = Vec::with_capacity(u16_len);
    let (chunks, _) = buf[..u16_len * 2].as_chunks::<2>();
    for &[lo, hi] in chunks {
        wide.push(u16::from_le_bytes([lo, hi]));
    }
    while wide.last() == Some(&0) {
        wide.pop();
    }
    Some(String::from_utf16_lossy(&wide))
}

pub fn extract_exe_path(raw_value: &str) -> Option<&str> {
    let trimmed = raw_value.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(after_quote) = trimmed.strip_prefix('"') {
        let end = after_quote.find('"')?;
        let candidate = after_quote[..end].trim();
        return if candidate.is_empty() {
            None
        } else {
            Some(candidate)
        };
    }

    let lower = trimmed.to_ascii_lowercase();
    if let Some(idx) = lower.find(".exe") {
        let end = idx + 4;
        if end == trimmed.len() || trimmed.as_bytes()[end].is_ascii_whitespace() {
            return Some(trimmed[..end].trim());
        }
    }

    Some(trimmed.split_whitespace().next().unwrap_or(trimmed))
}

pub fn matches_exe_path(raw_value: &str, current_exe: &Path) -> bool {
    let Some(extracted) = extract_exe_path(raw_value) else {
        return false;
    };
    let current_str = current_exe.to_string_lossy();
    normalize_win_path(extracted) == normalize_win_path(&current_str)
}

fn normalize_win_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix(r"\\.\"))
        .unwrap_or(trimmed);
    stripped.replace('/', "\\").to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_run_value_wraps_in_double_quotes() {
        let path = Path::new(r"C:\Program Files\VPN Tray\vpn-tray.exe");
        assert_eq!(
            format_run_value(path),
            r#""C:\Program Files\VPN Tray\vpn-tray.exe""#
        );
    }

    #[test]
    fn matches_quoted_path_case_insensitively_with_or_without_args() {
        let exe = Path::new(r"C:\Program Files\VpnTray\vpn-tray.exe");
        assert!(matches_exe_path(
            r#""c:\program files\vpntray\VPN-TRAY.EXE""#,
            exe
        ));
        assert!(matches_exe_path(
            r#""C:\Program Files\VpnTray\vpn-tray.exe" --minimized"#,
            exe
        ));
        assert!(!matches_exe_path(
            r#""C:\Other\vpn-tray.exe""#,
            exe
        ));
    }

    #[test]
    fn matches_unquoted_paths_with_spaces_and_args() {
        let exe = Path::new(r"C:\Program Files\VpnTray\vpn-tray.exe");
        assert!(matches_exe_path(
            r"C:\Program Files\VpnTray\vpn-tray.exe",
            exe
        ));
        assert!(matches_exe_path(
            r"c:\program files\vpntray\vpn-tray.exe --silent",
            exe
        ));
        assert!(!matches_exe_path(r"C:\Program Files\VpnTray\other.exe", exe));
        assert!(!matches_exe_path("", exe));
        assert!(!matches_exe_path(r#""""#, exe));
    }

    #[test]
    fn matches_handles_verbatim_prefix_and_unicode_paths() {
        let exe = Path::new(r"C:\Users\Тест\AppData\Local\vpn-tray.exe");
        assert!(matches_exe_path(
            r#""\\?\C:\Users\тест\AppData\Local\vpn-tray.exe""#,
            exe
        ));
    }
}
