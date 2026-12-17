use std::ffi::c_void;

use windows::core::{w, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{GlobalFree, ERROR_MORE_DATA, ERROR_SUCCESS, HGLOBAL};
use windows::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpGetProxyForUrl, WinHttpOpen, WINHTTP_ACCESS_TYPE_NO_PROXY,
    WINHTTP_AUTOPROXY_CONFIG_URL, WINHTTP_AUTOPROXY_OPTIONS, WINHTTP_PROXY_INFO,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD,
    REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
};

use crate::logging::log_error;
use crate::types::{ProxySnapshot, ResolvedProxy};

const INTERNET_SETTINGS_SUBKEY: PCWSTR =
    w!(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");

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

struct WinHttpSession(*mut c_void);

impl Drop for WinHttpSession {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = WinHttpCloseHandle(self.0);
            }
        }
    }
}

struct WinHttpProxyInfoGuard(WINHTTP_PROXY_INFO);

impl Drop for WinHttpProxyInfoGuard {
    fn drop(&mut self) {
        unsafe {
            if !self.0.lpszProxy.is_null() {
                let _ = GlobalFree(HGLOBAL(self.0.lpszProxy.0 as *mut c_void));
                self.0.lpszProxy = PWSTR::null();
            }
            if !self.0.lpszProxyBypass.is_null() {
                let _ = GlobalFree(HGLOBAL(self.0.lpszProxyBypass.0 as *mut c_void));
                self.0.lpszProxyBypass = PWSTR::null();
            }
        }
    }
}

/// Reads current Windows per-user Internet Settings proxy configuration from the registry.
pub fn read_proxy_snapshot() -> ProxySnapshot {
    let mut hkey = HKEY::default();
    let open_err = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            INTERNET_SETTINGS_SUBKEY,
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if open_err != ERROR_SUCCESS {
        return ProxySnapshot::default();
    }
    let _guard = RegKeyGuard(hkey);

    let enabled = read_reg_dword(hkey, w!("ProxyEnable")).unwrap_or(0) != 0;
    let server = read_reg_string(hkey, w!("ProxyServer"));
    let override_list = read_reg_string(hkey, w!("ProxyOverride"));
    let auto_config_url = read_reg_string(hkey, w!("AutoConfigURL"));

    ProxySnapshot {
        enabled,
        server,
        override_list,
        auto_config_url,
    }
}

/// Resolves the effective proxy (`Direct`, `Http`, or `Socks5`) for a target URL.
pub fn resolve_proxy_for_url(url: &str, snapshot: &ProxySnapshot) -> ResolvedProxy {
    let url_parts = parse_url_parts(url);
    let target_scheme = url_parts
        .as_ref()
        .map(|p| p.scheme.as_str())
        .unwrap_or("https");

    if snapshot.enabled {
        if let Some(server) = snapshot.server.as_deref() {
            if let (Some(parts), Some(overrides)) =
                (url_parts.as_ref(), snapshot.override_list.as_deref())
            {
                if matches_proxy_override(parts, overrides) {
                    return ResolvedProxy::Direct;
                }
            }
            return parse_proxy_server(server, target_scheme);
        }
    }

    if let Some(pac_url) = snapshot.auto_config_url.as_deref() {
        return resolve_pac_proxy(url, pac_url);
    }

    ResolvedProxy::Direct
}

fn read_reg_dword(hkey: HKEY, name: PCWSTR) -> Option<u32> {
    let mut reg_type = REG_VALUE_TYPE::default();
    let mut val: u32 = 0;
    let mut byte_len: u32 = std::mem::size_of::<u32>() as u32;
    let err = unsafe {
        RegQueryValueExW(
            hkey,
            name,
            None,
            Some(&mut reg_type),
            Some((&mut val as *mut u32).cast::<u8>()),
            Some(&mut byte_len),
        )
    };
    if err == ERROR_SUCCESS && reg_type == REG_DWORD && byte_len == 4 {
        Some(val)
    } else {
        None
    }
}

fn read_reg_string(hkey: HKEY, name: PCWSTR) -> Option<String> {
    let mut reg_type = REG_VALUE_TYPE::default();
    let mut byte_len: u32 = 0;
    let size_err = unsafe {
        RegQueryValueExW(
            hkey,
            name,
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
        return None;
    }

    for _ in 0..3 {
        let mut buf = vec![0u8; byte_len as usize];
        let query_err = unsafe {
            RegQueryValueExW(
                hkey,
                name,
                None,
                Some(&mut reg_type),
                Some(buf.as_mut_ptr()),
                Some(&mut byte_len),
            )
        };
        if query_err == ERROR_MORE_DATA {
            continue;
        }
        if query_err != ERROR_SUCCESS {
            return None;
        }
        if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
            return None;
        }
        let valid_len = (byte_len as usize).min(buf.len());
        let u16_count = valid_len / 2;
        let mut wide = Vec::with_capacity(u16_count);
        for chunk in buf[..u16_count * 2].as_chunks::<2>().0 {
            let unit = u16::from_le_bytes(*chunk);
            if unit == 0 {
                break;
            }
            wide.push(unit);
        }
        let decoded = String::from_utf16_lossy(&wide).trim().to_string();
        return if decoded.is_empty() {
            None
        } else {
            Some(decoded)
        };
    }

    None
}

fn resolve_pac_proxy(target_url: &str, pac_url: &str) -> ResolvedProxy {
    unsafe {
        let user_agent = HSTRING::from("vpn-tray/0.1");
        let session_raw = WinHttpOpen(
            PCWSTR(user_agent.as_ptr()),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        );
        if session_raw.is_null() {
            let err = windows::Win32::Foundation::GetLastError();
            log_error(&format!("WinHttpOpen failed: error {}", err.0));
            return ResolvedProxy::Direct;
        }
        let session = WinHttpSession(session_raw);

        let wide_pac_url = HSTRING::from(pac_url);
        let wide_target_url = HSTRING::from(target_url);

        let mut options = WINHTTP_AUTOPROXY_OPTIONS {
            dwFlags: WINHTTP_AUTOPROXY_CONFIG_URL,
            dwAutoDetectFlags: 0,
            lpszAutoConfigUrl: PCWSTR(wide_pac_url.as_ptr()),
            lpvReserved: std::ptr::null_mut(),
            dwReserved: 0,
            fAutoLogonIfChallenged: true.into(),
        };

        let mut proxy_info = WinHttpProxyInfoGuard(WINHTTP_PROXY_INFO::default());

        if let Err(err) = WinHttpGetProxyForUrl(
            session.0,
            PCWSTR(wide_target_url.as_ptr()),
            &mut options,
            &mut proxy_info.0,
        ) {
            log_error(&format!(
                "WinHttpGetProxyForUrl failed for '{target_url}' using PAC '{pac_url}': {err}"
            ));
            return ResolvedProxy::Direct;
        }

        if proxy_info.0.dwAccessType == WINHTTP_ACCESS_TYPE_NO_PROXY
            || proxy_info.0.lpszProxy.is_null()
        {
            return ResolvedProxy::Direct;
        }

        let raw_proxy = proxy_info.0.lpszProxy.to_string().unwrap_or_default();
        parse_pac_proxy_list(&raw_proxy)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UrlParts {
    scheme: String,
    host: String,
    effective_port: Option<u16>,
}

fn parse_url_parts(url: &str) -> Option<UrlParts> {
    let trimmed = url.trim();
    let (scheme_raw, after_scheme) = trimmed.split_once("://")?;
    let scheme = scheme_raw.trim().to_ascii_lowercase();
    if scheme.is_empty() {
        return None;
    }

    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority)
        .trim();

    if host_port.is_empty() {
        return None;
    }

    let (host, explicit_port) = if let Some(after_open) = host_port.strip_prefix('[') {
        let close_idx = after_open.find(']')?;
        let host_inner = after_open[..close_idx].trim().to_ascii_lowercase();
        let rest = after_open[close_idx + 1..].trim();
        let port = if let Some(port_str) = rest.strip_prefix(':') {
            port_str.parse::<u16>().ok()
        } else if rest.is_empty() {
            None
        } else {
            return None;
        };
        (host_inner, port)
    } else if let Some((h, p)) = host_port.rsplit_once(':') {
        if h.contains(':') {
            (host_port.to_ascii_lowercase(), None)
        } else {
            let port = p.parse::<u16>().ok()?;
            (h.trim().to_ascii_lowercase(), Some(port))
        }
    } else {
        (host_port.to_ascii_lowercase(), None)
    };

    if host.is_empty() {
        return None;
    }

    let default_port = match scheme.as_str() {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    };

    Some(UrlParts {
        scheme,
        host,
        effective_port: explicit_port.or(default_port),
    })
}

fn matches_proxy_override(url_parts: &UrlParts, override_list: &str) -> bool {
    override_list
        .split(';')
        .map(str::trim)
        .filter(|rule| !rule.is_empty())
        .any(|rule| matches_single_override_rule(url_parts, rule))
}

fn matches_single_override_rule(url_parts: &UrlParts, raw_rule: &str) -> bool {
    let rule = raw_rule.trim().to_ascii_lowercase();
    if rule.is_empty() {
        return false;
    }

    if rule == "<local>" {
        return !url_parts.host.contains('.') && !url_parts.host.contains(':');
    }

    let (rule_scheme, rest) = if let Some((sch, after)) = rule.split_once("://") {
        (Some(sch.trim()), after.trim())
    } else {
        (None, rule.as_str())
    };

    if let Some(sch) = rule_scheme {
        if sch != "*" && sch != url_parts.scheme {
            return false;
        }
    }

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
    if authority.is_empty() {
        return false;
    }

    let (rule_host, rule_port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return false;
        };
        let host_inner = after_open[..close_idx].trim();
        let after_close = after_open[close_idx + 1..].trim();
        let port = if let Some(port_str) = after_close.strip_prefix(':') {
            if port_str == "*" {
                None
            } else if let Ok(p) = port_str.parse::<u16>() {
                Some(p)
            } else {
                return false;
            }
        } else if after_close.is_empty() {
            None
        } else {
            return false;
        };
        (host_inner, port)
    } else if authority.matches(':').count() == 1 {
        let Some((h, port_str)) = authority.split_once(':') else {
            return false;
        };
        let port = if port_str == "*" {
            None
        } else if let Ok(p) = port_str.parse::<u16>() {
            Some(p)
        } else {
            return false;
        };
        (h.trim(), port)
    } else {
        (authority, None)
    };

    if let Some(expected_port) = rule_port {
        if url_parts.effective_port != Some(expected_port) {
            return false;
        }
    }

    if rule_host.is_empty() {
        return false;
    }

    wildcard_match(rule_host, &url_parts.host)
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p_bytes = pattern.as_bytes();
    let t_bytes = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx: usize = 0;

    while ti < t_bytes.len() {
        if pi < p_bytes.len() && p_bytes[pi] == t_bytes[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p_bytes.len() && p_bytes[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p_bytes.len() && p_bytes[pi] == b'*' {
        pi += 1;
    }

    pi == p_bytes.len()
}

fn parse_proxy_server(server: &str, target_scheme: &str) -> ResolvedProxy {
    let trimmed = server.trim();
    if trimmed.is_empty() {
        return ResolvedProxy::Direct;
    }

    if trimmed.contains('=') {
        let mut http_entry: Option<&str> = None;
        let mut https_entry: Option<&str> = None;
        let mut socks5_entry: Option<&str> = None;
        let mut socks_entry: Option<&str> = None;
        let mut socks4_entry: Option<&str> = None;

        for part in trimmed.split(';') {
            let entry = part.trim();
            if entry.is_empty() {
                continue;
            }
            let Some((proto, addr)) = entry.split_once('=') else {
                continue;
            };
            let addr = addr.trim().trim_end_matches('/');
            if addr.is_empty() {
                continue;
            }
            match proto.trim().to_ascii_lowercase().as_str() {
                "http" if http_entry.is_none() => http_entry = Some(addr),
                "https" if https_entry.is_none() => https_entry = Some(addr),
                "socks5" | "socks5h" if socks5_entry.is_none() => socks5_entry = Some(addr),
                "socks" if socks_entry.is_none() => socks_entry = Some(addr),
                "socks4" | "socks4a" if socks4_entry.is_none() => socks4_entry = Some(addr),
                _ => {}
            }
        }

        let socks_fallback = socks5_entry.or(socks_entry).or(socks4_entry);

        if target_scheme.eq_ignore_ascii_case("https") {
            if let Some(addr) = https_entry.or(http_entry) {
                return format_proxy_address(addr, false);
            }
            if let Some(addr) = socks_fallback {
                return format_proxy_address(addr, true);
            }
        } else {
            if let Some(addr) = http_entry {
                return format_proxy_address(addr, false);
            }
            if let Some(addr) = socks_fallback {
                return format_proxy_address(addr, true);
            }
            if let Some(addr) = https_entry {
                return format_proxy_address(addr, false);
            }
        }

        return ResolvedProxy::Direct;
    }

    if let Some(token) = trimmed.split(';').map(str::trim).find(|s| !s.is_empty()) {
        return format_proxy_address(token, false);
    }

    ResolvedProxy::Direct
}

fn parse_pac_proxy_list(raw: &str) -> ResolvedProxy {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ResolvedProxy::Direct;
    }

    if trimmed.contains('=') {
        return parse_proxy_server(trimmed, "https");
    }

    for directive in trimmed.split(';') {
        let entry = directive.trim();
        if entry.is_empty() {
            continue;
        }
        if entry.eq_ignore_ascii_case("DIRECT") {
            return ResolvedProxy::Direct;
        }

        let mut parts = entry.split_whitespace();
        let first = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("").trim_end_matches('/');

        if !rest.is_empty() {
            match first.to_ascii_uppercase().as_str() {
                "PROXY" | "HTTP" => return format_proxy_address(rest, false),
                "HTTPS" => {
                    let clean = strip_any_scheme(rest);
                    return if clean.is_empty() {
                        ResolvedProxy::Direct
                    } else {
                        ResolvedProxy::Http(format!("https://{clean}"))
                    };
                }
                "SOCKS" | "SOCKS5" | "SOCKS4" => return format_proxy_address(rest, true),
                _ => {}
            }
        } else if !first.is_empty() {
            if matches!(
                first.to_ascii_uppercase().as_str(),
                "PROXY" | "HTTP" | "HTTPS" | "SOCKS" | "SOCKS5" | "SOCKS4"
            ) {
                continue;
            }
            // WinHTTP sometimes normalizes "PROXY host:port" to bare "host:port"
            return format_proxy_address(first, false);
        }
    }

    ResolvedProxy::Direct
}

fn format_proxy_address(raw_addr: &str, force_socks5h: bool) -> ResolvedProxy {
    let addr = raw_addr.trim().trim_end_matches('/');
    if addr.is_empty() {
        return ResolvedProxy::Direct;
    }

    let lower = addr.to_ascii_lowercase();
    if lower.starts_with("socks5h://")
        || lower.starts_with("socks5://")
        || lower.starts_with("socks4a://")
        || lower.starts_with("socks4://")
        || lower.starts_with("socks://")
    {
        let host_port = strip_any_scheme(addr);
        return if host_port.is_empty() {
            ResolvedProxy::Direct
        } else {
            ResolvedProxy::Socks5(format!("socks5h://{host_port}"))
        };
    }

    if force_socks5h {
        let host_port = strip_any_scheme(addr);
        return if host_port.is_empty() {
            ResolvedProxy::Direct
        } else {
            ResolvedProxy::Socks5(format!("socks5h://{host_port}"))
        };
    }

    if lower.starts_with("https://") {
        let host_port = strip_any_scheme(addr);
        return if host_port.is_empty() {
            ResolvedProxy::Direct
        } else {
            ResolvedProxy::Http(format!("https://{host_port}"))
        };
    }

    let host_port = strip_any_scheme(addr);
    if host_port.is_empty() {
        ResolvedProxy::Direct
    } else {
        ResolvedProxy::Http(format!("http://{host_port}"))
    }
}

fn strip_any_scheme(s: &str) -> &str {
    s.split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(s)
        .trim()
        .trim_end_matches('/')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_proxy_server_formats() {
        let snap = ProxySnapshot {
            enabled: true,
            server: Some("127.0.0.1:7890".to_string()),
            override_list: None,
            auto_config_url: None,
        };
        assert_eq!(
            resolve_proxy_for_url("https://ifconfig.co/json", &snap),
            ResolvedProxy::Http("http://127.0.0.1:7890".to_string())
        );

        let snap_with_scheme = ProxySnapshot {
            enabled: true,
            server: Some("http://127.0.0.1:8080/".to_string()),
            override_list: None,
            auto_config_url: None,
        };
        assert_eq!(
            resolve_proxy_for_url("https://ipinfo.io/json", &snap_with_scheme),
            ResolvedProxy::Http("http://127.0.0.1:8080".to_string())
        );

        let snap_socks = ProxySnapshot {
            enabled: true,
            server: Some("socks5://127.0.0.1:1080".to_string()),
            override_list: None,
            auto_config_url: None,
        };
        assert_eq!(
            resolve_proxy_for_url("https://ipinfo.io/json", &snap_socks),
            ResolvedProxy::Socks5("socks5h://127.0.0.1:1080".to_string())
        );
    }

    #[test]
    fn parses_composite_windows_proxy_server_and_uses_socks5h() {
        let snap = ProxySnapshot {
            enabled: true,
            server: Some(
                "http=127.0.0.1:7890;https=127.0.0.1:7892;socks=127.0.0.1:7891".to_string(),
            ),
            override_list: None,
            auto_config_url: None,
        };
        assert_eq!(
            resolve_proxy_for_url("https://ifconfig.co/json", &snap),
            ResolvedProxy::Http("http://127.0.0.1:7892".to_string())
        );
        assert_eq!(
            resolve_proxy_for_url("http://example.com/", &snap),
            ResolvedProxy::Http("http://127.0.0.1:7890".to_string())
        );

        let snap_http_fallback = ProxySnapshot {
            enabled: true,
            server: Some("http=127.0.0.1:7890;socks=127.0.0.1:7891".to_string()),
            override_list: None,
            auto_config_url: None,
        };
        assert_eq!(
            resolve_proxy_for_url("https://ifconfig.co/json", &snap_http_fallback),
            ResolvedProxy::Http("http://127.0.0.1:7890".to_string())
        );

        let snap_socks_only = ProxySnapshot {
            enabled: true,
            server: Some("socks=127.0.0.1:7891".to_string()),
            override_list: None,
            auto_config_url: None,
        };
        assert_eq!(
            resolve_proxy_for_url("https://ifconfig.co/json", &snap_socks_only),
            ResolvedProxy::Socks5("socks5h://127.0.0.1:7891".to_string())
        );

        for key in ["socks", "socks4", "socks5"] {
            let s = format!("{key}=127.0.0.1:10808");
            assert_eq!(
                parse_proxy_server(&s, "https"),
                ResolvedProxy::Socks5("socks5h://127.0.0.1:10808".to_string())
            );
        }
    }

    #[test]
    fn matches_proxy_override_bypass_rules() {
        let snap = ProxySnapshot {
            enabled: true,
            server: Some("127.0.0.1:7890".to_string()),
            override_list: Some(
                "localhost;127.0.0.1;[::1];192.168.*;*.corp.local;api.internal:8443;<local>"
                    .to_string(),
            ),
            auto_config_url: None,
        };

        assert_eq!(
            resolve_proxy_for_url("http://localhost:8080/health", &snap),
            ResolvedProxy::Direct
        );
        assert_eq!(
            resolve_proxy_for_url("http://127.0.0.1:9090/", &snap),
            ResolvedProxy::Direct
        );
        assert_eq!(
            resolve_proxy_for_url("http://[::1]:9090/", &snap),
            ResolvedProxy::Direct
        );
        assert_eq!(
            resolve_proxy_for_url("http://192.168.1.50/", &snap),
            ResolvedProxy::Direct
        );
        assert_eq!(
            resolve_proxy_for_url("https://git.corp.local/repo", &snap),
            ResolvedProxy::Direct
        );
        assert_eq!(
            resolve_proxy_for_url("http://intranet/portal", &snap),
            ResolvedProxy::Direct
        );
        assert_eq!(
            resolve_proxy_for_url("https://api.internal:8443/v1", &snap),
            ResolvedProxy::Direct
        );
        assert_eq!(
            resolve_proxy_for_url("https://api.internal:9443/v1", &snap),
            ResolvedProxy::Http("http://127.0.0.1:7890".to_string())
        );
        assert_eq!(
            resolve_proxy_for_url("https://ifconfig.co/json", &snap),
            ResolvedProxy::Http("http://127.0.0.1:7890".to_string())
        );
        assert_eq!(
            resolve_proxy_for_url("https://badcorp.local/", &snap),
            ResolvedProxy::Http("http://127.0.0.1:7890".to_string())
        );
    }

    #[test]
    fn disabled_proxy_ignores_manual_server_and_returns_direct() {
        let snap = ProxySnapshot {
            enabled: false,
            server: Some("127.0.0.1:7890".to_string()),
            override_list: None,
            auto_config_url: None,
        };
        assert_eq!(
            resolve_proxy_for_url("https://ifconfig.co/json", &snap),
            ResolvedProxy::Direct
        );
    }

    #[test]
    fn parses_winhttp_pac_proxy_responses() {
        assert_eq!(
            parse_pac_proxy_list("PROXY 127.0.0.1:7890; DIRECT"),
            ResolvedProxy::Http("http://127.0.0.1:7890".to_string())
        );
        assert_eq!(
            parse_pac_proxy_list("SOCKS 127.0.0.1:7891; DIRECT"),
            ResolvedProxy::Socks5("socks5h://127.0.0.1:7891".to_string())
        );
        assert_eq!(
            parse_pac_proxy_list("SOCKS5 [::1]:1080; PROXY 127.0.0.1:8080"),
            ResolvedProxy::Socks5("socks5h://[::1]:1080".to_string())
        );
        assert_eq!(
            parse_pac_proxy_list("DIRECT; PROXY 127.0.0.1:7890"),
            ResolvedProxy::Direct
        );
        assert_eq!(parse_pac_proxy_list("DIRECT"), ResolvedProxy::Direct);
        assert_eq!(parse_pac_proxy_list(""), ResolvedProxy::Direct);
        // WinHTTP-normalized bare host:port and composite forms
        assert_eq!(
            parse_pac_proxy_list("127.0.0.1:7890"),
            ResolvedProxy::Http("http://127.0.0.1:7890".to_string())
        );
        assert_eq!(
            parse_pac_proxy_list("socks=127.0.0.1:7891"),
            ResolvedProxy::Socks5("socks5h://127.0.0.1:7891".to_string())
        );
    }
}
