use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub home_country: String,           // default "RU", normalized uppercase 2 ASCII letters
    pub custom_endpoints: Vec<String>,  // default empty; tried before built-in cascade
    pub poll_interval_secs: u64,        // default 60
    pub debounce_ms: u64,               // default 700
    pub debounce_max_wait_ms: u64,      // default 2500
    pub probe_timeout_ms: u64,          // default 2500
    pub check_ipv6_leak: bool,          // default false
    pub enable_file_log: bool,          // default false
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            home_country: "RU".to_string(),
            custom_endpoints: Vec::new(),
            poll_interval_secs: 60,
            debounce_ms: 700,
            debounce_max_wait_ms: 2500,
            probe_timeout_ms: 2500,
            check_ipv6_leak: false,
            enable_file_log: false,
        }
    }
}

/// Validates and normalizes an ISO 3166-1 alpha-2 country code to 2 uppercase ASCII letters.
/// Rejects empty values, non-ASCII letters, wrong lengths, and placeholder `"XX"`.
pub fn normalize_country_code(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() != 2 || !trimmed.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper == "XX" {
        return None;
    }
    Some(upper)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResult {
    pub ip: String,
    pub country: String,                // validated 2 uppercase ASCII letters A-Z (never "XX")
    pub org: Option<String>,
    pub latency_ms: u64,
    pub endpoint: String,
    pub updated_hms: String,            // "HH:MM:SS" local time
    pub ipv6_leak: Option<String>,      // Some(country_code) if IPv6 leak detected
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppStatus {
    Checking,
    Home(ProbeResult),
    Protected(ProbeResult),
    Offline {
        last_error: String,
        updated_hms: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerReason {
    Startup,
    Manual,
    NetworkChange,
    ProxyChange,
    PowerResume,
    PeriodicSilent,
    OfflineRetry,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxySnapshot {
    pub enabled: bool,
    pub server: Option<String>,
    pub override_list: Option<String>,
    pub auto_config_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedProxy {
    Direct,
    Http(String),    // e.g. "http://127.0.0.1:7890"
    Socks5(String),  // e.g. "socks5h://127.0.0.1:7891"
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiCommand {
    RefreshNow,
    CopyIp,
    ToggleAutostart,
    PowerResumed,
    Exit,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_matches_spec() {
        let cfg = AppConfig::default();
        assert_eq!(cfg.home_country, "RU");
        assert!(cfg.custom_endpoints.is_empty());
        assert_eq!(cfg.poll_interval_secs, 60);
        assert_eq!(cfg.debounce_ms, 700);
        assert_eq!(cfg.debounce_max_wait_ms, 2500);
        assert_eq!(cfg.probe_timeout_ms, 2500);
        assert!(!cfg.check_ipv6_leak);
        assert!(!cfg.enable_file_log);
    }

    #[test]
    fn normalize_country_code_validates_strictly() {
        assert_eq!(normalize_country_code("ru"), Some("RU".to_string()));
        assert_eq!(normalize_country_code(" de "), Some("DE".to_string()));
        assert_eq!(normalize_country_code("NL"), Some("NL".to_string()));
        assert_eq!(normalize_country_code("xx"), None);
        assert_eq!(normalize_country_code("XX"), None);
        assert_eq!(normalize_country_code(""), None);
        assert_eq!(normalize_country_code("R"), None);
        assert_eq!(normalize_country_code("USA"), None);
        assert_eq!(normalize_country_code("12"), None);
        assert_eq!(normalize_country_code("рф"), None);
    }
}
