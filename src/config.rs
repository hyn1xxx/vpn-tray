use std::ffi::OsStr;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::logging::{log_error, log_info};
use crate::types::{normalize_country_code, AppConfig};

const MIN_POLL_INTERVAL_SECS: u64 = 10;
const MIN_DEBOUNCE_MS: u64 = 100;
const MIN_PROBE_TIMEOUT_MS: u64 = 500;

pub fn config_path() -> PathBuf {
    resolve_config_path(
        std::env::var_os("APPDATA").as_deref(),
        std::env::current_exe().ok().as_deref(),
    )
}

pub fn load_or_create() -> AppConfig {
    let path = config_path();
    load_or_create_at(&path)
}

fn resolve_config_path(appdata: Option<&OsStr>, exe_path: Option<&Path>) -> PathBuf {
    if let Some(dir) = appdata.filter(|v| !v.is_empty()) {
        return PathBuf::from(dir).join("vpn-tray").join("config.json");
    }
    if let Some(parent) = exe_path.and_then(|p| p.parent()) {
        return parent.join("config.json");
    }
    std::env::temp_dir().join("vpn-tray").join("config.json")
}

fn load_or_create_at(path: &Path) -> AppConfig {
    match fs::read_to_string(path) {
        Ok(contents) => match serde_json::from_str::<AppConfig>(&contents) {
            Ok(parsed) => sanitize_config(parsed),
            Err(err) => {
                log_error(&format!(
                    "Failed to parse config at {}: {err}; using defaults",
                    path.display()
                ));
                sanitize_config(AppConfig::default())
            }
        },
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let defaults = sanitize_config(AppConfig::default());
            if let Some(parent) = path.parent() {
                if let Err(dir_err) = fs::create_dir_all(parent) {
                    log_error(&format!(
                        "Failed to create config directory {}: {dir_err}",
                        parent.display()
                    ));
                    return defaults;
                }
            }
            match serde_json::to_string_pretty(&defaults) {
                Ok(json) => {
                    if let Err(write_err) = fs::write(path, format!("{json}\n")) {
                        log_error(&format!(
                            "Failed to write default config {}: {write_err}",
                            path.display()
                        ));
                    } else {
                        log_info(&format!("Created default config at {}", path.display()));
                    }
                }
                Err(ser_err) => {
                    log_error(&format!("Failed to serialize default config: {ser_err}"));
                }
            }
            defaults
        }
        Err(err) => {
            log_error(&format!(
                "Failed to read config at {}: {err}; using defaults",
                path.display()
            ));
            sanitize_config(AppConfig::default())
        }
    }
}

fn sanitize_config(mut cfg: AppConfig) -> AppConfig {
    cfg.home_country = normalize_country_code(&cfg.home_country).unwrap_or_else(|| "RU".to_string());
    cfg.custom_endpoints = cfg
        .custom_endpoints
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    cfg.poll_interval_secs = cfg.poll_interval_secs.max(MIN_POLL_INTERVAL_SECS);
    cfg.debounce_ms = cfg.debounce_ms.max(MIN_DEBOUNCE_MS);
    cfg.debounce_max_wait_ms = cfg.debounce_max_wait_ms.max(cfg.debounce_ms);
    cfg.probe_timeout_ms = cfg.probe_timeout_ms.max(MIN_PROBE_TIMEOUT_MS);
    cfg
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "vpn_tray_cfg_{label}_{}_{nanos}",
            std::process::id()
        ))
    }

    #[test]
    fn resolve_config_path_uses_appdata_or_exe_parent_never_cwd() {
        let p = resolve_config_path(
            Some(OsStr::new(r"C:\Users\Alice\AppData\Roaming")),
            Some(Path::new(r"C:\Apps\vpn-tray.exe")),
        );
        assert_eq!(p, PathBuf::from(r"C:\Users\Alice\AppData\Roaming\vpn-tray\config.json"));
        assert!(p.is_absolute());

        let fallback = resolve_config_path(None, Some(Path::new(r"C:\Apps\vpn-tray.exe")));
        assert_eq!(fallback, PathBuf::from(r"C:\Apps\config.json"));
        assert!(fallback.is_absolute());

        let empty_appdata =
            resolve_config_path(Some(OsStr::new("")), Some(Path::new(r"D:\Tools\vpn-tray.exe")));
        assert_eq!(empty_appdata, PathBuf::from(r"D:\Tools\config.json"));
    }

    #[test]
    fn load_or_create_writes_default_file_when_missing() {
        let dir = unique_temp_dir("create");
        let path = dir.join("vpn-tray").join("config.json");

        let loaded = load_or_create_at(&path);
        assert_eq!(loaded, AppConfig::default());
        assert!(path.exists());

        let raw = fs::read_to_string(&path).unwrap();
        let reparsed: AppConfig = serde_json::from_str(&raw).unwrap();
        assert_eq!(reparsed, AppConfig::default());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_or_create_normalizes_and_fills_partial_json() {
        let dir = unique_temp_dir("partial");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        fs::write(
            &path,
            r#"{
                "home_country": " de ",
                "custom_endpoints": ["  https://geo.example/json  ", "   "],
                "poll_interval_secs": 3,
                "debounce_ms": 2000,
                "debounce_max_wait_ms": 500,
                "probe_timeout_ms": 50
            }"#,
        )
        .unwrap();

        let cfg = load_or_create_at(&path);
        assert_eq!(cfg.home_country, "DE");
        assert_eq!(cfg.custom_endpoints, vec!["https://geo.example/json".to_string()]);
        assert_eq!(cfg.poll_interval_secs, 10);
        assert_eq!(cfg.debounce_ms, 2000);
        assert_eq!(cfg.debounce_max_wait_ms, 2000);
        assert_eq!(cfg.probe_timeout_ms, 500);
        assert!(!cfg.check_ipv6_leak);
        assert!(!cfg.enable_file_log);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_home_country_falls_back_to_ru() {
        for bad in ["", "R", "USA", "12", "R1", "XX", "xx", "рф"] {
            let cfg = AppConfig {
                home_country: bad.to_string(),
                ..Default::default()
            };
            let clean = sanitize_config(cfg);
            assert_eq!(clean.home_country, "RU", "failed for input {bad:?}");
        }
    }

    #[test]
    fn invalid_json_falls_back_to_defaults_gracefully() {
        let dir = unique_temp_dir("corrupt");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        fs::write(&path, "{ not valid json !!!").unwrap();

        let cfg = load_or_create_at(&path);
        assert_eq!(cfg, AppConfig::default());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clamps_minimum_intervals_when_below_safe_bounds() {
        let cfg = sanitize_config(AppConfig {
            home_country: "nl".to_string(),
            custom_endpoints: Vec::new(),
            poll_interval_secs: 0,
            debounce_ms: 0,
            debounce_max_wait_ms: 50,
            probe_timeout_ms: 0,
            check_ipv6_leak: true,
            enable_file_log: true,
        });
        assert_eq!(cfg.home_country, "NL");
        assert_eq!(cfg.poll_interval_secs, 10);
        assert_eq!(cfg.debounce_ms, 100);
        assert_eq!(cfg.debounce_max_wait_ms, 100);
        assert_eq!(cfg.probe_timeout_ms, 500);
        assert!(cfg.check_ipv6_leak);
        assert!(cfg.enable_file_log);
    }
}
