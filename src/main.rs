#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod autostart;
mod config;
mod icon;
mod logging;
mod monitor;
mod probe;
mod proxy;
mod tray;
mod types;

use std::cell::RefCell;
use std::ffi::c_void;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use windows::core::w;
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, FALSE, HANDLE, HWND, LPARAM, WPARAM,
};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::HiDpi::{
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows::Win32::UI::WindowsAndMessaging::PostMessageW;

use crate::monitor::MonitorHandle;
use crate::tray::{TrayEvent, TrayWindow};
use crate::types::{AppConfig, AppStatus, ProbeResult, TriggerReason, UiCommand};

const MAX_IN_FLIGHT_PROBES: usize = 8;

struct SingleInstanceMutex(HANDLE);

impl SingleInstanceMutex {
    fn acquire() -> Result<Option<Self>, String> {
        let handle = unsafe { CreateMutexW(None, FALSE, w!("Local\\VpnTrayMonitorMutex")) }
            .map_err(|e| format!("CreateMutexW failed: {e}"))?;
        let last_err = unsafe { GetLastError() };
        if last_err == ERROR_ALREADY_EXISTS {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Ok(None);
        }
        Ok(Some(Self(handle)))
    }
}

impl Drop for SingleInstanceMutex {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct SharedAppState {
    epoch: AtomicU64,
    status: Arc<Mutex<AppStatus>>,
    hwnd: AtomicIsize,
    shutting_down: AtomicBool,
    active_probes: AtomicUsize,
}

impl SharedAppState {
    fn new() -> Self {
        Self {
            epoch: AtomicU64::new(0),
            status: Arc::new(Mutex::new(AppStatus::Checking)),
            hwnd: AtomicIsize::new(0),
            shutting_down: AtomicBool::new(false),
            active_probes: AtomicUsize::new(0),
        }
    }
}

fn is_silent_reason(reason: TriggerReason) -> bool {
    matches!(
        reason,
        TriggerReason::PeriodicSilent | TriggerReason::OfflineRetry
    )
}

fn classify_probe_result(res: ProbeResult, home_country: &str) -> AppStatus {
    if res.country.eq_ignore_ascii_case(home_country) {
        AppStatus::Home(res)
    } else {
        AppStatus::Protected(res)
    }
}

fn begin_probe_epoch(shared: &SharedAppState, reason: TriggerReason) -> (u64, bool) {
    let mut guard = shared.status.lock().unwrap_or_else(|e| e.into_inner());
    let next_epoch = shared.epoch.fetch_add(1, Ordering::SeqCst) + 1;
    let show_checking = !is_silent_reason(reason);
    if show_checking {
        *guard = AppStatus::Checking;
    }
    (next_epoch, show_checking)
}

fn apply_probe_outcome(
    shared: &SharedAppState,
    my_epoch: u64,
    home_country: &str,
    outcome: Result<ProbeResult, String>,
    error_hms: String,
) -> bool {
    let new_status = match outcome {
        Ok(res) => classify_probe_result(res, home_country),
        Err(last_error) => AppStatus::Offline {
            last_error,
            updated_hms: error_hms,
        },
    };

    let mut guard = shared.status.lock().unwrap_or_else(|e| e.into_inner());
    if my_epoch == shared.epoch.load(Ordering::SeqCst) {
        *guard = new_status;
        true
    } else {
        false
    }
}

fn post_status_updated(shared: &SharedAppState) {
    if shared.shutting_down.load(Ordering::Acquire) {
        return;
    }
    let raw_hwnd = shared.hwnd.load(Ordering::Acquire);
    if raw_hwnd != 0 {
        let hwnd = HWND(raw_hwnd as *mut c_void);
        unsafe {
            let _ = PostMessageW(hwnd, tray::WM_APP_STATUS_UPDATED, WPARAM(0), LPARAM(0));
        }
    }
}

struct ActiveProbeGuard<'a>(&'a AtomicUsize);

impl Drop for ActiveProbeGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn spawn_probe(shared: Arc<SharedAppState>, config: AppConfig, reason: TriggerReason) {
    if shared.shutting_down.load(Ordering::Acquire) {
        return;
    }

    let (my_epoch, show_checking) = begin_probe_epoch(&shared, reason);
    if show_checking {
        post_status_updated(&shared);
    }

    let prev_active = shared.active_probes.fetch_add(1, Ordering::SeqCst);
    if prev_active >= MAX_IN_FLIGHT_PROBES {
        shared.active_probes.fetch_sub(1, Ordering::SeqCst);
        logging::log_error("Skipped probe spawn: too many probes currently in flight");
        return;
    }

    std::thread::spawn(move || {
        let _active_guard = ActiveProbeGuard(&shared.active_probes);
        if shared.shutting_down.load(Ordering::Acquire) {
            return;
        }

        let outcome = probe::run_probe(&config);
        let error_hms = logging::local_hms();
        let accepted = apply_probe_outcome(
            &shared,
            my_epoch,
            &config.home_country,
            outcome,
            error_hms,
        );
        if accepted {
            post_status_updated(&shared);
        }
    });
}

fn run_probe_once() -> i32 {
    logging::install_panic_hook();
    let config = config::load_or_create();
    logging::init(config.enable_file_log);

    let snapshot = proxy::read_proxy_snapshot();
    println!("Proxy snapshot: {snapshot:?}");
    println!("Home country: {}", config.home_country);

    match probe::run_probe(&config) {
        Ok(res) => {
            let status_label = if res.country.eq_ignore_ascii_case(&config.home_country) {
                "Home / Direct"
            } else {
                "Protected / VPN Active"
            };
            println!("Status: {status_label}");
            println!("IP: {}", res.ip);
            println!("Country: {}", res.country);
            println!(
                "Org: {}",
                res.org.as_deref().unwrap_or("<none>")
            );
            println!("Latency: {} ms", res.latency_ms);
            println!("Endpoint: {}", res.endpoint);
            println!("Updated: {}", res.updated_hms);
            if let Some(leak) = &res.ipv6_leak {
                println!("IPv6 Leak: {leak}");
            }
            0
        }
        Err(err) => {
            eprintln!("Probe failed: {err}");
            1
        }
    }
}

fn run_gui() -> Result<i32, String> {
    let _ = unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };

    let Some(_instance_mutex) = SingleInstanceMutex::acquire()? else {
        logging::log_info("Another instance of vpn-tray is already running; exiting");
        return Ok(0);
    };

    logging::install_panic_hook();
    let config = config::load_or_create();
    logging::init(config.enable_file_log);
    logging::log_info("Starting vpn-tray GUI");

    let shared = Arc::new(SharedAppState::new());
    let monitor_slot: Rc<RefCell<Option<MonitorHandle>>> = Rc::new(RefCell::new(None));

    let shared_for_tray = Arc::clone(&shared);
    let monitor_for_tray = Rc::clone(&monitor_slot);

    let tray = TrayWindow::create(
        Arc::clone(&shared.status),
        Box::new(move |hwnd, event| match event {
            TrayEvent::StatusSynced(status) => {
                if let Some(monitor) = monitor_for_tray.borrow().as_ref() {
                    monitor.notify_offline_state(matches!(status, AppStatus::Offline { .. }));
                }
            }
            TrayEvent::Command(cmd) => match cmd {
                UiCommand::RefreshNow => {
                    if let Some(monitor) = monitor_for_tray.borrow().as_ref() {
                        monitor.trigger_now(TriggerReason::Manual);
                    }
                }
                UiCommand::CopyIp => {
                    let ip_opt = {
                        let guard = shared_for_tray
                            .status
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        match &*guard {
                            AppStatus::Home(res) | AppStatus::Protected(res) => {
                                Some(res.ip.clone())
                            }
                            AppStatus::Checking | AppStatus::Offline { .. } => None,
                        }
                    };
                    if let Some(ip) = ip_opt {
                        if let Err(err) = tray::copy_text_to_clipboard(hwnd, &ip) {
                            logging::log_error(&format!("Failed to copy IP: {err}"));
                        }
                    }
                }
                UiCommand::ToggleAutostart => {
                    let next = !autostart::is_enabled();
                    if let Err(err) = autostart::set_enabled(next) {
                        logging::log_error(&format!("Failed to set autostart={next}: {err}"));
                    }
                }
                UiCommand::PowerResumed => {
                    if let Some(monitor) = monitor_for_tray.borrow().as_ref() {
                        monitor.trigger_now(TriggerReason::PowerResume);
                    }
                }
                UiCommand::Exit => {
                    shared_for_tray.shutting_down.store(true, Ordering::Release);
                }
            },
        }),
    )?;

    shared
        .hwnd
        .store(tray.hwnd().0 as isize, Ordering::Release);

    let shared_for_mon = Arc::clone(&shared);
    let config_for_mon = config.clone();
    let monitor = monitor::start_monitor(
        config,
        Arc::new(move |reason| {
            spawn_probe(Arc::clone(&shared_for_mon), config_for_mon.clone(), reason);
        }),
    )?;

    monitor.trigger_now(TriggerReason::Startup);
    *monitor_slot.borrow_mut() = Some(monitor);

    let exit_code = tray.run_message_loop();

    shared.shutting_down.store(true, Ordering::Release);
    shared.hwnd.store(0, Ordering::Release);

    // Drop MonitorHandle cleanly before TrayWindow / SingleInstanceMutex.
    let monitor_handle = monitor_slot.borrow_mut().take();
    drop(monitor_handle);
    drop(tray);

    Ok(exit_code)
}

fn main() {
    if std::env::args().skip(1).any(|arg| arg == "--probe-once") {
        let code = run_probe_once();
        std::process::exit(code);
    }

    match run_gui() {
        Ok(code) => {
            if code != 0 {
                std::process::exit(code);
            }
        }
        Err(err) => {
            logging::log_error(&format!("Fatal GUI error: {err}"));
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_probe(country: &str, ip: &str) -> ProbeResult {
        ProbeResult {
            ip: ip.to_string(),
            country: country.to_string(),
            org: Some("ISP".to_string()),
            latency_ms: 33,
            endpoint: "https://ifconfig.co/json".to_string(),
            updated_hms: "10:00:00".to_string(),
            ipv6_leak: None,
        }
    }

    #[test]
    fn silent_reasons_do_not_flash_checking_state() {
        let shared = SharedAppState::new();
        let initial = sample_probe("NL", "198.51.100.1");
        *shared.status.lock().unwrap() = AppStatus::Protected(initial.clone());

        let (e1, show_checking_periodic) =
            begin_probe_epoch(&shared, TriggerReason::PeriodicSilent);
        assert_eq!(e1, 1);
        assert!(!show_checking_periodic);
        assert_eq!(
            *shared.status.lock().unwrap(),
            AppStatus::Protected(initial.clone())
        );

        let (e2, show_checking_retry) = begin_probe_epoch(&shared, TriggerReason::OfflineRetry);
        assert_eq!(e2, 2);
        assert!(!show_checking_retry);
        assert_eq!(*shared.status.lock().unwrap(), AppStatus::Protected(initial));

        for reason in [
            TriggerReason::Startup,
            TriggerReason::Manual,
            TriggerReason::NetworkChange,
            TriggerReason::ProxyChange,
            TriggerReason::PowerResume,
        ] {
            let (_, show_checking) = begin_probe_epoch(&shared, reason);
            assert!(show_checking, "{reason:?} should show Checking");
            assert_eq!(*shared.status.lock().unwrap(), AppStatus::Checking);
        }
    }

    #[test]
    fn stale_probe_epoch_never_overwrites_newer_result() {
        let shared = SharedAppState::new();
        let (stale_epoch, _) = begin_probe_epoch(&shared, TriggerReason::Startup);
        let (newer_epoch, _) = begin_probe_epoch(&shared, TriggerReason::Manual);
        assert!(newer_epoch > stale_epoch);

        let newer_res = sample_probe("DE", "203.0.113.2");
        assert!(apply_probe_outcome(
            &shared,
            newer_epoch,
            "RU",
            Ok(newer_res.clone()),
            "10:00:01".to_string()
        ));
        assert_eq!(
            *shared.status.lock().unwrap(),
            AppStatus::Protected(newer_res.clone())
        );

        // Stale response arriving late must be ignored.
        let stale_res = sample_probe("RU", "198.51.100.9");
        assert!(!apply_probe_outcome(
            &shared,
            stale_epoch,
            "RU",
            Ok(stale_res),
            "10:00:02".to_string()
        ));
        assert_eq!(
            *shared.status.lock().unwrap(),
            AppStatus::Protected(newer_res)
        );
    }

    #[test]
    fn classify_home_vs_protected_case_insensitive() {
        let home = classify_probe_result(sample_probe("ru", "1.2.3.4"), "RU");
        assert!(matches!(home, AppStatus::Home(_)));

        let prot = classify_probe_result(sample_probe("NL", "5.6.7.8"), "RU");
        assert!(matches!(prot, AppStatus::Protected(_)));
    }
}
