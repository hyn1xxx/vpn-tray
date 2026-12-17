use std::ffi::c_void;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_SUCCESS, HANDLE, WAIT_EVENT, WAIT_OBJECT_0, WIN32_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, NotifyIpInterfaceChange, NotifyRouteChange2,
    NotifyUnicastIpAddressChange, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
    MIB_UNICASTIPADDRESS_ROW,
};
use windows::Win32::Networking::WinSock::AF_UNSPEC;
use windows::Win32::System::Registry::{
    RegCloseKey, RegNotifyChangeKeyValue, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, KEY_NOTIFY,
    KEY_READ, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME,
};
use windows::Win32::System::Threading::{
    CreateEventW, SetEvent, WaitForMultipleObjects, INFINITE,
};

use crate::logging::{log_error, log_info};
use crate::proxy::read_proxy_snapshot;
use crate::types::{AppConfig, TriggerReason};

const INTERNET_SETTINGS_SUBKEY: PCWSTR =
    w!(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
const OFFLINE_BACKOFF_SECS: [u64; 4] = [2, 5, 10, 30];
const POWER_RESUME_MIN_DEBOUNCE_MS: u64 = 2000;
const POWER_RESUME_MIN_MAX_WAIT_MS: u64 = 2500;
const MAX_DRAIN_BATCH: usize = 1024;

#[derive(Debug, Clone, Copy)]
enum SchedulerMsg {
    Trigger(TriggerReason),
    SetOffline(bool),
    Shutdown,
}

#[derive(Debug, Clone, Copy)]
struct PendingDebounce {
    reason: TriggerReason,
    first_dirty_at: Instant,
    debounce_deadline: Instant,
    max_wait_deadline: Instant,
}

/// Pure time-parameterized debounce, coalescing, periodic poll, and offline backoff scheduler.
#[derive(Debug, Clone)]
pub struct SchedulerState {
    debounce_delay: Duration,
    debounce_max_wait: Duration,
    power_resume_delay: Duration,
    power_resume_max_wait: Duration,
    poll_interval: Duration,
    pending: Option<PendingDebounce>,
    next_periodic_at: Instant,
    is_offline: bool,
    backoff_idx: usize,
    next_offline_retry_at: Option<Instant>,
}

impl SchedulerState {
    /// Creates a new scheduler state anchored at `now`.
    pub fn new(config: &AppConfig, now: Instant) -> Self {
        let debounce_ms = config.debounce_ms;
        let max_wait_ms = config.debounce_max_wait_ms.max(debounce_ms);
        let power_delay_ms = debounce_ms.max(POWER_RESUME_MIN_DEBOUNCE_MS);
        let power_max_wait_ms = max_wait_ms
            .max(POWER_RESUME_MIN_MAX_WAIT_MS)
            .max(power_delay_ms);
        let poll_interval = Duration::from_secs(config.poll_interval_secs.max(1));

        Self {
            debounce_delay: Duration::from_millis(debounce_ms),
            debounce_max_wait: Duration::from_millis(max_wait_ms),
            power_resume_delay: Duration::from_millis(power_delay_ms),
            power_resume_max_wait: Duration::from_millis(power_max_wait_ms),
            poll_interval,
            pending: None,
            next_periodic_at: now + poll_interval,
            is_offline: false,
            backoff_idx: 0,
            next_offline_retry_at: None,
        }
    }

    /// Processes an incoming trigger signal at `now`, returning `Some(reason)` if it fires immediately.
    pub fn on_trigger(&mut self, reason: TriggerReason, now: Instant) -> Option<TriggerReason> {
        match reason {
            TriggerReason::Manual
            | TriggerReason::Startup
            | TriggerReason::PeriodicSilent
            | TriggerReason::OfflineRetry => {
                self.pending = None;
                self.record_fired(reason, now);
                Some(reason)
            }
            TriggerReason::PowerResume
            | TriggerReason::ProxyChange
            | TriggerReason::NetworkChange => {
                let (delay, cap) = match reason {
                    TriggerReason::PowerResume => {
                        (self.power_resume_delay, self.power_resume_max_wait)
                    }
                    _ => (self.debounce_delay, self.debounce_max_wait),
                };

                if let Some(ref mut pending) = self.pending {
                    pending.reason = higher_priority_reason(pending.reason, reason);
                    pending.debounce_deadline = pending.debounce_deadline.max(now + delay);
                    pending.max_wait_deadline =
                        pending.max_wait_deadline.max(pending.first_dirty_at + cap);
                } else {
                    self.pending = Some(PendingDebounce {
                        reason,
                        first_dirty_at: now,
                        debounce_deadline: now + delay,
                        max_wait_deadline: now + cap,
                    });
                }
                None
            }
        }
    }

    /// Updates offline retry state; entering offline schedules `[2s, 5s, 10s, 30s]` capped backoff.
    pub fn set_offline(&mut self, is_offline: bool, now: Instant) {
        if is_offline {
            if !self.is_offline {
                self.is_offline = true;
                self.backoff_idx = 0;
            }
            let delay = self.current_backoff_delay();
            self.next_offline_retry_at = Some(now + delay);
        } else {
            self.is_offline = false;
            self.backoff_idx = 0;
            self.next_offline_retry_at = None;
        }
    }

    /// Returns the earliest scheduled deadline across debounce, offline retry, and periodic poll.
    pub fn next_deadline(&self) -> Instant {
        let mut earliest = self.next_periodic_at;
        if let Some(p) = self.pending {
            earliest = earliest.min(p.debounce_deadline.min(p.max_wait_deadline));
        }
        if let Some(retry_at) = self.next_offline_retry_at {
            earliest = earliest.min(retry_at);
        }
        earliest
    }

    /// Checks whether any pending debounce, offline retry, or periodic timer is due at `now`.
    pub fn poll_due(&mut self, now: Instant) -> Option<TriggerReason> {
        if let Some(p) = self.pending {
            let due_at = p.debounce_deadline.min(p.max_wait_deadline);
            if now >= due_at {
                self.pending = None;
                self.record_fired(p.reason, now);
                return Some(p.reason);
            }
        }

        if self.is_offline {
            if let Some(retry_at) = self.next_offline_retry_at {
                if now >= retry_at {
                    self.record_fired(TriggerReason::OfflineRetry, now);
                    return Some(TriggerReason::OfflineRetry);
                }
            }
        }

        if now >= self.next_periodic_at {
            self.record_fired(TriggerReason::PeriodicSilent, now);
            return Some(TriggerReason::PeriodicSilent);
        }

        None
    }

    fn record_fired(&mut self, reason: TriggerReason, now: Instant) {
        self.next_periodic_at = now + self.poll_interval;
        if self.is_offline {
            if reason == TriggerReason::OfflineRetry {
                self.backoff_idx = (self.backoff_idx + 1).min(OFFLINE_BACKOFF_SECS.len() - 1);
            }
            self.next_offline_retry_at = Some(now + self.current_backoff_delay());
        }
    }

    fn current_backoff_delay(&self) -> Duration {
        let secs = OFFLINE_BACKOFF_SECS[self.backoff_idx];
        Duration::from_secs(secs).min(self.poll_interval)
    }
}

fn reason_priority(reason: TriggerReason) -> u8 {
    match reason {
        TriggerReason::Manual | TriggerReason::Startup => 4,
        TriggerReason::PowerResume => 3,
        TriggerReason::ProxyChange => 2,
        TriggerReason::NetworkChange => 1,
        TriggerReason::OfflineRetry | TriggerReason::PeriodicSilent => 0,
    }
}

fn higher_priority_reason(a: TriggerReason, b: TriggerReason) -> TriggerReason {
    if reason_priority(b) > reason_priority(a) {
        b
    } else {
        a
    }
}

struct CallbackCtx {
    tx: Mutex<mpsc::Sender<SchedulerMsg>>,
}

// Compile-time proof that CallbackCtx can be safely shared across Win32 thread-pool threads.
const _: fn() = || {
    fn assert_sync<T: Send + Sync>() {}
    assert_sync::<CallbackCtx>();
};

#[derive(Clone, Copy)]
struct SendHandle(HANDLE);
// SAFETY: Win32 HANDLEs (event and IP Helper notification handles) are opaque kernel handles
// valid across threads and closed exclusively in MonitorHandle::drop after synchronization.
unsafe impl Send for SendHandle {}
unsafe impl Sync for SendHandle {}

#[derive(Clone, Copy)]
struct SendHkey(HKEY);
// SAFETY: Win32 HKEY is an opaque kernel handle closed exclusively in MonitorHandle::drop
// after the registry watcher thread has joined.
unsafe impl Send for SendHkey {}
unsafe impl Sync for SendHkey {}

struct SendCtxPtr(*mut CallbackCtx);
// SAFETY: Pointed-to CallbackCtx is Send + Sync and reclaimed exclusively in MonitorHandle::drop
// after CancelMibChangeNotify2 has waited for all Win32 callbacks to exit.
unsafe impl Send for SendCtxPtr {}
unsafe impl Sync for SendCtxPtr {}

struct IpSubscription {
    handle: SendHandle,
    ctx: SendCtxPtr,
}

/// Active background network, registry proxy, and timer monitor.
/// Dropping `MonitorHandle` cancels all Win32 subscriptions and joins worker threads safely.
pub struct MonitorHandle {
    tx: Mutex<mpsc::Sender<SchedulerMsg>>,
    subscriptions: Vec<IpSubscription>,
    reg_thread: Option<JoinHandle<()>>,
    sched_thread: Option<JoinHandle<()>>,
    reg_event: SendHandle,
    shutdown_event: SendHandle,
    reg_key: SendHkey,
}

impl MonitorHandle {
    /// Updates whether the latest accepted probe status is offline to control retry backoff.
    pub fn notify_offline_state(&self, is_offline: bool) {
        let guard = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        let _ = guard.send(SchedulerMsg::SetOffline(is_offline));
    }

    /// Requests an immediate (`Manual`/`Startup`) or debounced (`PowerResume`/etc.) probe trigger.
    pub fn trigger_now(&self, reason: TriggerReason) {
        let guard = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        let _ = guard.send(SchedulerMsg::Trigger(reason));
    }
}

impl Drop for MonitorHandle {
    fn drop(&mut self) {
        // 1) Wake both the Win32 WaitForMultipleObjects loop and the scheduler channel.
        if !self.shutdown_event.0.is_invalid() {
            unsafe {
                let _ = SetEvent(self.shutdown_event.0);
            }
        }
        {
            let guard = self.tx.lock().unwrap_or_else(|e| e.into_inner());
            let _ = guard.send(SchedulerMsg::Shutdown);
        }

        // 2) Cancel all IP Helper change notifications FIRST; CancelMibChangeNotify2 waits
        //    synchronously for any executing callback to return before continuing.
        for sub in &mut self.subscriptions {
            if !sub.handle.0.is_invalid() {
                let err = unsafe { CancelMibChangeNotify2(sub.handle.0) };
                if err != ERROR_SUCCESS {
                    log_error(&format!("CancelMibChangeNotify2 failed: {:?}", err));
                }
                sub.handle.0 = HANDLE::default();
            }
        }

        // 3) Join both background threads before freeing any shared handles or contexts.
        if let Some(handle) = self.reg_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.sched_thread.take() {
            let _ = handle.join();
        }

        // 4) Reclaim callback context boxes and close Win32 event/key handles last.
        for sub in self.subscriptions.drain(..) {
            if !sub.ctx.0.is_null() {
                unsafe {
                    drop(Box::from_raw(sub.ctx.0));
                }
            }
        }
        close_win32_handle(&mut self.reg_event.0);
        close_win32_handle(&mut self.shutdown_event.0);
        close_reg_key(&mut self.reg_key.0);
    }
}

fn close_win32_handle(handle: &mut HANDLE) {
    if !handle.is_invalid() {
        unsafe {
            let _ = CloseHandle(*handle);
        }
        *handle = HANDLE::default();
    }
}

fn close_reg_key(hkey: &mut HKEY) {
    if !hkey.is_invalid() {
        unsafe {
            let _ = RegCloseKey(*hkey);
        }
        *hkey = HKEY::default();
    }
}

/// Starts IP Helper network watchers, async registry proxy watcher, and debounce scheduler.
pub fn start_monitor(
    config: AppConfig,
    on_trigger: Arc<dyn Fn(TriggerReason) + Send + Sync>,
) -> Result<MonitorHandle, String> {
    let (tx, rx) = mpsc::channel::<SchedulerMsg>();

    let shutdown_raw = unsafe { CreateEventW(None, true, false, None) }
        .map_err(|e| format!("CreateEventW(shutdown) failed: {e}"))?;
    let reg_raw = match unsafe { CreateEventW(None, false, false, None) } {
        Ok(h) => h,
        Err(e) => {
            let mut h = shutdown_raw;
            close_win32_handle(&mut h);
            return Err(format!("CreateEventW(reg) failed: {e}"));
        }
    };

    let mut reg_key_raw = HKEY::default();
    let reg_open_err = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            INTERNET_SETTINGS_SUBKEY,
            0,
            KEY_NOTIFY | KEY_READ,
            &mut reg_key_raw,
        )
    };
    if reg_open_err != ERROR_SUCCESS {
        let mut s = shutdown_raw;
        let mut r = reg_raw;
        close_win32_handle(&mut r);
        close_win32_handle(&mut s);
        return Err(format!(
            "RegOpenKeyExW(Internet Settings) failed: {:?}",
            reg_open_err
        ));
    }

    // Build MonitorHandle early so any partial setup error drops cleanly in safe order.
    let mut handle = MonitorHandle {
        tx: Mutex::new(tx.clone()),
        subscriptions: Vec::with_capacity(3),
        reg_thread: None,
        sched_thread: None,
        reg_event: SendHandle(reg_raw),
        shutdown_event: SendHandle(shutdown_raw),
        reg_key: SendHkey(reg_key_raw),
    };

    register_ip_subscription(&mut handle.subscriptions, tx.clone(), "NotifyRouteChange2", |ctx, out| {
        unsafe { NotifyRouteChange2(AF_UNSPEC, Some(route_change_callback), ctx, false, out) }
    })?;
    register_ip_subscription(
        &mut handle.subscriptions,
        tx.clone(),
        "NotifyIpInterfaceChange",
        |ctx, out| unsafe {
            NotifyIpInterfaceChange(AF_UNSPEC, Some(interface_change_callback), Some(ctx), false, out)
        },
    )?;
    register_ip_subscription(
        &mut handle.subscriptions,
        tx.clone(),
        "NotifyUnicastIpAddressChange",
        |ctx, out| unsafe {
            NotifyUnicastIpAddressChange(
                AF_UNSPEC,
                Some(unicast_change_callback),
                Some(ctx),
                false,
                out,
            )
        },
    )?;

    let reg_key_copy = handle.reg_key;
    let reg_event_copy = handle.reg_event;
    let shutdown_event_copy = handle.shutdown_event;
    let reg_tx = tx.clone();
    let reg_thread = std::thread::Builder::new()
        .name("vpn-tray-reg-watch".to_string())
        .spawn(move || {
            run_registry_watcher(reg_key_copy, reg_event_copy, shutdown_event_copy, reg_tx);
        })
        .map_err(|e| format!("Failed to spawn registry watcher thread: {e}"))?;
    handle.reg_thread = Some(reg_thread);

    let sched_thread = std::thread::Builder::new()
        .name("vpn-tray-scheduler".to_string())
        .spawn(move || {
            run_scheduler_loop(config, rx, on_trigger);
        })
        .map_err(|e| format!("Failed to spawn scheduler thread: {e}"))?;
    handle.sched_thread = Some(sched_thread);

    log_info("Network, registry proxy, and scheduler monitors started");
    Ok(handle)
}

fn register_ip_subscription<F>(
    subscriptions: &mut Vec<IpSubscription>,
    tx: mpsc::Sender<SchedulerMsg>,
    api_name: &str,
    register_fn: F,
) -> Result<(), String>
where
    F: FnOnce(*const c_void, *mut HANDLE) -> WIN32_ERROR,
{
    let ctx_ptr = Box::into_raw(Box::new(CallbackCtx { tx: Mutex::new(tx) }));
    let mut notif_handle = HANDLE::default();
    let err = register_fn(ctx_ptr as *const c_void, &mut notif_handle);
    if err != ERROR_SUCCESS || notif_handle.is_invalid() {
        unsafe {
            drop(Box::from_raw(ctx_ptr));
        }
        return Err(format!("{api_name} failed: {:?}", err));
    }

    subscriptions.push(IpSubscription {
        handle: SendHandle(notif_handle),
        ctx: SendCtxPtr(ctx_ptr),
    });
    Ok(())
}

#[inline]
unsafe fn emit_network_change(callercontext: *const c_void) {
    if callercontext.is_null() {
        return;
    }
    let ctx = &*(callercontext as *const CallbackCtx);
    let guard = ctx.tx.lock().unwrap_or_else(|e| e.into_inner());
    let _ = guard.send(SchedulerMsg::Trigger(TriggerReason::NetworkChange));
}

unsafe extern "system" fn route_change_callback(
    callercontext: *const c_void,
    _row: *const MIB_IPFORWARD_ROW2,
    _notificationtype: MIB_NOTIFICATION_TYPE,
) {
    emit_network_change(callercontext);
}

unsafe extern "system" fn interface_change_callback(
    callercontext: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _notificationtype: MIB_NOTIFICATION_TYPE,
) {
    emit_network_change(callercontext);
}

unsafe extern "system" fn unicast_change_callback(
    callercontext: *const c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    _notificationtype: MIB_NOTIFICATION_TYPE,
) {
    emit_network_change(callercontext);
}

fn arm_registry_watch(hkey: HKEY, reg_event: HANDLE) -> WIN32_ERROR {
    unsafe {
        RegNotifyChangeKeyValue(
            hkey,
            true,
            REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_CHANGE_NAME,
            reg_event,
            true,
        )
    }
}

fn is_event_signaled(event: HANDLE) -> bool {
    let wait = unsafe { WaitForMultipleObjects(&[event], false, 0) };
    wait == WAIT_OBJECT_0
}

fn run_registry_watcher(
    reg_key: SendHkey,
    reg_event: SendHandle,
    shutdown_event: SendHandle,
    tx: mpsc::Sender<SchedulerMsg>,
) {
    let err = arm_registry_watch(reg_key.0, reg_event.0);
    if err != ERROR_SUCCESS {
        log_error(&format!("Initial RegNotifyChangeKeyValue failed: {:?}", err));
        return;
    }

    let mut last_snapshot = read_proxy_snapshot();
    let handles = [shutdown_event.0, reg_event.0];
    let reg_signaled = WAIT_EVENT(WAIT_OBJECT_0.0 + 1);

    loop {
        let wait = unsafe { WaitForMultipleObjects(&handles, false, INFINITE) };
        if wait == WAIT_OBJECT_0 {
            break;
        }
        if wait != reg_signaled {
            log_error(&format!(
                "Registry watcher WaitForMultipleObjects failed: {}",
                wait.0
            ));
            break;
        }

        // Re-arm before reading the snapshot so rapid consecutive writes (e.g. ProxyEnable + ProxyServer)
        // cannot slip into the gap between wakeup and the next RegNotifyChangeKeyValue call.
        let rearm_err = arm_registry_watch(reg_key.0, reg_event.0);
        if is_event_signaled(shutdown_event.0) {
            break;
        }

        let next_snapshot = read_proxy_snapshot();
        if next_snapshot != last_snapshot {
            log_info(&format!(
                "Proxy settings changed: enabled={} server={:?} pac={:?}",
                next_snapshot.enabled, next_snapshot.server, next_snapshot.auto_config_url
            ));
            last_snapshot = next_snapshot;
            if tx
                .send(SchedulerMsg::Trigger(TriggerReason::ProxyChange))
                .is_err()
            {
                break;
            }
        }

        if rearm_err != ERROR_SUCCESS {
            log_error(&format!(
                "RegNotifyChangeKeyValue re-arm failed: {:?}",
                rearm_err
            ));
            break;
        }
    }
}

fn handle_scheduler_msg(
    msg: SchedulerMsg,
    state: &mut SchedulerState,
    on_trigger: &Arc<dyn Fn(TriggerReason) + Send + Sync>,
    now: Instant,
) -> bool {
    match msg {
        SchedulerMsg::Trigger(reason) => {
            if let Some(immediate) = state.on_trigger(reason, now) {
                on_trigger(immediate);
            }
            true
        }
        SchedulerMsg::SetOffline(is_offline) => {
            state.set_offline(is_offline, now);
            true
        }
        SchedulerMsg::Shutdown => false,
    }
}

fn run_scheduler_loop(
    config: AppConfig,
    rx: mpsc::Receiver<SchedulerMsg>,
    on_trigger: Arc<dyn Fn(TriggerReason) + Send + Sync>,
) {
    let mut state = SchedulerState::new(&config, Instant::now());

    loop {
        for _ in 0..MAX_DRAIN_BATCH {
            match rx.try_recv() {
                Ok(msg) => {
                    if !handle_scheduler_msg(msg, &mut state, &on_trigger, Instant::now()) {
                        return;
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => return,
            }
        }

        let now = Instant::now();
        if let Some(reason) = state.poll_due(now) {
            on_trigger(reason);
            continue;
        }

        let wait_dur = state.next_deadline().saturating_duration_since(now);
        match rx.recv_timeout(wait_dur) {
            Ok(msg) => {
                if !handle_scheduler_msg(msg, &mut state, &on_trigger, Instant::now()) {
                    return;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn test_config() -> AppConfig {
        AppConfig {
            poll_interval_secs: 60,
            debounce_ms: 700,
            debounce_max_wait_ms: 2500,
            ..AppConfig::default()
        }
    }

    #[test]
    fn trailing_edge_debounce_coalesces_bursts() {
        let t0 = Instant::now();
        let mut sched = SchedulerState::new(&test_config(), t0);

        assert_eq!(sched.on_trigger(TriggerReason::NetworkChange, t0), None);
        assert_eq!(sched.poll_due(t0 + Duration::from_millis(699)), None);

        // Second event at 400ms pushes trailing deadline to 1100ms.
        let t1 = t0 + Duration::from_millis(400);
        assert_eq!(sched.on_trigger(TriggerReason::NetworkChange, t1), None);
        assert_eq!(sched.poll_due(t0 + Duration::from_millis(700)), None);
        assert_eq!(sched.poll_due(t0 + Duration::from_millis(1099)), None);

        assert_eq!(
            sched.poll_due(t0 + Duration::from_millis(1100)),
            Some(TriggerReason::NetworkChange)
        );
        // Must not fire again until another event or periodic timer.
        assert_eq!(sched.poll_due(t0 + Duration::from_millis(2000)), None);
    }

    #[test]
    fn max_wait_prevents_starvation_under_continuous_route_storm() {
        let t0 = Instant::now();
        let mut sched = SchedulerState::new(&test_config(), t0);

        assert_eq!(sched.on_trigger(TriggerReason::NetworkChange, t0), None);
        // Continuous route updates every 300ms for 2400ms would push trailing edge past 3100ms.
        for step_ms in [300u64, 600, 900, 1200, 1500, 1800, 2100, 2400] {
            let t = t0 + Duration::from_millis(step_ms);
            assert_eq!(sched.on_trigger(TriggerReason::NetworkChange, t), None);
            assert_eq!(sched.poll_due(t), None);
        }

        assert_eq!(sched.poll_due(t0 + Duration::from_millis(2499)), None);
        assert_eq!(
            sched.poll_due(t0 + Duration::from_millis(2500)),
            Some(TriggerReason::NetworkChange)
        );

        // New event starts a fresh debounce window after max-wait flush.
        let t_next = t0 + Duration::from_millis(2600);
        assert_eq!(sched.on_trigger(TriggerReason::NetworkChange, t_next), None);
        assert_eq!(sched.poll_due(t_next + Duration::from_millis(699)), None);
        assert_eq!(
            sched.poll_due(t_next + Duration::from_millis(700)),
            Some(TriggerReason::NetworkChange)
        );
    }

    #[test]
    fn power_resume_uses_stabilization_delay_and_caps_bursts() {
        let t0 = Instant::now();
        let mut sched = SchedulerState::new(&test_config(), t0);

        assert_eq!(sched.on_trigger(TriggerReason::PowerResume, t0), None);
        // A quick NetworkChange after sleep wake must NOT shorten the 2000ms stabilization wait.
        assert_eq!(
            sched.on_trigger(
                TriggerReason::NetworkChange,
                t0 + Duration::from_millis(100)
            ),
            None
        );
        assert_eq!(sched.poll_due(t0 + Duration::from_millis(800)), None);
        assert_eq!(sched.poll_due(t0 + Duration::from_millis(1999)), None);
        assert_eq!(
            sched.poll_due(t0 + Duration::from_millis(2000)),
            Some(TriggerReason::PowerResume)
        );

        // Continuous bursts after PowerResume are still bounded by max(debounce_max_wait_ms, 2500).
        let t1 = t0 + Duration::from_millis(5000);
        let mut small_cfg = test_config();
        small_cfg.debounce_ms = 300;
        small_cfg.debounce_max_wait_ms = 1000;
        let mut small_sched = SchedulerState::new(&small_cfg, t1);
        assert_eq!(small_sched.on_trigger(TriggerReason::PowerResume, t1), None);
        for offset_ms in [1900u64, 2150, 2400] {
            assert_eq!(
                small_sched.on_trigger(
                    TriggerReason::NetworkChange,
                    t1 + Duration::from_millis(offset_ms)
                ),
                None
            );
        }
        assert_eq!(small_sched.poll_due(t1 + Duration::from_millis(2499)), None);
        assert_eq!(
            small_sched.poll_due(t1 + Duration::from_millis(2500)),
            Some(TriggerReason::PowerResume)
        );

        // Larger debounce_ms (> 2000) takes precedence.
        let mut large_cfg = test_config();
        large_cfg.debounce_ms = 3000;
        large_cfg.debounce_max_wait_ms = 5000;
        let mut large_sched = SchedulerState::new(&large_cfg, t0);
        assert_eq!(large_sched.on_trigger(TriggerReason::PowerResume, t0), None);
        assert_eq!(large_sched.poll_due(t0 + Duration::from_millis(2999)), None);
        assert_eq!(
            large_sched.poll_due(t0 + Duration::from_millis(3000)),
            Some(TriggerReason::PowerResume)
        );
    }

    #[test]
    fn priority_coalescing_and_immediate_manual_startup() {
        let t0 = Instant::now();
        let mut sched = SchedulerState::new(&test_config(), t0);

        // NetworkChange < ProxyChange < PowerResume
        assert_eq!(sched.on_trigger(TriggerReason::NetworkChange, t0), None);
        assert_eq!(
            sched.on_trigger(TriggerReason::ProxyChange, t0 + Duration::from_millis(50)),
            None
        );
        assert_eq!(
            sched.on_trigger(
                TriggerReason::NetworkChange,
                t0 + Duration::from_millis(100)
            ),
            None
        );
        assert_eq!(
            sched.poll_due(t0 + Duration::from_millis(800)),
            Some(TriggerReason::ProxyChange)
        );

        let t1 = t0 + Duration::from_millis(2000);
        assert_eq!(sched.on_trigger(TriggerReason::ProxyChange, t1), None);
        assert_eq!(
            sched.on_trigger(TriggerReason::PowerResume, t1 + Duration::from_millis(50)),
            None
        );
        assert_eq!(
            sched.on_trigger(TriggerReason::ProxyChange, t1 + Duration::from_millis(100)),
            None
        );
        assert_eq!(
            sched.poll_due(t1 + Duration::from_millis(2050)),
            Some(TriggerReason::PowerResume)
        );

        // Manual and Startup bypass debounce immediately and clear lower-priority pending work.
        let t2 = t0 + Duration::from_millis(6000);
        assert_eq!(sched.on_trigger(TriggerReason::NetworkChange, t2), None);
        assert_eq!(
            sched.on_trigger(TriggerReason::Manual, t2 + Duration::from_millis(10)),
            Some(TriggerReason::Manual)
        );
        assert_eq!(sched.poll_due(t2 + Duration::from_millis(2000)), None);

        assert_eq!(
            sched.on_trigger(TriggerReason::Startup, t2 + Duration::from_millis(2500)),
            Some(TriggerReason::Startup)
        );
    }

    #[test]
    fn offline_backoff_progression_cap_and_reset() {
        let t0 = Instant::now();
        let mut sched = SchedulerState::new(&test_config(), t0);

        // Enter offline: [2s, 5s, 10s, 30s]
        sched.set_offline(true, t0);
        assert_eq!(sched.poll_due(t0 + Duration::from_millis(1999)), None);

        let t1 = t0 + Duration::from_secs(2);
        assert_eq!(sched.poll_due(t1), Some(TriggerReason::OfflineRetry));
        // Simulating failed probe completion updates offline timestamp without doubling backoff step.
        let t1_done = t1 + Duration::from_millis(200);
        sched.set_offline(true, t1_done);
        assert_eq!(sched.poll_due(t1_done + Duration::from_millis(4999)), None);

        let t2 = t1_done + Duration::from_secs(5);
        assert_eq!(sched.poll_due(t2), Some(TriggerReason::OfflineRetry));
        let t2_done = t2 + Duration::from_millis(200);
        sched.set_offline(true, t2_done);
        assert_eq!(sched.poll_due(t2_done + Duration::from_millis(9999)), None);

        let t3 = t2_done + Duration::from_secs(10);
        assert_eq!(sched.poll_due(t3), Some(TriggerReason::OfflineRetry));
        let t3_done = t3 + Duration::from_millis(200);
        sched.set_offline(true, t3_done);
        assert_eq!(sched.poll_due(t3_done + Duration::from_millis(29_999)), None);

        let t4 = t3_done + Duration::from_secs(30);
        assert_eq!(sched.poll_due(t4), Some(TriggerReason::OfflineRetry));
        // Stays capped at 30s.
        assert_eq!(sched.poll_due(t4 + Duration::from_millis(29_999)), None);
        assert_eq!(
            sched.poll_due(t4 + Duration::from_secs(30)),
            Some(TriggerReason::OfflineRetry)
        );

        // Recovery resets backoff immediately.
        let t_ok = t4 + Duration::from_secs(31);
        sched.set_offline(false, t_ok);
        assert_eq!(sched.poll_due(t_ok + Duration::from_secs(40)), None);

        // Re-entering offline restarts from 2s.
        sched.set_offline(true, t_ok + Duration::from_secs(41));
        assert_eq!(
            sched.poll_due(t_ok + Duration::from_secs(43)),
            Some(TriggerReason::OfflineRetry)
        );
    }

    #[test]
    fn offline_backoff_caps_at_poll_interval_secs() {
        let t0 = Instant::now();
        let mut cfg = test_config();
        cfg.poll_interval_secs = 10;
        let mut sched = SchedulerState::new(&cfg, t0);

        sched.set_offline(true, t0);
        let t1 = t0 + Duration::from_secs(2);
        assert_eq!(sched.poll_due(t1), Some(TriggerReason::OfflineRetry));
        let t2 = t1 + Duration::from_secs(5);
        assert_eq!(sched.poll_due(t2), Some(TriggerReason::OfflineRetry));
        let t3 = t2 + Duration::from_secs(10);
        assert_eq!(sched.poll_due(t3), Some(TriggerReason::OfflineRetry));
        // 30s delay must be capped at poll_interval_secs = 10s.
        assert_eq!(sched.poll_due(t3 + Duration::from_secs(9)), None);
        assert_eq!(
            sched.poll_due(t3 + Duration::from_secs(10)),
            Some(TriggerReason::OfflineRetry)
        );
    }

    #[test]
    fn periodic_silent_fires_and_resets_on_other_triggers() {
        let t0 = Instant::now();
        let mut sched = SchedulerState::new(&test_config(), t0);

        assert_eq!(sched.poll_due(t0 + Duration::from_secs(59)), None);
        let t1 = t0 + Duration::from_secs(45);
        assert_eq!(
            sched.on_trigger(TriggerReason::Manual, t1),
            Some(TriggerReason::Manual)
        );

        // Manual at 45s resets periodic deadline to 45s + 60s = 105s.
        assert_eq!(sched.poll_due(t0 + Duration::from_secs(60)), None);
        assert_eq!(sched.poll_due(t0 + Duration::from_secs(104)), None);
        assert_eq!(
            sched.poll_due(t0 + Duration::from_secs(105)),
            Some(TriggerReason::PeriodicSilent)
        );
    }

    #[test]
    fn monitor_handle_starts_triggers_and_drops_cleanly() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cb = Arc::clone(&calls);

        let handle = start_monitor(
            test_config(),
            Arc::new(move |reason| {
                if reason == TriggerReason::Manual {
                    calls_cb.fetch_add(1, Ordering::SeqCst);
                }
            }),
        )
        .expect("start_monitor should succeed on Windows");

        handle.trigger_now(TriggerReason::Manual);
        let deadline = Instant::now() + Duration::from_secs(2);
        while calls.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        handle.notify_offline_state(true);
        handle.notify_offline_state(false);
        drop(handle);
    }
}
