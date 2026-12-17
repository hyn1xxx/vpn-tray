use std::cell::{Cell, RefCell};
use std::ffi::c_void;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use windows::core::{w, GUID, PCWSTR};
use windows::Win32::Foundation::{
    GetLastError, GlobalFree, ERROR_CLASS_ALREADY_EXISTS, HANDLE, HGLOBAL, HINSTANCE, HWND, LPARAM,
    LRESULT, POINT, WPARAM,
};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows::Win32::System::Ole::CF_UNICODETEXT;
use windows::Win32::System::Power::{
    RegisterPowerSettingNotification, UnregisterPowerSettingNotification, HPOWERNOTIFY,
    POWERBROADCAST_SETTING,
};
use windows::Win32::UI::HiDpi::{GetDpiForSystem, GetDpiForWindow, GetSystemMetricsForDpi};
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, ChangeWindowMessageFilterEx, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, GetWindowLongPtrW,
    PostMessageW, PostQuitMessage, RegisterClassExW, RegisterWindowMessageW, SetForegroundWindow,
    SetWindowLongPtrW, TrackPopupMenu, TranslateMessage, CREATESTRUCTW,
    DEVICE_NOTIFY_WINDOW_HANDLE, GWLP_USERDATA, HICON, HMENU, MF_CHECKED, MF_ENABLED, MF_GRAYED,
    MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG, MSGFLT_ALLOW, PBT_APMRESUMEAUTOMATIC,
    PBT_APMRESUMESUSPEND, PBT_POWERSETTINGCHANGE, SM_CXSMICON, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
    TPM_RIGHTBUTTON, WM_APP, WM_CLOSE, WM_COMMAND, WM_CONTEXTMENU, WM_DESTROY, WM_DISPLAYCHANGE,
    WM_DPICHANGED, WM_ENDSESSION, WM_NCCREATE, WM_NCDESTROY, WM_NULL, WM_POWERBROADCAST,
    WM_RBUTTONUP, WM_SETTINGCHANGE, WNDCLASSEXW, WS_EX_TOOLWINDOW, WS_OVERLAPPED,
};

use crate::autostart;
use crate::icon::IconCache;
use crate::logging::{log_error, log_info};
use crate::types::{AppStatus, UiCommand};

pub const WM_APP_STATUS_UPDATED: u32 = WM_APP + 1;
const WM_TRAY_CALLBACK: u32 = WM_APP + 2;

const TRAY_ICON_ID: u32 = 1;
const MAX_TIP_UTF16_UNITS: usize = 127;

const CMD_REFRESH: usize = 1001;
const CMD_COPY_IP: usize = 1002;
const CMD_AUTOSTART: usize = 1003;
const CMD_EXIT: usize = 1004;

// Win32 power setting GUIDs (from Win32::System::SystemServices) for S0ix Modern Standby wakeup.
const GUID_CONSOLE_DISPLAY_STATE: GUID = GUID::from_u128(0x6fe69556_704a_47a0_8f24_c28d936fda47);
const GUID_MONITOR_POWER_ON: GUID = GUID::from_u128(0x02731015_4510_4526_99e6_e5a17ebd1aea);

#[derive(Debug, Clone)]
pub enum TrayEvent {
    Command(UiCommand),
    StatusSynced(AppStatus),
}

type EventHandler = Box<dyn FnMut(HWND, TrayEvent)>;

struct TrayWindowState {
    shared_status: Arc<Mutex<AppStatus>>,
    icon_cache: RefCell<IconCache>,
    icon_size_px: Cell<i32>,
    icon_added: Cell<bool>,
    menu_open: Cell<bool>,
    window_destroyed: Cell<bool>,
    wm_taskbar_created: u32,
    power_handles: RefCell<[Option<HPOWERNOTIFY>; 2]>,
    prev_console_display_on: Cell<Option<bool>>,
    prev_monitor_power_on: Cell<Option<bool>>,
    on_event: RefCell<EventHandler>,
}

impl TrayWindowState {
    fn emit(&self, hwnd: HWND, event: TrayEvent) {
        if let Ok(mut handler) = self.on_event.try_borrow_mut() {
            (handler)(hwnd, event);
        }
    }

    fn current_status_snapshot(&self) -> AppStatus {
        self.shared_status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn refresh_icon_size(&self, hwnd: HWND) -> i32 {
        let size = query_tray_icon_size_px(hwnd);
        self.icon_size_px.set(size);
        size
    }

    fn build_notify_icon_data(
        &self,
        hwnd: HWND,
        status: &AppStatus,
        hicon: HICON,
    ) -> NOTIFYICONDATAW {
        NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: TRAY_ICON_ID,
            uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
            uCallbackMessage: WM_TRAY_CALLBACK,
            hIcon: hicon,
            szTip: format_tooltip(status),
            ..Default::default()
        }
    }

    fn add_tray_icon_with_retry(&self, hwnd: HWND) {
        let status = self.current_status_snapshot();
        let size = self.refresh_icon_size(hwnd);
        let hicon = match self.icon_cache.borrow_mut().get_or_create(&status, size) {
            Ok(icon) => icon,
            Err(err) => {
                log_error(&format!("Failed to create initial tray icon: {err}"));
                return;
            }
        };
        let nid = self.build_notify_icon_data(hwnd, &status, hicon);

        for attempt in 0..5 {
            if unsafe { Shell_NotifyIconW(NIM_ADD, &nid) }.as_bool() {
                self.icon_added.set(true);
                return;
            }
            if attempt < 4 {
                std::thread::sleep(Duration::from_millis(500));
            }
        }
        log_error("Shell_NotifyIconW(NIM_ADD) failed after 5 attempts; waiting for TaskbarCreated");
    }

    fn add_or_modify_tray_icon(&self, hwnd: HWND) -> AppStatus {
        let status = self.current_status_snapshot();
        let size = self.icon_size_px.get().clamp(16, 64);
        let hicon = match self.icon_cache.borrow_mut().get_or_create(&status, size) {
            Ok(icon) => icon,
            Err(err) => {
                log_error(&format!("Failed to render tray icon: {err}"));
                return status;
            }
        };
        let nid = self.build_notify_icon_data(hwnd, &status, hicon);

        if self.icon_added.get() {
            if !unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) }.as_bool() {
                if unsafe { Shell_NotifyIconW(NIM_ADD, &nid) }.as_bool() {
                    self.icon_added.set(true);
                } else {
                    self.icon_added.set(false);
                }
            }
        } else if unsafe { Shell_NotifyIconW(NIM_ADD, &nid) }.as_bool() {
            self.icon_added.set(true);
        }

        status
    }

    fn delete_tray_icon(&self, hwnd: HWND) {
        if !self.icon_added.get() {
            return;
        }
        let nid = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: TRAY_ICON_ID,
            ..Default::default()
        };
        unsafe {
            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
        }
        self.icon_added.set(false);
    }

    fn register_power_notifications(&self, hwnd: HWND) {
        let mut handles = self.power_handles.borrow_mut();
        let h1 = unsafe {
            RegisterPowerSettingNotification(
                HANDLE(hwnd.0),
                &GUID_CONSOLE_DISPLAY_STATE,
                DEVICE_NOTIFY_WINDOW_HANDLE,
            )
        };
        match h1 {
            Ok(handle) if !handle.is_invalid() => handles[0] = Some(handle),
            Ok(_) => log_error("RegisterPowerSettingNotification(GUID_CONSOLE_DISPLAY_STATE) returned invalid handle"),
            Err(err) => log_error(&format!(
                "RegisterPowerSettingNotification(GUID_CONSOLE_DISPLAY_STATE) failed: {err}"
            )),
        }

        let h2 = unsafe {
            RegisterPowerSettingNotification(
                HANDLE(hwnd.0),
                &GUID_MONITOR_POWER_ON,
                DEVICE_NOTIFY_WINDOW_HANDLE,
            )
        };
        match h2 {
            Ok(handle) if !handle.is_invalid() => handles[1] = Some(handle),
            Ok(_) => log_error("RegisterPowerSettingNotification(GUID_MONITOR_POWER_ON) returned invalid handle"),
            Err(err) => log_error(&format!(
                "RegisterPowerSettingNotification(GUID_MONITOR_POWER_ON) failed: {err}"
            )),
        }
    }

    fn unregister_power_notifications(&self) {
        let mut handles = self.power_handles.borrow_mut();
        for slot in handles.iter_mut() {
            if let Some(handle) = slot.take() {
                if !handle.is_invalid() {
                    unsafe {
                        let _ = UnregisterPowerSettingNotification(handle);
                    }
                }
            }
        }
    }

    fn show_context_menu(&self, hwnd: HWND) {
        if self.menu_open.get() {
            return;
        }
        self.menu_open.set(true);

        struct MenuReset<'a>(&'a Cell<bool>);
        impl Drop for MenuReset<'_> {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        let _reset = MenuReset(&self.menu_open);

        let status = self.current_status_snapshot();
        let can_copy_ip = matches!(status, AppStatus::Home(_) | AppStatus::Protected(_));
        let autostart_enabled = autostart::is_enabled();

        let hmenu = match unsafe { CreatePopupMenu() } {
            Ok(m) if !m.is_invalid() => m,
            Ok(_) => {
                log_error("CreatePopupMenu returned invalid HMENU");
                return;
            }
            Err(err) => {
                log_error(&format!("CreatePopupMenu failed: {err}"));
                return;
            }
        };

        struct MenuGuard(HMENU);
        impl Drop for MenuGuard {
            fn drop(&mut self) {
                if !self.0.is_invalid() {
                    unsafe {
                        let _ = DestroyMenu(self.0);
                    }
                }
            }
        }
        let _menu_guard = MenuGuard(hmenu);

        let copy_flags = if can_copy_ip {
            MF_STRING | MF_ENABLED
        } else {
            MF_STRING | MF_GRAYED
        };
        let autostart_flags = if autostart_enabled {
            MF_STRING | MF_CHECKED
        } else {
            MF_STRING | MF_UNCHECKED
        };

        unsafe {
            let _ = AppendMenuW(hmenu, MF_STRING, CMD_REFRESH, w!("Обновить сейчас"));
            let _ = AppendMenuW(hmenu, copy_flags, CMD_COPY_IP, w!("Копировать IP"));
            let _ = AppendMenuW(
                hmenu,
                autostart_flags,
                CMD_AUTOSTART,
                w!("Автозапуск с Windows"),
            );
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
            let _ = AppendMenuW(hmenu, MF_STRING, CMD_EXIT, w!("Выход"));
        }

        let mut pt = POINT::default();
        unsafe {
            let _ = GetCursorPos(&mut pt);
            let _ = SetForegroundWindow(hwnd);
            let _ = TrackPopupMenu(
                hmenu,
                TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_LEFTALIGN,
                pt.x,
                pt.y,
                0,
                hwnd,
                None,
            );
            let _ = PostMessageW(hwnd, WM_NULL, WPARAM(0), LPARAM(0));
        }
    }
}

pub struct TrayWindow {
    hwnd: HWND,
    _state: Box<TrayWindowState>,
}

impl TrayWindow {
    pub fn create(
        shared_status: Arc<Mutex<AppStatus>>,
        on_event: EventHandler,
    ) -> Result<Self, String> {
        let hmodule = unsafe { GetModuleHandleW(PCWSTR::null()) }
            .map_err(|e| format!("GetModuleHandleW failed: {e}"))?;
        let hinstance = HINSTANCE(hmodule.0);
        let class_name = w!("VpnTrayMonitorHiddenWindowClass");

        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinstance,
            lpszClassName: class_name,
            ..Default::default()
        };

        let atom = unsafe { RegisterClassExW(&wc) };
        if atom == 0 {
            let last_err = unsafe { GetLastError() };
            if last_err != ERROR_CLASS_ALREADY_EXISTS {
                return Err(format!(
                    "RegisterClassExW failed: {}",
                    windows::core::Error::from_win32()
                ));
            }
        }

        let wm_taskbar_created = unsafe { RegisterWindowMessageW(w!("TaskbarCreated")) };

        let state = Box::new(TrayWindowState {
            shared_status,
            icon_cache: RefCell::new(IconCache::new()),
            icon_size_px: Cell::new(16),
            icon_added: Cell::new(false),
            menu_open: Cell::new(false),
            window_destroyed: Cell::new(false),
            wm_taskbar_created,
            power_handles: RefCell::new([None, None]),
            prev_console_display_on: Cell::new(None),
            prev_monitor_power_on: Cell::new(None),
            on_event: RefCell::new(on_event),
        });

        // Ordinary hidden top-level window (NOT HWND_MESSAGE) so broadcasts work properly.
        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_TOOLWINDOW,
                class_name,
                w!("VpnTrayMonitorHiddenWindow"),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                HWND::default(),
                HMENU::default(),
                hinstance,
                Some((&*state as *const TrayWindowState).cast::<c_void>()),
            )
            .map_err(|e| format!("CreateWindowExW failed: {e}"))?
        };

        if wm_taskbar_created != 0 {
            if let Err(err) = unsafe {
                ChangeWindowMessageFilterEx(hwnd, wm_taskbar_created, MSGFLT_ALLOW, None)
            } {
                log_error(&format!(
                    "ChangeWindowMessageFilterEx(TaskbarCreated) failed: {err}"
                ));
            }
        }

        state.register_power_notifications(hwnd);
        state.add_tray_icon_with_retry(hwnd);

        Ok(Self {
            hwnd,
            _state: state,
        })
    }

    pub fn hwnd(&self) -> HWND {
        self.hwnd
    }

    pub fn run_message_loop(&self) -> i32 {
        let mut msg = MSG::default();
        loop {
            let ret = unsafe { GetMessageW(&mut msg, HWND::default(), 0, 0) };
            if ret.0 <= 0 {
                return msg.wParam.0 as i32;
            }
            unsafe {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

impl Drop for TrayWindow {
    fn drop(&mut self) {
        if !self.hwnd.is_invalid() && !self._state.window_destroyed.get() {
            self._state.delete_tray_icon(self.hwnd);
            self._state.unregister_power_notifications();
            unsafe {
                let _ = DestroyWindow(self.hwnd);
            }
        }
        self.hwnd = HWND::default();
    }
}

fn query_tray_icon_size_px(hwnd: HWND) -> i32 {
    let mut dpi = if !hwnd.is_invalid() {
        unsafe { GetDpiForWindow(hwnd) }
    } else {
        0
    };
    if dpi == 0 {
        dpi = unsafe { GetDpiForSystem() };
    }
    if dpi == 0 {
        dpi = 96;
    }
    let metrics_px = unsafe { GetSystemMetricsForDpi(SM_CXSMICON, dpi) };
    if metrics_px <= 0 {
        16
    } else {
        metrics_px.clamp(16, 64)
    }
}

unsafe fn state_from_hwnd<'a>(hwnd: HWND) -> Option<&'a TrayWindowState> {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const TrayWindowState;
    if ptr.is_null() {
        None
    } else {
        Some(&*ptr)
    }
}

fn handle_power_setting_change(state: &TrayWindowState, hwnd: HWND, lparam: LPARAM) {
    let ptr = lparam.0 as *const POWERBROADCAST_SETTING;
    if ptr.is_null() {
        return;
    }
    let setting = unsafe { &*ptr };
    if setting.DataLength == 0 {
        return;
    }
    let is_on = setting.Data[0] != 0;

    if setting.PowerSetting == GUID_CONSOLE_DISPLAY_STATE {
        let prev = state.prev_console_display_on.get();
        state.prev_console_display_on.set(Some(is_on));
        if is_on && prev == Some(false) {
            log_info("Modern Standby display state turned on -> PowerResumed");
            state.emit(hwnd, TrayEvent::Command(UiCommand::PowerResumed));
        }
    } else if setting.PowerSetting == GUID_MONITOR_POWER_ON {
        let prev = state.prev_monitor_power_on.get();
        state.prev_monitor_power_on.set(Some(is_on));
        if is_on && prev == Some(false) {
            log_info("Monitor power turned on -> PowerResumed");
            state.emit(hwnd, TrayEvent::Command(UiCommand::PowerResumed));
        }
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        let cs = &*(lparam.0 as *const CREATESTRUCTW);
        if !cs.lpCreateParams.is_null() {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);
        }
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    if msg == WM_NCDESTROY {
        if let Some(state) = state_from_hwnd(hwnd) {
            state.window_destroyed.set(true);
        }
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    let Some(state) = state_from_hwnd(hwnd) else {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    };

    if state.wm_taskbar_created != 0 && msg == state.wm_taskbar_created {
        log_info("TaskbarCreated received; re-adding tray icon");
        state.icon_added.set(false);
        state.refresh_icon_size(hwnd);
        state.add_tray_icon_with_retry(hwnd);
        let synced = state.add_or_modify_tray_icon(hwnd);
        state.emit(hwnd, TrayEvent::StatusSynced(synced));
        return LRESULT(0);
    }

    match msg {
        WM_APP_STATUS_UPDATED => {
            let synced = state.add_or_modify_tray_icon(hwnd);
            state.emit(hwnd, TrayEvent::StatusSynced(synced));
            LRESULT(0)
        }
        WM_TRAY_CALLBACK => {
            let event = (lparam.0 as u32) & 0xFFFF;
            if event == WM_RBUTTONUP || event == WM_CONTEXTMENU {
                state.show_context_menu(hwnd);
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            let cmd_id = wparam.0 & 0xFFFF;
            match cmd_id {
                CMD_REFRESH => state.emit(hwnd, TrayEvent::Command(UiCommand::RefreshNow)),
                CMD_COPY_IP => state.emit(hwnd, TrayEvent::Command(UiCommand::CopyIp)),
                CMD_AUTOSTART => state.emit(hwnd, TrayEvent::Command(UiCommand::ToggleAutostart)),
                CMD_EXIT => {
                    state.emit(hwnd, TrayEvent::Command(UiCommand::Exit));
                    let _ = PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0));
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_DPICHANGED | WM_DISPLAYCHANGE | WM_SETTINGCHANGE => {
            let prev_size = state.icon_size_px.get();
            let new_size = state.refresh_icon_size(hwnd);
            if msg != WM_SETTINGCHANGE || new_size != prev_size {
                let _ = state.add_or_modify_tray_icon(hwnd);
            }
            LRESULT(0)
        }
        WM_POWERBROADCAST => {
            let event = wparam.0 as u32;
            if event == PBT_APMRESUMEAUTOMATIC || event == PBT_APMRESUMESUSPEND {
                log_info("WM_POWERBROADCAST resume received -> PowerResumed");
                state.emit(hwnd, TrayEvent::Command(UiCommand::PowerResumed));
            } else if event == PBT_POWERSETTINGCHANGE {
                handle_power_setting_change(state, hwnd, lparam);
            }
            LRESULT(1)
        }
        WM_CLOSE => {
            state.delete_tray_icon(hwnd);
            let _ = DestroyWindow(hwnd);
            LRESULT(0)
        }
        WM_ENDSESSION => {
            if wparam.0 != 0 {
                state.delete_tray_icon(hwnd);
                state.unregister_power_notifications();
                state.emit(hwnd, TrayEvent::Command(UiCommand::Exit));
                PostQuitMessage(0);
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            state.delete_tray_icon(hwnd);
            state.unregister_power_notifications();
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn clean_single_line(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn utf16_unit_len(s: &str) -> usize {
    s.chars().map(char::len_utf16).sum()
}

fn truncate_utf16_with_ellipsis(s: &str, max_units: usize) -> String {
    if utf16_unit_len(s) <= max_units {
        return s.to_string();
    }
    if max_units == 0 {
        return String::new();
    }
    if max_units <= 3 {
        let mut out = String::new();
        let mut used = 0usize;
        for ch in s.chars() {
            let len16 = ch.len_utf16();
            if used + len16 > max_units {
                break;
            }
            out.push(ch);
            used += len16;
        }
        return out;
    }

    let target = max_units - 3;
    let mut out = String::new();
    let mut used = 0usize;
    for ch in s.chars() {
        let len16 = ch.len_utf16();
        if used + len16 > target {
            break;
        }
        out.push(ch);
        used += len16;
    }
    out.push_str("...");
    out
}

fn encode_utf16_tip(text: &str) -> [u16; 128] {
    let mut buf = [0u16; 128];
    let mut pos = 0usize;
    for ch in text.chars() {
        let len16 = ch.len_utf16();
        if pos + len16 > MAX_TIP_UTF16_UNITS {
            break;
        }
        ch.encode_utf16(&mut buf[pos..pos + len16]);
        pos += len16;
    }
    buf[pos] = 0;
    buf
}

pub fn format_tooltip(status: &AppStatus) -> [u16; 128] {
    let full = match status {
        AppStatus::Checking => "Status: Checking...".to_string(),
        AppStatus::Home(res) => format_probe_tooltip("Status: Direct / Home", res),
        AppStatus::Protected(res) => format_probe_tooltip("Status: VPN Active", res),
        AppStatus::Offline {
            last_error,
            updated_hms,
        } => {
            let head = "Status: Offline\nError: ";
            let tail = format!("\nUpdated: {updated_hms}");
            let fixed = utf16_unit_len(head) + utf16_unit_len(&tail);
            if fixed < MAX_TIP_UTF16_UNITS {
                let err_clean = clean_single_line(last_error);
                let err_short =
                    truncate_utf16_with_ellipsis(&err_clean, MAX_TIP_UTF16_UNITS - fixed);
                format!("{head}{err_short}{tail}")
            } else {
                format!("Status: Offline\nUpdated: {updated_hms}")
            }
        }
    };

    encode_utf16_tip(&full)
}

fn format_probe_tooltip(status_label: &str, res: &crate::types::ProbeResult) -> String {
    let head = format!("{status_label} ({})\nIP: {}", res.country, res.ip);
    let leak_line = res
        .ipv6_leak
        .as_deref()
        .map(|cc| format!("\nIPv6 Leak: {cc}"))
        .unwrap_or_default();
    let tail = format!("\nUpdated: {} ({} ms)", res.updated_hms, res.latency_ms);

    let fixed_units = utf16_unit_len(&head) + utf16_unit_len(&leak_line) + utf16_unit_len(&tail);

    let org_line = res
        .org
        .as_deref()
        .map(clean_single_line)
        .filter(|s| !s.is_empty())
        .and_then(|org| {
            let prefix = "\nOrg: ";
            let prefix_units = utf16_unit_len(prefix);
            let min_org_units = 4; // at least 1 char + "..."
            if fixed_units + prefix_units + min_org_units <= MAX_TIP_UTF16_UNITS {
                let budget = MAX_TIP_UTF16_UNITS - fixed_units - prefix_units;
                let truncated = truncate_utf16_with_ellipsis(&org, budget);
                Some(format!("{prefix}{truncated}"))
            } else {
                None
            }
        })
        .unwrap_or_default();

    format!("{head}{org_line}{leak_line}{tail}")
}

pub fn copy_text_to_clipboard(hwnd: HWND, text: &str) -> Result<(), String> {
    let utf16: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = utf16.len() * std::mem::size_of::<u16>();

    let mut opened = false;
    let mut last_err = String::new();
    for attempt in 0..5 {
        match unsafe { OpenClipboard(hwnd) } {
            Ok(()) => {
                opened = true;
                break;
            }
            Err(err) => {
                last_err = err.to_string();
                if attempt < 4 {
                    std::thread::sleep(Duration::from_millis(15));
                }
            }
        }
    }
    if !opened {
        return Err(format!("OpenClipboard failed after 5 attempts: {last_err}"));
    }

    struct ClipboardGuard;
    impl Drop for ClipboardGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseClipboard();
            }
        }
    }
    let _clip_guard = ClipboardGuard;

    unsafe { EmptyClipboard() }.map_err(|e| format!("EmptyClipboard failed: {e}"))?;

    let hmem: HGLOBAL = unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_len) }
        .map_err(|e| format!("GlobalAlloc failed: {e}"))?;

    let locked = unsafe { GlobalLock(hmem) } as *mut u16;
    if locked.is_null() {
        unsafe {
            let _ = GlobalFree(hmem);
        }
        return Err("GlobalLock returned null".to_string());
    }
    unsafe {
        std::ptr::copy_nonoverlapping(utf16.as_ptr(), locked, utf16.len());
        let _ = GlobalUnlock(hmem);
    }

    match unsafe { SetClipboardData(CF_UNICODETEXT.0 as u32, HANDLE(hmem.0)) } {
        Ok(_) => Ok(()), // Ownership transferred to Windows; MUST NOT call GlobalFree.
        Err(err) => {
            unsafe {
                let _ = GlobalFree(hmem);
            }
            Err(format!("SetClipboardData failed: {err}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ProbeResult;

    fn decode_tip(buf: &[u16; 128]) -> String {
        let nul = buf.iter().position(|&c| c == 0).expect("NUL terminator missing");
        assert!(nul <= 127, "UTF-16 code units exceeded 127: {nul}");
        String::from_utf16(&buf[..nul]).expect("Invalid UTF-16 (surrogate pair split)")
    }

    fn probe(country: &str, org: Option<&str>, ipv6_leak: Option<&str>) -> ProbeResult {
        ProbeResult {
            ip: "198.51.100.77".to_string(),
            country: country.to_string(),
            org: org.map(str::to_string),
            latency_ms: 84,
            endpoint: "https://ifconfig.co/json".to_string(),
            updated_hms: "14:25:36".to_string(),
            ipv6_leak: ipv6_leak.map(str::to_string),
        }
    }

    #[test]
    fn tooltip_all_four_states_format_and_fit() {
        let checking = decode_tip(&format_tooltip(&AppStatus::Checking));
        assert_eq!(checking, "Status: Checking...");

        let home = decode_tip(&format_tooltip(&AppStatus::Home(probe(
            "RU",
            Some("Rostelecom"),
            None,
        ))));
        assert!(home.contains("Status: Direct / Home (RU)"));
        assert!(home.contains("IP: 198.51.100.77"));
        assert!(home.contains("Org: Rostelecom"));
        assert!(home.contains("Updated: 14:25:36 (84 ms)"));

        let prot = decode_tip(&format_tooltip(&AppStatus::Protected(probe(
            "NL",
            Some("Cloudflare"),
            Some("RU"),
        ))));
        assert!(prot.contains("Status: VPN Active (NL)"));
        assert!(prot.contains("IP: 198.51.100.77"));
        assert!(prot.contains("Org: Cloudflare"));
        assert!(prot.contains("IPv6 Leak: RU"));
        assert!(prot.contains("Updated: 14:25:36 (84 ms)"));

        let offline = decode_tip(&format_tooltip(&AppStatus::Offline {
            last_error: "DNS lookup timed out".to_string(),
            updated_hms: "14:25:36".to_string(),
        }));
        assert!(offline.contains("Status: Offline"));
        assert!(offline.contains("DNS lookup timed out"));
        assert!(offline.contains("Updated: 14:25:36"));
    }

    #[test]
    fn tooltip_truncates_long_org_preserving_updated_line() {
        let long_org = "Very Long International Telecommunications Autonomous System Name Corporation Ltd";
        let buf = format_tooltip(&AppStatus::Protected(probe("DE", Some(long_org), None)));
        let text = decode_tip(&buf);
        assert!(text.contains("Org: "), "Expected Org line in: {text}");
        assert!(text.contains("..."), "Expected ellipsis in truncated Org: {text}");
        assert!(
            text.contains("Updated: 14:25:36 (84 ms)"),
            "Updated timestamp should be preserved when Org is truncated first: {text}"
        );
    }

    #[test]
    fn tooltip_never_splits_surrogate_pairs_on_emoji_and_cjk_org() {
        // Surrogate-pair emojis (2 UTF-16 code units each) mixed with CJK characters.
        let emoji_org = "🚀🌐🛡️🔒".repeat(25);
        let buf1 = format_tooltip(&AppStatus::Home(probe("RU", Some(&emoji_org), None)));
        let s1 = decode_tip(&buf1);
        assert!(s1.contains("Updated: 14:25:36 (84 ms)"));
        assert!(s1.contains("..."));

        let cjk_org = "東京通信株式会社ネットワークサービス".repeat(6);
        let buf2 = format_tooltip(&AppStatus::Protected(probe("JP", Some(&cjk_org), None)));
        let s2 = decode_tip(&buf2);
        assert!(s2.contains("Updated: 14:25:36 (84 ms)"));

        // Boundary stress test: emojis starting at odd and even UTF-16 offsets right around 127 units.
        for pad in 0..10 {
            let prefix = "A".repeat(pad);
            let err = format!("{prefix}{}", "🔥".repeat(80));
            let buf = format_tooltip(&AppStatus::Offline {
                last_error: err,
                updated_hms: "01:02:03".to_string(),
            });
            let decoded = decode_tip(&buf);
            assert!(decoded.contains("Updated: 01:02:03"));
        }

        // Direct encode_utf16_tip boundary test with 126 BMP chars + 1 supplementary emoji (total 128).
        let boundary = format!("{}{}", "X".repeat(126), "🚀");
        let buf3 = encode_utf16_tip(&boundary);
        let decoded3 = decode_tip(&buf3);
        assert_eq!(decoded3, "X".repeat(126));
    }

    #[test]
    fn dpi_icon_size_query_is_clamped_safely() {
        let size = query_tray_icon_size_px(HWND::default());
        assert!((16..=64).contains(&size), "Unexpected icon size: {size}");
    }
}
