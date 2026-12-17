# vpn-tray

Lightweight native Win32 system tray monitor that continuously detects your effective public egress IP and country code—accounting for direct connections, system HTTP/SOCKS5 proxies, PAC scripts, and split-tunnel VPNs.

## Features

- **Native Win32 Tray UI**: Pure Win32 `Shell_NotifyIconW` with procedural DPI-aware 32-bit BGRA status icons (`Checking`, `Home`, `Protected`, `Offline`) and Explorer `TaskbarCreated` recovery.
- **Event-Driven Detection**: Subscribes to Windows IP Helper notifications (`NotifyRouteChange2`, `NotifyIpInterfaceChange`, `NotifyUnicastIpAddressChange`), asynchronous `Internet Settings` registry proxy changes, and power / S0ix Modern Standby wakeups (`WM_POWERBROADCAST` + `RegisterPowerSettingNotification`).
- **Debounce & Backoff**: Trailing-edge debounce with max-wait starvation protection during route-table storms, silent periodic polling, and automatic offline retry backoff.
- **Proxy & Fake-IP Aware**: Reads `ProxyEnable`, `ProxyServer` (plain and composite `http=...;https=...;socks=...`), `ProxyOverride` bypass rules, and `AutoConfigURL` (PAC via WinHTTP). Maps SOCKS proxies to `socks5h://` so DNS resolves on the proxy side.
- **Fresh-Socket Probe Cascade**: Uses Schannel TLS via `native-tls`, disables HTTP Keep-Alive (`Connection: close`), caps response reads at 64 KB, enforces IPv4-only DNS with timeout guard on direct probes, and validates country codes strictly across multiple HTTPS endpoints plus optional custom endpoints and IPv6 leak checking.
- **Single Instance & Autostart**: Named mutex (`Local\VpnTrayMonitorMutex`) and optional `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` autostart toggle.

## Configuration

Settings are stored at:

```text
%APPDATA%\vpn-tray\config.json
```

(If `%APPDATA%` is unavailable, `vpn-tray` falls back to `config.json` next to the executable.)

On first run, a default `config.json` is created automatically:

```json
{
  "home_country": "RU",
  "custom_endpoints": [],
  "poll_interval_secs": 60,
  "debounce_ms": 700,
  "debounce_max_wait_ms": 2500,
  "probe_timeout_ms": 2500,
  "check_ipv6_leak": false,
  "enable_file_log": false
}
```

### Schema

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `home_country` | `string` | `"RU"` | Two-letter ISO 3166-1 alpha-2 country code considered "Home / Direct" (normalized to uppercase ASCII; invalid values or `"XX"` fall back to `"RU"`). |
| `custom_endpoints` | `string[]` | `[]` | Custom HTTPS/HTTP geo-IP URLs tried before the built-in cascade. Supports JSON (`ip`/`country`/`country_iso`/`country_code`) and `cdn-cgi/trace` formats. |
| `poll_interval_secs` | `u64` | `60` | Background silent refresh interval in seconds (clamped to `>= 10`). |
| `debounce_ms` | `u64` | `700` | Trailing-edge debounce delay for network/proxy change bursts in milliseconds (clamped to `>= 100`). |
| `debounce_max_wait_ms` | `u64` | `2500` | Maximum wait cap during continuous route-table changes in milliseconds (clamped to `>= debounce_ms`). |
| `probe_timeout_ms` | `u64` | `2500` | Per-endpoint DNS/connect/read timeout in milliseconds (clamped to `>= 500`). |
| `check_ipv6_leak` | `bool` | `false` | When `true` and protected via a direct route, probes IPv6 egress to detect IPv6 home-country leaks. |
| `enable_file_log` | `bool` | `false` | When `true`, also writes logs to `%APPDATA%\vpn-tray\vpn-tray.log` (rotated to `.old` at 512 KB) in addition to `OutputDebugStringW`. |

## CLI Smoke Test

Run a single proxy-detection and endpoint-cascade probe in the console without starting the tray UI:

```powershell
vpn-tray.exe --probe-once
```

Or with Cargo during development:

```powershell
cargo run -- --probe-once
```

Exit code `0` indicates a successful probe; exit code `1` indicates probe failure.

## Building

Release builds are configured with `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = true`, and `panic = "unwind"`.

### MinGW (`x86_64-pc-windows-gnu`, no Visual Studio required)

```powershell
cargo build --release --target x86_64-pc-windows-gnu
```

If `x86_64-pc-windows-gnu` is your default host toolchain:

```powershell
cargo build --release
```

Output binary: `target\release\vpn-tray.exe` (or `target\x86_64-pc-windows-gnu\release\vpn-tray.exe` when `--target` is passed explicitly).

### MSVC (`x86_64-pc-windows-msvc`, requires Visual Studio Build Tools)

```powershell
cargo build --release --target x86_64-pc-windows-msvc
```

Output binary: `target\x86_64-pc-windows-msvc\release\vpn-tray.exe`.

### Tests

```powershell
cargo test
```
