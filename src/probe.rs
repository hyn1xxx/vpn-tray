use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::logging::{local_hms, log_error, log_info};
use crate::proxy::{read_proxy_snapshot, resolve_proxy_for_url};
use crate::types::{normalize_country_code, AppConfig, ProbeResult, ProxySnapshot, ResolvedProxy};

const USER_AGENT: &str = "vpn-tray/0.1 (Windows)";
const MAX_RESPONSE_BYTES: u64 = 65_536;
const IPV6_LEAK_TIMEOUT_MS: u64 = 1500;
const MIN_PROBE_TIMEOUT_MS: u64 = 200;

const BUILTIN_ENDPOINTS: &[(&str, EndpointKind)] = &[
    ("https://ifconfig.co/json", EndpointKind::IfconfigCo),
    ("https://ipwho.is/", EndpointKind::IpWhoIs),
    ("https://ipinfo.io/json", EndpointKind::IpInfoIo),
    ("https://cloudflare.com/cdn-cgi/trace", EndpointKind::CloudflareTrace),
    ("https://api.ip.sb/geoip", EndpointKind::IpSb),
];

const IPV6_LEAK_ENDPOINTS: &[(&str, EndpointKind)] = &[
    ("https://cloudflare.com/cdn-cgi/trace", EndpointKind::CloudflareTrace),
    ("https://ifconfig.co/json", EndpointKind::IfconfigCo),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpFamily {
    V4Only,
    V6Only,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointKind {
    Auto,
    IfconfigCo,
    IpWhoIs,
    IpInfoIo,
    CloudflareTrace,
    IpSb,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedEndpoint {
    ip: String,
    country: String,
    org: Option<String>,
}

struct TimeoutFamilyResolver {
    family: IpFamily,
    timeout: Duration,
}

impl ureq::Resolver for TimeoutFamilyResolver {
    fn resolve(&self, netloc: &str) -> io::Result<Vec<SocketAddr>> {
        if let Ok(addr) = netloc.parse::<SocketAddr>() {
            if matches_family(&addr, self.family) {
                return Ok(vec![addr]);
            }
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("Literal address {netloc} does not match required IP family"),
            ));
        }

        let (tx, rx) = mpsc::sync_channel(1);
        let netloc_owned = netloc.to_string();
        std::thread::Builder::new()
            .name("vpn-tray-dns".to_string())
            .spawn(move || {
                let res = netloc_owned
                    .to_socket_addrs()
                    .map(|iter| iter.collect::<Vec<SocketAddr>>());
                let _ = tx.send(res);
            })
            .map_err(|e| io::Error::other(format!("Failed to spawn DNS worker thread: {e}")))?;

        let addrs = rx.recv_timeout(self.timeout).map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("DNS resolution timed out for {netloc}"),
            )
        })??;

        let filtered: Vec<SocketAddr> = addrs
            .into_iter()
            .filter(|sa| matches_family(sa, self.family))
            .collect();

        if filtered.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "No {} addresses found for {netloc}",
                    match self.family {
                        IpFamily::V4Only => "IPv4",
                        IpFamily::V6Only => "IPv6",
                    }
                ),
            ));
        }

        Ok(filtered)
    }
}

fn matches_family(addr: &SocketAddr, family: IpFamily) -> bool {
    match family {
        IpFamily::V4Only => addr.is_ipv4(),
        IpFamily::V6Only => addr.is_ipv6(),
    }
}

/// Runs an egress IP/country probe across custom and built-in endpoints,
/// obeying system proxy settings and optionally checking for IPv6 leaks.
pub fn run_probe(config: &AppConfig) -> Result<ProbeResult, String> {
    let snapshot = read_proxy_snapshot();
    let timeout_ms = config.probe_timeout_ms.max(MIN_PROBE_TIMEOUT_MS);

    let mut candidates: Vec<(String, EndpointKind)> = Vec::new();
    for raw in &config.custom_endpoints {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            candidates.push((trimmed.to_string(), EndpointKind::Auto));
        }
    }
    for &(url, kind) in BUILTIN_ENDPOINTS {
        candidates.push((url.to_string(), kind));
    }

    let mut errors: Vec<String> = Vec::new();
    let mut winning: Option<(ProbeResult, ResolvedProxy)> = None;

    for (url, kind) in &candidates {
        let proxy = resolve_proxy_for_url(url, &snapshot);
        let started = Instant::now();
        match probe_single_endpoint(url, *kind, &proxy, timeout_ms, Some(IpFamily::V4Only)) {
            Ok(parsed) => {
                let latency_ms = started.elapsed().as_millis() as u64;
                let result = ProbeResult {
                    ip: parsed.ip,
                    country: parsed.country,
                    org: parsed.org,
                    latency_ms,
                    endpoint: url.clone(),
                    updated_hms: local_hms(),
                    ipv6_leak: None,
                };
                winning = Some((result, proxy));
                break;
            }
            Err(err) => {
                let msg = format!("{url}: {err}");
                log_info(&format!("Probe endpoint failed ({msg})"));
                errors.push(msg);
            }
        }
    }

    let (mut result, winning_proxy) = match winning {
        Some(pair) => pair,
        None => {
            let summary = if errors.is_empty() {
                "No probe endpoints configured".to_string()
            } else {
                errors.join(" | ")
            };
            log_error(&format!("All probe endpoints failed: {summary}"));
            return Err(summary);
        }
    };

    let home_country = normalize_country_code(&config.home_country)
        .unwrap_or_else(|| config.home_country.trim().to_ascii_uppercase());

    if config.check_ipv6_leak
        && winning_proxy == ResolvedProxy::Direct
        && result.country != home_country
    {
        result.ipv6_leak = check_ipv6_leak(&snapshot, &home_country);
        if let Some(ref leak_cc) = result.ipv6_leak {
            log_info(&format!(
                "IPv6 leak detected: egress IPv6 country {leak_cc} matches home country {home_country}"
            ));
        }
    }

    log_info(&format!(
        "Probe succeeded: ip={} country={} latency={}ms endpoint={} proxy={:?}",
        result.ip, result.country, result.latency_ms, result.endpoint, winning_proxy
    ));

    Ok(result)
}

fn check_ipv6_leak(snapshot: &ProxySnapshot, home_country: &str) -> Option<String> {
    for &(url, kind) in IPV6_LEAK_ENDPOINTS {
        let proxy = resolve_proxy_for_url(url, snapshot);
        if proxy != ResolvedProxy::Direct {
            continue;
        }
        if let Ok(parsed) = probe_single_endpoint(
            url,
            kind,
            &ResolvedProxy::Direct,
            IPV6_LEAK_TIMEOUT_MS,
            Some(IpFamily::V6Only),
        ) {
            if parsed.country == home_country {
                return Some(parsed.country);
            }
            return None;
        }
    }
    None
}

fn probe_single_endpoint(
    url: &str,
    kind: EndpointKind,
    proxy: &ResolvedProxy,
    timeout_ms: u64,
    direct_ip_family: Option<IpFamily>,
) -> Result<ParsedEndpoint, String> {
    let agent = build_fresh_agent(proxy, timeout_ms, direct_ip_family)?;

    let response = match agent
        .get(url)
        .set("Connection", "close")
        .set("User-Agent", USER_AGENT)
        .set("Accept", "application/json, text/plain;q=0.9, */*;q=0.8")
        .call()
    {
        Ok(resp) => resp,
        Err(ureq::Error::Status(code, _resp)) => {
            return Err(format!("HTTP status {code}"));
        }
        Err(ureq::Error::Transport(transport)) => {
            return Err(format!("Transport error: {transport}"));
        }
    };

    let status = response.status();
    if status != 200 {
        return Err(format!("Unexpected HTTP status {status}"));
    }

    let body = read_capped_body(response)?;
    parse_endpoint_response(kind, &body)
}

fn build_fresh_agent(
    proxy: &ResolvedProxy,
    timeout_ms: u64,
    direct_ip_family: Option<IpFamily>,
) -> Result<ureq::Agent, String> {
    let timeout = Duration::from_millis(timeout_ms);
    let tls_connector = native_tls::TlsConnector::new()
        .map_err(|e| format!("Failed to initialize native TLS connector: {e}"))?;

    let mut builder = ureq::AgentBuilder::new()
        .max_idle_connections(0)
        .max_idle_connections_per_host(0)
        .user_agent(USER_AGENT)
        .tls_connector(Arc::new(tls_connector))
        .timeout(timeout)
        .timeout_connect(timeout)
        .timeout_read(timeout);

    match proxy {
        ResolvedProxy::Direct => {
            if let Some(family) = direct_ip_family {
                builder = builder.resolver(TimeoutFamilyResolver { family, timeout });
            }
        }
        ResolvedProxy::Http(proxy_url) => {
            let parsed_proxy = ureq::Proxy::new(proxy_url)
                .map_err(|e| format!("Invalid HTTP proxy configuration '{proxy_url}': {e}"))?;
            builder = builder.proxy(parsed_proxy);
        }
        ResolvedProxy::Socks5(proxy_url) => {
            // ureq 2.12 recognizes `socks5://` (not `socks5h://`) and sends domain names
            // to the SOCKS5 proxy for remote DNS resolution automatically.
            let ureq_url = proxy_url
                .strip_prefix("socks5h://")
                .map(|rest| format!("socks5://{rest}"))
                .unwrap_or_else(|| proxy_url.clone());
            let parsed_proxy = ureq::Proxy::new(&ureq_url)
                .map_err(|e| format!("Invalid SOCKS5 proxy configuration '{proxy_url}': {e}"))?;
            builder = builder.proxy(parsed_proxy);
        }
    }

    Ok(builder.build())
}

fn read_capped_body(response: ureq::Response) -> Result<String, String> {
    let mut reader = response.into_reader().take(MAX_RESPONSE_BYTES + 1);
    let mut buf = Vec::with_capacity(4096);
    reader
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading response body: {e}"))?;

    if buf.len() as u64 > MAX_RESPONSE_BYTES {
        return Err("Response exceeded 64 KB cap".to_string());
    }

    String::from_utf8(buf).map_err(|_| "Response body is not valid UTF-8".to_string())
}

fn parse_endpoint_response(kind: EndpointKind, body: &str) -> Result<ParsedEndpoint, String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err("Empty response body".to_string());
    }

    let lower_head = trimmed
        .chars()
        .take(256)
        .collect::<String>()
        .to_ascii_lowercase();
    if trimmed.starts_with('<')
        || lower_head.contains("<html")
        || lower_head.contains("<!doctype")
    {
        return Err("HTML response rejected (possible captive portal)".to_string());
    }

    match kind {
        EndpointKind::IfconfigCo => parse_ifconfig_co(trimmed),
        EndpointKind::IpWhoIs => parse_ipwhois(trimmed),
        EndpointKind::IpInfoIo => parse_ipinfo(trimmed),
        EndpointKind::CloudflareTrace => parse_cloudflare_trace(trimmed),
        EndpointKind::IpSb => parse_ipsb(trimmed),
        EndpointKind::Auto => parse_auto(trimmed),
    }
}

fn parse_auto(body: &str) -> Result<ParsedEndpoint, String> {
    if body.starts_with('{') {
        let v: Value =
            serde_json::from_str(body).map_err(|e| format!("Invalid JSON response: {e}"))?;
        if let Some(success) = v.get("success").and_then(Value::as_bool) {
            if !success {
                let msg = v
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("success=false");
                return Err(format!("Endpoint returned error: {msg}"));
            }
        }

        let ip_raw = json_non_empty_str(&v, "ip")
            .ok_or_else(|| "JSON missing valid 'ip' field".to_string())?;
        let country_raw = json_non_empty_str(&v, "country_iso")
            .or_else(|| json_non_empty_str(&v, "country_code"))
            .or_else(|| json_non_empty_str(&v, "country"))
            .ok_or_else(|| "JSON missing country field".to_string())?;

        let org = json_non_empty_str(&v, "asn_org")
            .or_else(|| {
                v.get("connection")
                    .and_then(|c| json_non_empty_str(c, "org").or_else(|| json_non_empty_str(c, "isp")))
            })
            .or_else(|| json_non_empty_str(&v, "org"))
            .or_else(|| json_non_empty_str(&v, "organization"))
            .or_else(|| json_non_empty_str(&v, "isp"))
            .map(str::to_string);

        validate_parsed(ip_raw, country_raw, org)
    } else {
        parse_cloudflare_trace(body)
    }
}

fn parse_ifconfig_co(body: &str) -> Result<ParsedEndpoint, String> {
    let v: Value = serde_json::from_str(body).map_err(|e| format!("Invalid JSON: {e}"))?;
    let ip_raw =
        json_non_empty_str(&v, "ip").ok_or_else(|| "ifconfig.co missing 'ip'".to_string())?;
    let country_raw = json_non_empty_str(&v, "country_iso")
        .ok_or_else(|| "ifconfig.co missing 'country_iso'".to_string())?;
    let org = json_non_empty_str(&v, "asn_org").map(str::to_string);
    validate_parsed(ip_raw, country_raw, org)
}

fn parse_ipwhois(body: &str) -> Result<ParsedEndpoint, String> {
    let v: Value = serde_json::from_str(body).map_err(|e| format!("Invalid JSON: {e}"))?;
    let success = v.get("success").and_then(Value::as_bool).unwrap_or(false);
    if !success {
        let msg = v
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("success != true");
        return Err(format!("ipwho.is rejected: {msg}"));
    }
    let ip_raw =
        json_non_empty_str(&v, "ip").ok_or_else(|| "ipwho.is missing 'ip'".to_string())?;
    let country_raw = json_non_empty_str(&v, "country_code")
        .ok_or_else(|| "ipwho.is missing 'country_code'".to_string())?;
    let org = v
        .get("connection")
        .and_then(|c| json_non_empty_str(c, "org").or_else(|| json_non_empty_str(c, "isp")))
        .map(str::to_string);
    validate_parsed(ip_raw, country_raw, org)
}

fn parse_ipinfo(body: &str) -> Result<ParsedEndpoint, String> {
    let v: Value = serde_json::from_str(body).map_err(|e| format!("Invalid JSON: {e}"))?;
    let ip_raw =
        json_non_empty_str(&v, "ip").ok_or_else(|| "ipinfo.io missing 'ip'".to_string())?;
    let country_raw = json_non_empty_str(&v, "country")
        .ok_or_else(|| "ipinfo.io missing 'country'".to_string())?;
    let org = json_non_empty_str(&v, "org").map(str::to_string);
    validate_parsed(ip_raw, country_raw, org)
}

fn parse_ipsb(body: &str) -> Result<ParsedEndpoint, String> {
    let v: Value = serde_json::from_str(body).map_err(|e| format!("Invalid JSON: {e}"))?;
    let ip_raw =
        json_non_empty_str(&v, "ip").ok_or_else(|| "api.ip.sb missing 'ip'".to_string())?;
    let country_raw = json_non_empty_str(&v, "country_code")
        .ok_or_else(|| "api.ip.sb missing 'country_code'".to_string())?;
    let org = json_non_empty_str(&v, "organization")
        .or_else(|| json_non_empty_str(&v, "isp"))
        .map(str::to_string);
    validate_parsed(ip_raw, country_raw, org)
}

fn parse_cloudflare_trace(body: &str) -> Result<ParsedEndpoint, String> {
    let mut ip_raw: Option<&str> = None;
    let mut loc_raw: Option<&str> = None;

    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            return Err("Invalid trace line without '='".to_string());
        };
        let key = key.trim();
        let val = val.trim();
        match key {
            "ip" if !val.is_empty() => ip_raw = Some(val),
            "loc" if !val.is_empty() => loc_raw = Some(val),
            _ => {}
        }
    }

    let ip_str = ip_raw.ok_or_else(|| "cdn-cgi/trace missing 'ip='".to_string())?;
    let loc_str = loc_raw.ok_or_else(|| "cdn-cgi/trace missing 'loc='".to_string())?;
    validate_parsed(ip_str, loc_str, None)
}

fn json_non_empty_str<'a>(obj: &'a Value, key: &str) -> Option<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn validate_parsed(
    raw_ip: &str,
    raw_country: &str,
    org: Option<String>,
) -> Result<ParsedEndpoint, String> {
    let parsed_ip: IpAddr = raw_ip
        .trim()
        .parse()
        .map_err(|_| format!("Invalid IP address '{}'", raw_ip.trim()))?;

    let country = normalize_country_code(raw_country)
        .ok_or_else(|| format!("Invalid ISO country code '{}'", raw_country.trim()))?;

    let clean_org = org
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    Ok(ParsedEndpoint {
        ip: parsed_ip.to_string(),
        country,
        org: clean_org,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    #[test]
    fn parses_all_five_builtin_endpoint_formats() {
        let ifconfig = parse_endpoint_response(
            EndpointKind::IfconfigCo,
            r#"{"ip":"185.220.101.5","country":"Netherlands","country_iso":"nl","asn_org":"Example Transit"}"#,
        )
        .unwrap();
        assert_eq!(ifconfig.ip, "185.220.101.5");
        assert_eq!(ifconfig.country, "NL");
        assert_eq!(ifconfig.org.as_deref(), Some("Example Transit"));

        let ipwhois = parse_endpoint_response(
            EndpointKind::IpWhoIs,
            r#"{"ip":"91.108.4.1","success":true,"country":"Germany","country_code":"de","connection":{"asn":1234,"org":"Hetzner","isp":"Hetzner Online"}}"#,
        )
        .unwrap();
        assert_eq!(ipwhois.ip, "91.108.4.1");
        assert_eq!(ipwhois.country, "DE");
        assert_eq!(ipwhois.org.as_deref(), Some("Hetzner"));

        let ipwhois_isp_fallback = parse_endpoint_response(
            EndpointKind::IpWhoIs,
            r#"{"ip":"91.108.4.2","success":true,"country_code":"FI","connection":{"org":"","isp":"Telia"}}"#,
        )
        .unwrap();
        assert_eq!(ipwhois_isp_fallback.org.as_deref(), Some("Telia"));

        let ipinfo = parse_endpoint_response(
            EndpointKind::IpInfoIo,
            r#"{"ip":"8.8.8.8","country":"us","org":"AS15169 Google LLC"}"#,
        )
        .unwrap();
        assert_eq!(ipinfo.ip, "8.8.8.8");
        assert_eq!(ipinfo.country, "US");
        assert_eq!(ipinfo.org.as_deref(), Some("AS15169 Google LLC"));

        let trace = parse_endpoint_response(
            EndpointKind::CloudflareTrace,
            "fl=114f\r\nh=cloudflare.com\r\nip=2a01:4f8:c17::1\r\nloc=fr\r\ntls=TLSv1.3\r\n",
        )
        .unwrap();
        assert_eq!(trace.ip, "2a01:4f8:c17::1");
        assert_eq!(trace.country, "FR");
        assert_eq!(trace.org, None);

        let ipsb = parse_endpoint_response(
            EndpointKind::IpSb,
            r#"{"ip":"1.0.0.1","country_code":"au","organization":"","isp":"Cloudflare Research"}"#,
        )
        .unwrap();
        assert_eq!(ipsb.ip, "1.0.0.1");
        assert_eq!(ipsb.country, "AU");
        assert_eq!(ipsb.org.as_deref(), Some("Cloudflare Research"));
    }

    #[test]
    fn custom_endpoint_auto_detects_json_and_trace_shapes() {
        let shape_ifconfig = parse_endpoint_response(
            EndpointKind::Auto,
            r#"{"ip":"198.51.100.1","country":"Netherlands","country_iso":"NL","asn_org":"AS64500"}"#,
        )
        .unwrap();
        assert_eq!(shape_ifconfig.country, "NL");
        assert_eq!(shape_ifconfig.org.as_deref(), Some("AS64500"));

        let shape_ipwhois = parse_endpoint_response(
            EndpointKind::Auto,
            r#"{"success":true,"ip":"198.51.100.2","country":"Sweden","country_code":"SE","connection":{"isp":"Bahnhof"}}"#,
        )
        .unwrap();
        assert_eq!(shape_ipwhois.country, "SE");
        assert_eq!(shape_ipwhois.org.as_deref(), Some("Bahnhof"));

        let shape_ipinfo = parse_endpoint_response(
            EndpointKind::Auto,
            r#"{"ip":"198.51.100.3","country":"JP","org":"AS2516 KDDI"}"#,
        )
        .unwrap();
        assert_eq!(shape_ipinfo.country, "JP");
        assert_eq!(shape_ipinfo.org.as_deref(), Some("AS2516 KDDI"));

        let shape_ipsb = parse_endpoint_response(
            EndpointKind::Auto,
            r#"{"ip":"198.51.100.4","country_code":"SG","organization":"DigitalOcean"}"#,
        )
        .unwrap();
        assert_eq!(shape_ipsb.country, "SG");
        assert_eq!(shape_ipsb.org.as_deref(), Some("DigitalOcean"));

        let shape_trace = parse_endpoint_response(
            EndpointKind::Auto,
            "ip=198.51.100.5\nloc=CH\ncolo=ZRH\n",
        )
        .unwrap();
        assert_eq!(shape_trace.ip, "198.51.100.5");
        assert_eq!(shape_trace.country, "CH");
        assert_eq!(shape_trace.org, None);

        assert!(parse_endpoint_response(
            EndpointKind::Auto,
            r#"{"success":false,"message":"rate limited"}"#
        )
        .is_err());
    }

    #[test]
    fn rejects_html_captive_portal_xx_t1_and_invalid_ip() {
        // HTML captive portal responses
        for kind in [
            EndpointKind::IfconfigCo,
            EndpointKind::CloudflareTrace,
            EndpointKind::Auto,
        ] {
            assert!(parse_endpoint_response(
                kind,
                "<!DOCTYPE html><html><body>Login Required</body></html>"
            )
            .is_err());
            assert!(parse_endpoint_response(kind, "<html><head></head></html>").is_err());
        }

        // ipwho.is success=false
        assert!(parse_endpoint_response(
            EndpointKind::IpWhoIs,
            r#"{"success":false,"ip":"1.2.3.4","country_code":"NL"}"#
        )
        .is_err());

        // "XX", "T1", non-2-letter, numeric country codes
        for bad_cc in ["XX", "xx", "T1", "12", "USA", "N", ""] {
            let payload = format!(r#"{{"ip":"1.2.3.4","country":"{bad_cc}"}}"#);
            assert!(
                parse_endpoint_response(EndpointKind::IpInfoIo, &payload).is_err(),
                "expected country '{bad_cc}' to be rejected"
            );
            let trace = format!("ip=1.2.3.4\nloc={bad_cc}\n");
            assert!(
                parse_endpoint_response(EndpointKind::CloudflareTrace, &trace).is_err(),
                "expected trace loc '{bad_cc}' to be rejected"
            );
        }

        // Invalid IP addresses
        for bad_ip in ["not-an-ip", "999.999.999.999", "", "1.2.3"] {
            let payload = format!(r#"{{"ip":"{bad_ip}","country":"NL"}}"#);
            assert!(
                parse_endpoint_response(EndpointKind::IpInfoIo, &payload).is_err(),
                "expected ip '{bad_ip}' to be rejected"
            );
        }
    }

    #[test]
    fn enforces_64kb_cap_and_rejects_non_200_http_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            // Request 1: HTTP 429 error
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf);
                let req_str = String::from_utf8_lossy(&req_buf);
                assert!(req_str.to_ascii_lowercase().contains("connection: close"));
                assert!(req_str.contains(USER_AGENT));
                let resp = "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 4\r\nConnection: close\r\n\r\nwait";
                let _ = stream.write_all(resp.as_bytes());
            }

            // Request 2: Oversized (> 64 KB) body
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf);
                let big_pad = "a".repeat(70_000);
                let body = format!(r#"{{"ip":"1.2.3.4","country":"NL","org":"{big_pad}"}}"#);
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(body.as_bytes());
            }

            // Request 3: Valid JSON response
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf);
                let body = r#"{"ip":"203.0.113.99","country":"NL","org":"AS123 Test"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let url = format!("http://{addr}/probe");

        let err_429 = probe_single_endpoint(
            &url,
            EndpointKind::Auto,
            &ResolvedProxy::Direct,
            2000,
            Some(IpFamily::V4Only),
        );
        assert!(err_429.is_err());

        let err_big = probe_single_endpoint(
            &url,
            EndpointKind::Auto,
            &ResolvedProxy::Direct,
            2000,
            Some(IpFamily::V4Only),
        );
        assert!(err_big.is_err());
        assert!(err_big.unwrap_err().contains("64 KB"));

        let ok = probe_single_endpoint(
            &url,
            EndpointKind::Auto,
            &ResolvedProxy::Direct,
            2000,
            Some(IpFamily::V4Only),
        )
        .unwrap();
        assert_eq!(ok.ip, "203.0.113.99");
        assert_eq!(ok.country, "NL");
        assert_eq!(ok.org.as_deref(), Some("AS123 Test"));

        server.join().unwrap();
    }

    #[test]
    fn builds_fresh_agent_for_direct_http_and_socks5h_proxies() {
        assert!(build_fresh_agent(&ResolvedProxy::Direct, 1000, Some(IpFamily::V4Only)).is_ok());
        assert!(build_fresh_agent(
            &ResolvedProxy::Http("http://127.0.0.1:7890".to_string()),
            1000,
            None
        )
        .is_ok());
        assert!(build_fresh_agent(
            &ResolvedProxy::Socks5("socks5h://127.0.0.1:7891".to_string()),
            1000,
            None
        )
        .is_ok());
    }

    #[test]
    fn custom_resolver_filters_ipv4_and_ipv6_strictly() {
        use ureq::Resolver;

        let v4_res = TimeoutFamilyResolver {
            family: IpFamily::V4Only,
            timeout: Duration::from_millis(500),
        };
        let v4_addrs = v4_res.resolve("127.0.0.1:443").unwrap();
        assert!(v4_addrs.iter().all(|a| a.is_ipv4()));
        assert!(v4_res.resolve("[::1]:443").is_err());

        let v6_res = TimeoutFamilyResolver {
            family: IpFamily::V6Only,
            timeout: Duration::from_millis(500),
        };
        let v6_addrs = v6_res.resolve("[::1]:443").unwrap();
        assert!(v6_addrs.iter().all(|a| a.is_ipv6()));
        assert!(v6_res.resolve("127.0.0.1:443").is_err());
    }
}
