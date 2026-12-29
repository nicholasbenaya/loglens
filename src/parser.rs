use std::fmt;

use chrono::{DateTime, FixedOffset, NaiveDate, NaiveDateTime};
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer};

pub const MAX_LINE_BYTES: usize = 64 * 1024;
const MIN_EPOCH_SEC: i64 = -62_135_596_800; // 0001-01-01T00:00:00Z
const MAX_EPOCH_SEC: i64 = 253_402_300_799; // 9999-12-31T23:59:59Z

#[derive(Debug, Clone, PartialEq)]
pub struct LogRecord {
    pub timestamp_sec: i64,
    pub client_ip: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub latency_ms: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineOutcome {
    Empty,
    Malformed,
}

pub fn split_into_chunks(bytes: &[u8], target_chunks: usize) -> Vec<&[u8]> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let chunks_count = target_chunks.max(1);
    let step = (bytes.len() / chunks_count).max(1);
    let mut chunks = Vec::with_capacity(chunks_count);
    let mut start = 0;

    while start < bytes.len() {
        if chunks.len() + 1 >= chunks_count || start + step >= bytes.len() {
            chunks.push(&bytes[start..]);
            break;
        }
        match bytes[start + step..].iter().position(|&b| b == b'\n') {
            Some(offset) => {
                let end = start + step + offset + 1;
                chunks.push(&bytes[start..end]);
                start = end;
            }
            None => {
                chunks.push(&bytes[start..]);
                break;
            }
        }
    }

    chunks
}

pub fn parse_line(raw: &[u8]) -> Result<LogRecord, LineOutcome> {
    let trimmed = trim_ascii(raw);
    if trimmed.is_empty() {
        return Err(LineOutcome::Empty);
    }
    if trimmed.len() > MAX_LINE_BYTES {
        return Err(LineOutcome::Malformed);
    }

    if trimmed.first() == Some(&b'{') {
        parse_json_line(trimmed).ok_or(LineOutcome::Malformed)
    } else {
        parse_nginx_line(trimmed).ok_or(LineOutcome::Malformed)
    }
}

fn trim_ascii(bytes: &[u8]) -> &[u8] {
    let Some(first) = bytes.iter().position(|b| !b.is_ascii_whitespace()) else {
        return &[];
    };
    let last = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .unwrap_or(first);
    &bytes[first..=last]
}

pub fn normalize_ip(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s == "-" || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((ipv6, _port)) = rest.split_once("]:") {
            return (!ipv6.is_empty()).then(|| ipv6.to_string());
        }
        if let Some(ipv6) = rest.strip_suffix(']') {
            return (!ipv6.is_empty()).then(|| ipv6.to_string());
        }
    }
    let colon_count = s.bytes().filter(|&b| b == b':').count();
    if colon_count == 1 {
        if let Some((host, port)) = s.split_once(':') {
            if !host.is_empty() && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
                return Some(host.to_string());
            }
        }
    }
    Some(s.to_string())
}

pub fn normalize_path(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return "/".to_string();
    }
    let without_origin = if let Some(after_scheme) = s
        .strip_prefix("http://")
        .or_else(|| s.strip_prefix("https://"))
    {
        match after_scheme.find('/') {
            Some(idx) => &after_scheme[idx..],
            None => "/",
        }
    } else {
        s
    };

    let end = without_origin
        .find(['?', '#'])
        .unwrap_or(without_origin.len());
    let clean = &without_origin[..end];
    if clean.is_empty() {
        "/".to_string()
    } else {
        clean.to_string()
    }
}

fn is_valid_method(method: &str) -> bool {
    !method.is_empty()
        && method.len() <= 16
        && method
            .bytes()
            .all(|b| b.is_ascii_alphabetic() || b == b'_')
}

fn normalize_epoch_i128(val: i128) -> Option<i64> {
    let abs = val.unsigned_abs();
    let secs = if abs >= 1_000_000_000_000_000_000 {
        val.div_euclid(1_000_000_000)
    } else if abs >= 1_000_000_000_000_000 {
        val.div_euclid(1_000_000)
    } else if abs >= 100_000_000_000 {
        val.div_euclid(1_000)
    } else {
        val
    };
    let secs = i64::try_from(secs).ok()?;
    (MIN_EPOCH_SEC..=MAX_EPOCH_SEC).contains(&secs).then_some(secs)
}

fn normalize_epoch_number(val: f64) -> Option<i64> {
    if !val.is_finite() {
        return None;
    }
    let abs = val.abs();
    let secs = if abs >= 1e18 {
        val / 1e9
    } else if abs >= 1e15 {
        val / 1e6
    } else if abs >= 1e11 {
        val / 1e3
    } else {
        val
    };
    let floored = secs.floor();
    if !floored.is_finite() || floored < MIN_EPOCH_SEC as f64 || floored > MAX_EPOCH_SEC as f64 {
        return None;
    }
    Some(floored as i64)
}

fn parse_timestamp_str(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(ts) = parse_clf_timestamp_fast(s) {
        return Some(ts);
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.timestamp());
    }
    if let Ok(dt) = DateTime::parse_from_str(s, "%d/%b/%Y:%H:%M:%S %z") {
        return Some(dt.timestamp());
    }
    for fmt_str in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(s, fmt_str) {
            return Some(ndt.and_utc().timestamp());
        }
    }
    if let Ok(int_val) = s.parse::<i128>() {
        return normalize_epoch_i128(int_val);
    }
    if let Ok(num) = s.parse::<f64>() {
        return normalize_epoch_number(num);
    }
    None
}

// Fast path for Nginx "%d/%b/%Y:%H:%M:%S %z" (e.g. "10/Oct/2026:13:55:36 +0000")
fn parse_clf_timestamp_fast(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 26 || b[2] != b'/' || b[6] != b'/' || b[11] != b':' || b[14] != b':' || b[17] != b':' || b[20] != b' ' {
        return None;
    }
    let day = parse_u32_digits(&b[0..2])?;
    let month = match &b[3..6] {
        b"Jan" => 1,
        b"Feb" => 2,
        b"Mar" => 3,
        b"Apr" => 4,
        b"May" => 5,
        b"Jun" => 6,
        b"Jul" => 7,
        b"Aug" => 8,
        b"Sep" => 9,
        b"Oct" => 10,
        b"Nov" => 11,
        b"Dec" => 12,
        _ => return None,
    };
    let year = parse_u32_digits(&b[7..11])? as i32;
    let hour = parse_u32_digits(&b[12..14])?;
    let min = parse_u32_digits(&b[15..17])?;
    let sec = parse_u32_digits(&b[18..20])?;

    let sign = match b[21] {
        b'+' => 1i32,
        b'-' => -1i32,
        _ => return None,
    };
    let tz_h = parse_u32_digits(&b[22..24])? as i32;
    let tz_m = parse_u32_digits(&b[24..26])? as i32;
    if tz_h > 23 || tz_m > 59 {
        return None;
    }
    let offset_secs = sign * (tz_h * 3600 + tz_m * 60);
    let offset = FixedOffset::east_opt(offset_secs)?;
    let naive = NaiveDate::from_ymd_opt(year, month, day)?.and_hms_opt(hour, min, sec)?;
    naive.and_local_timezone(offset).single().map(|dt| dt.timestamp())
}

fn parse_u32_digits(bytes: &[u8]) -> Option<u32> {
    let mut acc = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + (b - b'0') as u32;
    }
    Some(acc)
}

#[derive(Clone, Copy)]
enum DurationUnit {
    Milliseconds,
    Seconds,
}

fn parse_duration_str(raw: &str, default_unit: DurationUnit) -> Option<f64> {
    let s = raw.trim().trim_matches('"');
    if s.is_empty() || s == "-" {
        return None;
    }
    let (num_part, multiplier) = if let Some(v) = s.strip_suffix("ms") {
        (v, 1.0)
    } else if let Some(v) = s.strip_suffix("us").or_else(|| s.strip_suffix("µs")) {
        (v, 0.001)
    } else if let Some(v) = s.strip_suffix("ns") {
        (v, 0.000_001)
    } else if let Some(v) = s.strip_suffix('s') {
        (v, 1000.0)
    } else {
        let mult = match default_unit {
            DurationUnit::Milliseconds => 1.0,
            DurationUnit::Seconds => 1000.0,
        };
        (s, mult)
    };
    let val = num_part.trim().parse::<f64>().ok()?;
    let scaled = val * multiplier;
    if val >= 0.0 && scaled.is_finite() && scaled >= 0.0 {
        Some(scaled)
    } else {
        None
    }
}

#[derive(Debug, Clone)]
enum JsonScalar {
    Int(i64),
    Uint(u64),
    Float(f64),
    Str(String),
}

impl<'de> Deserialize<'de> for JsonScalar {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ScalarVisitor;

        impl<'de> Visitor<'de> for ScalarVisitor {
            type Value = JsonScalar;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string or number")
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(JsonScalar::Int(v))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(JsonScalar::Uint(v))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                Ok(JsonScalar::Float(v))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(JsonScalar::Str(v.to_string()))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(JsonScalar::Str(v))
            }
        }

        deserializer.deserialize_any(ScalarVisitor)
    }
}

impl JsonScalar {
    fn to_timestamp_sec(&self) -> Option<i64> {
        match self {
            JsonScalar::Int(v) => normalize_epoch_i128(*v as i128),
            JsonScalar::Uint(v) => normalize_epoch_i128(*v as i128),
            JsonScalar::Float(v) => normalize_epoch_number(*v),
            JsonScalar::Str(s) => parse_timestamp_str(s),
        }
    }

    fn to_status(&self) -> Option<u16> {
        let code = match self {
            JsonScalar::Int(v) => u16::try_from(*v).ok()?,
            JsonScalar::Uint(v) => u16::try_from(*v).ok()?,
            JsonScalar::Float(v) => {
                if *v >= 100.0 && *v <= 599.0 && v.fract() == 0.0 {
                    *v as u16
                } else {
                    return None;
                }
            }
            JsonScalar::Str(s) => s.trim().parse::<u16>().ok()?,
        };
        (100..=599).contains(&code).then_some(code)
    }

    fn to_duration_ms(&self, default_unit: DurationUnit) -> Option<f64> {
        let mult = match default_unit {
            DurationUnit::Milliseconds => 1.0,
            DurationUnit::Seconds => 1000.0,
        };
        match self {
            JsonScalar::Int(v) if *v >= 0 => {
                let scaled = *v as f64 * mult;
                scaled.is_finite().then_some(scaled)
            }
            JsonScalar::Uint(v) => {
                let scaled = *v as f64 * mult;
                scaled.is_finite().then_some(scaled)
            }
            JsonScalar::Float(v) if *v >= 0.0 => {
                let scaled = *v * mult;
                scaled.is_finite().then_some(scaled)
            }
            JsonScalar::Str(s) => parse_duration_str(s, default_unit),
            _ => None,
        }
    }
}

// Separate optional fields prevent serde duplicate-field rejections when logs carry multiple aliases.
#[derive(Default, Deserialize)]
struct RawJsonLog {
    timestamp: Option<JsonScalar>,
    ts: Option<JsonScalar>,
    time: Option<JsonScalar>,
    #[serde(rename = "@timestamp")]
    at_timestamp: Option<JsonScalar>,

    client_ip: Option<String>,
    remote_addr: Option<String>,
    ip: Option<String>,

    method: Option<String>,
    http_method: Option<String>,
    request_method: Option<String>,

    path: Option<String>,
    uri: Option<String>,
    url: Option<String>,
    request_uri: Option<String>,
    request: Option<String>,

    status: Option<JsonScalar>,
    status_code: Option<JsonScalar>,

    latency_ms: Option<JsonScalar>,
    duration_ms: Option<JsonScalar>,
    request_time: Option<JsonScalar>,
}

fn parse_json_line(bytes: &[u8]) -> Option<LogRecord> {
    let raw: RawJsonLog = serde_json::from_slice(bytes).ok()?;

    let timestamp_sec = raw
        .timestamp
        .as_ref()
        .and_then(JsonScalar::to_timestamp_sec)
        .or_else(|| raw.ts.as_ref().and_then(JsonScalar::to_timestamp_sec))
        .or_else(|| raw.time.as_ref().and_then(JsonScalar::to_timestamp_sec))
        .or_else(|| raw.at_timestamp.as_ref().and_then(JsonScalar::to_timestamp_sec))?;

    let client_ip = raw
        .client_ip
        .as_deref()
        .and_then(normalize_ip)
        .or_else(|| raw.remote_addr.as_deref().and_then(normalize_ip))
        .or_else(|| raw.ip.as_deref().and_then(normalize_ip))?;

    let (req_method, req_path) = match raw.request.as_deref() {
        Some(req_line) => parse_request_line(req_line)
            .map(|(m, p)| (Some(m), Some(p)))
            .unwrap_or((None, None)),
        None => (None, None),
    };

    let method_raw = raw
        .method
        .as_deref()
        .or(raw.http_method.as_deref())
        .or(raw.request_method.as_deref())
        .or(req_method.as_deref())?
        .trim();
    if !is_valid_method(method_raw) {
        return None;
    }
    let method = method_raw.to_ascii_uppercase();

    let path_raw = raw
        .path
        .as_deref()
        .or(raw.uri.as_deref())
        .or(raw.url.as_deref())
        .or(raw.request_uri.as_deref())
        .or(req_path.as_deref())?;
    let path = normalize_path(path_raw);

    let status = raw
        .status
        .as_ref()
        .and_then(JsonScalar::to_status)
        .or_else(|| raw.status_code.as_ref().and_then(JsonScalar::to_status))?;

    let latency_ms = raw
        .latency_ms
        .as_ref()
        .and_then(|v| v.to_duration_ms(DurationUnit::Milliseconds))
        .or_else(|| {
            raw.duration_ms
                .as_ref()
                .and_then(|v| v.to_duration_ms(DurationUnit::Milliseconds))
        })
        .or_else(|| {
            raw.request_time
                .as_ref()
                .and_then(|v| v.to_duration_ms(DurationUnit::Seconds))
        });

    Some(LogRecord {
        timestamp_sec,
        client_ip,
        method,
        path,
        status,
        latency_ms,
    })
}

fn parse_request_line(req: &str) -> Option<(String, String)> {
    let mut parts = req.split_ascii_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    if !is_valid_method(method) {
        return None;
    }
    if let Some(proto) = parts.next() {
        if !proto.starts_with("HTTP/") {
            return None;
        }
    }
    Some((method.to_ascii_uppercase(), normalize_path(target)))
}

fn parse_nginx_line(bytes: &[u8]) -> Option<LogRecord> {
    let line = std::str::from_utf8(bytes).ok()?.trim();

    let (ip_token, rest) = split_first_ws(line)?;
    let client_ip = normalize_ip(ip_token)?;

    let first_quote = rest.find('"');
    let open_bracket = rest.find('[')?;
    if let Some(q) = first_quote {
        if open_bracket > q {
            return None;
        }
    }
    let after_open = &rest[open_bracket + 1..];
    let close_bracket = after_open.find(']')?;
    let ts_str = &after_open[..close_bracket];
    let timestamp_sec = parse_timestamp_str(ts_str)?;

    let after_ts = after_open[close_bracket + 1..].trim_start();
    let (req_str, after_req) = consume_quoted(after_ts)?;
    let (method, path) = parse_request_line(req_str)?;

    let after_req = after_req.trim_start();
    let (status_tok, after_status) = split_first_ws(after_req)?;
    let status = status_tok.parse::<u16>().ok()?;
    if !(100..=599).contains(&status) {
        return None;
    }

    let after_status = after_status.trim_start();
    let (bytes_tok, tail) = match split_first_ws(after_status) {
        Some((tok, rem)) => (tok, rem.trim_start()),
        None => (after_status, ""),
    };
    if bytes_tok.is_empty() || (bytes_tok != "-" && !bytes_tok.bytes().all(|b| b.is_ascii_digit())) {
        return None;
    }

    let latency_ms = parse_nginx_tail_latency(tail);

    Some(LogRecord {
        timestamp_sec,
        client_ip,
        method,
        path,
        status,
        latency_ms,
    })
}

fn split_first_ws(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    if s.is_empty() {
        return None;
    }
    match s.find(|c: char| c.is_ascii_whitespace()) {
        Some(idx) => Some((&s[..idx], &s[idx..])),
        None => Some((s, "")),
    }
}

fn consume_quoted(s: &str) -> Option<(&str, &str)> {
    let inner = s.strip_prefix('"')?;
    let mut escaped = false;
    for (idx, b) in inner.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            return Some((&inner[..idx], &inner[idx + 1..]));
        }
    }
    None
}

fn parse_nginx_tail_latency(mut tail: &str) -> Option<f64> {
    let mut quoted_seen = 0usize;
    let mut bare_latency = None;

    while !tail.is_empty() {
        tail = tail.trim_start();
        if tail.is_empty() {
            break;
        }
        if tail.starts_with('"') {
            let (q_val, rem) = consume_quoted(tail)?;
            quoted_seen += 1;
            if quoted_seen >= 3 && bare_latency.is_none() {
                bare_latency = parse_duration_str(q_val, DurationUnit::Seconds);
            }
            tail = rem;
            continue;
        }

        let (tok, rem) = match split_first_ws(tail) {
            Some((t, r)) => (t, r),
            None => break,
        };
        tail = rem;

        if let Some(val) = tok
            .strip_prefix("rt=")
            .or_else(|| tok.strip_prefix("request_time="))
        {
            if let Some(ms) = parse_duration_str(val, DurationUnit::Seconds) {
                return Some(ms);
            }
        } else if let Some(val) = tok
            .strip_prefix("latency_ms=")
            .or_else(|| tok.strip_prefix("duration_ms="))
        {
            if let Some(ms) = parse_duration_str(val, DurationUnit::Milliseconds) {
                return Some(ms);
            }
        } else if bare_latency.is_none() && tok != "-" {
            bare_latency = parse_duration_str(tok, DurationUnit::Seconds);
        }
    }

    bare_latency
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nginx_combined_and_latency_variants() {
        let plain = br#"192.168.1.10 - - [10/Oct/2026:13:55:36 +0000] "GET /api/items?page=2&limit=50 HTTP/1.1" 200 1024 "-" "Mozilla/5.0""#;
        let rec = parse_line(plain).expect("valid nginx line");
        assert_eq!(rec.client_ip, "192.168.1.10");
        assert_eq!(rec.method, "GET");
        assert_eq!(rec.path, "/api/items");
        assert_eq!(rec.status, 200);
        assert_eq!(rec.latency_ms, None);

        let trailing_float = br#"10.0.0.4 - admin [10/Oct/2026:13:55:37 +0000] "POST /api/login HTTP/1.1" 401 128 "-" "curl/8.5.0" 0.042"#;
        let rec2 = parse_line(trailing_float).expect("valid nginx with float rt");
        assert_eq!(rec2.status, 401);
        assert!((rec2.latency_ms.unwrap() - 42.0).abs() < 1e-6);

        let kv_rt = br#"10.0.0.5 - - [10/Oct/2026:13:55:38 +0000] "GET /health HTTP/2.0" 200 15 "-" "kube-probe" rt=0.005 uct="0.001""#;
        let rec3 = parse_line(kv_rt).expect("valid nginx with rt=");
        assert!((rec3.latency_ms.unwrap() - 5.0).abs() < 1e-6);

        let kv_request_time = br#"10.0.0.5 - - [10/Oct/2026:13:55:39 -0700] "DELETE /api/items/9 HTTP/1.1" 503 45 "-" "agent" request_time=1.250"#;
        let rec4 = parse_line(kv_request_time).expect("valid nginx with request_time=");
        assert_eq!(rec4.status, 503);
        assert!((rec4.latency_ms.unwrap() - 1250.0).abs() < 1e-6);
    }

    #[test]
    fn parses_aegis_json_and_aliases() {
        let primary = br#"{"timestamp":"2026-10-10T13:55:36Z","client_ip":"203.0.113.7","method":"GET","path":"/api/orders?status=open","status":200,"latency_ms":18.5}"#;
        let rec = parse_line(primary).expect("primary json");
        assert_eq!(rec.timestamp_sec, 1_791_640_536);
        assert_eq!(rec.client_ip, "203.0.113.7");
        assert_eq!(rec.method, "GET");
        assert_eq!(rec.path, "/api/orders");
        assert_eq!(rec.status, 200);
        assert_eq!(rec.latency_ms, Some(18.5));

        let aliased = br#"{"ts":1791640537123,"remote_addr":"198.51.100.42:53412","method":"post","uri":"https://proxy.local/auth/token?grant=code","status_code":"403","duration_ms":7.25,"path":"/auth/token?dup=1"}"#;
        let rec2 = parse_line(aliased).expect("aliased json with duplicate path/uri keys");
        assert_eq!(rec2.timestamp_sec, 1_791_640_537);
        assert_eq!(rec2.client_ip, "198.51.100.42");
        assert_eq!(rec2.method, "POST");
        assert_eq!(rec2.path, "/auth/token");
        assert_eq!(rec2.status, 403);
        assert_eq!(rec2.latency_ms, Some(7.25));

        let req_time_sec = br#"{"time":1791640538,"ip":"[::1]:8080","request":"GET /.env HTTP/1.1","status":404,"request_time":0.015}"#;
        let rec3 = parse_line(req_time_sec).expect("json with request_time in seconds");
        assert_eq!(rec3.client_ip, "::1");
        assert_eq!(rec3.path, "/.env");
        assert_eq!(rec3.status, 404);
        assert!((rec3.latency_ms.unwrap() - 15.0).abs() < 1e-6);
    }

    #[test]
    fn handles_malformed_and_empty_lines_safely() {
        assert_eq!(parse_line(b"   \r\n "), Err(LineOutcome::Empty));
        assert_eq!(parse_line(b"{\"broken_json\": true"), Err(LineOutcome::Malformed));
        assert_eq!(parse_line(b"not a valid log line at all"), Err(LineOutcome::Malformed));
        assert_eq!(
            parse_line(br#"127.0.0.1 - - [10/Oct/2026:13:55:36 +0000] "GET / HTTP/1.1" 999 10"#),
            Err(LineOutcome::Malformed)
        );
    }

    #[test]
    fn chunk_splitting_preserves_every_line_across_boundaries() {
        let sample = b"127.0.0.1 - - [10/Oct/2026:13:55:36 +0000] \"GET /a HTTP/1.1\" 200 10\r\n\
{\"ts\":1791640537,\"ip\":\"1.2.3.4\",\"method\":\"GET\",\"path\":\"/b\",\"status\":201,\"latency_ms\":3.2}\n\
127.0.0.1 - - [10/Oct/2026:13:55:38 +0000] \"POST /c HTTP/1.1\" 500 0";

        for n in [1, 2, 3, 5, 19, 128] {
            let chunks = split_into_chunks(sample, n);
            let rebuilt: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
            assert_eq!(rebuilt, sample);

            let parsed_count: usize = chunks
                .iter()
                .map(|chunk| {
                    chunk
                        .split(|&b| b == b'\n')
                        .filter_map(|line| parse_line(line).ok())
                        .count()
                })
                .sum();
            assert_eq!(parsed_count, 3, "mismatch for target_chunks={n}");
        }
    }

    #[test]
    fn rejects_oversized_lines_invalid_utf8_and_control_char_ips() {
        let mut huge_nginx = br#"127.0.0.1 - - [10/Oct/2026:13:55:36 +0000] "GET /"#.to_vec();
        huge_nginx.resize(MAX_LINE_BYTES + 1, b'a');
        huge_nginx.extend_from_slice(br#" HTTP/1.1" 200 10"#);
        assert_eq!(parse_line(&huge_nginx), Err(LineOutcome::Malformed));

        let bad_utf8_ip = b"\xff\xfe - - [10/Oct/2026:13:55:36 +0000] \"GET / HTTP/1.1\" 200 10";
        assert_eq!(parse_line(bad_utf8_ip), Err(LineOutcome::Malformed));

        let ansi_ip = br#"{"timestamp":1791640536,"client_ip":"\u001b[31m1.2.3.4","method":"GET","path":"/","status":200}"#;
        assert_eq!(parse_line(ansi_ip), Err(LineOutcome::Malformed));
        assert_eq!(normalize_ip("1.2.3.4 extra"), None);
    }

    #[test]
    fn handles_epoch_precision_and_overflowing_durations() {
        let ns_json = br#"{"ts":1791640536999999999,"ip":"1.2.3.4","method":"GET","path":"/","status":200}"#;
        assert_eq!(parse_line(ns_json).unwrap().timestamp_sec, 1_791_640_536);

        let huge_ts = br#"{"ts":1e30,"ip":"1.2.3.4","method":"GET","path":"/","status":200}"#;
        assert_eq!(parse_line(huge_ts), Err(LineOutcome::Malformed));
        let neg_huge_ts = br#"{"ts":-1e30,"ip":"1.2.3.4","method":"GET","path":"/","status":200}"#;
        assert_eq!(parse_line(neg_huge_ts), Err(LineOutcome::Malformed));

        let inf_req_time = br#"{"ts":1791640536,"ip":"1.2.3.4","method":"GET","path":"/","status":200,"request_time":1e308}"#;
        assert_eq!(parse_line(inf_req_time).unwrap().latency_ms, None);
        assert_eq!(parse_duration_str("1e308s", DurationUnit::Seconds), None);
    }
}
