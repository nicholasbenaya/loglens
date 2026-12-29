use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::parser::LogRecord;

// shortcut: cap per-IP distinct path set at 4096 entries, switch to HyperLogLog if exact high-cardinality tracking is needed
const MAX_TRACKED_PATHS_PER_IP: usize = 4096;

#[derive(Debug, Clone)]
pub struct AnalysisConfig {
    pub top: usize,
    pub window_secs: u64,
    pub burst_threshold: u64,
    pub brute_threshold: u64,
    pub scan_threshold: u64,
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        Self {
            top: 10,
            window_secs: 10,
            burst_threshold: 20,
            brute_threshold: 15,
            scan_threshold: 25,
        }
    }
}

#[derive(Debug, Default)]
pub struct EndpointAcc {
    pub count: u64,
    pub latencies_ms: Vec<f64>,
}

#[derive(Debug, Default)]
pub struct IpAcc {
    pub total_requests: u64,
    pub auth_failures: u64,
    pub auth_route_failures: u64,
    pub not_found_count: u64,
    pub client_error_count: u64,
    pub sensitive_probe_hits: u64,
    pub distinct_paths: HashSet<String>,
}

#[derive(Debug, Default)]
pub struct ChunkAcc {
    pub total_requests: u64,
    pub malformed_lines: u64,
    pub per_sec_requests: HashMap<i64, u64>,
    pub per_sec_5xx: HashMap<i64, u64>,
    pub endpoints: HashMap<String, EndpointAcc>,
    pub ips: HashMap<String, IpAcc>,
}

impl ChunkAcc {
    pub fn record(&mut self, entry: LogRecord) {
        self.total_requests += 1;
        *self.per_sec_requests.entry(entry.timestamp_sec).or_insert(0) += 1;
        if (500..=599).contains(&entry.status) {
            *self.per_sec_5xx.entry(entry.timestamp_sec).or_insert(0) += 1;
        }

        let endpoint_key = format!("{} {}", entry.method, entry.path);
        let ep = self.endpoints.entry(endpoint_key).or_default();
        ep.count += 1;
        if let Some(ms) = entry.latency_ms {
            if ms.is_finite() && ms >= 0.0 {
                ep.latencies_ms.push(ms);
            }
        }

        let ip_acc = self.ips.entry(entry.client_ip).or_default();
        ip_acc.total_requests += 1;
        if matches!(entry.status, 401 | 403) {
            ip_acc.auth_failures += 1;
            if is_auth_path(&entry.path) {
                ip_acc.auth_route_failures += 1;
            }
        }
        if entry.status == 404 {
            ip_acc.not_found_count += 1;
        }
        if (400..=499).contains(&entry.status) {
            ip_acc.client_error_count += 1;
        }
        if is_sensitive_probe_path(&entry.path) {
            ip_acc.sensitive_probe_hits += 1;
        }
        if ip_acc.distinct_paths.len() < MAX_TRACKED_PATHS_PER_IP {
            ip_acc.distinct_paths.insert(entry.path);
        }
    }

    pub fn merge(mut self, other: Self) -> Self {
        self.total_requests += other.total_requests;
        self.malformed_lines += other.malformed_lines;

        for (ts, count) in other.per_sec_requests {
            *self.per_sec_requests.entry(ts).or_insert(0) += count;
        }
        for (ts, count) in other.per_sec_5xx {
            *self.per_sec_5xx.entry(ts).or_insert(0) += count;
        }
        for (key, mut other_ep) in other.endpoints {
            let ep = self.endpoints.entry(key).or_default();
            ep.count += other_ep.count;
            ep.latencies_ms.append(&mut other_ep.latencies_ms);
        }
        for (ip, other_ip) in other.ips {
            let acc = self.ips.entry(ip).or_default();
            acc.total_requests += other_ip.total_requests;
            acc.auth_failures += other_ip.auth_failures;
            acc.auth_route_failures += other_ip.auth_route_failures;
            acc.not_found_count += other_ip.not_found_count;
            acc.client_error_count += other_ip.client_error_count;
            acc.sensitive_probe_hits += other_ip.sensitive_probe_hits;
            for p in other_ip.distinct_paths {
                if acc.distinct_paths.len() >= MAX_TRACKED_PATHS_PER_IP {
                    break;
                }
                acc.distinct_paths.insert(p);
            }
        }

        self
    }

    pub fn finalize(self, files_processed: usize, config: &AnalysisConfig) -> AnalysisReport {
        let rps = compute_rps(self.total_requests, &self.per_sec_requests);
        let endpoint_latencies = compute_endpoint_latencies(self.endpoints, config.top);
        let bursts_5xx = detect_5xx_bursts(&self.per_sec_5xx, config.window_secs, config.burst_threshold);
        let (flagged_ips, total_flagged_ips) =
            detect_flagged_ips(self.ips, config.brute_threshold, config.scan_threshold, config.top);
        let has_anomalies = !bursts_5xx.is_empty() || total_flagged_ips > 0;

        AnalysisReport {
            files_processed,
            total_requests: self.total_requests,
            malformed_lines: self.malformed_lines,
            has_anomalies,
            rps,
            endpoint_latencies,
            bursts_5xx,
            flagged_ips,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AnalysisReport {
    pub files_processed: usize,
    pub total_requests: u64,
    pub malformed_lines: u64,
    pub has_anomalies: bool,
    pub rps: RpsSummary,
    pub endpoint_latencies: Vec<EndpointLatency>,
    pub bursts_5xx: Vec<BurstWindow>,
    pub flagged_ips: Vec<FlaggedIp>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RpsSummary {
    pub duration_secs: u64,
    pub mean_rps: f64,
    pub peak_rps: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EndpointLatency {
    pub endpoint: String,
    pub count: u64,
    pub samples: usize,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BurstWindow {
    pub start_ts: i64,
    pub end_ts: i64,
    pub duration_secs: u64,
    pub count_5xx: u64,
    pub peak_window_5xx: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlaggedIp {
    pub ip: String,
    pub categories: Vec<String>,
    pub total_requests: u64,
    pub auth_failures: u64,
    pub auth_route_failures: u64,
    pub not_found_count: u64,
    pub distinct_paths: usize,
    pub sensitive_probe_hits: u64,
    pub reasons: Vec<String>,
}

impl AnalysisReport {
    pub fn render_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    pub fn render_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "=== LogLens Analysis Report ===");
        let _ = writeln!(out, "Files processed : {}", self.files_processed);
        let _ = writeln!(out, "Total requests  : {}", self.total_requests);
        let _ = writeln!(out, "Malformed lines : {}", self.malformed_lines);
        let _ = writeln!(
            out,
            "RPS summary     : duration={}s, mean={:.3} req/s, peak={} req/s",
            self.rps.duration_secs, self.rps.mean_rps, self.rps.peak_rps
        );

        let _ = writeln!(out, "\n--- Endpoint Latencies (ms) ---");
        if self.endpoint_latencies.is_empty() {
            let _ = writeln!(out, "(no latency samples recorded)");
        } else {
            for ep in &self.endpoint_latencies {
                let _ = writeln!(
                    out,
                    "{:<28} count={:<6} p50={:<8.3} p95={:<8.3} p99={:.3}",
                    sanitize_text(&ep.endpoint),
                    ep.count,
                    ep.p50_ms,
                    ep.p95_ms,
                    ep.p99_ms
                );
            }
        }

        let _ = writeln!(out, "\n--- 5xx Burst Windows ---");
        if self.bursts_5xx.is_empty() {
            let _ = writeln!(out, "(none)");
        } else {
            for b in &self.bursts_5xx {
                let _ = writeln!(
                    out,
                    "ts={}..={} ({}s) total_5xx={} peak_window_5xx={}",
                    b.start_ts, b.end_ts, b.duration_secs, b.count_5xx, b.peak_window_5xx
                );
            }
        }

        let _ = writeln!(out, "\n--- Flagged IPs ---");
        if self.flagged_ips.is_empty() {
            let _ = writeln!(out, "(none)");
        } else {
            for ip in &self.flagged_ips {
                let _ = writeln!(
                    out,
                    "{:<18} [{}] reqs={} auth_fail={} (auth_routes={}) 404s={} distinct_paths={} probes={} | {}",
                    sanitize_text(&ip.ip),
                    ip.categories.join(","),
                    ip.total_requests,
                    ip.auth_failures,
                    ip.auth_route_failures,
                    ip.not_found_count,
                    ip.distinct_paths,
                    ip.sensitive_probe_hits,
                    ip.reasons.join("; ")
                );
            }
        }

        out
    }
}

fn sanitize_text(s: &str) -> Cow<'_, str> {
    if !s.chars().any(char::is_control) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() {
            let _ = write!(out, "{}", c.escape_default());
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

fn span_secs(start_ts: i64, end_ts: i64) -> u64 {
    let diff = (end_ts as i128 - start_ts as i128).max(0) as u128;
    diff.saturating_add(1).min(u64::MAX as u128) as u64
}

fn round3(v: f64) -> f64 {
    if !v.is_finite() || v.abs() >= 1e12 {
        v
    } else {
        (v * 1000.0).round() / 1000.0
    }
}

fn compute_rps(total_requests: u64, per_sec: &HashMap<i64, u64>) -> RpsSummary {
    if total_requests == 0 || per_sec.is_empty() {
        return RpsSummary {
            duration_secs: 0,
            mean_rps: 0.0,
            peak_rps: 0,
        };
    }

    let mut min_ts = i64::MAX;
    let mut max_ts = i64::MIN;
    let mut peak_rps = 0u64;

    for (&ts, &count) in per_sec {
        min_ts = min_ts.min(ts);
        max_ts = max_ts.max(ts);
        peak_rps = peak_rps.max(count);
    }

    let duration_secs = span_secs(min_ts, max_ts);
    let mean_rps = round3(total_requests as f64 / duration_secs as f64);

    RpsSummary {
        duration_secs,
        mean_rps,
        peak_rps,
    }
}

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    debug_assert!(!sorted.is_empty());
    let n = sorted.len();
    let idx = ((p * n as f64).ceil() as usize).saturating_sub(1).min(n - 1);
    round3(sorted[idx])
}

fn compute_endpoint_latencies(
    endpoints: HashMap<String, EndpointAcc>,
    top: usize,
) -> Vec<EndpointLatency> {
    let mut rows: Vec<EndpointLatency> = endpoints
        .into_iter()
        .filter_map(|(endpoint, mut acc)| {
            if acc.latencies_ms.is_empty() {
                return None;
            }
            acc.latencies_ms.sort_by(f64::total_cmp);
            let samples = acc.latencies_ms.len();
            let p50_ms = percentile_sorted(&acc.latencies_ms, 0.50);
            let p95_ms = percentile_sorted(&acc.latencies_ms, 0.95);
            let p99_ms = percentile_sorted(&acc.latencies_ms, 0.99);
            Some(EndpointLatency {
                endpoint,
                count: acc.count,
                samples,
                p50_ms,
                p95_ms,
                p99_ms,
            })
        })
        .collect();

    rows.sort_by(|a, b| {
        b.p99_ms
            .total_cmp(&a.p99_ms)
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.endpoint.cmp(&b.endpoint))
    });
    if top > 0 && rows.len() > top {
        rows.truncate(top);
    }
    rows
}

fn detect_5xx_bursts(
    per_sec_5xx: &HashMap<i64, u64>,
    window_secs: u64,
    burst_threshold: u64,
) -> Vec<BurstWindow> {
    if per_sec_5xx.is_empty() {
        return Vec::new();
    }
    let w = window_secs.max(1) as u128;
    let threshold = burst_threshold.max(1);

    let mut points: Vec<(i64, u64)> = per_sec_5xx
        .iter()
        .filter(|(_, &c)| c > 0)
        .map(|(&ts, &c)| (ts, c))
        .collect();
    points.sort_unstable_by_key(|&(ts, _)| ts);

    let mut raw_windows: Vec<(usize, usize, u64)> = Vec::new();
    let mut left = 0usize;
    let mut sum = 0u64;

    for right in 0..points.len() {
        sum = sum.saturating_add(points[right].1);
        while left < right && (points[right].0 as i128 - points[left].0 as i128) as u128 >= w {
            sum = sum.saturating_sub(points[left].1);
            left += 1;
        }
        if sum >= threshold {
            raw_windows.push((left, right, sum));
        }
    }

    if raw_windows.is_empty() {
        return Vec::new();
    }

    let mut merged: Vec<BurstWindow> = Vec::new();
    let (mut cur_l, mut cur_r, mut cur_peak) = raw_windows[0];

    for &(l, r, win_sum) in &raw_windows[1..] {
        if (points[l].0 as i128) <= (points[cur_r].0 as i128) + 1 {
            cur_r = cur_r.max(r);
            cur_peak = cur_peak.max(win_sum);
        } else {
            merged.push(build_burst(&points[cur_l..=cur_r], cur_peak));
            cur_l = l;
            cur_r = r;
            cur_peak = win_sum;
        }
    }
    merged.push(build_burst(&points[cur_l..=cur_r], cur_peak));
    merged
}

fn build_burst(slice: &[(i64, u64)], peak_window_5xx: u64) -> BurstWindow {
    let start_ts = slice.first().map(|p| p.0).unwrap_or(0);
    let end_ts = slice.last().map(|p| p.0).unwrap_or(start_ts);
    let count_5xx: u64 = slice.iter().map(|p| p.1).sum();
    let duration_secs = span_secs(start_ts, end_ts);
    BurstWindow {
        start_ts,
        end_ts,
        duration_secs,
        count_5xx,
        peak_window_5xx,
    }
}

fn is_auth_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        "/login",
        "/signin",
        "/sign-in",
        "/auth",
        "/oauth",
        "/token",
        "/session",
        "/password",
        "/passwd",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn is_sensitive_probe_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        "/.env",
        "/.git",
        "/.aws",
        "/.ssh",
        "/.htaccess",
        "/.htpasswd",
        "/wp-admin",
        "/wp-login",
        "/wp-config",
        "/xmlrpc.php",
        "/phpmyadmin",
        "/pma",
        "/adminer",
        "/etc/passwd",
        "/proc/self",
        "/cgi-bin",
        "/actuator",
        "/vendor/phpunit",
        "/boaform",
        "/shell.php",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn detect_flagged_ips(
    ips: HashMap<String, IpAcc>,
    brute_threshold: u64,
    scan_threshold: u64,
    top: usize,
) -> (Vec<FlaggedIp>, usize) {
    let brute_min = brute_threshold.max(1);
    let scan_min = scan_threshold.max(1);

    let mut flagged: Vec<FlaggedIp> = ips
        .into_iter()
        .filter_map(|(ip, acc)| {
            let mut categories = Vec::new();
            let mut reasons = Vec::new();
            let distinct_paths = acc.distinct_paths.len();

            if acc.auth_failures >= brute_min {
                categories.push("brute_force".to_string());
                if acc.auth_route_failures > 0 {
                    reasons.push(format!(
                        "{} auth failures (401/403), {} on auth/login routes",
                        acc.auth_failures, acc.auth_route_failures
                    ));
                } else {
                    reasons.push(format!("{} auth failures (401/403)", acc.auth_failures));
                }
            }

            let high_probe_ratio = acc.total_requests >= scan_min
                && distinct_paths as f64 / acc.total_requests as f64 >= 0.8
                && acc.client_error_count as f64 / acc.total_requests as f64 >= 0.7;

            if acc.not_found_count >= scan_min || acc.sensitive_probe_hits > 0 || high_probe_ratio {
                categories.push("scanner".to_string());
                if acc.not_found_count >= scan_min {
                    reasons.push(format!(
                        "{} HTTP 404 responses across {} distinct paths",
                        acc.not_found_count, distinct_paths
                    ));
                }
                if acc.sensitive_probe_hits > 0 {
                    reasons.push(format!(
                        "{} sensitive path probe hits",
                        acc.sensitive_probe_hits
                    ));
                }
                if high_probe_ratio && acc.not_found_count < scan_min {
                    reasons.push(format!(
                        "high distinct-path error probe ratio ({}/{} distinct paths)",
                        distinct_paths, acc.total_requests
                    ));
                }
            }

            if categories.is_empty() {
                None
            } else {
                Some(FlaggedIp {
                    ip,
                    categories,
                    total_requests: acc.total_requests,
                    auth_failures: acc.auth_failures,
                    auth_route_failures: acc.auth_route_failures,
                    not_found_count: acc.not_found_count,
                    distinct_paths,
                    sensitive_probe_hits: acc.sensitive_probe_hits,
                    reasons,
                })
            }
        })
        .collect();

    flagged.sort_by(|a, b| {
        let score = |f: &FlaggedIp| {
            f.auth_failures
                .saturating_add(f.auth_route_failures)
                .saturating_add(f.not_found_count)
                .saturating_add(f.sensitive_probe_hits.saturating_mul(5))
        };
        score(b)
            .cmp(&score(a))
            .then_with(|| b.total_requests.cmp(&a.total_requests))
            .then_with(|| a.ip.cmp(&b.ip))
    });

    let total_flagged = flagged.len();
    if top > 0 && flagged.len() > top {
        flagged.truncate(top);
    }
    (flagged, total_flagged)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_rec(ts: i64, ip: &str, method: &str, path: &str, status: u16, latency_ms: Option<f64>) -> LogRecord {
        LogRecord {
            timestamp_sec: ts,
            client_ip: ip.to_string(),
            method: method.to_string(),
            path: path.to_string(),
            status,
            latency_ms,
        }
    }

    #[test]
    fn computes_rps_and_percentiles_accurately() {
        let mut acc = ChunkAcc::default();
        for i in 1..=100 {
            let ts = 1_700_000_000 + ((i - 1) / 10);
            acc.record(make_rec(ts, "10.0.0.1", "GET", "/api/items", 200, Some(i as f64)));
        }
        let report = acc.finalize(1, &AnalysisConfig::default());
        assert_eq!(report.total_requests, 100);
        assert_eq!(report.rps.duration_secs, 10);
        assert_eq!(report.rps.mean_rps, 10.0);
        assert_eq!(report.rps.peak_rps, 10);

        assert_eq!(report.endpoint_latencies.len(), 1);
        let ep = &report.endpoint_latencies[0];
        assert_eq!(ep.endpoint, "GET /api/items");
        assert_eq!(ep.p50_ms, 50.0);
        assert_eq!(ep.p95_ms, 95.0);
        assert_eq!(ep.p99_ms, 99.0);
    }

    #[test]
    fn detects_and_merges_contiguous_5xx_burst_windows() {
        let mut acc = ChunkAcc::default();
        // First burst: 6 errors/sec over 4 seconds = 24 errors (>= 20 within 10s)
        for sec in 100..=103 {
            for _ in 0..6 {
                acc.record(make_rec(sec, "10.0.0.2", "GET", "/checkout", 502, Some(120.0)));
            }
        }
        // Isolated 5xx well outside burst threshold
        acc.record(make_rec(150, "10.0.0.2", "GET", "/checkout", 500, Some(50.0)));
        // Second burst at 200..=201 (22 errors)
        for _ in 0..11 {
            acc.record(make_rec(200, "10.0.0.2", "POST", "/pay", 503, Some(80.0)));
            acc.record(make_rec(201, "10.0.0.2", "POST", "/pay", 503, Some(80.0)));
        }

        let cfg = AnalysisConfig {
            window_secs: 10,
            burst_threshold: 20,
            ..AnalysisConfig::default()
        };
        let report = acc.finalize(1, &cfg);
        assert_eq!(report.bursts_5xx.len(), 2);
        assert_eq!(report.bursts_5xx[0].start_ts, 100);
        assert_eq!(report.bursts_5xx[0].end_ts, 103);
        assert_eq!(report.bursts_5xx[0].count_5xx, 24);
        assert_eq!(report.bursts_5xx[1].start_ts, 200);
        assert_eq!(report.bursts_5xx[1].end_ts, 201);
        assert_eq!(report.bursts_5xx[1].count_5xx, 22);
    }

    #[test]
    fn flags_brute_force_and_scanner_ips_without_false_positives() {
        let mut acc = ChunkAcc::default();
        // Brute-force attacker: 15 HTTP 401 hits on /api/login
        for i in 0..15 {
            acc.record(make_rec(1000 + i, "198.51.100.10", "POST", "/api/login", 401, Some(10.0)));
        }
        // Volume 404 scanner: 25 HTTP 404 hits
        for i in 0..25 {
            acc.record(make_rec(
                1000 + i,
                "198.51.100.20",
                "GET",
                &format!("/random-{i}"),
                404,
                Some(4.0),
            ));
        }
        // Low-volume sensitive-path scanner
        for path in ["/.env", "/wp-admin/install.php", "/phpmyadmin/index.php"] {
            acc.record(make_rec(1005, "198.51.100.30", "GET", path, 404, Some(2.0)));
        }
        // Benign client with 3 normal 404s and 2 login typos
        for i in 0..3 {
            acc.record(make_rec(1010, "192.0.2.5", "GET", &format!("/old-page-{i}"), 404, Some(5.0)));
        }
        acc.record(make_rec(1011, "192.0.2.5", "POST", "/api/login", 401, Some(8.0)));
        acc.record(make_rec(1012, "192.0.2.5", "POST", "/api/login", 200, Some(9.0)));

        let report = acc.finalize(1, &AnalysisConfig::default());
        assert_eq!(report.flagged_ips.len(), 3);

        let by_ip: HashMap<&str, &FlaggedIp> =
            report.flagged_ips.iter().map(|f| (f.ip.as_str(), f)).collect();
        assert!(by_ip["198.51.100.10"].categories.contains(&"brute_force".to_string()));
        assert_eq!(by_ip["198.51.100.10"].auth_route_failures, 15);
        assert!(by_ip["198.51.100.20"].categories.contains(&"scanner".to_string()));
        assert!(by_ip["198.51.100.30"].categories.contains(&"scanner".to_string()));
        assert!(!by_ip.contains_key("192.0.2.5"));
    }

    #[test]
    fn handles_extreme_window_secs_timestamps_latencies_and_control_chars() {
        for window in [i64::MAX as u64 + 1, u64::MAX] {
            let mut acc = ChunkAcc::default();
            acc.record(make_rec(i64::MIN, "10.0.0.1", "GET", "/ok\x1b[31m\nFAKE", 502, Some(1e306)));
            acc.record(make_rec(i64::MAX, "10.0.0.2", "GET", "/.env", 503, Some(2.0)));
            if let Some(ip) = acc.ips.get_mut("10.0.0.2") {
                ip.sensitive_probe_hits = u64::MAX;
            }
            let cfg = AnalysisConfig {
                window_secs: window,
                burst_threshold: 1,
                ..AnalysisConfig::default()
            };
            let report = acc.finalize(1, &cfg);
            assert_eq!(report.bursts_5xx.len(), 2);
            let json = report.render_json().expect("finite latency must serialize to JSON");
            let roundtrip: AnalysisReport = serde_json::from_str(&json).expect("valid JSON");
            assert_eq!(roundtrip.total_requests, 2);
            let text = report.render_text();
            assert!(!text.contains('\x1b'));
            assert!(!text.contains("\nFAKE"));
            assert!(text.contains(r"\u{1b}[31m\nFAKE"));
        }
    }
}
