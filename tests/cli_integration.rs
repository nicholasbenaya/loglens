use std::io::Write as _;
use std::process::Command;

use loglens::{analyze_bytes, analyze_files, AnalysisConfig, AnalysisReport};
use tempfile::NamedTempFile;

fn loglens_bin() -> &'static str {
    env!("CARGO_BIN_EXE_loglens")
}

#[test]
fn handles_zero_byte_file_without_mmap_error() {
    let empty_file = NamedTempFile::new().expect("create temp file");
    let report = analyze_files(&[empty_file.path()], &AnalysisConfig::default())
        .expect("0-byte file must succeed without EINVAL");

    assert_eq!(report.files_processed, 1);
    assert_eq!(report.total_requests, 0);
    assert_eq!(report.malformed_lines, 0);
    assert!(!report.has_anomalies);
    assert_eq!(report.rps.duration_secs, 0);
    assert_eq!(report.rps.peak_rps, 0);

    let output = Command::new(loglens_bin())
        .arg(empty_file.path())
        .arg("--format")
        .arg("json")
        .output()
        .expect("execute loglens binary");
    assert!(output.status.success());
    let parsed: AnalysisReport =
        serde_json::from_slice(&output.stdout).expect("valid JSON output");
    assert_eq!(parsed.total_requests, 0);
}

#[test]
fn parallel_chunk_invariance_on_mixed_logs() {
    let mut payload = Vec::new();
    for i in 0..1500u64 {
        let ts = 1_791_640_000 + (i % 30);
        if i % 2 == 0 {
            writeln!(
                payload,
                "10.1.0.{} - - [10/Oct/2026:13:46:{:02} +0000] \"GET /api/v1/resource?item={} HTTP/1.1\" 200 512 \"-\" \"agent\" {:.3}",
                (i % 20) + 1,
                i % 60,
                i,
                (i % 100) as f64 / 1000.0
            )
            .unwrap();
        } else {
            writeln!(
                payload,
                "{{\"timestamp\":{},\"client_ip\":\"10.2.0.{}\",\"method\":\"POST\",\"path\":\"/api/v1/orders?id={}\",\"status\":{},\"latency_ms\":{:.1}}}",
                ts,
                (i % 10) + 1,
                i,
                if i % 15 == 0 { 503 } else { 201 },
                (i % 250) as f64 + 1.5
            )
            .unwrap();
        }
    }
    payload.extend_from_slice(b"corrupted line without timestamp");

    let cfg = AnalysisConfig::default();
    let single = analyze_bytes(&payload, 1).finalize(1, &cfg);
    let many = analyze_bytes(&payload, 37).finalize(1, &cfg);

    assert_eq!(single, many);
    assert_eq!(single.total_requests, 1500);
    assert_eq!(single.malformed_lines, 1);
}

#[test]
fn cli_end_to_end_json_and_fail_on_anomaly_exit_code() {
    let mut nginx_file = NamedTempFile::new().expect("nginx temp");
    let mut json_file = NamedTempFile::new().expect("json temp");

    // 6 brute-force failures on /login + 5xx burst (7 errors within 5s)
    for sec in 0..6 {
        writeln!(
            nginx_file,
            "203.0.113.99 - - [10/Oct/2026:14:00:{:02} +0000] \"POST /login?next=/dashboard HTTP/1.1\" 401 84 \"-\" \"hydra\" 0.015",
            sec
        )
        .unwrap();
    }
    writeln!(nginx_file, "malformed_garbage_entry").unwrap();

    for i in 0..7 {
        writeln!(
            json_file,
            "{{\"ts\":{},\"remote_addr\":\"198.51.100.77:41000\",\"method\":\"GET\",\"uri\":\"/api/checkout?cart={}\",\"status_code\":502,\"duration_ms\":140.0}}",
            1_791_640_800 + (i % 3),
            i
        )
        .unwrap();
    }
    writeln!(
        json_file,
        "{{\"timestamp\":\"2026-10-10T14:00:04Z\",\"client_ip\":\"198.51.100.88\",\"method\":\"GET\",\"path\":\"/.env\",\"status\":404,\"latency_ms\":3.0}}"
    )
    .unwrap();

    let out = Command::new(loglens_bin())
        .arg(nginx_file.path())
        .arg(json_file.path())
        .args([
            "--format",
            "json",
            "--window-secs",
            "5",
            "--burst-threshold",
            "6",
            "--brute-threshold",
            "5",
            "--scan-threshold",
            "20",
            "--fail-on-anomaly",
        ])
        .output()
        .expect("run loglens");

    assert_eq!(out.status.code(), Some(2), "expected exit code 2 on anomaly");
    let report: AnalysisReport = serde_json::from_slice(&out.stdout).expect("parse json output");

    assert_eq!(report.files_processed, 2);
    assert_eq!(report.total_requests, 14);
    assert_eq!(report.malformed_lines, 1);
    assert!(report.has_anomalies);
    assert_eq!(report.bursts_5xx.len(), 1);
    assert_eq!(report.bursts_5xx[0].count_5xx, 7);
    assert_eq!(report.flagged_ips.len(), 2);

    let text_out = Command::new(loglens_bin())
        .arg(nginx_file.path())
        .args([
            "--format",
            "text",
            "--brute-threshold",
            "100",
            "--fail-on-anomaly",
        ])
        .output()
        .expect("run loglens clean");
    assert!(text_out.status.success(), "expected exit 0 when below thresholds");
    let stdout_str = String::from_utf8_lossy(&text_out.stdout);
    assert!(stdout_str.contains("LogLens Analysis Report"));
    assert!(stdout_str.contains("POST /login"));
}

#[test]
fn rejects_directory_input_cleanly_and_handles_max_window_secs() {
    let dir = tempfile::tempdir().expect("create temp dir");
    let err = analyze_files(&[dir.path()], &AnalysisConfig::default())
        .expect_err("directory must fail cleanly");
    assert!(
        err.to_string().contains("not a regular file"),
        "unexpected error: {err}"
    );

    let mut log_file = NamedTempFile::new().expect("create temp log");
    writeln!(
        log_file,
        "{{\"timestamp\":1791640800,\"client_ip\":\"198.51.100.77\",\"method\":\"GET\",\"path\":\"/api/x\",\"status\":502,\"latency_ms\":1e306}}"
    )
    .unwrap();

    let out = Command::new(loglens_bin())
        .arg(log_file.path())
        .args(["--format", "json", "--window-secs", "18446744073709551615"])
        .output()
        .expect("run loglens with u64::MAX window");
    assert!(
        out.status.success(),
        "expected success, got {:?}, stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: AnalysisReport =
        serde_json::from_slice(&out.stdout).expect("valid JSON output");
    assert_eq!(parsed.total_requests, 1);
}
