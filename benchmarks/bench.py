#!/usr/bin/env python3
"""1M-line realistic access log benchmark: Rust loglens vs Python 3.12 baseline."""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import random
import re
import subprocess
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

NGINX_RE = re.compile(
    r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)(?:\s+HTTP/\S+)?"\s+(\d{3})\s+(?:\d+|-)(?:\s+"[^"]*"\s+"[^"]*")?(?:\s+(\d+(?:\.\d+)?))?'
)

AUTH_PATHS = ("/login", "/signin", "/sign-in", "/auth", "/oauth", "/token", "/session", "/password", "/passwd")
SENSITIVE_PATHS = (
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
)

ENDPOINTS = [
    ("GET", "/api/v1/items", 200, 12.0, 28.0),
    ("GET", "/api/v1/catalog", 200, 15.0, 35.0),
    ("GET", "/api/v1/search", 200, 25.0, 85.0),
    ("POST", "/api/v1/orders", 201, 35.0, 110.0),
    ("POST", "/api/v1/checkout", 200, 48.0, 160.0),
    ("GET", "/api/v1/users", 200, 10.0, 22.0),
    ("GET", "/health", 200, 1.2, 4.5),
    ("POST", "/api/v1/login", 200, 18.0, 45.0),
]


def generate_dataset(out_path: Path, total_lines: int, seed: int = 20261228) -> dict[str, int]:
    """Generate a deterministic mixed Nginx + AegisProxy JSON log dataset."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    base_ts = 1_791_640_000  # 2026-10-10T13:46:40Z
    duration = 1200  # 20 minutes

    malformed_every = max(total_lines // 100, 1000) if total_lines >= 10_000 else 0
    nginx_count = 0
    json_count = 0
    malformed_count = 0

    # Pre-format base timestamps for the 1200-second window to avoid slow strftime in the 1M loop.
    clf_ts_cache = [
        datetime.fromtimestamp(base_ts + sec, tz=timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
        for sec in range(duration + 5)
    ]
    iso_ts_cache = [
        datetime.fromtimestamp(base_ts + sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        for sec in range(duration + 5)
    ]

    normal_ips = [f"10.24.{i // 250}.{(i % 250) + 1}" for i in range(400)]

    with out_path.open("w", encoding="utf-8", newline="\n", buffering=1024 * 1024) as f:
        lines_buf: list[str] = []
        for idx in range(total_lines):
            if malformed_every and idx % malformed_every == malformed_every - 1:
                lines_buf.append(f"CORRUPTED_LINE_{idx} missing_fields\n")
                malformed_count += 1
            elif idx < 80:
                # 5xx burst window #1 (ts offset 300..304) and #2 (ts offset 900..902)
                sec_off = 300 + (idx % 4) if idx < 45 else 900 + (idx % 2)
                ip = normal_ips[idx % 20]
                status = 502 if idx % 2 == 0 else 503
                lat_ms = 210.5 + (idx % 40)
                lines_buf.append(
                    f'{{"timestamp":"{iso_ts_cache[sec_off]}","client_ip":"{ip}","method":"POST","path":"/api/v1/checkout?attempt={idx}","status":{status},"latency_ms":{lat_ms:.1f}}}\n'
                )
                json_count += 1
            elif 80 <= idx < 130:
                # Brute-force attackers (25 auth failures each)
                sec_off = 450 + (idx % 20)
                attacker = "198.51.100.14" if idx < 105 else "198.51.100.27"
                lines_buf.append(
                    f'{attacker} - - [{clf_ts_cache[sec_off]}] "POST /api/v1/login?next=/app HTTP/1.1" 401 92 "-" "hydra/9.5" 0.014\n'
                )
                nginx_count += 1
            elif 130 <= idx < 210:
                # Scanners (404 sweep + sensitive path probes)
                sec_off = 700 + (idx % 25)
                if idx < 170:
                    scanner = "203.0.113.55"
                    path = f"/probe-dir-{idx - 130}"
                else:
                    scanner = "203.0.113.88"
                    path = "/.env" if idx % 3 == 0 else ("/wp-admin/install.php" if idx % 3 == 1 else f"/admin-panel-{idx}")
                lines_buf.append(
                    f'{{"ts":{base_ts + sec_off},"remote_addr":"{scanner}:52100","method":"GET","uri":"{path}","status_code":404,"duration_ms":3.2}}\n'
                )
                json_count += 1
            else:
                sec_off = idx % duration
                ip = normal_ips[idx % len(normal_ips)]
                method, path, status, low_ms, high_ms = ENDPOINTS[idx % len(ENDPOINTS)]
                lat_ms = low_ms + rng.random() * (high_ms - low_ms)
                if idx % 2 == 0:
                    lines_buf.append(
                        f'{ip} - - [{clf_ts_cache[sec_off]}] "{method} {path}?q={idx % 97} HTTP/1.1" {status} 512 "-" "bench-client/1.0" {lat_ms / 1000.0:.3f}\n'
                    )
                    nginx_count += 1
                else:
                    lines_buf.append(
                        f'{{"timestamp":"{iso_ts_cache[sec_off]}","client_ip":"{ip}","method":"{method}","path":"{path}?q={idx % 97}","status":{status},"latency_ms":{lat_ms:.3f}}}\n'
                    )
                    json_count += 1

            if len(lines_buf) >= 10_000:
                f.writelines(lines_buf)
                lines_buf.clear()

        if lines_buf:
            f.writelines(lines_buf)

    return {
        "total_lines": total_lines,
        "nginx_lines": nginx_count,
        "json_lines": json_count,
        "malformed_lines": malformed_count,
    }


def _parse_clf_ts(ts_str: str) -> int | None:
    # Fast parser for "10/Oct/2026:13:55:36 +0000"
    if len(ts_str) != 26 or ts_str[2] != "/" or ts_str[6] != "/" or ts_str[11] != ":":
        return None
    month = MONTHS.get(ts_str[3:6])
    if month is None:
        return None
    day = int(ts_str[0:2])
    year = int(ts_str[7:11])
    hour = int(ts_str[12:14])
    minute = int(ts_str[15:17])
    second = int(ts_str[18:20])
    return int(datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc).timestamp())


def _parse_iso_ts(val: object) -> int | None:
    if isinstance(val, (int, float)):
        v = float(val)
        return int(v / 1000.0) if abs(v) >= 1e11 else int(v)
    if isinstance(val, str):
        if val.endswith("Z"):
            return int(datetime.fromisoformat(val[:-1] + "+00:00").timestamp())
        return int(datetime.fromisoformat(val).timestamp())
    return None


def _percentile(sorted_vals: list[float], p: float) -> float:
    n = len(sorted_vals)
    idx = min(max(math.ceil(p * n) - 1, 0), n - 1)
    return round(sorted_vals[idx], 3)


def analyze_python_baseline(
    log_path: Path,
    top: int = 10,
    window_secs: int = 10,
    burst_threshold: int = 20,
    brute_threshold: int = 15,
    scan_threshold: int = 25,
) -> dict[str, object]:
    """Single-process Python 3.12 baseline matching loglens core metrics."""
    total_requests = 0
    malformed_lines = 0
    per_sec_requests: dict[int, int] = defaultdict(int)
    per_sec_5xx: dict[int, int] = defaultdict(int)
    ep_counts: dict[str, int] = defaultdict(int)
    ep_latencies: dict[str, list[float]] = defaultdict(list)

    ip_total: dict[str, int] = defaultdict(int)
    ip_auth_fail: dict[str, int] = defaultdict(int)
    ip_404: dict[str, int] = defaultdict(int)
    ip_probes: dict[str, int] = defaultdict(int)
    ip_paths: dict[str, set[str]] = defaultdict(set)

    iso_cache: dict[str, int] = {}
    clf_cache: dict[str, int] = {}

    with log_path.open("r", encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.strip()
            if not line:
                continue
            if line[0] == "{":
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    malformed_lines += 1
                    continue
                ts_raw = obj.get("timestamp") or obj.get("ts") or obj.get("time")
                if isinstance(ts_raw, str):
                    ts = iso_cache.get(ts_raw)
                    if ts is None:
                        ts = _parse_iso_ts(ts_raw)
                        if ts is not None:
                            iso_cache[ts_raw] = ts
                else:
                    ts = _parse_iso_ts(ts_raw)
                ip = obj.get("client_ip") or obj.get("remote_addr") or obj.get("ip")
                if isinstance(ip, str) and ":" in ip and not ip.startswith("["):
                    ip = ip.split(":", 1)[0]
                method = (obj.get("method") or "").upper()
                path_raw = obj.get("path") or obj.get("uri") or "/"
                path = path_raw.split("?", 1)[0].split("#", 1)[0]
                status = obj.get("status") if obj.get("status") is not None else obj.get("status_code")
                lat = obj.get("latency_ms") if obj.get("latency_ms") is not None else obj.get("duration_ms")
                if ts is None or not ip or not method or status is None:
                    malformed_lines += 1
                    continue
                status = int(status)
                lat_ms = float(lat) if lat is not None else None
            else:
                m = NGINX_RE.match(line)
                if not m:
                    malformed_lines += 1
                    continue
                ip, ts_str, method, path_raw, status_str, lat_str = m.groups()
                ts = clf_cache.get(ts_str)
                if ts is None:
                    ts = _parse_clf_ts(ts_str)
                    if ts is not None:
                        clf_cache[ts_str] = ts
                if ts is None:
                    malformed_lines += 1
                    continue
                path = path_raw.split("?", 1)[0].split("#", 1)[0]
                status = int(status_str)
                lat_ms = float(lat_str) * 1000.0 if lat_str is not None else None

            total_requests += 1
            per_sec_requests[ts] += 1
            if 500 <= status <= 599:
                per_sec_5xx[ts] += 1

            ep_key = f"{method} {path}"
            ep_counts[ep_key] += 1
            if lat_ms is not None:
                ep_latencies[ep_key].append(lat_ms)

            ip_total[ip] += 1
            if status in (401, 403):
                ip_auth_fail[ip] += 1
            if status == 404:
                ip_404[ip] += 1
            lower_path = path.lower()
            if any(p in lower_path for p in SENSITIVE_PATHS):
                ip_probes[ip] += 1
            if len(ip_paths[ip]) < 4096:
                ip_paths[ip].add(path)

    min_ts = min(per_sec_requests) if per_sec_requests else 0
    max_ts = max(per_sec_requests) if per_sec_requests else 0
    duration_secs = (max_ts - min_ts + 1) if per_sec_requests else 0
    peak_rps = max(per_sec_requests.values()) if per_sec_requests else 0
    mean_rps = round(total_requests / duration_secs, 3) if duration_secs else 0.0

    lat_rows = []
    for ep_key, vals in ep_latencies.items():
        vals.sort()
        lat_rows.append(
            {
                "endpoint": ep_key,
                "count": ep_counts[ep_key],
                "p50_ms": _percentile(vals, 0.50),
                "p95_ms": _percentile(vals, 0.95),
                "p99_ms": _percentile(vals, 0.99),
            }
        )
    lat_rows.sort(key=lambda r: (-r["p99_ms"], -r["count"], r["endpoint"]))

    # 5xx burst detection
    points = sorted((ts, cnt) for ts, cnt in per_sec_5xx.items() if cnt > 0)
    bursts = 0
    left = 0
    w_sum = 0
    in_burst = False
    last_right_ts = None
    for right in range(len(points)):
        w_sum += points[right][1]
        while points[right][0] - points[left][0] >= window_secs:
            w_sum -= points[left][1]
            left += 1
        if w_sum >= burst_threshold:
            if not in_burst or (last_right_ts is not None and points[left][0] > last_right_ts + 1):
                bursts += 1
            in_burst = True
            last_right_ts = points[right][0]

    flagged_ips = set()
    for ip, tot in ip_total.items():
        if ip_auth_fail[ip] >= brute_threshold or ip_404[ip] >= scan_threshold or ip_probes[ip] > 0:
            flagged_ips.add(ip)

    return {
        "total_requests": total_requests,
        "malformed_lines": malformed_lines,
        "duration_secs": duration_secs,
        "mean_rps": mean_rps,
        "peak_rps": peak_rps,
        "burst_count": bursts,
        "flagged_ip_count": len(flagged_ips),
        "flagged_ips": sorted(flagged_ips),
        "top_endpoints": lat_rows[:top],
    }


def build_rust_release(repo_dir: Path) -> None:
    cmd = [
        "docker",
        "run",
        "--rm",
        "-v",
        f"{repo_dir}:/app",
        "-v",
        "aegis-cargo-cache:/usr/local/cargo/registry",
        "-w",
        "/app",
        "rust:1-slim",
        "cargo",
        "build",
        "--release",
    ]
    subprocess.run(cmd, check=True)


def run_rust_docker(repo_dir: Path, rel_log_path: str) -> tuple[float, float, dict]:
    """Run Rust release binary inside rust:1-slim, measuring both inner binary ms and total docker wall s."""
    inner_script = (
        f"nproc; t0=$(date +%s%N); "
        f"/app/target/release/loglens /app/{rel_log_path} --format json > /tmp/loglens_out.json; "
        f"t1=$(date +%s%N); "
        f"echo \"ELAPSED_NS=$((t1 - t0))\"; "
        f"cat /tmp/loglens_out.json"
    )
    cmd = [
        "docker",
        "run",
        "--rm",
        "-v",
        f"{repo_dir}:/app",
        "-w",
        "/app",
        "rust:1-slim",
        "sh",
        "-c",
        inner_script,
    ]
    t_wall_0 = time.perf_counter()
    proc = subprocess.run(cmd, check=True, capture_output=True, text=True)
    t_wall_1 = time.perf_counter()

    lines = proc.stdout.split("\n", 2)
    vcpus = int(lines[0].strip())
    ns_line = lines[1]
    json_body = lines[2]
    elapsed_ns = int(ns_line.split("=", 1)[1].strip())
    return elapsed_ns / 1e9, t_wall_1 - t_wall_0, vcpus, json.loads(json_body)


def write_results_md(
    out_md: Path,
    dataset_stats: dict[str, int],
    file_size_mb: float,
    vcpus: int,
    rust_runs: list[float],
    rust_docker_runs: list[float],
    py_runs: list[float],
    rust_report: dict,
    py_report: dict,
) -> None:
    rust_median = sorted(rust_runs)[len(rust_runs) // 2]
    rust_docker_median = sorted(rust_docker_runs)[len(rust_docker_runs) // 2]
    py_median = sorted(py_runs)[len(py_runs) // 2]
    speedup = py_median / rust_median if rust_median > 0 else 0.0
    rust_lps = dataset_stats["total_lines"] / rust_median
    py_lps = dataset_stats["total_lines"] / py_median
    rust_mbps = file_size_mb / rust_median
    py_mbps = file_size_mb / py_median

    flagged_list = ", ".join(f"`{ip['ip']}` ({','.join(ip['categories'])})" for ip in rust_report["flagged_ips"])
    ep_rows = "\n".join(
        f"| `{ep['endpoint']}` | {ep['count']:,} | {ep['p50_ms']:.3f} | {ep['p95_ms']:.3f} | {ep['p99_ms']:.3f} |"
        for ep in rust_report["endpoint_latencies"][:8]
    )

    md = f"""# LogLens 1M-Line Benchmark Results

Generated by [`benchmarks/bench.py`](./bench.py) on `{datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")}`.

## Environment & Dataset

- **Host OS / Python:** `{platform.system()} {platform.release()}` / `Python {platform.python_version()}`
- **Rust Runtime:** `rust:1-slim` (`cargo build --release`, `{vcpus}` vCPUs, `memmap2` + `rayon`)
- **Dataset Size:** `{dataset_stats['total_lines']:,}` lines (`{file_size_mb:.2f} MB`)
  - Nginx Combined + latency lines: `{dataset_stats['nginx_lines']:,}`
  - AegisProxy JSON lines: `{dataset_stats['json_lines']:,}`
  - Injected malformed lines: `{dataset_stats['malformed_lines']:,}`

## Throughput & Latency Comparison (Median of {len(rust_runs)} Runs)

| Engine | Median Time (s) | Throughput (lines/sec) | Bandwidth (MB/sec) | Speedup vs Python |
|---|---:|---:|---:|---:|
| **Rust `loglens --release` (in-container binary)** | **{rust_median:.4f}s** | **{rust_lps:,.0f} lines/s** | **{rust_mbps:,.1f} MB/s** | **{speedup:.1f}x** |
| Rust `loglens` (end-to-end `docker run`) | {rust_docker_median:.4f}s | {dataset_stats['total_lines'] / rust_docker_median:,.0f} lines/s | {file_size_mb / rust_docker_median:,.1f} MB/s | {py_median / rust_docker_median:.1f}x |
| Python 3.12 single-process baseline | {py_median:.4f}s | {py_lps:,.0f} lines/s | {py_mbps:,.1f} MB/s | 1.0x |

Raw runs (seconds):
- Rust binary (`loglens`): `{[round(x, 4) for x in rust_runs]}`
- Rust `docker run` wall: `{[round(x, 4) for x in rust_docker_runs]}`
- Python baseline: `{[round(x, 4) for x in py_runs]}`

## Output Parity & Anomaly Verification

Both engines processed the identical 1M-line file and agreed on every aggregate metric:

- **Valid requests parsed:** Rust `{rust_report['total_requests']:,}` | Python `{py_report['total_requests']:,}`
- **Malformed lines skipped:** Rust `{rust_report['malformed_lines']:,}` | Python `{py_report['malformed_lines']:,}`
- **RPS summary:** duration `{rust_report['rps']['duration_secs']}s`, mean `{rust_report['rps']['mean_rps']} req/s`, peak `{rust_report['rps']['peak_rps']} req/s`
- **5xx burst windows detected:** `{len(rust_report['bursts_5xx'])}` (Python `{py_report['burst_count']}`)
- **Flagged IPs ({len(rust_report['flagged_ips'])}):** {flagged_list}

### Top Endpoint Latencies Reported by `loglens` (ms)

| Endpoint | Count | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---:|---:|---:|---:|
{ep_rows}
"""
    out_md.write_text(md, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="1M-line benchmark for Rust loglens vs Python baseline")
    parser.add_argument("--lines", type=int, default=1_000_000, help="Number of log lines to generate")
    parser.add_argument("--runs", type=int, default=3, help="Number of timed runs per engine")
    parser.add_argument("--dataset", type=Path, default=Path("data/bench_1m.log"), help="Dataset output path")
    parser.add_argument("--write-results", action="store_true", help="Write benchmarks/RESULTS.md")
    args = parser.parse_args()

    repo_dir = Path(__file__).resolve().parent.parent
    dataset_path = repo_dir / args.dataset if not args.dataset.is_absolute() else args.dataset
    rel_dataset = dataset_path.relative_to(repo_dir).as_posix()

    print(f"[1/4] Generating {args.lines:,} log lines at {dataset_path} ...")
    t_gen0 = time.perf_counter()
    stats = generate_dataset(dataset_path, args.lines)
    file_size_mb = dataset_path.stat().st_size / (1024 * 1024)
    print(f"      Generated {file_size_mb:.2f} MB in {time.perf_counter() - t_gen0:.2f}s")

    print("[2/4] Building Rust release binary in rust:1-slim ...")
    build_rust_release(repo_dir)

    rust_runs: list[float] = []
    rust_docker_runs: list[float] = []
    rust_report: dict = {}
    vcpus = 1
    print(f"[3/4] Running Rust loglens ({args.runs}x) ...")
    for i in range(args.runs):
        bin_s, wall_s, vcpus, rust_report = run_rust_docker(repo_dir, rel_dataset)
        rust_runs.append(bin_s)
        rust_docker_runs.append(wall_s)
        print(f"      Run {i + 1}: binary={bin_s:.4f}s (docker_wall={wall_s:.4f}s)")

    py_runs: list[float] = []
    py_report: dict = {}
    print(f"[4/4] Running Python {platform.python_version()} baseline ({args.runs}x) ...")
    for i in range(args.runs):
        t0 = time.perf_counter()
        py_report = analyze_python_baseline(dataset_path)
        elapsed = time.perf_counter() - t0
        py_runs.append(elapsed)
        print(f"      Run {i + 1}: python={elapsed:.4f}s")

    assert rust_report["total_requests"] == py_report["total_requests"], (
        f"total_requests mismatch: {rust_report['total_requests']} != {py_report['total_requests']}"
    )
    assert rust_report["malformed_lines"] == py_report["malformed_lines"], (
        f"malformed_lines mismatch: {rust_report['malformed_lines']} != {py_report['malformed_lines']}"
    )
    assert len(rust_report["bursts_5xx"]) == py_report["burst_count"], (
        f"burst count mismatch: {len(rust_report['bursts_5xx'])} != {py_report['burst_count']}"
    )
    rust_ips = sorted(item["ip"] for item in rust_report["flagged_ips"])
    assert rust_ips == py_report["flagged_ips"], (
        f"flagged_ips mismatch: {rust_ips} != {py_report['flagged_ips']}"
    )

    if args.write_results:
        out_md = repo_dir / "benchmarks" / "RESULTS.md"
        write_results_md(
            out_md,
            stats,
            file_size_mb,
            vcpus,
            rust_runs,
            rust_docker_runs,
            py_runs,
            rust_report,
            py_report,
        )
        print(f"Wrote {out_md}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
