# LogLens

Parallel HTTP access log and anomaly detection CLI written in Rust (`memmap2` + `rayon`).

LogLens memory-maps multi-hundred-megabyte Nginx access logs and structured JSON logs (such as `AegisProxy` logs), splits them on newline boundaries across CPU cores, and reports RPS throughput, per-endpoint `p50`/`p95`/`p99` latencies, sliding-window `5xx` error bursts, and brute-force or scanner IPs.

## Features

- **Parallel memory-mapped parsing:** `memmap2` + newline-aligned chunking + `rayon` parallel map/reduce (with safe handling of 0-byte files).
- **Dual format auto-detection:** Parses Nginx Combined/access logs (with trailing duration, `rt=`, `request_time=`, or `latency_ms=`) and JSON logs (`timestamp`/`ts`/`time`/`@timestamp`, `client_ip`/`remote_addr`/`ip`, `latency_ms`/`duration_ms`/`request_time`).
- **Latency & traffic metrics:** Mean/peak RPS and per-endpoint `p50`, `p95`, and `p99` response times sorted by tail latency.
- **Anomaly detection & CI gate:** Merges contiguous sliding-window `5xx` bursts, flags brute-force IPs (`401`/`403` bursts, highlighting auth/login routes) and vulnerability scanners (`404` sweeps, sensitive probes like `/.env` or `/wp-admin`, high distinct-path error ratios), and supports `--fail-on-anomaly` (exit code `2`).

## Benchmark (1,000,000 Lines, 121.46 MB Mixed Nginx + JSON)

Measured via [`benchmarks/bench.py`](./benchmarks/bench.py) on `rust:1-slim` (22 vCPUs) vs a single-process Python 3.12 baseline (`Windows 11`, Python `3.12.10`). Full breakdown in [`benchmarks/RESULTS.md`](./benchmarks/RESULTS.md).

| Engine | Median Time (3 runs) | Throughput | Bandwidth | Speedup |
|---|---:|---:|---:|---:|
| **Rust `loglens --release`** | **0.8373s** | **1,194,245 lines/s** | **145.1 MB/s** | **11.1x** |
| Rust `loglens` (end-to-end `docker run`) | 1.6026s | 623,986 lines/s | 75.8 MB/s | 5.8x |
| Python 3.12 baseline | 9.2563s | 108,035 lines/s | 13.1 MB/s | 1.0x |

Reproduce the benchmark:

```bash
python benchmarks/bench.py --write-results
```

## Usage

Build and run natively (or inside `rust:1-slim` via Docker):

```bash
cargo build --release
./target/release/loglens access.log aegis.jsonl --format json --fail-on-anomaly
```

### CLI Options

| Flag | Default | Description |
|---|---|---|
| `<FILES>` | required | One or more access log files |
| `--format` | `text` | Output format: `text` or `json` |
| `--top` | `10` | Max endpoints and flagged IPs to display |
| `--window-secs` | `10` | Sliding window size (seconds) for `5xx` burst detection |
| `--burst-threshold` | `20` | Minimum `5xx` responses in a window to trigger a burst |
| `--brute-threshold` | `15` | Minimum `401`/`403` responses per IP to flag brute-force |
| `--scan-threshold` | `25` | Minimum `404` or high-cardinality probe count to flag scanner |
| `--fail-on-anomaly` | `false` | Exit with status code `2` if any burst or flagged IP is detected |

## Project Structure

```text
loglens/
|-- src/
|   |-- main.rs          # clap CLI entrypoint & exit-code handling
|   |-- lib.rs           # memmap2 file reader & rayon parallel chunk reducer
|   |-- parser.rs        # newline-aligned chunker, Nginx & JSON log parsers
|   `-- anomaly.rs       # RPS, p50/p95/p99 percentiles, 5xx bursts & IP flags
|-- tests/
|   `-- cli_integration.rs
|-- benchmarks/
|   |-- bench.py         # deterministic 1M-line generator + Rust vs Python runner
|   `-- RESULTS.md       # recorded benchmark timings & parity verification
`-- Cargo.toml
```

## Testing

Run the unit and integration test suite:

```bash
docker run --rm -v "${PWD}:/app" -v aegis-cargo-cache:/usr/local/cargo/registry -w /app rust:1-slim cargo test
```
