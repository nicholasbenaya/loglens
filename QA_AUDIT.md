# LogLens QA Audit

## Iteration #1 (2026-12-30 01:15 WIB)

What this repo does: LogLens is a Rust CLI (`memmap2` + `rayon`) that memory-maps Nginx Combined and structured JSON HTTP access logs, splits them across CPU cores on newline boundaries, and reports RPS, per-endpoint `p50`/`p95`/`p99` latencies, sliding-window `5xx` bursts, and brute-force or scanner IPs. Assumed load: a single operator or CI pipeline analyzing multi-hundred-MB to multi-GB access logs (baseline benchmark: 1M lines, 121.46 MB) from untrusted clients.

Line references below cite the audited baseline (`61d6075`) before Iteration #1 fixes.

### Must Fix

1. **`window_secs` wrap causes out-of-bounds panic and timestamp diffs overflow** (`src/anomaly.rs:295,358,374,391,409,537-544`) `[FIXED]`
   - **What this is:** `detect_5xx_bursts` slides a window over sorted 5xx timestamps, while `compute_rps`/`build_burst` compute elapsed seconds and `detect_flagged_ips` ranks IPs by weighted score.
   - **Problem:** `--window-secs 18446744073709551615` (accepted by `clap`'s `range(1..)`) casts `window_secs as i64` to `-1`, so `points[right].0 - points[left].0 >= w` stays true when `left == right`, incrementing `left` past `points.len()` and panicking. Extreme `i64` timestamps also overflow `points[right].0 - points[left].0` and `points[cur_r].0 + 1`, and extreme `sensitive_probe_hits` overflow `hits * 5` in debug builds.
   - **Fix:** Promote timestamp differences and window comparisons to `i128`/`u128` with a `left < right` loop guard, extract a shared `span_secs(start, end)` helper, and use `saturating_add`/`saturating_mul` for IP ranking scores.
   - **If we skip it:** A single CLI flag value crashes the binary on any log containing a `5xx` line.

2. **Epoch saturation, `f64` timestamp precision loss, and JSON `Infinity` crash** (`src/parser.rs:137-152,259-264,315-322,340-352`, `src/anomaly.rs:272-274`) `[FIXED]`
   - **What this is:** Converts JSON/string epoch numbers and durations into `i64` seconds and rounded `f64` milliseconds.
   - **Problem:** `{"ts":1e30,...}` saturates `secs.floor() as i64` to `i64::MAX`, corrupting `duration_secs` and overflowing diffs; integer ns epochs like `1791640536999999999` lose precision via `as f64` and round to `1791640537` (+1s). `request_time: 1e308` and `"1e308s"` multiply to `f64::INFINITY`, and `latency_ms: 1e306` passes `is_finite()` then overflows `round3(v)` (`v * 1000.0`) to `Infinity`, causing `serde_json` to fail with exit code `1`.
   - **Fix:** Divide `JsonScalar::Int`/`Uint` and integer epoch strings using exact `i128` math, bound epochs to `0001-01-01..=9999-12-31`, require scaled durations to be finite, and skip `* 1000.0` in `round3` when `!v.is_finite() || v.abs() >= 1e12`.
   - **If we skip it:** One extreme numeric field breaks JSON output for the whole run or shifts timestamps by 1 second.

3. **Unbounded single-line DoS and lossy UTF-8 IP corruption** (`src/parser.rs:53-64,478-480`) `[FIXED]`
   - **What this is:** Entry point `parse_line` dispatches raw byte slices to `parse_json_line` or `parse_nginx_line`.
   - **Problem:** A single 500 MB line without `\n` is fed straight into `serde_json::from_slice` or `String::from_utf8_lossy`, allocating hundreds of MB (then cloned into `endpoint_key` and `distinct_paths`). Invalid UTF-8 bytes in Nginx IP tokens (`\xff\xfe - - [10/Oct/2026:13:55:36 +0000] "GET / HTTP/1.1" 200 10`) are replaced with `\u{fffd}\u{fffd}` and accepted as valid client IPs instead of counted as malformed.
   - **Fix:** Reject trimmed lines over `MAX_LINE_BYTES` (64 KiB) before parsing, and replace `String::from_utf8_lossy` with zero-alloc `std::str::from_utf8(bytes).ok()?` in `parse_nginx_line` (matching `parse_json_line`).
   - **If we skip it:** A hostile log line can OOM the process, and corrupt bytes pollute flagged IP reports.

4. **Non-regular files passed to `unsafe { Mmap::map }` and missing truncation caveat** (`src/lib.rs:37-52`) `[FIXED]`
   - **What this is:** `analyze_file_acc` opens each CLI path and memory-maps non-empty files.
   - **Problem:** Passing a directory (e.g. `loglens /tmp`) passes `File::open` and `metadata().len() > 0` on Linux, failing cryptically inside `Mmap::map`. Passing a FIFO/special file with `len == 0` silently reports 0 requests and exits `0`. The `SAFETY:` comment also omits that concurrent truncation raises `SIGBUS`.
   - **Fix:** Reject `!meta.is_file()` with `io::ErrorKind::InvalidInput` before the `len == 0` shortcut and document the concurrent-truncation limit with a `shortcut:` comment.
   - **If we skip it:** Directories give confusing OS errors and special files silently produce empty reports.

5. **Control-character and ANSI terminal injection in report output** (`src/parser.rs:77-99`, `src/anomaly.rs:226-265`) `[FIXED]`
   - **What this is:** `normalize_ip` accepts client IP strings, and `render_text` prints endpoint keys and flagged IPs straight to stdout.
   - **Problem:** JSON input `{"client_ip":"\u001b[31m1.2.3.4","path":"/ok\n=== Fake Report ===",...}` passes through untouched and writes raw ANSI escapes and fake report lines into the operator's terminal. `normalize_ip` also accepts embedded whitespace like `"1.2.3.4 extra"`.
   - **Fix:** Reject control and whitespace characters in `normalize_ip`, and sanitize ASCII control characters in `render_text` with a zero-alloc `Cow` fast path (`sanitize_text`).
   - **If we skip it:** Untrusted HTTP request paths or spoofed IP headers can forge report lines or execute terminal escape sequences.

### Should Fix

6. **`--top 0` silently disables truncation** (`src/main.rs:26-27`, `src/anomaly.rs:344,552`)
   - **What this is:** `--top` limits rows returned in `endpoint_latencies` and `flagged_ips` (`README.md:45`).
   - **Problem:** Passing `--top 0` hits `if top > 0 && rows.len() > top`, returning all endpoints and all flagged IPs instead of rejecting `0` or returning 0 rows (inconsistent with `--window-secs` and `--*-threshold`, which enforce `range(1..)`).
   - **Fix:** Add `value_parser = clap::value_parser!(usize).range(1..)` on `--top` in `src/main.rs` (or truncate to 0 when `top == 0`).
   - **If we skip it:** Scripts passing `--top 0` dump unbounded output.

7. **Broken pipe panics on stdout** (`src/main.rs:63-72`)
   - **What this is:** Prints text or JSON reports to stdout.
   - **Problem:** `print!`/`println!` panics with exit code `101` when downstream closes stdout early (e.g. `loglens huge.log | head -n 5`).
   - **Fix:** Write via `io::stdout().lock()` and return `ExitCode::SUCCESS` on `io::ErrorKind::BrokenPipe`.
   - **If we skip it:** Piping output to `head` or `jq -e` dumps a panic traceback.

8. **Exit code `2` collides with `clap` argument errors** (`src/main.rs:41-42,74-75`)
   - **What this is:** `--fail-on-anomaly` returns exit code `2` when anomalies are detected (`README.md:50`, `tests/cli_integration.rs:125`).
   - **Problem:** `clap` also exits `2` on invalid flags (e.g. `loglens --bad-flag --fail-on-anomaly`), so CI gates cannot distinguish a broken command from a real anomaly. Left unchanged in Iteration #1 to preserve the documented contract and existing test.
   - **Fix:** Consider reserving exit code `3` (or `10`) for anomalies in a breaking CLI update with docs and tests updated together.
   - **If we skip it:** Typoed flags in CI can masquerade as security alerts.

9. **Unbounded memory for `latencies_ms`, `endpoints`, and `ips`** (`src/anomaly.rs:35,55-56`)
   - **What this is:** Accumulators store every `f64` latency sample and every unique endpoint and client IP in memory.
   - **Problem:** Multi-GB logs (100M+ requests), random query-less URLs, or spoofed-IP floods grow memory linearly without bound, and `merge` reallocates `Vec` buffers.
   - **Fix:** Keep exact storage if target load stays under ~1 GB; otherwise switch to bounded sketches (e.g. HDR/t-digest for quantiles) and capped cardinality maps.
   - **If we skip it:** Very large or adversarial logs can exhaust host RAM.

10. **High-volume non-404 scanners evade `high_probe_ratio` past 4,096 paths** (`src/anomaly.rs:9,93-95,492-494`)
    - **What this is:** Flags IPs when `distinct_paths / total_requests >= 0.8` and `client_error_count / total_requests >= 0.7`.
    - **Problem:** Because `distinct_paths` caps at `4096` (`MAX_TRACKED_PATHS_PER_IP`), a scanner sending `6,000` distinct `403`/`400` requests drops to `4096 / 6000 = 0.683 < 0.8` and is never flagged.
    - **Fix:** Use a fixed-size cardinality sketch (HyperLogLog) or compute the ratio only across the first `MAX_TRACKED_PATHS_PER_IP` requests, and update the `shortcut:` comment.
    - **If we skip it:** Loud `400`/`403` directory scanners evade detection by sending >5,120 requests.

11. **Substring false positives and percent-encoding bypass in auth/probe matchers** (`src/anomaly.rs:419-462`)
    - **What this is:** `is_auth_path` and `is_sensitive_probe_path` use `lower.contains(needle)`.
    - **Problem:** Benign routes like `/catalog/token-guide` or `/docs/wp-admin-overview` trigger false positives, while `/%2eenv` or `/%2egit/config` bypass `/.env` and `/.git` detection. Kept unchanged in Iteration #1 to preserve parity with `benchmarks/bench.py:39-61`.
    - **Fix:** Decode percent-encoding once on candidate paths and match segment boundaries, updating `benchmarks/bench.py` together.
    - **If we skip it:** Innocuous doc URLs raise scanner alerts while encoded probes slip past.

12. **Python benchmark ignores timezone offset, keeps dead constant, and mistypes return value** (`benchmarks/bench.py:39,167-179,371,402`)
    - **What this is:** Reference Python baseline and Docker runner for parity verification.
    - **Problem:** `_parse_clf_ts` ignores `%z` and hardcodes `timezone.utc` (`10/Oct/2026:13:55:39 -0700` is off by 7 hours vs Rust); `AUTH_PATHS` (line 39) is unused; `run_rust_docker` is annotated `tuple[float, float, dict]` but returns a 4-tuple `(float, float, int, dict)`.
    - **Fix:** Parse the `%z` offset with `datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z")` on cache miss, delete `AUTH_PATHS`, and fix the return type annotation.
    - **If we skip it:** Parity checks diverge on non-UTC CLF logs and static checkers flag `bench.py`.

### Nice to Have

13. **Per-request heap allocation in `is_auth_path` / `is_sensitive_probe_path`** (`src/anomaly.rs:80,90,419-462`)
    - **What this is:** Calls `path.to_ascii_lowercase()` on every request (1M heap allocations per 1M lines).
    - **Problem:** Allocates unnecessarily in the hot path when ASCII case-insensitive byte windows (`windows(n).any(|w| w.eq_ignore_ascii_case(needle))`) allocate nothing.
    - **Fix:** Replace `to_ascii_lowercase()` with a zero-alloc ASCII window check.
    - **If we skip it:** Extra allocator churn on every log line.

14. **Bare trailing numeric tokens misparsed as latency and unclosed quotes drop latency** (`src/parser.rs:566-598`)
    - **What this is:** `parse_nginx_tail_latency` scans tokens after the byte count.
    - **Problem:** Logs ending in a numeric request ID or port (e.g. `... "curl" 8080`) record `8080s` (`8,080,000 ms`) as latency, and an unclosed 3rd quote discards any earlier `bare_latency`.
    - **Fix:** Only treat bare tokens as latency when directly after the 2 quoted Combined fields or prefixed with known keys (`rt=`, `request_time=`, `latency_ms=`, `duration_ms=`).
    - **If we skip it:** Custom Nginx log formats can produce bogus multi-hour `p99` latencies.

15. **Naive timestamps silently assumed UTC** (`src/parser.rs:168-171`)
    - **What this is:** Fallback parser for `%Y-%m-%dT%H:%M:%S%.f` and `%Y-%m-%d %H:%M:%S%.f` without timezone.
    - **Problem:** Logs written in local time (e.g. `+07:00`) without an offset are treated as UTC, shifting RPS and burst timestamps silently.
    - **Fix:** Document UTC assumption in `README.md` or add an optional default-offset flag if non-UTC naive logs are expected.
    - **If we skip it:** Mixed naive-local and UTC logs fail to align in burst windows.

16. **Plain Nginx Combined logs disappear from endpoint summary** (`src/anomaly.rs:319-321`)
    - **What this is:** `compute_endpoint_latencies` drops endpoints with `latencies_ms.is_empty()`.
    - **Problem:** Plain Combined logs without `rt=` show `(no latency samples recorded)` even though thousands of requests were parsed.
    - **Fix:** Either note the behavior in `README.md` or include a separate top-endpoints-by-count section.
    - **If we skip it:** Users running on default Nginx logs think endpoint parsing failed.

17. **Fixed-width column overflow in `render_text` and duplicate file double-counting** (`src/anomaly.rs:226-265`, `src/lib.rs:19-22`)
    - **What this is:** Text formatter uses `{:<28}`/`{:<18}`, and `analyze_files` loops directly over `paths`.
    - **Problem:** IPv6 addresses and long paths break alignment; `loglens a.log a.log` counts `a.log` twice.
    - **Fix:** Compute dynamic widths (capped) or tab-separate, and deduplicate canonical paths only if accidental repeats matter.
    - **If we skip it:** Minor readability drift on IPv6/long routes and inflated totals on repeated args.

18. **Small-file `rayon` overhead and minor parser redundancies** (`src/lib.rs:51`, `src/parser.rs:106-108,165-167,364-384,470-474`)
    - **What this is:** Per-file chunking count, CLF fallback, origin stripping, request-line proto check, and `RawJsonLog` string typing.
    - **Problem:** Tiny files spawn `4 * num_cpus` chunks; `DateTime::parse_from_str` duplicates `parse_clf_timestamp_fast` (and handles leap second `:60` differently); `normalize_path` ignores uppercase `HTTP://`; `parse_request_line` ignores trailing junk after `HTTP/1.1`; a non-string alias (`"client_ip":123`) rejects a line with valid `"remote_addr"`.
    - **Fix:** Skip splitting below ~64 KiB, tighten `parse_request_line` trailing token check, and accept case-insensitive schemes if needed.
    - **If we skip it:** Minor overhead and rare edge-case mismatches.

### Fixes Applied in Iteration #1

| # | Severity | Finding | Status | Files Changed | Regression Test |
|---|---|---|---|---|---|
| 1 | Must Fix | `window_secs` wrap OOB panic, timestamp diff overflow, score overflow | `[FIXED]` | `src/anomaly.rs` | `handles_extreme_window_secs_timestamps_latencies_and_control_chars`, `rejects_directory_input_cleanly_and_handles_max_window_secs` |
| 2 | Must Fix | Epoch saturation, `f64` ns precision loss, `Infinity` duration / `round3` JSON crash | `[FIXED]` | `src/parser.rs`, `src/anomaly.rs` | `handles_epoch_precision_and_overflowing_durations`, `handles_extreme_window_secs_timestamps_latencies_and_control_chars` |
| 3 | Must Fix | Unbounded single-line DoS (`MAX_LINE_BYTES`) and lossy UTF-8 IP corruption | `[FIXED]` | `src/parser.rs` | `rejects_oversized_lines_invalid_utf8_and_control_char_ips` |
| 4 | Must Fix | Non-regular file `mmap` handling and concurrent-truncation caveat | `[FIXED]` | `src/lib.rs` | `rejects_directory_input_cleanly_and_handles_max_window_secs` |
| 5 | Must Fix | Control-char / ANSI terminal injection and whitespace in IPs | `[FIXED]` | `src/parser.rs`, `src/anomaly.rs` | `rejects_oversized_lines_invalid_utf8_and_control_char_ips`, `handles_extreme_window_secs_timestamps_latencies_and_control_chars` |

Open counts after Iteration #1: **0 Must Fix**, **7 Should Fix**, **6 Nice to Have**.

Verdict: All 5 `Must Fix` defects are resolved with regression tests; address `--top 0`, broken pipe, `high_probe_ratio` cap evasion, and `benchmarks/bench.py` timezone parity in Iteration #2.
Lean: ~-20 lines possible (delete unused `AUTH_PATHS` in `benchmarks/bench.py`, remove redundant CLF fallback if single-digit days are unsupported, replace `to_ascii_lowercase()` allocations), 0 unused dependencies in `Cargo.toml`.
Not Checked: Live multi-GB OOM stress run, full 1M-line `benchmarks/bench.py` re-benchmark (skipped to avoid regenerating `RESULTS.md`), FIFO/device/concurrent-truncation runtime test on Linux, and Windows native `cargo test` (tested inside `rust:1-slim` Docker container).
