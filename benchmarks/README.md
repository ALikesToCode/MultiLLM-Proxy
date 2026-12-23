# Local Mock Benchmarks: Stream Preflight & Admission Leases

> **MOCK EVIDENCE ONLY**
> Every benchmark in this directory runs exclusively against local loopback (`127.0.0.1`) HTTP stubs or in-memory `node:sqlite` (`:memory:`) with an injectable clock. Spend is `$0.00`, CPU only, with zero live external provider or Cloudflare Durable Object calls. Latency and throughput numbers measure proxy/preflight/SQLite-authority overhead on this host and do **not** represent production upstream provider latency or network RTT.

## Reproduction Commands

Run from the repository root using the local Python virtual environment (`.venv`) and Node (`>=22` with `node:sqlite`):

```bash
# 1. Stream preflight (off vs strict, raw passthrough + standardized streaming, c=1,8,32, 1 warmup, 3 reps)
.venv/bin/python scripts/benchmark_stream_preflight.py \
  --concurrencies 1,8,32 --warmups 1 --repetitions 3 \
  --output benchmarks/stream_preflight_mock_results.json

# 2. Worker AdmissionCoordinator + runWithAdmission (local node:sqlite DO stub, c=1,8,32, 1 warmup, 3 reps)
node scripts/benchmark_admission_leases.mjs \
  --concurrencies 1,8,32 --warmups 1 --repetitions 3 \
  --output benchmarks/admission_leases_worker_mock_results.json

# 3. Flask AdmissionClient + dispatch_with_admission (local 127.0.0.1 HTTP /v1/admission SQLite adapter)
.venv/bin/python scripts/benchmark_admission_leases_flask.py \
  --concurrencies 1,8,32 --warmups 1 --repetitions 3 \
  --output benchmarks/admission_leases_flask_mock_results.json
```

The scripts write raw JSON timings to the `--output` path. Those files are large and specific to one machine, so git ignores them; the tables below are what they showed.

---

## 1. Stream Preflight Benchmark (`off` vs `strict`): MOCK Evidence

- **Route**: `POST /v1/chat/completions` (`stream: true`) with two-candidate `auto:<route>` configs (`AUTO_ROUTE_ORDERING=priority`, `RATE_LIMIT_ENABLED=false`).
- **Valid track**: alternating `valid_sse` (heartbeat + role delta + content chunks + `[DONE]`) and `split_utf8` (multibyte `hé🙂世界` split across 7-byte chunks with CRLF delimiters).
- **Fault track**: `malformed_frames` (`malformed_json`, `empty_done`, `surrogate_tool_args`, `blank_error_event`), `abrupt_disconnect` (role-only delta then socket close), and `upstream_timeout` (heartbeat then hold past `0.12s` read timeout).
- **Warmups / Repetitions**: 1 warmup batch + 3 measured repetitions per `(transport, mode, concurrency)`.
- **Measured**: after the strict-mode fix for standardized streams, with the numbers from before the fix kept below for comparison (Python `3.12.13`, 24-thread Linux host).

### A. Raw-Passthrough Auto Route (`auto:bench-raw` -> `linkapi:gpt-4o-mini`, `linkapi:gpt-4o`)

| Mode | Concurrency | Valid TTFUB p50 (ms) | Valid TTFUB p95 (ms) | Valid Throughput (req/s) | UTF-8 Errors | Fault Malformed-200s | Fault Statuses | Fault Error Codes | Dup Dispatches | Max Leaked Handlers |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | ---: | ---: |
| `off` | 1 | 4.6606 | 7.3965 | 198.87 | 0 | 57/57 | `200: 57` | `{}` | 0 | 0 |
| `off` | 8 | 33.7455 | 102.6444 | 189.90 | 0 | 84/84 | `200: 84` | `{}` | 0 | 0 |
| `off` | 32 | 113.6966 | 134.1528 | 240.45 | 0 | 156/156 | `200: 156` | `{}` | 0 | 0 |
| `strict` | 1 | 3.9376 | 5.1127 | 234.80 | 0 | 0/57 | `502: 48, 504: 9` | `invalid: 39, error: 9, timeout: 9` | 0 | 0 |
| `strict` | 8 | 32.8595 | 44.2985 | 211.25 | 0 | 0/84 | `502: 60, 504: 24` | `invalid: 51, error: 9, timeout: 24` | 0 | 0 |
| `strict` | 32 | 121.4576 | 138.8847 | 221.54 | 0 | 0/156 | `502: 132, 504: 24` | `invalid: 108, error: 24, timeout: 24` | 0 | 0 |

### B. Standardized-Stream Auto Route (`auto:bench-standardized` -> `opencode:kimi-k2.6`, `opencode:glm-5.2`)

Before the fix, `ProxyService._create_streaming_response` wrapped `ReadTimeoutError` into `STREAM_FAILURE_MESSAGE` assistant content and wrapped malformed JSON and `event: error` frames into synthetic `delta.content` chunks before `preflight_chat_stream` ran. The fix scopes strict preflight into standardized stream handling so those faults propagate directly to `preflight_chat_stream`, reducing `strict` fault malformed-200s to `0` while keeping `off` mode unchanged.

**After the fix (MOCK evidence)**:

| Mode | Concurrency | Valid TTFUB p50 (ms) | Valid TTFUB p95 (ms) | Valid Throughput (req/s) | UTF-8 Errors | Fault Malformed-200s | Fault Statuses | Fault Error Codes | Dup Dispatches | Max Leaked Handlers |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | ---: | ---: |
| `off` | 1 | 4.0575 | 5.4581 | 200.73 | 0 | 57/57 | `200: 57` | `{}` | 0 | 0 |
| `off` | 8 | 32.3765 | 41.6044 | 216.96 | 0 | 84/84 | `200: 84` | `{}` | 0 | 0 |
| `off` | 32 | 125.2603 | 151.7147 | 216.55 | 0 | 156/156 | `200: 156` | `{}` | 0 | 0 |
| `strict` | 1 | 4.1284 | 5.7559 | 220.13 | 0 | 0/57 | `502: 48, 504: 9` | `invalid: 39, error: 9, timeout: 9` | 0 | 0 |
| `strict` | 8 | 34.6547 | 44.0655 | 207.02 | 0 | 0/84 | `502: 60, 504: 24` | `invalid: 51, error: 9, timeout: 24` | 0 | 0 |
| `strict` | 32 | 118.1636 | 137.8584 | 227.42 | 0 | 0/156 | `502: 132, 504: 24` | `invalid: 108, error: 24, timeout: 24` | 0 | 0 |

**Before vs After (`auto:bench-standardized`, `strict` mode, MOCK evidence)**:

| Concurrency | Before Malformed-200s | After Malformed-200s | Before Fault Statuses | After Fault Statuses | Before Valid TTFUB p50 / p95 (ms) | After Valid TTFUB p50 / p95 (ms) |
| ---: | ---: | ---: | --- | --- | --- | --- |
| 1 | 27/57 | 0/57 | `200: 27, 502: 30` | `502: 48, 504: 9` | 3.9668 / 5.9176 | 4.1284 / 5.7559 |
| 8 | 42/84 | 0/84 | `200: 42, 502: 42` | `502: 60, 504: 24` | 33.1512 / 45.0244 | 34.6547 / 44.0655 |
| 32 | 72/156 | 0/156 | `200: 72, 502: 84` | `502: 132, 504: 24` | 136.8529 / 175.4831 | 118.1636 / 137.8584 |

---

## 2. Admission Lease Contention & Expiry Recovery Benchmark: MOCK Evidence

Limits: `principal: 4`, `model_groups: {"auto:bench-stream": 2}`, mixed traffic (`2/3` `auto:bench-stream`, `1/3` `auto:bench-fast`), `8ms` synthetic stream hold, `30,000ms` lease TTL, 1 warmup + 3 repetitions.

### A. Worker `AdmissionCoordinator` + `runWithAdmission` (`worker/admission-do.mjs`, `node:sqlite`)

| Concurrency | Admitted (200) | Denied (429) | Peak Group Leases | Peak Principal Leases | Limit Violation | Latency p50 (ms) | Latency p95 (ms) | Throughput (ops/s) | Dup Dispatches | Leaked Leases |
| ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 96 | 0 | 1/2 | 1/4 | `false` | 9.0965 | 9.7826 | 109.41 | 0 | 0 |
| 8 | 12 | 84 | 2/2 | 4/4 | `false` | 0.4420 | 10.4688 | 2974.57 | 0 | 0 |
| 32 | 12 | 180 | 2/2 | 4/4 | `false` | 3.3908 | 12.1099 | 4808.47 | 0 | 0 |

- **Expiry recovery (3 reps, simulated holder crash with no `release`)**:
  - Peak active leases before expiry: `2/2`; pre-expiry contender denied `429` (`Retry-After: 30`) on `3/3` reps.
  - Renewed lease (`t+15s`) stayed valid while crashed lease (`t+30s+1ms`) returned `409 admission_lease_expired` on stale renew (`3/3` reps) and immediately allowed replacement `acquire` (`200`, p50 `0.1800 ms`, p95 `0.1840 ms`).
  - Full recovery after renewed lease expiry (`t+45s+1ms`): `200` (p50 `0.1654 ms`, p95 `0.1682 ms`), `0` leaked rows in `admission_leases`.

### B. Flask `AdmissionClient` + `dispatch_with_admission` (`services/admission_leases.py`, `middleware/admission.py`, loopback HTTP `/v1/admission`)

| Concurrency | Admitted (200) | Denied (429) | Peak Group Leases | Peak Principal Leases | Limit Violation | Latency p50 (ms) | Latency p95 (ms) | Throughput (ops/s) | Dup Dispatches | Leaked Leases |
| ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 72 | 0 | 1/2 | 1/4 | `false` | 11.3104 | 12.0521 | 88.15 | 0 | 0 |
| 8 | 16 | 56 | 2/2 | 4/4 | `false` | 4.9612 | 26.8853 | 667.41 | 0 | 0 |
| 32 | 13 | 179 | 2/2 | 4/4 | `false` | 25.5408 | 69.1557 | 734.81 | 0 | 0 |

- **Expiry recovery (3 reps, simulated holder crash with no `release`)**:
  - Peak active leases before expiry: `2/2`; pre-expiry contender denied `429` (`Retry-After: 30`) on `3/3` reps.
  - Clock advance past `LEASE_MS` (`30,001 ms`): `3/3` immediate recoveries (`200`), p50 `1.7353 ms`, p95 `2.0366 ms`, `0` leaked rows in `admission_leases`.
