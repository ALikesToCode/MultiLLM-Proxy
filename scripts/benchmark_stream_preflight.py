#!/usr/bin/env python3
"""Deterministic local MOCK-provider benchmark for Chat stream preflight.

Compares MULTILLM_STREAM_PREFLIGHT=off vs strict on POST /v1/chat/completions
targeting an eligible auto:<route> streaming model over real loopback HTTP.
All measurements are MOCK evidence against a deterministic local stub.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import math
import os
import platform
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import requests
from werkzeug.serving import make_server

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

MOCK_UTF8_TEXT = "h\u00e9\U0001f642\u4e16\u754c"
MALFORMED_VARIANTS = (
    "malformed_json",
    "empty_done",
    "surrogate_tool_args",
    "blank_error_event",
)


def percentile(values: list[float], p: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = (len(ordered) - 1) * (p / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return round(ordered[lo], 4)
    weight = idx - lo
    return round(ordered[lo] * (1.0 - weight) + ordered[hi] * weight, 4)


def parse_bench_tag(payload: dict[str, Any]) -> tuple[str, str, str]:
    messages = payload.get("messages") or []
    content = ""
    if messages and isinstance(messages[0], dict):
        content = str(messages[0].get("content") or "")
    fields: dict[str, str] = {}
    for part in content.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            fields[k.strip()] = v.strip()
    return (
        fields.get("scenario", "valid_sse"),
        fields.get("id", "unknown"),
        fields.get("variant", "malformed_json"),
    )


@dataclass
class MockProviderState:
    timeout_hold_s: float = 0.35
    lock: threading.Lock = field(default_factory=threading.Lock)
    dispatches_by_id: Counter[str] = field(default_factory=Counter)
    active_handlers: int = 0
    peak_active_handlers: int = 0
    total_requests: int = 0
    closed_handlers: int = 0
    stop_event: threading.Event = field(default_factory=threading.Event)

    def reset_phase(self) -> None:
        with self.lock:
            self.dispatches_by_id.clear()
            self.peak_active_handlers = self.active_handlers
            self.total_requests = 0
            self.closed_handlers = 0

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            duplicate_ids = [
                req_id for req_id, count in self.dispatches_by_id.items() if count > 1
            ]
            return {
                "total_upstream_posts": self.total_requests,
                "unique_request_ids": len(self.dispatches_by_id),
                "duplicate_dispatches": len(duplicate_ids),
                "active_handlers": self.active_handlers,
                "peak_active_handlers": self.peak_active_handlers,
                "closed_handlers": self.closed_handlers,
            }


def make_mock_provider_server(state: MockProviderState) -> ThreadingHTTPServer:
    class MockProviderHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_sse_headers(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True

        def _write_chunk(self, data: bytes) -> None:
            self.wfile.write(data)
            self.wfile.flush()

        def do_POST(self) -> None:  # noqa: N802
            try:
                self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                payload = json.loads(raw.decode("utf-8"))
            except Exception:
                payload = {}
            scenario, req_id, variant = parse_bench_tag(payload)

            with state.lock:
                state.total_requests += 1
                state.dispatches_by_id[req_id] += 1
                state.active_handlers += 1
                if state.active_handlers > state.peak_active_handlers:
                    state.peak_active_handlers = state.active_handlers

            try:
                self._send_sse_headers()
                if scenario == "valid_sse":
                    for chunk in (
                        b": ping\n\n",
                        b'data: {"choices":[{"delta":{"role":"assistant"}}]}\n\n',
                        b'data: {"choices":[{"delta":{"content":"Hello "}}]}\n\n',
                        b'data: {"choices":[{"delta":{"content":"mock"}}]}\n\n',
                        b"data: [DONE]\n\n",
                    ):
                        self._write_chunk(chunk)
                elif scenario == "split_utf8":
                    body = (
                        b": ping\r\n\r\n"
                        + (
                            "data: "
                            + json.dumps(
                                {"choices": [{"delta": {"content": MOCK_UTF8_TEXT}}]},
                                ensure_ascii=False,
                            )
                            + "\r\n\r\n"
                        ).encode("utf-8")
                        + b"data: [DONE]\r\n\r\n"
                    )
                    for idx in range(0, len(body), 7):
                        self._write_chunk(body[idx : idx + 7])
                elif scenario == "malformed_frames":
                    if variant == "malformed_json":
                        self._write_chunk(b"data: {broken-json\n\n")
                    elif variant == "empty_done":
                        self._write_chunk(
                            b'data: {"choices":[{"delta":{"role":"assistant"}}]}\n\n'
                        )
                        self._write_chunk(b"data: [DONE]\n\n")
                    elif variant == "surrogate_tool_args":
                        self._write_chunk(
                            b'data: {"choices":[{"delta":{"tool_calls":[{"index":0,'
                            b'"function":{"arguments":"\\ud800"}}]}}]}\n\n'
                        )
                    else:
                        self._write_chunk(b"event: error\ndata:   \n\n")
                        self._write_chunk(
                            b'data: {"choices":[{"delta":{"content":"should-not-unlock"}}]}\n\n'
                        )
                elif scenario == "abrupt_disconnect":
                    self._write_chunk(
                        b'data: {"choices":[{"delta":{"role":"assistant"}}]}\n\n'
                    )
                    # Abruptly drop socket without useful output or [DONE].
                    return
                elif scenario == "upstream_timeout":
                    self._write_chunk(b": ping\n\n")
                    state.stop_event.wait(state.timeout_hold_s)
                    return
                else:
                    self._write_chunk(
                        b'data: {"choices":[{"delta":{"content":"ok"}}]}\n\n'
                    )
                    self._write_chunk(b"data: [DONE]\n\n")
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                with state.lock:
                    state.active_handlers -= 1
                    state.closed_handlers += 1

    class FastThreadingHTTPServer(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True
        request_queue_size = 128

    return FastThreadingHTTPServer(("127.0.0.1", 0), MockProviderHandler)


def extract_first_useful_content(line: bytes) -> str | None:
    if not line.startswith(b"data:"):
        return None
    raw = line[5:].strip()
    if not raw or raw == b"[DONE]":
        return None
    try:
        payload = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    choices = payload.get("choices")
    if not isinstance(choices, list):
        return None
    for choice in choices:
        if not isinstance(choice, dict):
            continue
        delta = choice.get("delta")
        if not isinstance(delta, dict):
            continue
        content = delta.get("content")
        if isinstance(content, str) and content:
            return content
    return None


def execute_client_request(
    session: requests.Session,
    proxy_url: str,
    *,
    model: str,
    scenario: str,
    req_id: str,
    variant: str = "malformed_json",
) -> dict[str, Any]:
    started = time.perf_counter()
    ttfub_ms: float | None = None
    first_byte_ms: float | None = None
    chunks_received = 0
    collected_text: list[str] = []
    status_code = 0
    error_code: str | None = None
    preflight_header: str | None = None
    client_error: str | None = None

    try:
        with session.post(
            f"{proxy_url}/v1/chat/completions",
            headers={"Authorization": "Bearer admin-bench-key"},
            json={
                "model": model,
                "stream": True,
                "messages": [
                    {
                        "role": "user",
                        "content": f"scenario={scenario};id={req_id};variant={variant}",
                    }
                ],
            },
            stream=True,
            timeout=(3, 5),
        ) as resp:
            status_code = resp.status_code
            preflight_header = resp.headers.get("X-MultiLLM-Stream-Preflight")
            if status_code == 200 and resp.headers.get("Content-Type", "").startswith(
                "text/event-stream"
            ):
                buf = bytearray()
                for chunk in resp.iter_content(chunk_size=64):
                    if not chunk:
                        continue
                    now_ms = (time.perf_counter() - started) * 1000.0
                    if first_byte_ms is None:
                        first_byte_ms = now_ms
                    chunks_received += 1
                    buf.extend(chunk)
                    while b"\n" in buf or b"\r" in buf:
                        idx_n = buf.find(b"\n")
                        idx_r = buf.find(b"\r")
                        if idx_n == -1:
                            split_at = idx_r
                        elif idx_r == -1:
                            split_at = idx_n
                        else:
                            split_at = min(idx_n, idx_r)
                        line = bytes(buf[:split_at])
                        del buf[: split_at + 1]
                        if not line:
                            continue
                        content = extract_first_useful_content(line)
                        if content is not None:
                            if ttfub_ms is None:
                                ttfub_ms = (time.perf_counter() - started) * 1000.0
                            collected_text.append(content)
            else:
                body = resp.content
                first_byte_ms = (time.perf_counter() - started) * 1000.0
                try:
                    parsed = json.loads(body.decode("utf-8"))
                    error_code = (parsed.get("error") or {}).get("code")
                except Exception:
                    error_code = None
    except Exception as exc:
        client_error = type(exc).__name__

    total_ms = (time.perf_counter() - started) * 1000.0
    full_text = "".join(collected_text)
    utf8_ok = True
    if scenario == "split_utf8" and status_code == 200:
        utf8_ok = full_text == MOCK_UTF8_TEXT
    elif scenario == "valid_sse" and status_code == 200:
        utf8_ok = full_text == "Hello mock"

    return {
        "scenario": scenario,
        "variant": variant if scenario == "malformed_frames" else None,
        "req_id": req_id,
        "status_code": status_code,
        "error_code": error_code,
        "preflight_header": preflight_header,
        "first_byte_ms": round(first_byte_ms, 4) if first_byte_ms is not None else None,
        "ttfub_ms": round(ttfub_ms, 4) if ttfub_ms is not None else None,
        "total_ms": round(total_ms, 4),
        "chunks_received": chunks_received,
        "utf8_ok": utf8_ok,
        "client_error": client_error,
    }


def wait_for_cleanup(state: MockProviderState, timeout_s: float = 2.0) -> int:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        snap = state.snapshot()
        if snap["active_handlers"] == 0:
            return 0
        time.sleep(0.02)
    return state.snapshot()["active_handlers"]


def run_batch(
    proxy_url: str,
    model: str,
    jobs: list[tuple[str, str, str]],
    concurrency: int,
) -> tuple[list[dict[str, Any]], float]:
    local = threading.local()
    sessions: list[requests.Session] = []
    sessions_lock = threading.Lock()

    def get_session() -> requests.Session:
        sess = getattr(local, "session", None)
        if sess is None:
            sess = requests.Session()
            sess.trust_env = False
            adapter = requests.adapters.HTTPAdapter(
                pool_connections=concurrency + 4,
                pool_maxsize=concurrency + 4,
            )
            sess.mount("http://", adapter)
            local.session = sess
            with sessions_lock:
                sessions.append(sess)
        return sess

    def worker(job: tuple[str, str, str]) -> dict[str, Any]:
        scenario, req_id, variant = job
        return execute_client_request(
            get_session(),
            proxy_url,
            model=model,
            scenario=scenario,
            req_id=req_id,
            variant=variant,
        )

    started = time.perf_counter()
    try:
        if concurrency == 1:
            results = [worker(job) for job in jobs]
        else:
            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                results = list(pool.map(worker, jobs))
    finally:
        for sess in sessions:
            sess.close()
    wall_s = time.perf_counter() - started
    return results, wall_s


def build_valid_jobs(prefix: str, count: int) -> list[tuple[str, str, str]]:
    jobs: list[tuple[str, str, str]] = []
    for i in range(count):
        scenario = "valid_sse" if i % 2 == 0 else "split_utf8"
        jobs.append((scenario, f"{prefix}-v{i:04d}", ""))
    return jobs


def build_fault_jobs(
    prefix: str, concurrency: int
) -> list[tuple[str, str, str]]:
    malformed_n = max(12, concurrency)
    abrupt_n = max(4, min(concurrency, 12))
    timeout_n = max(3, min(concurrency, 8))
    jobs: list[tuple[str, str, str]] = []
    for i in range(malformed_n):
        variant = MALFORMED_VARIANTS[i % len(MALFORMED_VARIANTS)]
        jobs.append(("malformed_frames", f"{prefix}-m{i:04d}", variant))
    for i in range(abrupt_n):
        jobs.append(("abrupt_disconnect", f"{prefix}-a{i:04d}", ""))
    for i in range(timeout_n):
        jobs.append(("upstream_timeout", f"{prefix}-t{i:04d}", ""))
    return jobs


def summarize_track(
    reps: list[dict[str, Any]], *, is_fault: bool
) -> dict[str, Any]:
    all_ttfub = [
        r["ttfub_ms"]
        for rep in reps
        for r in rep["samples"]
        if r["ttfub_ms"] is not None
    ]
    all_total = [r["total_ms"] for rep in reps for r in rep["samples"]]
    throughputs = [rep["throughput_rps"] for rep in reps]
    statuses: Counter[str] = Counter()
    error_codes: Counter[str] = Counter()
    malformed_successes = 0
    utf8_failures = 0
    for rep in reps:
        for r in rep["samples"]:
            statuses[str(r["status_code"])] += 1
            if r["error_code"]:
                error_codes[r["error_code"]] += 1
            if is_fault and r["status_code"] == 200:
                malformed_successes += 1
            if not r["utf8_ok"]:
                utf8_failures += 1

    return {
        "repetitions": len(reps),
        "total_requests": sum(len(rep["samples"]) for rep in reps),
        "ttfub_p50_ms": percentile(all_ttfub, 50),
        "ttfub_p95_ms": percentile(all_ttfub, 95),
        "total_latency_p50_ms": percentile(all_total, 50),
        "total_latency_p95_ms": percentile(all_total, 95),
        "throughput_rps_mean": round(sum(throughputs) / len(throughputs), 2),
        "throughput_rps_per_rep": [round(x, 2) for x in throughputs],
        "status_counts": dict(sorted(statuses.items())),
        "error_code_counts": dict(sorted(error_codes.items())),
        "malformed_successes": malformed_successes,
        "utf8_integrity_failures": utf8_failures,
        "duplicate_dispatches": sum(
            rep["provider"]["duplicate_dispatches"] for rep in reps
        ),
        "leaked_upstream_handlers_max": max(
            rep["leaked_upstream_handlers"] for rep in reps
        ),
    }


def git_head_sha() -> str:
    try:
        return (
            subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
            ).strip()
        )
    except Exception:
        return "unknown"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--concurrencies",
        default="1,8,32",
        help="Comma-separated concurrency levels (default: 1,8,32)",
    )
    parser.add_argument(
        "--repetitions",
        type=int,
        default=3,
        help="Measured repetitions per (mode, concurrency) (default: 3)",
    )
    parser.add_argument(
        "--warmups",
        type=int,
        default=1,
        help="Warmup repetitions per (mode, concurrency) (default: 1)",
    )
    parser.add_argument(
        "--read-timeout-s",
        type=float,
        default=0.12,
        help="Upstream read timeout in seconds for deterministic timeout stub",
    )
    parser.add_argument(
        "--output",
        default="benchmarks/stream_preflight_mock_results.json",
        help="Output JSON path relative to repo root or absolute",
    )
    args = parser.parse_args()
    concurrencies = [int(x.strip()) for x in args.concurrencies.split(",") if x.strip()]

    for name in (
        "werkzeug",
        "route_helpers",
        "services.auth_service",
        "services.proxy_service",
        "services.stream_preflight",
        "routes.auto_routes",
    ):
        logging.getLogger(name).setLevel(logging.CRITICAL)

    state = MockProviderState(timeout_hold_s=args.read_timeout_s * 3.0)
    mock_server = make_mock_provider_server(state)
    mock_port = mock_server.server_address[1]
    mock_thread = threading.Thread(
        target=mock_server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    mock_thread.start()

    temp_dir = tempfile.TemporaryDirectory(prefix="multillm-preflight-bench-")
    try:
        os.environ.update(
            {
                "ADMIN_API_KEY": "admin-bench-key",
                "FLASK_SECRET_KEY": "bench-flask-secret",
                "JWT_SECRET": "bench-jwt-secret",
                "LINKAPI_KEY": "mock-linkapi-key",
                "LINKAPI_BASE_URL": f"http://127.0.0.1:{mock_port}",
                "OPENCODE_GO_API_KEY": "mock-opencode-key",
                "OPENCODE_API_KEY": "mock-opencode-key",
                "OPENCODE_GO_BASE_URL": f"http://127.0.0.1:{mock_port}/v1",
                "OPENCODE_BASE_URL": f"http://127.0.0.1:{mock_port}/v1",
                "AUTH_DB_PATH": os.path.join(temp_dir.name, "auth.sqlite3"),
                "SAFETY_DB_PATH": os.path.join(temp_dir.name, "safety.sqlite3"),
                "RATE_LIMIT_DB_PATH": os.path.join(temp_dir.name, "limits.sqlite3"),
                "MODEL_REGISTRY_DB_PATH": os.path.join(temp_dir.name, "models.sqlite3"),
                "RATE_LIMIT_ENABLED": "false",
                "CIRCUIT_BREAKER_FAILURES": "100000",
                "CIRCUIT_BREAKER_DEGRADED_FAILURES": "100000",
                "AUTO_ROUTE_ORDERING": "priority",
                "MULTILLM_STREAM_PREFLIGHT": "off",
            }
        )

        import app as app_module
        from services.auto_route_service import AutoRouteService
        from services.resilience_service import ResilienceService
        from services.route_health import RouteHealth

        flask_app = app_module.create_app()
        flask_app.config["WTF_CSRF_ENABLED"] = False
        flask_app.config["IMAGE_RELAY_CATALOG_AUTO_REFRESH"] = False
        flask_app.config["API_BASE_URLS"]["linkapi"] = f"http://127.0.0.1:{mock_port}"
        flask_app.config["API_BASE_URLS"]["opencode"] = f"http://127.0.0.1:{mock_port}/v1"
        flask_app.config["API_TIMEOUTS"]["linkapi"] = (2.0, args.read_timeout_s)
        flask_app.config["API_TIMEOUTS"]["opencode"] = (2.0, args.read_timeout_s)
        route_specs = {
            "raw_passthrough": {
                "model": "auto:bench-raw",
                "candidates": ["linkapi:gpt-4o-mini", "linkapi:gpt-4o"],
            },
            "standardized_stream": {
                "model": "auto:bench-standardized",
                "candidates": ["opencode:kimi-k2.6", "opencode:glm-5.2"],
            },
        }
        for spec in route_specs.values():
            AutoRouteService.save_route(
                spec["model"],
                spec["candidates"],
                flask_app.config["API_BASE_URLS"],
            )

        proxy_server = make_server("127.0.0.1", 0, flask_app, threaded=True)
        proxy_port = proxy_server.server_address[1]
        proxy_url = f"http://127.0.0.1:{proxy_port}"
        proxy_thread = threading.Thread(
            target=proxy_server.serve_forever, daemon=True
        )
        proxy_thread.start()

        results_matrix: dict[str, Any] = {}
        try:
            for route_key, spec in route_specs.items():
                model = spec["model"]
                results_matrix[route_key] = {}
                for mode in ("off", "strict"):
                    os.environ["MULTILLM_STREAM_PREFLIGHT"] = mode
                    results_matrix[route_key][mode] = {}
                    for conc in concurrencies:
                        valid_count = max(24, conc * 2)
                        for w in range(args.warmups):
                            ResilienceService.reset()
                            RouteHealth.reset()
                            state.reset_phase()
                            run_batch(
                                proxy_url,
                                model,
                                build_valid_jobs(
                                    f"warm-{route_key}-{mode}-c{conc}-w{w}",
                                    max(8, conc),
                                ),
                                conc,
                            )
                            wait_for_cleanup(state)

                        valid_reps: list[dict[str, Any]] = []
                        fault_reps: list[dict[str, Any]] = []

                        for rep in range(1, args.repetitions + 1):
                            ResilienceService.reset()
                            RouteHealth.reset()
                            state.reset_phase()
                            v_jobs = build_valid_jobs(
                                f"{route_key}-{mode}-c{conc}-r{rep}", valid_count
                            )
                            v_samples, v_wall = run_batch(proxy_url, model, v_jobs, conc)
                            leaked_v = wait_for_cleanup(state)
                            valid_reps.append(
                                {
                                    "repetition": rep,
                                    "wall_s": round(v_wall, 4),
                                    "throughput_rps": (
                                        len(v_samples) / v_wall if v_wall > 0 else 0.0
                                    ),
                                    "provider": state.snapshot(),
                                    "leaked_upstream_handlers": leaked_v,
                                    "samples": v_samples,
                                }
                            )

                            ResilienceService.reset()
                            RouteHealth.reset()
                            state.reset_phase()
                            f_jobs = build_fault_jobs(
                                f"{route_key}-{mode}-c{conc}-r{rep}", conc
                            )
                            f_samples, f_wall = run_batch(proxy_url, model, f_jobs, conc)
                            leaked_f = wait_for_cleanup(state)
                            fault_reps.append(
                                {
                                    "repetition": rep,
                                    "wall_s": round(f_wall, 4),
                                    "throughput_rps": (
                                        len(f_samples) / f_wall if f_wall > 0 else 0.0
                                    ),
                                    "provider": state.snapshot(),
                                    "leaked_upstream_handlers": leaked_f,
                                    "samples": f_samples,
                                }
                            )

                        results_matrix[route_key][mode][str(conc)] = {
                            "valid_stream_summary": summarize_track(
                                valid_reps, is_fault=False
                            ),
                            "fault_injection_summary": summarize_track(
                                fault_reps, is_fault=True
                            ),
                            "valid_stream_reps": valid_reps,
                            "fault_injection_reps": fault_reps,
                        }
        finally:
            state.stop_event.set()
            proxy_server.shutdown()
            proxy_server.server_close()
    finally:
        state.stop_event.set()
        mock_server.shutdown()
        mock_server.server_close()
        temp_dir.cleanup()

    payload = {
        "evidence_label": "MOCK_LOCAL_LOOPBACK_ONLY",
        "disclaimer": (
            "Synthetic loopback mock provider on 127.0.0.1; $0.00 spend, CPU only, "
            "no live external provider API calls. Not production upstream latency."
        ),
        "git_head": git_head_sha(),
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "cpu_count": os.cpu_count(),
        "config": {
            "route": "POST /v1/chat/completions",
            "routes": route_specs,
            "modes": ["off", "strict"],
            "concurrencies": concurrencies,
            "warmups": args.warmups,
            "repetitions": args.repetitions,
            "read_timeout_s": args.read_timeout_s,
            "scenarios": [
                "valid_sse",
                "split_utf8",
                "malformed_frames",
                "abrupt_disconnect",
                "upstream_timeout",
            ],
            "malformed_variants": list(MALFORMED_VARIANTS),
        },
        "results": results_matrix,
    }

    out_path = Path(args.output)
    if not out_path.is_absolute():
        out_path = ROOT / out_path
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print("=== MOCK STREAM PREFLIGHT BENCHMARK SUMMARY (LOCAL LOOPBACK STUB) ===")
    print(f"Git HEAD: {payload['git_head']} | Output: {out_path}")
    for route_key, spec in route_specs.items():
        print()
        print(f"### Transport: {route_key} ({spec['model']} -> {spec['candidates']})")
        print("| Mode | Concurrency | Valid TTFUB p50 (ms) | Valid TTFUB p95 (ms) | Valid Throughput (req/s) | UTF-8 Errors | Fault Malformed-200s | Fault Statuses | Fault Error Codes | Dup Dispatches | Max Leaked Handlers |")
        print("| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | ---: | ---: |")
        for mode in ("off", "strict"):
            for conc in concurrencies:
                cell = results_matrix[route_key][mode][str(conc)]
                vs = cell["valid_stream_summary"]
                fs = cell["fault_injection_summary"]
                dups = vs["duplicate_dispatches"] + fs["duplicate_dispatches"]
                leaked = max(
                    vs["leaked_upstream_handlers_max"],
                    fs["leaked_upstream_handlers_max"],
                )
                print(
                    f"| {mode} | {conc} | {vs['ttfub_p50_ms']} | {vs['ttfub_p95_ms']} | "
                    f"{vs['throughput_rps_mean']} | {vs['utf8_integrity_failures']} | "
                    f"{fs['malformed_successes']}/{fs['total_requests']} | "
                    f"{fs['status_counts']} | {fs['error_code_counts']} | {dups} | {leaked} |"
                )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
