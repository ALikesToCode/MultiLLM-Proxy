#!/usr/bin/env python3
"""Deterministic local MOCK benchmark for Flask AdmissionClient + dispatch_with_admission.

Runs a local private loopback HTTP /v1/admission SQLite authority adapter on 127.0.0.1
matching docs/admission-leases.md and exercises services/admission_leases.py +
middleware/admission.py at concurrency 1, 8, and 32 with warmups, 3 repetitions,
peak active lease tracking, and lease expiry recovery after simulated holder crashes.

All measurements are MOCK evidence (local loopback SQLite adapter, $0.00 spend).
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from flask import Response

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from middleware.admission import dispatch_with_admission
from services.admission_leases import (
    LEASE_MS,
    AdmissionClient,
    AdmissionIdentity,
    principal_hash,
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
    w = idx - lo
    return round(ordered[lo] * (1.0 - w) + ordered[hi] * w, 4)


class LocalSQLiteAuthority:
    """Private SQLite lease authority mirroring worker/admission-do.mjs semantics."""

    def __init__(self, principal_limit: int, group_limits: dict[str, int]):
        self.principal_limit = principal_limit
        self.group_limits = dict(group_limits)
        self.lock = threading.Lock()
        self.now_ms = 1_000_000
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.conn.execute(
            """CREATE TABLE admission_leases (
                lease_id TEXT PRIMARY KEY,
                principal_hash TEXT NOT NULL,
                model_group TEXT NOT NULL,
                request_id TEXT NOT NULL,
                deadline_ms INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                UNIQUE(principal_hash, request_id)
            )"""
        )
        self.conn.execute("CREATE INDEX admission_expiry ON admission_leases(expires_at)")
        self.conn.commit()
        self.peak_db_active = 0

    def clock(self) -> int:
        with self.lock:
            return self.now_ms

    def set_clock(self, value: int) -> None:
        with self.lock:
            self.now_ms = value

    def row_count(self) -> int:
        with self.lock:
            return int(self.conn.execute("SELECT COUNT(*) FROM admission_leases").fetchone()[0])

    def active_count(self) -> int:
        with self.lock:
            return int(
                self.conn.execute(
                    "SELECT COUNT(*) FROM admission_leases WHERE expires_at > ?",
                    (self.now_ms,),
                ).fetchone()[0]
            )

    def reset(self, now_ms: int = 1_000_000) -> None:
        with self.lock:
            self.now_ms = now_ms
            self.peak_db_active = 0
            self.conn.execute("DELETE FROM admission_leases")
            self.conn.commit()

    def close(self) -> None:
        with self.lock:
            self.conn.close()

    def handle(self, body: dict[str, Any]) -> tuple[int, dict[str, str], dict[str, Any]]:
        with self.lock:
            now = self.now_ms
            self.conn.execute("DELETE FROM admission_leases WHERE expires_at <= ?", (now,))
            op = body.get("operation")
            if op == "acquire":
                return self._acquire(body, now)
            lease_id = body.get("lease_id")
            row = self.conn.execute(
                "SELECT lease_id, principal_hash, model_group, request_id, deadline_ms, expires_at "
                "FROM admission_leases WHERE lease_id = ?",
                (lease_id,),
            ).fetchone()
            if row is None:
                self.conn.commit()
                if op == "release":
                    return 200, {}, {"version": 1, "released": False}
                return 409, {}, {"version": 1, "error": {"code": "admission_lease_expired"}}
            if (row[1], row[2], row[3], row[4]) != (
                body["principal_hash"],
                body["model_group"],
                body["request_id"],
                body["deadline_ms"],
            ):
                self.conn.commit()
                return 403, {}, {"version": 1, "error": {"code": "admission_identity_mismatch"}}
            if op == "release":
                self.conn.execute("DELETE FROM admission_leases WHERE lease_id = ?", (lease_id,))
                self.conn.commit()
                return 200, {}, {"version": 1, "released": True}
            expires_at = min(now + LEASE_MS, int(row[4]))
            self.conn.execute(
                "UPDATE admission_leases SET expires_at = ? WHERE lease_id = ?",
                (expires_at, lease_id),
            )
            self.conn.commit()
            return 200, {}, {"version": 1, "lease": {"lease_id": lease_id, "expires_at": expires_at}}

    def _acquire(self, body: dict[str, Any], now: int) -> tuple[int, dict[str, str], dict[str, Any]]:
        p_hash = body["principal_hash"]
        group = body["model_group"]
        req_id = body["request_id"]
        deadline_ms = int(body["deadline_ms"])
        existing = self.conn.execute(
            "SELECT lease_id, model_group, deadline_ms, expires_at "
            "FROM admission_leases WHERE principal_hash = ? AND request_id = ?",
            (p_hash, req_id),
        ).fetchone()
        if existing:
            if existing[1] != group or existing[2] != deadline_ms:
                self.conn.commit()
                return 403, {}, {"version": 1, "error": {"code": "admission_identity_mismatch"}}
            self.conn.commit()
            return 200, {}, {"version": 1, "lease": {"lease_id": existing[0], "expires_at": existing[3]}}

        checks = [
            ("WHERE principal_hash = ?", (p_hash,), self.principal_limit),
            ("WHERE principal_hash = ? AND model_group = ?", (p_hash, group), self.group_limits.get(group, 0)),
        ]
        for where, params, maximum in checks:
            if not maximum:
                continue
            count, next_exp = self.conn.execute(
                f"SELECT COUNT(*), MIN(expires_at) FROM admission_leases {where}", params
            ).fetchone()
            if count >= maximum:
                retry = max(1, math.ceil((next_exp - now) / 1000))
                self.conn.commit()
                return (
                    429,
                    {"Retry-After": str(retry)},
                    {"version": 1, "error": {"code": "admission_denied"}},
                )

        lease_id = uuid.uuid4().hex
        expires_at = min(now + LEASE_MS, deadline_ms)
        self.conn.execute(
            "INSERT INTO admission_leases VALUES (?, ?, ?, ?, ?, ?)",
            (lease_id, p_hash, group, req_id, deadline_ms, expires_at),
        )
        active = int(self.conn.execute("SELECT COUNT(*) FROM admission_leases").fetchone()[0])
        if active > self.peak_db_active:
            self.peak_db_active = active
        self.conn.commit()
        return 200, {}, {"version": 1, "lease": {"lease_id": lease_id, "expires_at": expires_at}}


def start_authority_server(authority: LocalSQLiteAuthority) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/v1/admission":
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")
                return
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            status, extra_headers, payload = authority.handle(body)
            encoded = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Encoding", "identity")
            self.send_header("Cache-Control", "no-store")
            for k, v in extra_headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    class Server(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True
        request_queue_size = 128

    return Server(("127.0.0.1", 0), Handler)


def run_contention_rep(
    authority: LocalSQLiteAuthority,
    authority_url: str,
    *,
    concurrency: int,
    requests_per_rep: int,
    limits: dict[str, Any],
    hold_s: float,
    rep_label: str,
) -> dict[str, Any]:
    authority.reset()
    env = {
        "ADMISSION_ENABLED": "true",
        "ADMISSION_LIMITS_JSON": json.dumps(limits),
        "ADMISSION_AUTHORITY_URL": authority_url,
    }
    client = AdmissionClient(env, clock=authority.clock, background=False)
    p_hash = principal_hash("bench-user")
    state_lock = threading.Lock()
    in_flight_principal = 0
    peak_principal = 0
    in_flight_group = 0
    peak_group = 0
    admitted = 0
    denied_429 = 0
    valid_retry_after = 0
    errors_other = 0
    dispatches = 0
    latencies_ms: list[float] = []

    jobs = [
        AdmissionIdentity(
            p_hash,
            "auto:bench-fast" if i % 3 == 2 else "auto:bench-stream",
            f"{rep_label}-r{i}",
            authority.clock() + 60_000,
        )
        for i in range(requests_per_rep)
    ]

    def run_one(ident: AdmissionIdentity) -> None:
        nonlocal in_flight_principal, peak_principal, in_flight_group, peak_group
        nonlocal admitted, denied_429, valid_retry_after, errors_other, dispatches
        started = time.perf_counter()

        def dispatch() -> Response:
            nonlocal in_flight_principal, peak_principal, in_flight_group, peak_group, dispatches
            with state_lock:
                dispatches += 1
                in_flight_principal += 1
                if in_flight_principal > peak_principal:
                    peak_principal = in_flight_principal
                if ident.model_group == "auto:bench-stream":
                    in_flight_group += 1
                    if in_flight_group > peak_group:
                        peak_group = in_flight_group

            def generate():
                try:
                    yield b'data: {"choices":[{"delta":{"content":"ok"}}]}\n\n'
                    time.sleep(hold_s)
                    yield b"data: [DONE]\n\n"
                finally:
                    with state_lock:
                        nonlocal in_flight_principal, in_flight_group
                        in_flight_principal -= 1
                        if ident.model_group == "auto:bench-stream":
                            in_flight_group -= 1

            return Response(generate(), content_type="text/event-stream")

        resp = dispatch_with_admission(ident, dispatch, client)
        try:
            body = b"".join(resp.iter_encoded())
            _ = body
        finally:
            resp.close()
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 4)
        with state_lock:
            latencies_ms.append(elapsed_ms)
            if resp.status_code == 200:
                admitted += 1
            elif resp.status_code == 429:
                denied_429 += 1
                retry = resp.headers.get("Retry-After", "")
                if retry.isdigit() and int(retry) >= 1:
                    valid_retry_after += 1
            else:
                errors_other += 1

    started = time.perf_counter()
    if concurrency == 1:
        for job in jobs:
            run_one(job)
    else:
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            list(pool.map(run_one, jobs))
    wall_s = time.perf_counter() - started
    leaked = authority.row_count()

    return {
        "requests": requests_per_rep,
        "wall_s": round(wall_s, 4),
        "throughput_ops_s": round(requests_per_rep / wall_s, 2) if wall_s > 0 else 0.0,
        "admitted_200": admitted,
        "denied_429": denied_429,
        "valid_retry_after_429": valid_retry_after,
        "errors_other": errors_other,
        "dispatch_count": dispatches,
        "duplicate_dispatches": max(0, dispatches - admitted),
        "peak_active_principal": peak_principal,
        "peak_active_limited_group": peak_group,
        "peak_db_active_leases": authority.peak_db_active,
        "limit_violation": (
            peak_principal > limits["principal"]
            or peak_group > limits["model_groups"]["auto:bench-stream"]
        ),
        "leaked_leases_after_run": leaked,
        "latency_p50_ms": percentile(latencies_ms, 50),
        "latency_p95_ms": percentile(latencies_ms, 95),
        "raw_latencies_ms": latencies_ms,
    }


def run_expiry_recovery_rep(
    authority: LocalSQLiteAuthority,
    authority_url: str,
    limits: dict[str, Any],
    rep: int,
) -> dict[str, Any]:
    authority.reset(1_000_000)
    env = {
        "ADMISSION_ENABLED": "true",
        "ADMISSION_LIMITS_JSON": json.dumps(limits),
        "ADMISSION_AUTHORITY_URL": authority_url,
    }
    client = AdmissionClient(env, clock=authority.clock, background=False)
    p_hash = principal_hash("expiry-user")
    group = "auto:bench-stream"
    cap = limits["model_groups"][group]

    # Acquire up to cap and do NOT release (simulate process crash).
    for i in range(cap):
        client.acquire(AdmissionIdentity(p_hash, group, f"crash-{rep}-{i}", 1_090_000))
    peak_before = authority.active_count()

    # Verify new arrival is denied with 429 before expiry.
    blocked_resp = dispatch_with_admission(
        AdmissionIdentity(p_hash, group, f"blocked-{rep}", 1_090_000),
        lambda: Response(b"unexpected"),
        client,
    )
    blocked_status = blocked_resp.status_code
    blocked_retry = int(blocked_resp.headers.get("Retry-After", "0") or "0")
    blocked_resp.close()

    # Advance deterministic clock past LEASE_MS (30,000 ms) so crashed leases expire.
    authority.set_clock(1_030_001)
    t0 = time.perf_counter()
    recovered_resp = dispatch_with_admission(
        AdmissionIdentity(p_hash, group, f"recovered-{rep}", 1_120_000),
        lambda: Response(b"recovered"),
        client,
    )
    recovery_ms = round((time.perf_counter() - t0) * 1000.0, 4)
    recovered_status = recovered_resp.status_code
    recovered_resp.close()

    return {
        "repetition": rep,
        "peak_active_before_expiry": peak_before,
        "denied_before_expiry_status": blocked_status,
        "denied_before_expiry_retry_after": blocked_retry,
        "recovered_status": recovered_status,
        "recovery_latency_ms": recovery_ms,
        "final_leaked_rows": authority.row_count(),
    }


def git_head_sha() -> str:
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    except Exception:
        return "unknown"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--concurrencies", default="1,8,32")
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--hold-ms", type=float, default=8.0)
    parser.add_argument(
        "--output", default="benchmarks/admission_leases_flask_mock_results.json"
    )
    args = parser.parse_args()
    concurrencies = [int(x.strip()) for x in args.concurrencies.split(",") if x.strip()]
    limits = {"principal": 4, "model_groups": {"auto:bench-stream": 2}}

    authority = LocalSQLiteAuthority(limits["principal"], limits["model_groups"])
    server = start_authority_server(authority)
    port = server.server_address[1]
    authority_url = f"http://127.0.0.1:{port}/v1/admission"
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()

    try:
        contention: dict[str, Any] = {}
        for conc in concurrencies:
            req_count = max(24, conc * 2)
            for w in range(args.warmups):
                run_contention_rep(
                    authority,
                    authority_url,
                    concurrency=conc,
                    requests_per_rep=max(12, conc),
                    limits=limits,
                    hold_s=args.hold_ms / 1000.0,
                    rep_label=f"warm-c{conc}-w{w}",
                )
            reps = [
                run_contention_rep(
                    authority,
                    authority_url,
                    concurrency=conc,
                    requests_per_rep=req_count,
                    limits=limits,
                    hold_s=args.hold_ms / 1000.0,
                    rep_label=f"c{conc}-r{rep}",
                )
                for rep in range(1, args.repetitions + 1)
            ]
            all_lat = [x for r in reps for x in r["raw_latencies_ms"]]
            contention[str(conc)] = {
                "summary": {
                    "repetitions": len(reps),
                    "total_requests": sum(r["requests"] for r in reps),
                    "admitted_200": sum(r["admitted_200"] for r in reps),
                    "denied_429": sum(r["denied_429"] for r in reps),
                    "valid_retry_after_429": sum(r["valid_retry_after_429"] for r in reps),
                    "errors_other": sum(r["errors_other"] for r in reps),
                    "duplicate_dispatches": sum(r["duplicate_dispatches"] for r in reps),
                    "peak_active_principal": max(r["peak_active_principal"] for r in reps),
                    "peak_active_limited_group": max(r["peak_active_limited_group"] for r in reps),
                    "peak_db_active_leases": max(r["peak_db_active_leases"] for r in reps),
                    "any_limit_violation": any(r["limit_violation"] for r in reps),
                    "max_leaked_leases": max(r["leaked_leases_after_run"] for r in reps),
                    "latency_p50_ms": percentile(all_lat, 50),
                    "latency_p95_ms": percentile(all_lat, 95),
                    "throughput_ops_s_mean": round(
                        sum(r["throughput_ops_s"] for r in reps) / len(reps), 2
                    ),
                },
                "reps": reps,
            }

        expiry_reps = [
            run_expiry_recovery_rep(authority, authority_url, limits, rep)
            for rep in range(1, args.repetitions + 1)
        ]
        expiry_summary = {
            "repetitions": len(expiry_reps),
            "peak_active_before_expiry": max(r["peak_active_before_expiry"] for r in expiry_reps),
            "all_denied_429_before_expiry": all(
                r["denied_before_expiry_status"] == 429 and r["denied_before_expiry_retry_after"] == 30
                for r in expiry_reps
            ),
            "all_recovered_200": all(r["recovered_status"] == 200 for r in expiry_reps),
            "recovery_p50_ms": percentile([r["recovery_latency_ms"] for r in expiry_reps], 50),
            "recovery_p95_ms": percentile([r["recovery_latency_ms"] for r in expiry_reps], 95),
            "max_final_leaked_rows": max(r["final_leaked_rows"] for r in expiry_reps),
        }
    finally:
        server.shutdown()
        server.server_close()
        authority.close()

    payload = {
        "evidence_label": "MOCK_LOCAL_LOOPBACK_HTTP_SQLITE_ONLY",
        "disclaimer": (
            "Local loopback 127.0.0.1 HTTP /v1/admission SQLite adapter exercising Flask "
            "AdmissionClient + dispatch_with_admission; $0.00 spend, CPU only, no live cloud DO."
        ),
        "git_head": git_head_sha(),
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "cpu_count": os.cpu_count(),
        "config": {
            "limits": limits,
            "concurrencies": concurrencies,
            "warmups": args.warmups,
            "repetitions": args.repetitions,
            "stream_hold_ms": args.hold_ms,
            "lease_ttl_ms": LEASE_MS,
        },
        "contention": contention,
        "expiry_recovery": {
            "summary": expiry_summary,
            "reps": expiry_reps,
        },
    }

    out_path = Path(args.output)
    if not out_path.is_absolute():
        out_path = ROOT / out_path
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print("=== MOCK FLASK ADMISSION LEASE BENCHMARK SUMMARY (LOCAL LOOPBACK HTTP ADAPTER) ===")
    print(f"Git HEAD: {payload['git_head']} | Output: {out_path}")
    print()
    print("| Concurrency | Admitted (200) | Denied (429) | Peak Group Leases | Peak Principal Leases | Limit Violation | Latency p50 (ms) | Latency p95 (ms) | Throughput (ops/s) | Leaked Leases |")
    print("| ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: |")
    for conc in concurrencies:
        s = contention[str(conc)]["summary"]
        print(
            f"| {conc} | {s['admitted_200']} | {s['denied_429']} | "
            f"{s['peak_active_limited_group']}/{limits['model_groups']['auto:bench-stream']} | "
            f"{s['peak_active_principal']}/{limits['principal']} | {s['any_limit_violation']} | "
            f"{s['latency_p50_ms']} | {s['latency_p95_ms']} | {s['throughput_ops_s_mean']} | {s['max_leaked_leases']} |"
        )
    print()
    print("Expiry Recovery Summary:", json.dumps(expiry_summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
