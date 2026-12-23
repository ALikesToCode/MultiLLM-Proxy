#!/usr/bin/env node
/**
 * Deterministic local MOCK benchmark for Worker AdmissionCoordinator + runWithAdmission.
 *
 * Exercises worker/admission-do.mjs with real node:sqlite in-memory storage and an
 * injectable deterministic clock. Measures concurrency contention (c=1, 8, 32) with
 * warmups and 3 repetitions, peak active leases, latency, throughput, 200 vs 429
 * outcomes, leak-free cleanup, and lease expiry recovery after simulated holder crashes.
 *
 * All measurements are MOCK evidence (local in-process SQLite DO stub, $0.00 spend).
 */

import { DatabaseSync } from "node:sqlite";
import { execSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import {
  AdmissionCoordinator,
  AdmissionError,
  acquireAdmission,
  runWithAdmission,
} from "../worker/admission-do.mjs";
import { handleIntelligenceOutbound } from "../worker/intelligence-outbound.mjs";

function parseArgs(argv) {
  const opts = {
    concurrencies: [1, 8, 32],
    warmups: 1,
    repetitions: 3,
    principalLimit: 4,
    groupLimit: 2,
    holdMs: 8,
    output: "benchmarks/admission_leases_worker_mock_results.json",
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--concurrencies" && argv[i + 1]) {
      opts.concurrencies = argv[++i].split(",").map(s => Number(s.trim())).filter(Boolean);
    } else if (arg === "--warmups" && argv[i + 1]) {
      opts.warmups = Number(argv[++i]);
    } else if (arg === "--repetitions" && argv[i + 1]) {
      opts.repetitions = Number(argv[++i]);
    } else if (arg === "--output" && argv[i + 1]) {
      opts.output = argv[++i];
    }
  }
  return opts;
}

function percentile(values, p) {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = (sorted.length - 1) * (p / 100);
  const lo = Math.floor(idx);
  const hi = Math.ceil(idx);
  const val = lo === hi ? sorted[lo] : sorted[lo] * (1 - (idx - lo)) + sorted[hi] * (idx - lo);
  return Number(val.toFixed(4));
}

function createMockAuthority(limits) {
  let now = 1_000_000;
  const db = new DatabaseSync(":memory:");
  const storage = {
    sql: {
      exec(query, ...args) {
        const stmt = db.prepare(query);
        return {
          toArray: () => (stmt.columns().length ? stmt.all(...args) : (stmt.run(...args), [])),
        };
      },
    },
    transactionSync(callback) {
      db.exec("BEGIN");
      try {
        const result = callback();
        db.exec("COMMIT");
        return result;
      } catch (err) {
        db.exec("ROLLBACK");
        throw err;
      }
    },
  };
  const env = {
    ADMISSION_ENABLED: "true",
    ADMISSION_LIMITS_JSON: JSON.stringify(limits),
  };
  const coordinator = new AdmissionCoordinator({ storage }, env, () => now);
  env.ADMISSION_COORDINATOR = {
    getByName() {
      return coordinator;
    },
  };
  const rowCount = () => {
    try {
      return db.prepare("SELECT COUNT(*) AS n FROM admission_leases").get().n;
    } catch {
      return 0;
    }
  };
  const activeCount = () => {
    try {
      return db.prepare("SELECT COUNT(*) AS n FROM admission_leases WHERE expires_at > ?").get(now).n;
    } catch {
      return 0;
    }
  };
  const privateCall = async body => {
    const resp = await handleIntelligenceOutbound(
      new Request("http://intelligence.internal/v1/admission", {
        method: "POST",
        body: JSON.stringify({ version: 1, ...body }),
      }),
      env,
    );
    return { status: resp.status, headers: resp.headers, body: await resp.json() };
  };
  return {
    env,
    db,
    coordinator,
    privateCall,
    getNow: () => now,
    setNow: value => { now = value; },
    rowCount,
    activeCount,
    close: () => db.close(),
  };
}

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function runContentionRep({ concurrency, requestsPerRep, limits, holdMs, repLabel }) {
  const auth = createMockAuthority(limits);
  const principal = "a".repeat(64);
  const groups = ["auto:bench-stream", "auto:bench-fast"];
  let inFlightPrincipal = 0;
  let peakPrincipal = 0;
  let inFlightGroup = 0;
  let peakGroup = 0;
  let peakDbActive = 0;
  let admitted = 0;
  let denied429 = 0;
  let errorsOther = 0;
  let validRetryAfter = 0;
  let dispatchCount = 0;
  const latenciesMs = [];

  const queue = Array.from({ length: requestsPerRep }, (_, i) => ({
    principal_hash: principal,
    model_group: i % 3 === 2 ? groups[1] : groups[0],
    request_id: `${repLabel}-req-${i}`,
    deadline_ms: auth.getNow() + 60_000,
  }));

  let cursor = 0;
  const started = performance.now();

  async function worker() {
    while (true) {
      const idx = cursor++;
      if (idx >= queue.length) return;
      const id = queue[idx];
      const reqStart = performance.now();
      try {
        const response = await runWithAdmission(
          id,
          auth.env,
          async () => {
            dispatchCount++;
            inFlightPrincipal++;
            if (inFlightPrincipal > peakPrincipal) peakPrincipal = inFlightPrincipal;
            if (id.model_group === "auto:bench-stream") {
              inFlightGroup++;
              if (inFlightGroup > peakGroup) peakGroup = inFlightGroup;
            }
            const dbActive = auth.activeCount();
            if (dbActive > peakDbActive) peakDbActive = dbActive;

            const stream = new ReadableStream({
              async start(controller) {
                const enc = new TextEncoder();
                controller.enqueue(enc.encode('data: {"choices":[{"delta":{"content":"ok"}}]}\n\n'));
                await sleep(holdMs);
                controller.enqueue(enc.encode("data: [DONE]\n\n"));
                controller.close();
              },
            });
            return new Response(stream, {
              status: 200,
              headers: { "content-type": "text/event-stream" },
            });
          },
          { clock: auth.getNow },
        );
        try {
          await response.text();
        } finally {
          inFlightPrincipal--;
          if (id.model_group === "auto:bench-stream") inFlightGroup--;
        }
        admitted++;
      } catch (err) {
        if (err instanceof AdmissionError && err.status === 429) {
          denied429++;
          if (Number.isInteger(err.retryAfter) && err.retryAfter >= 1) validRetryAfter++;
        } else {
          errorsOther++;
        }
      }
      latenciesMs.push(Number((performance.now() - reqStart).toFixed(4)));
    }
  }

  await Promise.all(Array.from({ length: concurrency }, () => worker()));
  const wallS = (performance.now() - started) / 1000;
  const leakedRows = auth.rowCount();
  auth.close();

  return {
    requests: requestsPerRep,
    wall_s: Number(wallS.toFixed(4)),
    throughput_ops_s: Number((requestsPerRep / wallS).toFixed(2)),
    admitted_200: admitted,
    denied_429: denied429,
    valid_retry_after_429: validRetryAfter,
    errors_other: errorsOther,
    dispatch_count: dispatchCount,
    duplicate_dispatches: Math.max(0, dispatchCount - admitted),
    peak_active_principal: peakPrincipal,
    peak_active_limited_group: peakGroup,
    peak_db_active_leases: peakDbActive,
    limit_violation: peakPrincipal > limits.principal || peakGroup > limits.model_groups["auto:bench-stream"],
    leaked_leases_after_run: leakedRows,
    latency_p50_ms: percentile(latenciesMs, 50),
    latency_p95_ms: percentile(latenciesMs, 95),
    raw_latencies_ms: latenciesMs,
  };
}

async function runExpiryRecoveryRep(limits, rep) {
  const auth = createMockAuthority(limits);
  const principal = "b".repeat(64);
  const group = "auto:bench-stream";
  const groupCap = limits.model_groups[group];
  const baseNow = auth.getNow();

  // 1. Acquire up to group capacity and simulate crashed holders (no release).
  const heldLeases = [];
  for (let i = 0; i < groupCap; i++) {
    const res = await auth.privateCall({
      operation: "acquire",
      principal_hash: principal,
      model_group: group,
      request_id: `crash-${rep}-${i}`,
      deadline_ms: baseNow + 90_000,
    });
    if (res.status !== 200) throw new Error(`Expected initial acquire 200, got ${res.status}`);
    heldLeases.push(res.body.lease);
  }
  const peakBeforeExpiry = auth.activeCount();

  // 2. Verify contention denies new caller with 429 + Retry-After before expiry.
  const deniedBefore = await auth.privateCall({
    operation: "acquire",
    principal_hash: principal,
    model_group: group,
    request_id: `blocked-${rep}`,
    deadline_ms: baseNow + 90_000,
  });

  // 3. Renew lease 0 at t+15s (survives until t+45s), let lease 1 crash (expires at t+30s).
  auth.setNow(baseNow + 15_000);
  const renewed = await auth.privateCall({
    operation: "renew",
    principal_hash: principal,
    model_group: group,
    request_id: `crash-${rep}-0`,
    deadline_ms: baseNow + 90_000,
    lease_id: heldLeases[0].lease_id,
  });

  // 4. Advance clock to t+30_001ms: lease 1 has expired, lease 0 is still alive.
  auth.setNow(baseNow + 30_001);
  const staleRenew = await auth.privateCall({
    operation: "renew",
    principal_hash: principal,
    model_group: group,
    request_id: `crash-${rep}-1`,
    deadline_ms: baseNow + 90_000,
    lease_id: heldLeases[1].lease_id,
  });

  const recoverStart = performance.now();
  const recovered = await auth.privateCall({
    operation: "acquire",
    principal_hash: principal,
    model_group: group,
    request_id: `recovered-${rep}`,
    deadline_ms: baseNow + 120_000,
  });
  const recoveryLatencyMs = Number((performance.now() - recoverStart).toFixed(4));
  const activeAfterPartialRecovery = auth.activeCount();
  const rowsAfterPartialRecovery = auth.rowCount();

  // 5. Advance past renewed lease 0 expiry (t+45_001ms) and release recovered lease.
  const rel = await auth.privateCall({
    operation: "release",
    principal_hash: principal,
    model_group: group,
    request_id: `recovered-${rep}`,
    deadline_ms: baseNow + 120_000,
    lease_id: recovered.body.lease.lease_id,
  });
  auth.setNow(baseNow + 45_001);
  // Trigger pruning via a fresh acquire + immediate release via runWithAdmission.
  const fullRecoverStart = performance.now();
  const lease = await acquireAdmission(
    {
      principal_hash: principal,
      model_group: group,
      request_id: `full-recover-${rep}`,
      deadline_ms: baseNow + 120_000,
    },
    auth.env,
    { clock: auth.getNow },
  );
  const fullRecoveryLatencyMs = Number((performance.now() - fullRecoverStart).toFixed(4));
  await lease.release();
  const finalRows = auth.rowCount();
  auth.close();

  return {
    repetition: rep,
    peak_active_before_expiry: peakBeforeExpiry,
    denied_before_expiry_status: deniedBefore.status,
    denied_before_expiry_retry_after: Number(deniedBefore.headers.get("retry-after")),
    renewed_lease_status: renewed.status,
    renewed_lease_expires_at: renewed.body.lease?.expires_at ?? null,
    stale_expired_renew_status: staleRenew.status,
    partial_recovery_acquire_status: recovered.status,
    partial_recovery_latency_ms: recoveryLatencyMs,
    active_after_partial_recovery: activeAfterPartialRecovery,
    rows_after_partial_recovery: rowsAfterPartialRecovery,
    release_recovered_ok: rel.body.released === true,
    full_recovery_latency_ms: fullRecoveryLatencyMs,
    final_leaked_rows: finalRows,
  };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const limits = {
    principal: opts.principalLimit,
    model_groups: { "auto:bench-stream": opts.groupLimit },
  };

  const contention = {};
  for (const conc of opts.concurrencies) {
    const requestsPerRep = Math.max(32, conc * 2);
    for (let w = 0; w < opts.warmups; w++) {
      await runContentionRep({
        concurrency: conc,
        requestsPerRep: Math.max(16, conc),
        limits,
        holdMs: opts.holdMs,
        repLabel: `warm-c${conc}-w${w}`,
      });
    }
    const reps = [];
    for (let rep = 1; rep <= opts.repetitions; rep++) {
      reps.push(
        await runContentionRep({
          concurrency: conc,
          requestsPerRep,
          limits,
          holdMs: opts.holdMs,
          repLabel: `c${conc}-r${rep}`,
        }),
      );
    }
    const allLatencies = reps.flatMap(r => r.raw_latencies_ms);
    contention[String(conc)] = {
      summary: {
        repetitions: reps.length,
        total_requests: reps.reduce((s, r) => s + r.requests, 0),
        admitted_200: reps.reduce((s, r) => s + r.admitted_200, 0),
        denied_429: reps.reduce((s, r) => s + r.denied_429, 0),
        valid_retry_after_429: reps.reduce((s, r) => s + r.valid_retry_after_429, 0),
        errors_other: reps.reduce((s, r) => s + r.errors_other, 0),
        duplicate_dispatches: reps.reduce((s, r) => s + r.duplicate_dispatches, 0),
        peak_active_principal: Math.max(...reps.map(r => r.peak_active_principal)),
        peak_active_limited_group: Math.max(...reps.map(r => r.peak_active_limited_group)),
        peak_db_active_leases: Math.max(...reps.map(r => r.peak_db_active_leases)),
        any_limit_violation: reps.some(r => r.limit_violation),
        max_leaked_leases: Math.max(...reps.map(r => r.leaked_leases_after_run)),
        latency_p50_ms: percentile(allLatencies, 50),
        latency_p95_ms: percentile(allLatencies, 95),
        throughput_ops_s_mean: Number(
          (reps.reduce((s, r) => s + r.throughput_ops_s, 0) / reps.length).toFixed(2),
        ),
      },
      reps,
    };
  }

  const expiryReps = [];
  for (let rep = 1; rep <= opts.repetitions; rep++) {
    expiryReps.push(await runExpiryRecoveryRep(limits, rep));
  }
  const expirySummary = {
    repetitions: expiryReps.length,
    peak_active_before_expiry: Math.max(...expiryReps.map(r => r.peak_active_before_expiry)),
    all_denied_429_before_expiry: expiryReps.every(
      r => r.denied_before_expiry_status === 429 && r.denied_before_expiry_retry_after === 30,
    ),
    all_stale_renews_409: expiryReps.every(r => r.stale_expired_renew_status === 409),
    all_partial_recoveries_200: expiryReps.every(r => r.partial_recovery_acquire_status === 200),
    partial_recovery_p50_ms: percentile(expiryReps.map(r => r.partial_recovery_latency_ms), 50),
    partial_recovery_p95_ms: percentile(expiryReps.map(r => r.partial_recovery_latency_ms), 95),
    full_recovery_p50_ms: percentile(expiryReps.map(r => r.full_recovery_latency_ms), 50),
    full_recovery_p95_ms: percentile(expiryReps.map(r => r.full_recovery_latency_ms), 95),
    max_final_leaked_rows: Math.max(...expiryReps.map(r => r.final_leaked_rows)),
  };

  let gitHead = "unknown";
  try {
    gitHead = execSync("git rev-parse HEAD", { encoding: "utf8" }).trim();
  } catch { /* ignore */ }

  const payload = {
    evidence_label: "MOCK_LOCAL_SQLITE_DO_ONLY",
    disclaimer:
      "Local in-process node:sqlite AdmissionCoordinator + runWithAdmission stub with injectable clock; $0.00 spend, CPU only, no live Cloudflare Durable Object network RTT.",
    git_head: gitHead,
    node_version: process.version,
    platform: `${os.platform()} ${os.release()} (${os.arch()})`,
    cpu_count: os.cpus().length,
    config: {
      limits,
      concurrencies: opts.concurrencies,
      warmups: opts.warmups,
      repetitions: opts.repetitions,
      stream_hold_ms: opts.holdMs,
      lease_ttl_ms: 30_000,
    },
    contention,
    expiry_recovery: {
      summary: expirySummary,
      reps: expiryReps,
    },
  };

  const outPath = path.isAbsolute(opts.output) ? opts.output : path.resolve(opts.output);
  mkdirSync(path.dirname(outPath), { recursive: true });
  writeFileSync(outPath, JSON.stringify(payload, null, 2) + "\n", "utf8");

  console.log("=== MOCK WORKER ADMISSION LEASE BENCHMARK SUMMARY (LOCAL SQLITE DO) ===");
  console.log(`Git HEAD: ${gitHead} | Limits: principal=${limits.principal}, group(auto:bench-stream)=${limits.model_groups["auto:bench-stream"]} | Output: ${outPath}`);
  console.log();
  console.log("| Concurrency | Admitted (200) | Denied (429) | Peak Group Leases | Peak Principal Leases | Limit Violation | Latency p50 (ms) | Latency p95 (ms) | Throughput (ops/s) | Leaked Leases |");
  console.log("| ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: |");
  for (const conc of opts.concurrencies) {
    const s = contention[String(conc)].summary;
    console.log(
      `| ${conc} | ${s.admitted_200} | ${s.denied_429} | ${s.peak_active_limited_group}/${limits.model_groups["auto:bench-stream"]} | ` +
      `${s.peak_active_principal}/${limits.principal} | ${s.any_limit_violation} | ${s.latency_p50_ms} | ${s.latency_p95_ms} | ${s.throughput_ops_s_mean} | ${s.max_leaked_leases} |`,
    );
  }
  console.log();
  console.log("Expiry Recovery Summary:", JSON.stringify(expirySummary));
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
