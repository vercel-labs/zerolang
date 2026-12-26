import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

import {
  analyzeSchedEvents,
  parseSchedTrace,
  SCHED_PROFILE_SCHEMA,
  SCHED_TRACE_JSON_SCHEMA,
} from "../src/profile/sched-diag.ts";

test("sched-diag: catches two workers contending on one core in perf script trace", () => {
  // worker-0 (tid 2001) and worker-1 (tid 2002) both land on core 2:
  //   t=10.000000s: swapper -> worker-0 on [002]
  //   t=10.000500s: worker-1 wakes up targeting core 2
  //   t=10.003000s: worker-0 is preempted (prev_state=R) by worker-1 on [002] -> 2.5 ms wait stall for worker-1!
  //   t=10.005000s: worker-1 sleeps (prev_state=S), worker-0 resumes on [002] -> 2.0 ms wait stall for worker-0!
  //   t=10.006000s: worker-0 sleeps (prev_state=S) -> swapper
  const trace = [
    "# captured with perf sched record && perf script",
    "swapper     0 [002] 10.000000: sched:sched_switch: prev_comm=swapper/2 prev_pid=0 prev_prio=120 prev_state=R ==> next_comm=worker-0 next_pid=2001 next_prio=120",
    "worker-0 2001 [002] 10.000500: sched:sched_wakeup: comm=worker-1 pid=2002 prio=120 success=1 target_cpu=002",
    "worker-0 2001 [002] 10.003000: sched:sched_switch: prev_comm=worker-0 prev_pid=2001 prev_prio=120 prev_state=R ==> next_comm=worker-1 next_pid=2002 next_prio=120",
    "worker-1 2002 [002] 10.005000: sched:sched_switch: prev_comm=worker-1 prev_pid=2002 prev_prio=120 prev_state=S ==> next_comm=worker-0 next_pid=2001 next_prio=120",
    "worker-0 2001 [002] 10.006000: sched:sched_switch: prev_comm=worker-0 prev_pid=2001 prev_prio=120 prev_state=S ==> next_comm=swapper/2 next_pid=0 next_prio=120",
    "",
  ].join("\n");

  const parsed = parseSchedTrace(trace);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  assert.equal(parsed.format, "perf-script");

  const report = analyzeSchedEvents(parsed.events, parsed.format, { stallThresholdUs: 1000 });
  assert.equal(report.schema, SCHED_PROFILE_SCHEMA);
  assert.equal(report.has_same_core_collision, true);
  assert.equal(report.worker_count, 2);
  assert.equal(report.core_count, 1);

  const w0 = report.workers.find((w) => w.tid === 2001);
  const w1 = report.workers.find((w) => w.tid === 2002);
  assert.ok(w0 !== undefined && w1 !== undefined);
  assert.equal(w0.run_ns, 4_000_000);
  assert.equal(w0.wait_ns, 2_000_000);
  assert.equal(w0.preemptions, 1);
  assert.equal(w0.primary_core, 2);

  assert.equal(w1.run_ns, 2_000_000);
  assert.equal(w1.wait_ns, 2_500_000);
  assert.equal(w1.max_wait_ns, 2_500_000);
  assert.equal(w1.stall_count, 1);
  assert.equal(w1.primary_core, 2);

  assert.equal(report.core_collisions.length, 1);
  const col = report.core_collisions[0]!;
  assert.equal(col.core, 2);
  assert.equal(col.worker_a_tid, 2001);
  assert.equal(col.worker_b_tid, 2002);
  assert.equal(col.collisions, 2);
  assert.equal(col.preemptions, 1);
  assert.equal(col.contention_ns, 4_500_000);
  assert.ok(report.warnings.some((w) => w.code === "two-workers-same-core" && w.core === 2));
  assert.ok(report.warnings.some((w) => w.code === "runqueue-stall"));
});

test("sched-diag: pinned multi-core workers on separate cores report zero collisions", () => {
  const trace = [
    "swapper     0 [000] 20.000000: sched:sched_wakeup: comm=worker-0 pid=3001 prio=120 target_cpu=000",
    "swapper     0 [001] 20.000000: sched:sched_wakeup: comm=worker-1 pid=3002 prio=120 target_cpu=001",
    "swapper     0 [000] 20.000010: sched:sched_switch: prev_comm=swapper/0 prev_pid=0 prev_state=R ==> next_comm=worker-0 next_pid=3001",
    "swapper     0 [001] 20.000010: sched:sched_switch: prev_comm=swapper/1 prev_pid=0 prev_state=R ==> next_comm=worker-1 next_pid=3002",
    "worker-0 3001 [000] 20.004010: sched:sched_switch: prev_comm=worker-0 prev_pid=3001 prev_state=S ==> next_comm=swapper/0 next_pid=0",
    "worker-1 3002 [001] 20.004010: sched:sched_switch: prev_comm=worker-1 prev_pid=3002 prev_state=S ==> next_comm=swapper/1 next_pid=0",
  ].join("\n");

  const parsed = parseSchedTrace(trace);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  const report = analyzeSchedEvents(parsed.events, parsed.format);
  assert.equal(report.has_same_core_collision, false);
  assert.equal(report.truncated, false);
  assert.deepEqual(report.truncation_reasons, []);
  assert.equal(report.core_collisions.length, 0);
  assert.equal(report.warnings.length, 0);
  assert.equal(report.cores.length, 2);
  const w0 = report.workers.find((w) => w.tid === 3001)!;
  const w1 = report.workers.find((w) => w.tid === 3002)!;
  assert.equal(w0.primary_core, 0);
  assert.equal(w1.primary_core, 1);
  assert.equal(w0.run_ns, 4_000_000);
  assert.equal(w1.run_ns, 4_000_000);
});

test("sched-diag: CLI zero profile --sched-input supports JSON trace, worker filter, migrations, and negative controls", () => {
  const dir = mkdtempSync(join(tmpdir(), "zero-sched-"));
  try {
    const tracePath = join(dir, "sched.json");
    const jsonTrace = {
      schema: SCHED_TRACE_JSON_SCHEMA,
      events: [
        { ts_ns: 1000, cpu: 1, event: "wakeup", pid: 4001, comm: "render-w0", target_cpu: 1 },
        { ts_ns: 1100, cpu: 1, event: "switch", prev_pid: 0, prev_comm: "swapper/1", prev_state: "R", next_pid: 4001, next_comm: "render-w0" },
        { ts_ns: 5100, cpu: 1, event: "switch", prev_pid: 4001, prev_comm: "render-w0", prev_state: "S", next_pid: 0, next_comm: "swapper/1" },
        { ts_ns: 6000, cpu: 1, event: "migrate", pid: 4001, comm: "render-w0", orig_cpu: 1, dest_cpu: 3 },
        { ts_ns: 6100, cpu: 3, event: "wakeup", pid: 4001, comm: "render-w0", target_cpu: 3 },
        { ts_ns: 6200, cpu: 3, event: "switch", prev_pid: 0, prev_comm: "swapper/3", prev_state: "R", next_pid: 4001, next_comm: "render-w0" },
        { ts_ns: 9200, cpu: 3, event: "switch", prev_pid: 4001, prev_comm: "render-w0", prev_state: "S", next_pid: 0, next_comm: "swapper/3" },
        { ts_ns: 9300, cpu: 0, event: "switch", prev_pid: 0, prev_comm: "swapper/0", prev_state: "R", next_pid: 9999, next_comm: "bg-noise" },
      ],
    };
    writeFileSync(tracePath, JSON.stringify(jsonTrace));

    const res = spawnSync(
      process.execPath,
      ["src/cli.ts", "profile", "--sched-input", tracePath, "--worker-filter", "render", "--stall-threshold-us", "50", "--json"],
      { encoding: "utf8" },
    );
    assert.equal(res.status, 0, res.stderr);
    const out = JSON.parse(res.stdout) as {
      ok: boolean;
      worker_count: number;
      workers: Array<{ tid: number; run_ns: number; migrations: number; cores_used: Array<{ core: number }> }>;
    };
    assert.equal(out.ok, true);
    assert.equal(out.worker_count, 1, "worker-filter should exclude bg-noise");
    assert.equal(out.workers[0]!.tid, 4001);
    assert.equal(out.workers[0]!.run_ns, 7000);
    assert.equal(out.workers[0]!.migrations, 1);
    assert.deepEqual(out.workers[0]!.cores_used.map((c) => c.core), [1, 3]);

    // Negative control 1: symlink rejected
    const linkPath = join(dir, "sched-link.json");
    symlinkSync(tracePath, linkPath);
    const linkRes = spawnSync(process.execPath, ["src/cli.ts", "profile", "--sched-input", linkPath, "--json"], {
      encoding: "utf8",
    });
    assert.notEqual(linkRes.status, 0, "symlinked trace path must be rejected");

    // Negative control 2: empty trace rejected
    const emptyPath = join(dir, "empty.txt");
    writeFileSync(emptyPath, "# comment only\n");
    const emptyRes = spawnSync(process.execPath, ["src/cli.ts", "profile", "--sched-input", emptyPath, "--json"], {
      encoding: "utf8",
    });
    assert.equal(emptyRes.status, 1);
    assert.equal((JSON.parse(emptyRes.stdout) as { code: string }).code, "sched-empty");

    // Negative control 3: malformed sched_switch rejected
    const badParsed = parseSchedTrace("w 1 [000] 1.000: sched:sched_switch: prev_comm=a next_comm=b\n");
    assert.equal(badParsed.ok, false);
    if (!badParsed.ok) assert.equal(badParsed.code, "sched-invalid");

    // Negative control 4: oversized single line rejected without splitting
    const hugeLine = "w 1 [000] 1.000: sched:sched_switch: " + " ".repeat(5000) + "prev_pid=1 next_pid=2\n";
    const hugeParsed = parseSchedTrace(hugeLine);
    assert.equal(hugeParsed.ok, false);
    if (!hugeParsed.ok) assert.equal(hugeParsed.code, "sched-invalid");

    // Negative control 5: out-of-range migrate dest_cpu rejected in JSON trace
    const badCpuJson = JSON.stringify({
      schema: SCHED_TRACE_JSON_SCHEMA,
      events: [{ ts_ns: 100, cpu: 0, event: "migrate", pid: 10, orig_cpu: 0, dest_cpu: 99999 }],
    });
    const badCpuParsed = parseSchedTrace(badCpuJson);
    assert.equal(badCpuParsed.ok, false);
    if (!badCpuParsed.ok) assert.equal(badCpuParsed.code, "sched-invalid");

    // Security hardening: control characters in comm are stripped and length is capped
    const escTrace = JSON.stringify({
      schema: SCHED_TRACE_JSON_SCHEMA,
      events: [
        { ts_ns: 1000, cpu: 0, event: "switch", prev_pid: 0, prev_comm: "swapper/0", prev_state: "R", next_pid: 5001, next_comm: "bad\u001b[31m\nworker-" + "x".repeat(100) },
        { ts_ns: 2000, cpu: 0, event: "switch", prev_pid: 5001, prev_comm: "bad\u001b[31m\nworker-" + "x".repeat(100), prev_state: "S", next_pid: 0, next_comm: "swapper/0" },
      ],
    });
    const escParsed = parseSchedTrace(escTrace);
    assert.equal(escParsed.ok, true);
    if (escParsed.ok) {
      const escReport = analyzeSchedEvents(escParsed.events, escParsed.format);
      const comm = escReport.workers[0]!.comm;
      assert.ok(comm.length <= 64, "comm must be capped to 64 chars");
      assert.equal(comm.includes("\u001b"), false, "control escapes must be stripped from comm");
      assert.equal(comm.includes("\n"), false, "newlines must be stripped from comm");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("sched-diag regressions: exact per-slice contention attribution across multiple switches and trailing sleep_ns", () => {
  // Core 2 timeline:
  //   t=0:    swapper -> worker-0 (101)
  //   t=1000: worker-2 (103) wakes up on core 2 while worker-0 is running
  //   t=2000: worker-0 (101) sleeps (prev_state=S) -> worker-1 (102) runs  (worker-2 overlapped worker-0 for 1000 ns)
  //   t=3500: worker-1 (102) sleeps (prev_state=S) -> worker-2 (103) runs  (worker-2 overlapped worker-1 for 1500 ns)
  //   t=7000: worker-2 (103) sleeps (prev_state=S) -> swapper
  //   (worker-0 stayed asleep from t=2000..7000 => 5000 ns trailing sleep_ns!)
  const trace = JSON.stringify({
    schema: SCHED_TRACE_JSON_SCHEMA,
    events: [
      { ts_ns: 0, cpu: 2, event: "switch", prev_pid: 0, prev_comm: "swapper/2", prev_state: "R", next_pid: 101, next_comm: "worker-0" },
      { ts_ns: 1000, cpu: 2, event: "wakeup", pid: 103, comm: "worker-2", target_cpu: 2 },
      { ts_ns: 2000, cpu: 2, event: "switch", prev_pid: 101, prev_comm: "worker-0", prev_state: "S", next_pid: 102, next_comm: "worker-1" },
      { ts_ns: 3500, cpu: 2, event: "switch", prev_pid: 102, prev_comm: "worker-1", prev_state: "S", next_pid: 103, next_comm: "worker-2" },
      { ts_ns: 7000, cpu: 2, event: "switch", prev_pid: 103, prev_comm: "worker-2", prev_state: "S", next_pid: 0, next_comm: "swapper/2" },
    ],
  });

  const parsed = parseSchedTrace(trace);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const rep = analyzeSchedEvents(parsed.events, parsed.format);

  const w0 = rep.workers.find((w) => w.tid === 101)!;
  const w1 = rep.workers.find((w) => w.tid === 102)!;
  const w2 = rep.workers.find((w) => w.tid === 103)!;
  assert.equal(w2.wait_ns, 2500);
  // Trailing sleep intervals are preserved up to trace end (lastTs=7000):
  assert.equal(w0.sleep_ns, 5000);
  assert.equal(w1.sleep_ns, 3500);

  // Per-pair contention is split cleanly by exact slice overlap (1000 ns with worker-0, 1500 ns with worker-1):
  const col02 = rep.core_collisions.find((c) => c.worker_a_tid === 101 && c.worker_b_tid === 103);
  const col12 = rep.core_collisions.find((c) => c.worker_a_tid === 102 && c.worker_b_tid === 103);
  assert.ok(col02 !== undefined, "expected (worker-0, worker-2) collision");
  assert.ok(col12 !== undefined, "expected (worker-1, worker-2) collision");
  assert.equal(col02.contention_ns, 1000);
  assert.equal(col12.contention_ns, 1500);
});

test("sched-diag regression: runnable migration splits contention accurately between source and destination cores", () => {
  // Core 1 has worker-A (201) running from t=0..5000.
  // Core 2 has worker-B (202) running from t=0..4000.
  // worker-C (203) wakes on core 1 at t=1000, migrates runnable from core 1 -> core 2 at t=2500 (1500 ns on core 1),
  // and switches in on core 2 at t=4000 (1500 ns on core 2).
  // Total wait_ns for worker-C = 3000 ns; source core 1 contention (A, C) = 1500 ns; dest core 2 contention (B, C) = 1500 ns.
  const trace = JSON.stringify({
    schema: SCHED_TRACE_JSON_SCHEMA,
    events: [
      { ts_ns: 0, cpu: 1, event: "switch", prev_pid: 0, prev_comm: "swapper/1", prev_state: "R", next_pid: 201, next_comm: "worker-A" },
      { ts_ns: 0, cpu: 2, event: "switch", prev_pid: 0, prev_comm: "swapper/2", prev_state: "R", next_pid: 202, next_comm: "worker-B" },
      { ts_ns: 1000, cpu: 1, event: "wakeup", pid: 203, comm: "worker-C", target_cpu: 1 },
      { ts_ns: 2500, cpu: 1, event: "migrate", pid: 203, comm: "worker-C", orig_cpu: 1, dest_cpu: 2 },
      { ts_ns: 4000, cpu: 2, event: "switch", prev_pid: 202, prev_comm: "worker-B", prev_state: "S", next_pid: 203, next_comm: "worker-C" },
      { ts_ns: 5000, cpu: 1, event: "switch", prev_pid: 201, prev_comm: "worker-A", prev_state: "S", next_pid: 0, next_comm: "swapper/1" },
      { ts_ns: 5000, cpu: 2, event: "switch", prev_pid: 203, prev_comm: "worker-C", prev_state: "S", next_pid: 0, next_comm: "swapper/2" },
    ],
  });

  const parsed = parseSchedTrace(trace);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const rep = analyzeSchedEvents(parsed.events, parsed.format);

  const wc = rep.workers.find((w) => w.tid === 203)!;
  assert.equal(wc.wait_ns, 3000);
  const srcCol = rep.core_collisions.find((c) => c.core === 1 && c.worker_a_tid === 201 && c.worker_b_tid === 203);
  const dstCol = rep.core_collisions.find((c) => c.core === 2 && c.worker_a_tid === 202 && c.worker_b_tid === 203);
  assert.ok(srcCol !== undefined, "source core 1 pre-migration contention must be recorded");
  assert.ok(dstCol !== undefined, "destination core 2 post-migration contention must be recorded");
  assert.equal(srcCol.contention_ns, 1500);
  assert.equal(dstCol.contention_ns, 1500);
});

test("sched-diag security: bounded waiter-overlap work prevents O(N*W) blowup under adversarial traces", () => {
  const events: Array<Record<string, unknown>> = [
    { ts_ns: 0, cpu: 0, event: "switch", prev_pid: 0, prev_comm: "swapper/0", prev_state: "R", next_pid: 1, next_comm: "w-1" },
  ];
  for (let tid = 3; tid <= 300; tid++) {
    events.push({ ts_ns: tid, cpu: 0, event: "wakeup", pid: tid, comm: "w-" + String(tid), target_cpu: 0 });
  }
  for (let s = 0; s < 500; s++) {
    const prev = s % 2 === 0 ? 1 : 2;
    const next = s % 2 === 0 ? 2 : 1;
    events.push({
      ts_ns: 1000 + s * 100,
      cpu: 0,
      event: "switch",
      prev_pid: prev,
      prev_comm: "w-" + String(prev),
      prev_state: "R",
      next_pid: next,
      next_comm: "w-" + String(next),
    });
  }
  const parsed = parseSchedTrace(JSON.stringify({ schema: SCHED_TRACE_JSON_SCHEMA, events }));
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const rep = analyzeSchedEvents(parsed.events, parsed.format);
  assert.equal(rep.has_same_core_collision, true);
  assert.equal(rep.truncated, true, "exceeding 64 queued waiters must flag truncated: true");
  assert.ok(rep.truncation_reasons.includes("max-runnable-waiters-per-core"));
  assert.ok(rep.warnings.some((w) => w.code === "analysis-truncated"));
  assert.ok(rep.core_collisions.length <= 4096);
});
