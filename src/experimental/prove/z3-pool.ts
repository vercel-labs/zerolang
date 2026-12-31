/**
 * Isolated persistent `z3 -in -smt2` worker pool for `--experimental=prove` (Speed step 4).
 *
 * Security & soundness invariants:
 *  - Only scripts validated by `isPersistentZ3Safe` (AST-parsed via `parseSmtScript`: strict
 *    command allowlist, no `echo`/`exit`/`reset`/`push`/`pop`/`get-*`, no `:timeout`/`:rlimit`/
 *    `:print-success`, and exactly one trailing `(check-sat)`) ever enter a persistent worker.
 *    Anything else transparently falls back to a fresh one-shot process.
 *  - Every query is framed with `(reset)`, `(set-option :timeout <ms>)`, and a unique per-query
 *    `(echo "<sentinel>")` token so prior declarations/assertions can never leak across queries.
 *  - Any timeout, `unknown` verdict, stderr output, `(error ...)`, unexpected stdout line,
 *    process exit, or cancellation immediately `SIGKILL`s and discards that worker process so
 *    the next query starts a fresh `z3` process.
 *  - Every worker slot serves at most one query at a time; `pool.close()` terminates all child
 *    processes cleanly before the CLI exits.
 */
import { spawn, type ChildProcess } from "node:child_process";
import { tmpdir } from "node:os";

import { parseSmtScript, type SExpr } from "./reduction-check.ts";
import {
  resolveSolverExecutable,
  solverSpawnEnv,
  type ActiveSolver,
  type AsyncQueryStarter,
  type AsyncSolverHandle,
  type SmtCheckResult,
} from "./solver.ts";

const SOFT_TIMEOUT_SLACK_MS = 150;
const HOST_WATCHDOG_GRACE_MS = 1_000;
const POOL_MAX_SEED = 2_147_483_647;

function clampPoolSeed(seed: number | null | undefined): number {
  if (seed === undefined || seed === null || !Number.isFinite(seed)) return 0;
  const rounded = Math.floor(seed);
  if (rounded < 0) return 0;
  if (rounded > POOL_MAX_SEED) return POOL_MAX_SEED;
  return rounded;
}

function z3PoolDeterministicOptions(seed: number): string {
  const s = String(clampPoolSeed(seed));
  return (
    `(set-option :smt.random_seed ${s})\n` +
    `(set-option :sat.random_seed ${s})\n` +
    `(set-option :fp.spacer.random_seed ${s})\n` +
    "(set-option :sat.threads 1)\n" +
    "(set-option :parallel.enable false)\n"
  );
}

function parsePoolZ3Stats(before: string): { verdict: string | null; steps: number | null; unexpected: string | null } {
  const rawLines = before.split(/\r?\n/);
  const nonEmpty: string[] = [];
  for (let i = 0; i < rawLines.length; i++) {
    const line = (rawLines[i] as string).trim();
    if (line.length > 0) nonEmpty.push(line);
  }
  if (nonEmpty.length === 0) {
    return { verdict: null, steps: null, unexpected: "z3 produced no output" };
  }
  const first = nonEmpty[0] as string;
  if (first !== "unsat" && first !== "sat" && first !== "unknown" && first !== "timeout") {
    return { verdict: null, steps: null, unexpected: nonEmpty.join(" | ").slice(0, 400) };
  }
  if (nonEmpty.length === 1) {
    return { verdict: first, steps: null, unexpected: null };
  }
  const parsed = parseSmtScript(nonEmpty.slice(1).join("\n"));
  if (!parsed.ok || parsed.forms.length !== 1) {
    return { verdict: null, steps: null, unexpected: nonEmpty.join(" | ").slice(0, 400) };
  }
  const form = parsed.forms[0] as SExpr;
  if (form.kind !== "list" || form.items.length % 2 !== 0) {
    return { verdict: null, steps: null, unexpected: nonEmpty.join(" | ").slice(0, 400) };
  }
  let rlimitCount: number | null = null;
  for (let i = 0; i < form.items.length; i += 2) {
    const k = form.items[i] as SExpr;
    const v = form.items[i + 1] as SExpr;
    if (k.kind !== "atom" || !k.text.startsWith(":") || v.kind !== "atom") {
      return { verdict: null, steps: null, unexpected: nonEmpty.join(" | ").slice(0, 400) };
    }
    if (k.text === ":rlimit-count" && /^[0-9]+$/.test(v.text)) {
      const n = Number(v.text);
      if (Number.isSafeInteger(n) && n >= 0) {
        rlimitCount = n;
      }
    }
  }
  return { verdict: first, steps: rlimitCount, unexpected: null };
}

const ALLOWED_PERSISTENT_COMMANDS = new Set<string>([
  "set-logic",
  "set-option",
  "declare-const",
  "declare-fun",
  "declare-sort",
  "define-fun",
  "define-sort",
  "assert",
  "check-sat",
]);

const FORBIDDEN_PERSISTENT_OPTIONS = new Set<string>([
  ":timeout",
  ":rlimit",
  ":print-success",
  ":interactive-mode",
  ":produce-models",
  ":produce-proofs",
  ":produce-unsat-cores",
  ":regular-output-channel",
  ":diagnostic-output-channel",
]);

/**
 * Verifies via the standalone S-expression parser that `smt2` is safe to execute inside a
 * persistent `(reset)`-framed `z3 -in -smt2` process without echo injection, option tampering,
 * or protocol desynchronization.
 */
export function isPersistentZ3Safe(smt2: string): boolean {
  const parsed = parseSmtScript(smt2);
  if (!parsed.ok) return false;
  const forms = parsed.forms;
  if (forms.length === 0) return false;

  let checkSatCount = 0;
  for (let i = 0; i < forms.length; i++) {
    const form = forms[i] as SExpr;
    if (form.kind !== "list" || form.items.length === 0) return false;
    const head = form.items[0] as SExpr;
    if (head.kind !== "atom") return false;
    const cmd = head.text;
    if (!ALLOWED_PERSISTENT_COMMANDS.has(cmd)) return false;

    if (cmd === "check-sat") {
      if (form.items.length !== 1) return false;
      checkSatCount += 1;
      // Must be the final top-level command so stdout contains only the verdict before our echo.
      if (i !== forms.length - 1) return false;
    } else if (cmd === "set-option") {
      if (form.items.length !== 3) return false;
      const optName = form.items[1] as SExpr;
      const optVal = form.items[2] as SExpr;
      if (optName.kind !== "atom") return false;
      // Allow `(set-option :produce-models false)` emitted by our prover; reject anything else risky.
      if (optName.text === ":produce-models") {
        if (optVal.kind !== "atom" || optVal.text !== "false") return false;
      } else if (FORBIDDEN_PERSISTENT_OPTIONS.has(optName.text)) {
        return false;
      }
    }
  }
  return checkSatCount === 1;
}

export type PersistentZ3PoolStats = {
  queriesServed: number;
  spawns: number;
  respawns: number;
  fallbackQueries: number;
};

type ActiveQueryState = {
  sentinel: string;
  effectiveMs: number;
  rlimit: number | null;
  startedAt: number;
  stdoutBuf: string;
  stderrBuf: string;
  settled: boolean;
  timer: ReturnType<typeof setTimeout> | null;
  resolve: (res: SmtCheckResult) => void;
};

type QueuedRequest = {
  smt2: string;
  timeoutMs: number;
  rlimit: number | null;
  cancelled: boolean;
  resolve: (res: SmtCheckResult) => void;
  activeCancel: (() => void) | null;
};

class PersistentZ3Slot {
  readonly slotId: number;
  child: ChildProcess | null = null;
  active: ActiveQueryState | null = null;
  closed = false;
  seq = 0;
  private readonly onSpawn: () => void;
  private readonly onRespawn: () => void;
  private readonly onIdle: () => void;

  constructor(slotId: number, onSpawn: () => void, onRespawn: () => void, onIdle: () => void) {
    this.slotId = slotId;
    this.onSpawn = onSpawn;
    this.onRespawn = onRespawn;
    this.onIdle = onIdle;
  }

  isBusy(): boolean {
    return this.active !== null;
  }

  private killChild(countAsRespawn: boolean): void {
    const c = this.child;
    this.child = null;
    if (c !== null) {
      if (countAsRespawn && !this.closed) this.onRespawn();
      try {
        c.kill("SIGKILL");
      } catch {
        // Already exited
      }
    }
  }

  private finishActive(res: SmtCheckResult, recycleChild: boolean): void {
    const st = this.active;
    if (st === null || st.settled) return;
    st.settled = true;
    if (st.timer !== null) {
      clearTimeout(st.timer);
      st.timer = null;
    }
    this.active = null;
    if (!recycleChild || this.closed) {
      this.killChild(!this.closed);
    }
    st.resolve(res);
    if (!this.closed) {
      this.onIdle();
    }
  }

  private ensureChild(): ChildProcess | null {
    if (this.closed) return null;
    if (this.child !== null) return this.child;
    const exe = resolveSolverExecutable("z3");
    if (exe === null) return null;
    let c: ChildProcess;
    try {
      c = spawn(exe, ["-in", "-smt2"], {
        cwd: tmpdir(),
        env: solverSpawnEnv(),
        stdio: ["pipe", "pipe", "pipe"],
        windowsHide: true,
      });
    } catch {
      return null;
    }
    this.child = c;
    this.onSpawn();

    if (c.stdin !== null) {
      c.stdin.on("error", (err: Error) => {
        if (this.child !== c) return;
        const st = this.active;
        if (st !== null && !st.settled) {
          const ms = Math.max(0, Date.now() - st.startedAt);
          this.finishActive({ status: "error", ms, detail: `z3 stdin error: ${err.message}` }, false);
        } else {
          this.killChild(false);
        }
      });
    }

    if (c.stdout !== null) {
      c.stdout.setEncoding("utf8");
      c.stdout.on("data", (chunk: string) => {
        if (this.child !== c) return;
        const st = this.active;
        if (st === null || st.settled) {
          // Unexpected unsolicited stdout while idle: discard worker immediately.
          this.killChild(true);
          return;
        }
        st.stdoutBuf += chunk;
        this.checkSentinel(st);
      });
    }

    if (c.stderr !== null) {
      c.stderr.setEncoding("utf8");
      c.stderr.on("data", (chunk: string) => {
        if (this.child !== c) return;
        const st = this.active;
        if (st === null || st.settled) {
          this.killChild(true);
          return;
        }
        st.stderrBuf += chunk;
        if (st.stderrBuf.trim().length > 0) {
          const ms = Math.max(0, Date.now() - st.startedAt);
          this.finishActive(
            { status: "error", ms, detail: st.stderrBuf.trim().slice(0, 400) },
            false,
          );
        }
      });
    }

    c.on("error", (err: Error) => {
      if (this.child !== c) return;
      const st = this.active;
      if (st !== null && !st.settled) {
        const ms = Math.max(0, Date.now() - st.startedAt);
        this.finishActive({ status: "error", ms, detail: err.message }, false);
      } else {
        this.killChild(false);
      }
    });

    c.on("close", (code: number | null, signal: NodeJS.Signals | null) => {
      if (this.child !== c) return;
      this.child = null;
      const st = this.active;
      if (st !== null && !st.settled) {
        const ms = Math.max(0, Date.now() - st.startedAt);
        const detail =
          signal !== null
            ? `z3 exited by ${signal}`
            : `z3 exited unexpectedly with code ${String(code)}`;
        this.finishActive({ status: "error", ms, detail }, false);
      }
    });

    return c;
  }

  private checkSentinel(st: ActiveQueryState): void {
    const idx = st.stdoutBuf.indexOf(st.sentinel);
    if (idx < 0) return;
    // Wait until the sentinel's trailing newline has arrived so nothing stays buffered for next query.
    const afterIdx = idx + st.sentinel.length;
    const nlIdx = st.stdoutBuf.indexOf("\n", afterIdx);
    if (nlIdx < 0) return;

    const ms = Math.max(0, Date.now() - st.startedAt);
    const before = st.stdoutBuf.slice(0, idx);
    const trailing = st.stdoutBuf.slice(nlIdx + 1).trim();
    const stderrTrim = st.stderrBuf.trim();

    if (stderrTrim.length > 0 || trailing.length > 0) {
      const detail = (stderrTrim + " " + before + " " + trailing).trim().slice(0, 400);
      this.finishActive(
        { status: "error", ms, detail: detail.length > 0 ? detail : "z3 protocol desync" },
        false,
      );
      return;
    }

    if (st.rlimit !== null) {
      const stats = parsePoolZ3Stats(before);
      if (stats.verdict === "unsat") {
        this.finishActive({ status: "unsat", ms, detail: "unsat", steps: stats.steps }, true);
        return;
      }
      if (stats.verdict === "sat") {
        this.finishActive({ status: "sat", ms, detail: "sat", steps: stats.steps }, true);
        return;
      }
      if (stats.verdict === "unknown") {
        if (stats.steps !== null && stats.steps >= st.rlimit) {
          this.finishActive(
            {
              status: "unknown",
              ms,
              detail: `z3 rlimit (${String(st.rlimit)}) exhausted at ${String(stats.steps)} steps`,
              steps: stats.steps,
            },
            false,
          );
          return;
        }
        if (ms >= st.effectiveMs - SOFT_TIMEOUT_SLACK_MS) {
          this.finishActive(
            { status: "timeout", ms, detail: `z3 timed out after ${String(st.effectiveMs)}ms`, steps: stats.steps },
            false,
          );
          return;
        }
        this.finishActive({ status: "unknown", ms, detail: "unknown", steps: stats.steps }, false);
        return;
      }
      if (stats.verdict === "timeout") {
        this.finishActive(
          { status: "timeout", ms, detail: `z3 timed out after ${String(st.effectiveMs)}ms`, steps: stats.steps },
          false,
        );
        return;
      }
      const errDetail = stats.unexpected ?? "z3 produced no output";
      this.finishActive(
        {
          status: "error",
          ms,
          detail: errDetail.length > 0 ? `unexpected solver output: ${errDetail}` : "z3 produced no output",
        },
        false,
      );
      return;
    }

    const rawLines = before.split(/\r?\n/);
    const nonEmpty: string[] = [];
    for (let i = 0; i < rawLines.length; i++) {
      const line = (rawLines[i] as string).trim();
      if (line.length > 0) nonEmpty.push(line);
    }

    if (nonEmpty.length === 1) {
      const tok = nonEmpty[0] as string;
      if (tok === "unsat") {
        this.finishActive({ status: "unsat", ms, detail: "unsat" }, true);
        return;
      }
      if (tok === "sat") {
        this.finishActive({ status: "sat", ms, detail: "sat" }, true);
        return;
      }
      if (tok === "unknown") {
        if (ms >= st.effectiveMs - SOFT_TIMEOUT_SLACK_MS) {
          this.finishActive(
            { status: "timeout", ms, detail: `z3 timed out after ${String(st.effectiveMs)}ms` },
            false,
          );
        } else {
          this.finishActive({ status: "unknown", ms, detail: "unknown" }, false);
        }
        return;
      }
      if (tok === "timeout") {
        this.finishActive(
          { status: "timeout", ms, detail: `z3 timed out after ${String(st.effectiveMs)}ms` },
          false,
        );
        return;
      }
    }

    const errDetail = nonEmpty.join(" | ").slice(0, 400);
    this.finishActive(
      {
        status: "error",
        ms,
        detail: errDetail.length > 0 ? `unexpected solver output: ${errDetail}` : "z3 produced no output",
      },
      false,
    );
  }

  run(smt2: string, timeoutMs: number, rawRlimit?: number | null, rawSeed?: number): AsyncSolverHandle {
    const rlimit =
      rawRlimit !== undefined && rawRlimit !== null && Number.isFinite(rawRlimit) && rawRlimit > 0
        ? Math.floor(rawRlimit)
        : null;
    const effectiveMs = Math.max(1, Math.floor(timeoutMs));
    const seedOpts = z3PoolDeterministicOptions(rawSeed ?? 0);
    const startedAt = Date.now();
    this.seq += 1;
    const sentinel = `__ZL_Z3_DONE_${String(process.pid)}_${String(this.slotId)}_${String(this.seq)}__`;

    let cancelFn: () => void = () => {};
    const promise = new Promise<SmtCheckResult>((resolve) => {
      if (this.closed) {
        resolve({ status: "timeout", ms: 0, detail: "z3 pool closed" });
        return;
      }
      const child = this.ensureChild();
      if (child === null || child.stdin === null) {
        resolve({ status: "error", ms: 0, detail: "failed to spawn persistent z3 process" });
        return;
      }

      const st: ActiveQueryState = {
        sentinel,
        effectiveMs,
        rlimit,
        startedAt,
        stdoutBuf: "",
        stderrBuf: "",
        settled: false,
        timer: null,
        resolve,
      };
      this.active = st;

      st.timer = setTimeout(() => {
        if (!st.settled) {
          const ms = Math.max(0, Date.now() - st.startedAt);
          this.finishActive(
            { status: "timeout", ms, detail: `z3 timed out after ${String(effectiveMs)}ms` },
            false,
          );
        }
      }, effectiveMs + HOST_WATCHDOG_GRACE_MS);

      cancelFn = () => {
        if (!st.settled) {
          const ms = Math.max(0, Date.now() - st.startedAt);
          this.finishActive({ status: "timeout", ms, detail: "z3 cancelled" }, false);
        }
      };

      const framed =
        rlimit !== null
          ? "(reset)\n" +
            `(set-option :rlimit ${String(rlimit)})\n` +
            `(set-option :timeout ${String(effectiveMs)})\n` +
            seedOpts +
            smt2 +
            "\n(get-info :all-statistics)\n" +
            `(echo "${sentinel}")\n`
          : "(reset)\n" +
            `(set-option :timeout ${String(effectiveMs)})\n` +
            seedOpts +
            smt2 +
            `\n(echo "${sentinel}")\n`;
      try {
        child.stdin.write(framed, "utf8");
      } catch (e) {
        const ms = Math.max(0, Date.now() - st.startedAt);
        const msg = e instanceof Error ? e.message : String(e);
        this.finishActive({ status: "error", ms, detail: `z3 stdin write failed: ${msg}` }, false);
      }
    });

    return { solver: "z3", promise, cancel: () => cancelFn() };
  }

  close(): void {
    this.closed = true;
    const st = this.active;
    if (st !== null && !st.settled) {
      const ms = Math.max(0, Date.now() - st.startedAt);
      this.finishActive({ status: "timeout", ms, detail: "z3 pool closed" }, false);
    } else {
      this.killChild(false);
    }
  }
}

export class PersistentZ3Pool {
  readonly maxSlots: number;
  readonly seed: number;
  private readonly slots: PersistentZ3Slot[] = [];
  private readonly queue: QueuedRequest[] = [];
  private closed = false;
  private queriesServed = 0;
  private spawns = 0;
  private respawns = 0;
  private fallbackQueries = 0;

  constructor(maxSlots: number, seed: number = 0) {
    this.maxSlots = Math.max(1, Math.min(32, Math.floor(maxSlots)));
    this.seed = clampPoolSeed(seed);
  }

  stats(): PersistentZ3PoolStats {
    return {
      queriesServed: this.queriesServed,
      spawns: this.spawns,
      respawns: this.respawns,
      fallbackQueries: this.fallbackQueries,
    };
  }

  private pickIdleSlot(): PersistentZ3Slot | null {
    for (let i = 0; i < this.slots.length; i++) {
      const s = this.slots[i] as PersistentZ3Slot;
      if (!s.isBusy()) return s;
    }
    if (this.slots.length < this.maxSlots) {
      const slot = new PersistentZ3Slot(
        this.slots.length,
        () => {
          this.spawns += 1;
        },
        () => {
          this.respawns += 1;
        },
        () => {
          this.drainQueue();
        },
      );
      this.slots.push(slot);
      return slot;
    }
    return null;
  }

  private drainQueue(): void {
    if (this.closed) return;
    while (this.queue.length > 0) {
      const req = this.queue[0] as QueuedRequest;
      if (req.cancelled) {
        this.queue.shift();
        continue;
      }
      const slot = this.pickIdleSlot();
      if (slot === null) return;
      this.queue.shift();
      this.queriesServed += 1;
      const handle = slot.run(req.smt2, req.timeoutMs, req.rlimit, this.seed);
      req.activeCancel = handle.cancel;
      handle.promise.then((res: SmtCheckResult) => {
        req.resolve(res);
      });
    }
  }

  startZ3Query(smt2: string, timeoutMs: number, rawRlimit?: number | null): AsyncSolverHandle {
    const rlimit =
      rawRlimit !== undefined && rawRlimit !== null && Number.isFinite(rawRlimit) && rawRlimit > 0
        ? Math.floor(rawRlimit)
        : null;
    if (this.closed) {
      return {
        solver: "z3",
        promise: Promise.resolve({ status: "timeout", ms: 0, detail: "z3 pool closed" }),
        cancel: () => {},
      };
    }
    const slot = this.pickIdleSlot();
    if (slot !== null) {
      this.queriesServed += 1;
      return slot.run(smt2, timeoutMs, rlimit, this.seed);
    }

    let reqRef: QueuedRequest | null = null;
    const promise = new Promise<SmtCheckResult>((resolve) => {
      const req: QueuedRequest = {
        smt2,
        timeoutMs,
        rlimit,
        cancelled: false,
        resolve,
        activeCancel: null,
      };
      reqRef = req;
      this.queue.push(req);
    });

    const cancel = () => {
      const r = reqRef;
      if (r === null || r.cancelled) return;
      r.cancelled = true;
      if (r.activeCancel !== null) {
        r.activeCancel();
      } else {
        r.resolve({ status: "timeout", ms: 0, detail: "z3 cancelled while queued" });
      }
    };

    return { solver: "z3", promise, cancel };
  }

  /**
   * Returns an `AsyncQueryStarter` that routes AST-verified `z3` queries through this persistent
   * pool and delegates non-`z3` or non-persistent-safe queries to `fallbackStarter`.
   */
  createStarter(fallbackStarter: AsyncQueryStarter): AsyncQueryStarter {
    return (solver: ActiveSolver, smt2: string, timeoutMs: number, rlimit?: number | null): AsyncSolverHandle => {
      if (solver === "z3" && !this.closed && isPersistentZ3Safe(smt2)) {
        return this.startZ3Query(smt2, timeoutMs, rlimit);
      }
      if (solver === "z3") {
        this.fallbackQueries += 1;
      }
      return fallbackStarter(solver, smt2, timeoutMs, rlimit);
    };
  }

  close(): void {
    this.closed = true;
    while (this.queue.length > 0) {
      const req = this.queue.shift() as QueuedRequest;
      if (!req.cancelled) {
        req.cancelled = true;
        req.resolve({ status: "timeout", ms: 0, detail: "z3 pool closed" });
      }
    }
    for (let i = 0; i < this.slots.length; i++) {
      (this.slots[i] as PersistentZ3Slot).close();
    }
  }
}
