/**
 * External SMT-LIB2 solver runner (`z3` and `bitwuzla`) for `--experimental=prove`.
 *
 * Security invariants:
 * - Only fixed solver names ("z3" or "bitwuzla") are ever spawned via `spawnSync`
 *   with an explicit argv array (never a shell, never an untrusted binary path).
 * - Per-VC timeouts are clamped to [100, 60000] ms and stdout/stderr are capped.
 * - Solver name and version string are captured and bound into proof receipts.
 */

import { spawnSync } from "node:child_process";

export type SolverChoice = "none" | "z3" | "bitwuzla" | "auto";
export type ActiveSolver = "z3" | "bitwuzla";

export type SmtCheckStatus = "unsat" | "sat" | "unknown" | "timeout" | "error";

export type SmtCheckResult = {
  status: SmtCheckStatus;
  ms: number;
  detail: string;
};

export type SolverInfo = {
  ok: true;
  solver: ActiveSolver;
  version: string;
} | {
  ok: false;
  code: string;
  message: string;
};

const MIN_TIMEOUT_MS = 100;
const MAX_TIMEOUT_MS = 60_000;
const MAX_SOLVER_OUTPUT_BYTES = 1_048_576;

export function clampSolverTimeout(ms: number): number {
  if (!Number.isFinite(ms)) return 15_000;
  const rounded = Math.floor(ms);
  if (rounded < MIN_TIMEOUT_MS) return MIN_TIMEOUT_MS;
  if (rounded > MAX_TIMEOUT_MS) return MAX_TIMEOUT_MS;
  return rounded;
}

function probeBinary(bin: ActiveSolver): string | null {
  const res = spawnSync(bin, ["--version"], {
    encoding: "utf8",
    timeout: 5000,
    maxBuffer: 65536,
  });
  if (res.error !== undefined || res.status !== 0) {
    return null;
  }
  const firstLine = (res.stdout ?? "").split(/\r?\n/)[0] ?? "";
  const trimmed = firstLine.trim();
  return trimmed.length > 0 ? trimmed : bin;
}

export function resolveSolver(choice: SolverChoice): SolverInfo {
  if (choice === "z3") {
    const v = probeBinary("z3");
    if (v === null) {
      return { ok: false, code: "solver-not-found", message: "z3 executable not found on PATH" };
    }
    return { ok: true, solver: "z3", version: v };
  }
  if (choice === "bitwuzla") {
    const v = probeBinary("bitwuzla");
    if (v === null) {
      return { ok: false, code: "solver-not-found", message: "bitwuzla executable not found on PATH" };
    }
    return { ok: true, solver: "bitwuzla", version: v };
  }
  // auto: prefer z3 (handles quantified invariants and folds), fall back to bitwuzla
  const zv = probeBinary("z3");
  if (zv !== null) return { ok: true, solver: "z3", version: zv };
  const bv = probeBinary("bitwuzla");
  if (bv !== null) return { ok: true, solver: "bitwuzla", version: bv };
  return { ok: false, code: "solver-not-found", message: "no supported SMT solver (z3 or bitwuzla) found on PATH" };
}

export function runSmt2(solver: ActiveSolver, smt2: string, timeoutMs: number): SmtCheckResult {
  const clamped = clampSolverTimeout(timeoutMs);
  const timeoutSec = Math.max(1, Math.ceil(clamped / 1000));
  const args: string[] =
    solver === "z3"
      ? ["-in", "-smt2", "-T:" + String(timeoutSec)]
      : ["--smt2", "--time-limit=" + String(clamped)];

  const t0 = Date.now();
  const res = spawnSync(solver, args, {
    input: smt2,
    encoding: "utf8",
    timeout: clamped + 3000,
    maxBuffer: MAX_SOLVER_OUTPUT_BYTES,
  });
  const ms = Date.now() - t0;

  if (res.error !== undefined) {
    const emsg = res.error.message;
    if (emsg.indexOf("ETIMEDOUT") >= 0) {
      return { status: "timeout", ms, detail: `${solver} timed out after ${String(clamped)}ms` };
    }
    return { status: "error", ms, detail: `${solver} spawn failed: ${emsg}` };
  }
  if (res.signal === "SIGTERM" || res.signal === "SIGKILL") {
    return { status: "timeout", ms, detail: `${solver} killed by ${res.signal} after ${String(clamped)}ms` };
  }

  const stderrTrim = (res.stderr ?? "").trim();
  const rawLines = (res.stdout ?? "").split(/\r?\n/);
  const nonEmpty: string[] = [];
  for (let i = 0; i < rawLines.length; i++) {
    const t = (rawLines[i] as string).trim();
    if (t.length > 0) nonEmpty.push(t);
  }
  // Timeout exits non-zero on some solvers after printing a lone "timeout" or "unknown".
  if (nonEmpty.length === 1 && nonEmpty[0] === "timeout" && stderrTrim.length === 0) {
    return { status: "timeout", ms, detail: "timeout" };
  }
  if (res.status !== 0 || stderrTrim.length > 0) {
    const errDetail = (stderrTrim + " " + nonEmpty.join(" ")).trim().slice(0, 400);
    return { status: "error", ms, detail: errDetail.length > 0 ? errDetail : `${solver} exited ${String(res.status)}` };
  }
  // Fail closed unless stdout is one exact solver verdict line (prevents injected echo forgery).
  if (nonEmpty.length === 1) {
    const tok = nonEmpty[0] as string;
    if (tok === "unsat") return { status: "unsat", ms, detail: "unsat" };
    if (tok === "sat") return { status: "sat", ms, detail: "sat" };
    if (tok === "unknown") return { status: "unknown", ms, detail: "unknown" };
  }
  const errDetail = nonEmpty.join(" | ").slice(0, 400);
  return { status: "error", ms, detail: errDetail.length > 0 ? `unexpected solver output: ${errDetail}` : `${solver} produced no output` };
}
