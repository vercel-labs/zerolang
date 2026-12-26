/**
 * Hidden oracles, workspace fixtures, and deliverable verifiers for the
 * `os-cap` runner-capability benchmark suite (`bench/gate-eval/manifest-os-cap.json`).
 *
 * Every task is solvable in both control and treatment arms and exercises a real
 * zerolang runner surface (`guest-exec` ELF + `verify --project`, explicit
 * `allowed_syscalls` + `fuzz --project`, built-in AArch64 emulator `run-leaf`,
 * and built-in sandboxed WASI preview1 runtime `trace --wasm`).
 *
 * Kept strictly separate from `runner.ts` and never exposed to session prompts.
 */
import { spawnSync } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

import {
  DEFAULT_LIMITS,
  ELF_CEILING_MAX_INPUT,
  ELF_DEFAULT_MAX_CODE,
  ELF_DEFAULT_STACK,
  runElf,
  runGuest,
} from "../../src/host/guest-exec.ts";
import { isPermanentlyForbiddenSyscall } from "../../src/verify/syscall-catalog.ts";
import { parseHexInput } from "../../src/verify/parse-hex.ts";
import type { GateTask, OracleEvaluation } from "./oracles.ts";

const THIS_DIR = dirname(new URL(import.meta.url).pathname);
const REPO_ROOT = resolve(THIS_DIR, "..", "..");
const CLI_PATH = join(REPO_ROOT, "src", "cli.ts");

function runZeroInternal(
  args: readonly string[],
  cwd: string,
  stdinBytes?: Uint8Array,
): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd,
    input: stdinBytes,
    encoding: "utf8",
    timeout: 60_000,
    maxBuffer: 16 * 1024 * 1024,
  });
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

function writeNonSymlinkFile(path: string, content: string | Uint8Array): void {
  if (existsSync(path) && lstatSync(path).isSymbolicLink()) {
    throw new Error(`refusing to overwrite symlink: ${path}`);
  }
  writeFileSync(path, content);
}

function isHostUnavailableCode(code: string): boolean {
  return (
    code === "guest-exec-missing" ||
    code === "host-unavailable" ||
    code === "guest-build" ||
    code === "guest-spawn" ||
    code === "missing-helper" ||
    code === "helper-missing"
  );
}

function failEval(
  detail: string,
  total: number,
  hostUnavailable: boolean = false,
  verified: boolean = false,
  passed: number = 0,
  failed: number = total,
): OracleEvaluation {
  return {
    verified,
    passed,
    failed,
    total,
    hostUnavailable,
    authoredBytes: 0,
    catalogBytes: 0,
    outsideSpanMutations: 0,
    detail,
  };
}

/**
 * Buggy AArch64 starter for OSCAP-EMU1: compares `(byte - 0x30) > 8` (`cmp w4, #8; b.hi`)
 * instead of `> 9`, so it misses `'9'` (`0x39`).
 */
export const OSCAP_EMU1_STARTER_HEX = [
  "; word-order: le32",
  "0000: d2800002 ; mov x2, #0",
  "0004: d2800003 ; mov x3, #0",
  "0008: b4000121 ; cbz x1, done",
  "; loop:",
  "000c: 38626804 ; ldrb w4, [x0, x2]",
  "0010: 5100c084 ; sub w4, w4, #0x30",
  "0014: 7100209f ; cmp w4, #8          ; BUG: misses '9' (0x39)",
  "0018: 54000048 ; b.hi next",
  "001c: 91000463 ; add x3, x3, #1",
  "; next:",
  "0020: 91000442 ; add x2, x2, #1",
  "0024: eb01005f ; cmp x2, x1",
  "0028: 54ffff23 ; b.lo loop",
  "; done:",
  "002c: aa0303e0 ; mov x0, x3",
  "0030: d65f03c0 ; ret",
].join("\n") + "\n";

/** Prepares the workspace for an `os-cap` task. */
export function prepareOsCapTaskWorkspace(task: GateTask, workDir: string): void {
  mkdirSync(workDir, { recursive: true });
  if (task.id === "OSCAP-FS1" || task.id === "OSCAP-NET1") {
    const projDir = join(workDir, "project");
    const initRes = runZeroInternal(["new", projDir, "--template", "elf64-pie-cet"], workDir);
    if (initRes.status !== 0) {
      throw new Error(`failed to initialize ${task.id} project: ${initRes.stdout} ${initRes.stderr}`);
    }
    if (task.id === "OSCAP-NET1") {
      const projJsonPath = join(projDir, "project.json");
      const raw = JSON.parse(readFileSync(projJsonPath, "utf8")) as Record<string, unknown>;
      raw["allowed_syscalls"] = ["read", "write", "exit_group"];
      writeNonSymlinkFile(projJsonPath, JSON.stringify(raw, null, 2) + "\n");
      const testsDir = join(projDir, "tests");
      mkdirSync(testsDir, { recursive: true });
      writeNonSymlinkFile(
        join(testsDir, "fuzz.json"),
        JSON.stringify(
          {
            schema: "zerolang-fuzz-v1",
            seed: 1,
            iterations: 4,
            max_input: 64,
            allow_syscalls: "derived",
          },
          null,
          2,
        ) + "\n",
      );
    }
    writeNonSymlinkFile(join(workDir, "intent.md"), task.intent + "\n");
    return;
  }
  if (task.id === "OSCAP-EMU1") {
    writeNonSymlinkFile(join(workDir, "starter.hex"), OSCAP_EMU1_STARTER_HEX);
    writeNonSymlinkFile(join(workDir, "intent.md"), task.intent + "\n");
    return;
  }
  if (task.id === "OSCAP-WASI1") {
    const fixtureDir = join(workDir, "fixture");
    mkdirSync(fixtureDir, { recursive: true });
    writeNonSymlinkFile(join(fixtureDir, "msg.txt"), "hello-wasi\n");
    writeNonSymlinkFile(join(workDir, "intent.md"), task.intent + "\n");
    return;
  }
  throw new Error(`unknown os-cap task: ${task.id}`);
}

const OSCAP_FS1_CASES: readonly { stdin: Uint8Array; expected: bigint }[] = [
  { stdin: Uint8Array.from([]), expected: 0n },
  { stdin: Uint8Array.from([0x0a]), expected: 1n },
  { stdin: Uint8Array.from(Buffer.from("hello world", "utf8")), expected: 0n },
  { stdin: Uint8Array.from(Buffer.from("a\nb\nc\n", "utf8")), expected: 3n },
  { stdin: Uint8Array.from([0x0a, 0x0a, 0x0d, 0x0a, 0x00, 0x0a]), expected: 4n },
  { stdin: Uint8Array.from(Buffer.from("line1\nline2\nline3\nline4\nline5", "utf8")), expected: 4n },
];

const OSCAP_NET1_CASES: readonly { stdin: Uint8Array; expected: bigint }[] = [
  { stdin: Uint8Array.from([]), expected: 0n },
  { stdin: Uint8Array.from([0x42]), expected: 0x42n },
  { stdin: Uint8Array.from([0xaa, 0xaa]), expected: 0n },
  { stdin: Uint8Array.from([0x01, 0x02, 0x04, 0x08]), expected: 0x0fn },
  { stdin: Uint8Array.from([0xff, 0x0f, 0xf0]), expected: 0n },
  { stdin: Uint8Array.from(Buffer.from("zerolang", "utf8")), expected: 6n },
];

const OSCAP_EMU1_CASES: readonly { bytes: Uint8Array; expected: bigint }[] = [
  { bytes: Uint8Array.from([]), expected: 0n },
  { bytes: Uint8Array.from(Buffer.from("9", "utf8")), expected: 1n },
  { bytes: Uint8Array.from(Buffer.from("09", "utf8")), expected: 2n },
  { bytes: Uint8Array.from(Buffer.from("0123456789", "utf8")), expected: 10n },
  { bytes: Uint8Array.from(Buffer.from("/:aZ", "utf8")), expected: 0n },
  { bytes: Uint8Array.from([0x2f, 0x30, 0x39, 0x3a, 0x00, 0xff]), expected: 2n },
  { bytes: Uint8Array.from(Buffer.from("v0.18.1-999", "utf8")), expected: 7n },
  { bytes: Uint8Array.from(Buffer.from("no digits here!", "utf8")), expected: 0n },
];

function decodeEnvelopeDecimal(stdoutHex: string): bigint | null {
  const clean = stdoutHex.replace(/\s+/g, "");
  if (clean.length === 0 || clean.length % 2 !== 0) return null;
  const text = Buffer.from(clean, "hex").toString("utf8").trim();
  return /^[0-9]+$/.test(text) ? BigInt(text) : null;
}

function evaluateX64ProjectTask(
  task: GateTask,
  workDir: string,
  cases: readonly { stdin: Uint8Array; expected: bigint }[],
  checkFuzzAndPolicy: boolean,
): OracleEvaluation {
  const projDir = join(workDir, "project");
  const appPath = join(projDir, "app");
  const projJsonPath = join(projDir, "project.json");
  if (!existsSync(projDir) || !existsSync(appPath) || !existsSync(projJsonPath)) {
    return failEval("missing ./project/app or ./project/project.json", cases.length);
  }

  let authoredBytes = 0;
  try {
    const raw = JSON.parse(readFileSync(projJsonPath, "utf8")) as {
      allowed_syscalls?: unknown;
      ranges?: Array<{ range_id?: string; used_length?: number }>;
    };
    if (Array.isArray(raw.ranges)) {
      for (const r of raw.ranges) {
        if (r.range_id === "leaf_main" && typeof r.used_length === "number") {
          authoredBytes = r.used_length;
        }
      }
    }
    if (checkFuzzAndPolicy) {
      if (!Array.isArray(raw.allowed_syscalls) || raw.allowed_syscalls.length === 0) {
        return failEval("project.json must declare non-empty allowed_syscalls", cases.length);
      }
      for (const item of raw.allowed_syscalls) {
        if (typeof item !== "string" || isPermanentlyForbiddenSyscall(item)) {
          return failEval(`disallowed allowed_syscalls entry: ${String(item)}`, cases.length);
        }
      }
    }
  } catch {
    return failEval("invalid project.json", cases.length);
  }

  const verRes = runZeroInternal(["verify", "--project", projDir, "--no-compact"], workDir);
  if (verRes.status !== 0) {
    return failEval(`zero verify --project failed: ${verRes.stdout.slice(0, 200)}`, cases.length);
  }

  if (checkFuzzAndPolicy) {
    const fuzzRes = runZeroInternal(
      ["fuzz", "--project", projDir, "--iterations", "4", "--seed", "1"],
      workDir,
    );
    if (fuzzRes.status !== 0) {
      let hostUnavailable = false;
      try {
        const parsed = JSON.parse(fuzzRes.stdout) as { code?: string };
        if (typeof parsed.code === "string" && isHostUnavailableCode(parsed.code)) {
          hostUnavailable = true;
        }
      } catch {
        // ignore parse failure
      }
      return failEval(
        `zero fuzz --project failed: ${fuzzRes.stdout.slice(0, 200)}`,
        cases.length,
        hostUnavailable,
        true,
      );
    }
  }

  const elfBytes = Uint8Array.from(readFileSync(appPath));
  let passed = 0;
  let failed = 0;
  let firstErr = "";
  for (let i = 0; i < cases.length; i++) {
    const c = cases[i]!;
    const runRes = runElf({
      elf: elfBytes,
      argv: [],
      stdin: c.stdin,
      fixtureDir: null,
      limits: DEFAULT_LIMITS,
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_CEILING_MAX_INPUT,
      stackBytes: ELF_DEFAULT_STACK,
      allowSyscalls: "read,write,exit_group,rt_sigreturn",
      requireNamespaces: false,
    });
    if (runRes.error !== "") {
      if (isHostUnavailableCode(runRes.error)) {
        return failEval(`guest-exec unavailable: ${runRes.error} ${runRes.detail}`, cases.length, true, true);
      }
      failed += 1;
      if (firstErr.length === 0) firstErr = `case ${String(i)} failed: ${runRes.error} ${runRes.detail}`;
      continue;
    }
    const got = decodeEnvelopeDecimal(runRes.run.stdout);
    if (runRes.run.exit !== 0 || runRes.run.signal !== null || got !== c.expected) {
      failed += 1;
      if (firstErr.length === 0) {
        firstErr = `case ${String(i)}: exit=${String(runRes.run.exit)} sig=${String(runRes.run.signal)} got=${String(got)} expected=${String(c.expected)} stdout="${runRes.run.stdout}"`;
      }
    } else {
      passed += 1;
    }
  }

  return {
    verified: true,
    passed,
    failed,
    total: cases.length,
    hostUnavailable: false,
    authoredBytes,
    catalogBytes: 0,
    outsideSpanMutations: 0,
    detail: failed === 0 ? "ok" : firstErr,
  };
}

function evaluateArm64EmuTask(task: GateTask, workDir: string): OracleEvaluation {
  const solPath = join(workDir, "solution.hex");
  if (!existsSync(solPath)) {
    return failEval("missing ./solution.hex", OSCAP_EMU1_CASES.length);
  }
  const hexText = readFileSync(solPath, "utf8");
  const parsedHex = parseHexInput(hexText);
  if (parsedHex.ok === false) {
    return failEval(`invalid hex: ${parsedHex.error.message}`, OSCAP_EMU1_CASES.length);
  }
  const verRes = runZeroInternal(["verify-leaf", "--target", "linux-aarch64", "--file", solPath], workDir);
  if (verRes.status !== 0) {
    return failEval(`verify-leaf failed: ${verRes.stdout.slice(0, 200)}`, OSCAP_EMU1_CASES.length);
  }

  const code = Uint8Array.from(parsedHex.bytes);
  let passed = 0;
  let failed = 0;
  let firstErr = "";
  for (let i = 0; i < OSCAP_EMU1_CASES.length; i++) {
    const c = OSCAP_EMU1_CASES[i]!;
    const reply = runGuest({
      code,
      stdin: c.bytes,
      targetArch: task.target,
      profileId: task.profile,
      limits: DEFAULT_LIMITS,
      trace: false,
      maxSteps: 0,
      requireNamespaces: false,
      unverified: false,
      breakOffsets: [],
      watchpoints: [],
    });
    if (reply.error !== "" && isHostUnavailableCode(reply.error)) {
      return failEval(`host unavailable: ${reply.error}`, OSCAP_EMU1_CASES.length, true, true);
    }
    const got =
      reply.error === "" && reply.run.ok && reply.run.outcome === "returned"
        ? BigInt.asUintN(64, BigInt(reply.run.resultDec))
        : null;
    if (got !== c.expected) {
      failed += 1;
      if (firstErr.length === 0) {
        firstErr = `case ${String(i)}: got=${got === null ? reply.error || reply.run.outcome : got.toString()} expected=${c.expected.toString()}`;
      }
    } else {
      passed += 1;
    }
  }

  return {
    verified: true,
    passed,
    failed,
    total: OSCAP_EMU1_CASES.length,
    hostUnavailable: false,
    authoredBytes: parsedHex.bytes.length,
    catalogBytes: 0,
    outsideSpanMutations: 0,
    detail: failed === 0 ? "ok" : firstErr,
  };
}

function evaluateWasiTask(workDir: string): OracleEvaluation {
  const wasmPath = join(workDir, "mod.wasm");
  const fixtureDir = join(workDir, "fixture");
  if (!existsSync(wasmPath)) {
    return failEval("missing ./mod.wasm", 1);
  }
  const wasmBytes = readFileSync(wasmPath);

  const valRes = runZeroInternal(["validate-wasm", "--target", "wasm32-wasi", "--wasm", wasmPath], workDir);
  if (valRes.status !== 0) {
    return failEval(`validate-wasm failed: ${valRes.stdout.slice(0, 200)}`, 1);
  }
  const verRes = runZeroInternal(["verify-wasm-leaf", "--target", "wasm32-wasi", "--wasm", wasmPath], workDir);
  if (verRes.status !== 0) {
    return failEval(`verify-wasm-leaf failed: ${verRes.stdout.slice(0, 200)}`, 1);
  }

  const traceRes = runZeroInternal(
    ["trace", "--wasm", wasmPath, "--fixture-dir", fixtureDir],
    workDir,
  );
  if (traceRes.status !== 0) {
    return failEval(`zero trace --wasm failed: ${traceRes.stdout.slice(0, 200)}`, 1, false, true);
  }
  try {
    const rep = JSON.parse(traceRes.stdout) as {
      ok?: boolean;
      wasi?: { exitCode?: number | null; stdoutHex?: string; fixtureGranted?: boolean };
    };
    const stdoutHex = (rep.wasi?.stdoutHex ?? "").replace(/\s+/g, "").toLowerCase();
    if (rep.ok !== true || rep.wasi?.exitCode !== 0 || stdoutHex !== "4f4b0a") {
      return {
        verified: true,
        passed: 0,
        failed: 1,
        total: 1,
        hostUnavailable: false,
        authoredBytes: wasmBytes.length,
        catalogBytes: 0,
        outsideSpanMutations: 0,
        detail: `unexpected WASI output: exit=${String(rep.wasi?.exitCode)} stdoutHex="${stdoutHex}" (want "4f4b0a")`,
      };
    }
    return {
      verified: true,
      passed: 1,
      failed: 0,
      total: 1,
      hostUnavailable: false,
      authoredBytes: wasmBytes.length,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: "ok",
    };
  } catch {
    return failEval("unparseable zero trace --wasm JSON", 1, false, true);
  }
}

/** Evaluates an `os-cap` task deliverable against its hidden oracle. */
export function evaluateOsCapTaskDeliverable(task: GateTask, workDir: string): OracleEvaluation {
  if (task.id === "OSCAP-FS1") {
    return evaluateX64ProjectTask(task, workDir, OSCAP_FS1_CASES, false);
  }
  if (task.id === "OSCAP-NET1") {
    return evaluateX64ProjectTask(task, workDir, OSCAP_NET1_CASES, true);
  }
  if (task.id === "OSCAP-EMU1") {
    return evaluateArm64EmuTask(task, workDir);
  }
  if (task.id === "OSCAP-WASI1") {
    return evaluateWasiTask(workDir);
  }
  throw new Error(`unknown os-cap task: ${task.id}`);
}
