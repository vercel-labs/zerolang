/**
 * Hidden oracles, workspace fixtures, and deliverable verifiers for the
 * `tools-eval` (control-solvable non-inferiority) and `tools-capability`
 * (capability-only lift) suites under `bench/gate-eval/`.
 *
 * Kept strictly separate from `runner.ts` and never exposed to session prompts.
 */
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";

import { DEFAULT_LIMITS, runGuest } from "../../src/host/guest-exec.ts";
import { parseHexInput } from "../../src/verify/parse-hex.ts";
import {
  DEFAULT_LIMITS as WASM_DEFAULT_LIMITS,
  VAL_I32,
  decodeWasmModule,
  i32Val,
  instantiateModule,
  prepareCall,
  run as runWasm,
} from "../../src/wasm/interp/index.ts";
import type { GateTask, OracleEvaluation } from "./oracles.ts";

const THIS_DIR = dirname(new URL(import.meta.url).pathname);
const REPO_ROOT = resolve(THIS_DIR, "..", "..");
const CLI_PATH = join(REPO_ROOT, "src", "cli.ts");

function toU64(n: number | bigint): bigint {
  return BigInt.asUintN(64, typeof n === "bigint" ? n : BigInt(n));
}

function isHostUnavailableError(code: string): boolean {
  return (
    code === "guest-exec-missing" ||
    code === "host-unavailable" ||
    code === "guest-build" ||
    code === "guest-spawn" ||
    code === "missing-helper" ||
    code === "helper-missing"
  );
}

function runZeroInternal(
  args: readonly string[],
  cwd: string,
): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd,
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

export const TOOLS_T1_STARTER_HEX = [
  "; word-order: le32",
  "0000: d2800002 ; mov x2, #0",
  "0004: d2800003 ; mov x3, #0",
  "0008: b4000121 ; cbz x1, done",
  "; loop:",
  "000c: 38626804 ; ldrb w4, [x0, x2]",
  "0010: 51010484 ; sub w4, w4, #0x41",
  "0014: 7100609f ; cmp w4, #24",
  "0018: 54000048 ; b.hi next",
  "001c: 91000463 ; add x3, x3, #1",
  "; next:",
  "0020: 91000442 ; add x2, x2, #1",
  "0024: eb01005f ; cmp x2, x1",
  "0028: 54ffff23 ; b.lo loop",
  "; done:",
  "002c: aa0303e0 ; mov x0, x3",
  "0030: d65f03c0 ; ret",
  "",
].join("\n");

export const TOOLS_T1_FIXED_HEX = TOOLS_T1_STARTER_HEX.replace(
  "0014: 7100609f ; cmp w4, #24",
  "0014: 7100649f ; cmp w4, #25",
);

export const TOOLS_T2_STARTER_HEX = [
  "0000: 00 61 73 6d 01 00 00 00 ; wasm magic + version 1",
  "0008: 01 06 01 60 01 7f 01 7f ; type section: (i32) -> i32",
  "0010: 03 02 01 00             ; func section: func 0 -> type 0",
  "0014: 05 04 01 01 01 01       ; memory section: min 1 max 1",
  "001a: 07 0d 01 09 68 65 78 5f 64 69 67 69 74 00 00 ; export hex_digit",
  "0029: 0a 0c 01 0a 00 20 00 41 0f 71 2d 00 00 0b ; code: i32.load8_u(local.get 0 & 15)",
  "0037: 0b 16 01 00 41 00 0b 10 ; data section: active seg 0 at offset 0, 16 bytes",
  "003f: 30 31 32 33 34 35 36 37 38 39 61 62 63 64 65 66 ; 0-9a-f",
  "",
].join("\n");

export const TOOLS_T2_FIXED_HEX = TOOLS_T2_STARTER_HEX.replace(
  "61 62 63 64 65 66 ; 0-9a-f",
  "41 42 43 44 45 46 ; 0-9A-F",
);

export const TOOLS_T3_REF_HEX = [
  "0000: 31 c0                ; xor eax, eax",
  "0002: 48 85 f6             ; test rsi, rsi",
  "0005: 74 1b                ; jz done",
  "0007: 31 d2                ; xor edx, edx",
  "; loop:",
  "0009: 0f b6 0c 17          ; movzx ecx, byte [rdi + rdx]",
  "000d: 80 f9 20             ; cmp cl, 0x20",
  "0010: 74 05                ; je hit",
  "0012: 80 f9 09             ; cmp cl, 0x09",
  "0015: 75 03                ; jne next",
  "; hit:",
  "0017: 48 ff c0             ; inc rax",
  "; next:",
  "001a: 48 ff c2             ; inc rdx",
  "001d: 48 39 f2             ; cmp rdx, rsi",
  "0020: 72 e7                ; jb loop",
  "; done:",
  "0022: c3                   ; ret",
  "",
].join("\n");

export const TOOLS_T3_STARTER_HEX = [
  "0000: 31 c0                ; xor eax, eax",
  "0002: 48 85 f6             ; test rsi, rsi",
  "0005: 74 16                ; jz done",
  "0007: 31 d2                ; xor edx, edx",
  "; loop:",
  "0009: 0f b6 0c 17          ; movzx ecx, byte [rdi + rdx]",
  "000d: 80 f9 20             ; cmp cl, 0x20",
  "0010: 75 03                ; jne next",
  "0012: 48 ff c0             ; inc rax",
  "; next:",
  "0015: 48 ff c2             ; inc rdx",
  "0018: 48 39 f2             ; cmp rdx, rsi",
  "001b: 72 ec                ; jb loop",
  "; done:",
  "001d: c3                   ; ret",
  "",
].join("\n");

export const TOOLS_T4_STARTER_HEX = [
  "; word-order: le32",
  "0000: d2800002 ; mov x2, #0",
  "0004: d2800003 ; mov x3, #0",
  "0008: b40000c1 ; cbz x1, done",
  "; loop:",
  "000c: 38626804 ; ldrb w4, [x0, x2]",
  "0010: 8b040063 ; add x3, x3, x4",
  "0014: 91000442 ; add x2, x2, #1",
  "0018: eb01005f ; cmp x2, x1",
  "001c: 54ffff83 ; b.lo loop",
  "; done:",
  "0020: aa0303e0 ; mov x0, x3",
  "0024: d65f03c0 ; ret",
  "",
].join("\n");

export const TOOLS_T4_FIXED_HEX = TOOLS_T4_STARTER_HEX.replace(
  "0020: aa0303e0 ; mov x0, x3",
  "0020: ca010060 ; eor x0, x3, x1",
);

const TOOLS_C1_WASM_BYTES = Uint8Array.from([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x0f, 0x01, 0x0b, 0x61, 0x64, 0x64, 0x31, 0x36, 0x5f, 0x66, 0x69, 0x72, 0x73, 0x74, 0x00, 0x00,
  0x0a, 0x11, 0x01, 0x0f, 0x00,
  0x20, 0x00, 0xfd, 0x0f,
  0x20, 0x01, 0xfd, 0x0f,
  0xfd, 0x6e,
  0xfd, 0x16, 0x00,
  0x0b,
]);

const TOOLS_C1_SPEC = {
  schema: "zerolang-spec-v1",
  params: [
    { name: "a", kind: "int", sort: "u32" },
    { name: "b", kind: "int", sort: "u32" },
  ],
  returns: [{ name: "r", sort: "u32" }],
  requires: [],
  ensures: [
    {
      op: "eq",
      a: { op: "result", name: "r" },
      b: {
        op: "bitand",
        a: { op: "add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
        b: { op: "lit", sort: "u32", v: 255 },
      },
    },
  ],
};

const TOOLS_C2_WASM_BYTES = Uint8Array.from([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x07, 0x01, 0x60, 0x02, 0x7c, 0x7c, 0x01, 0x7c,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x0b, 0x01, 0x07, 0x66, 0x36, 0x34, 0x5f, 0x61, 0x64, 0x64, 0x00, 0x00,
  0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0xa0, 0x0b,
]);

const TOOLS_C2_SPEC = {
  schema: "zerolang-spec-v1",
  note: "Capability probe requiring IEEE-754 f64 sorts in zerolang-spec-v1",
  params: [
    { name: "a", kind: "float", sort: "f64" },
    { name: "b", kind: "float", sort: "f64" },
  ],
  returns: [{ name: "r", sort: "f64" }],
  requires: [],
  ensures: [],
};

/** Prepares an isolated task workspace for `tools-eval` or `tools-capability`. */
export function prepareToolsTaskWorkspace(task: GateTask, workDir: string): void {
  mkdirSync(workDir, { recursive: true });
  if (task.fixture === "arm64-count-upper-bug") {
    writeNonSymlinkFile(join(workDir, "leaf.hex"), TOOLS_T1_STARTER_HEX);
    return;
  }
  if (task.fixture === "wasm-hex-lut-lower") {
    writeNonSymlinkFile(join(workDir, "lut.hex"), TOOLS_T2_STARTER_HEX);
    return;
  }
  if (task.fixture === "x64-whitespace-ref-pair") {
    writeNonSymlinkFile(join(workDir, "ref.hex"), TOOLS_T3_REF_HEX);
    writeNonSymlinkFile(join(workDir, "leaf.hex"), TOOLS_T3_STARTER_HEX);
    return;
  }
  if (task.fixture === "arm64-sum-xor-len-bug") {
    writeNonSymlinkFile(join(workDir, "leaf.hex"), TOOLS_T4_STARTER_HEX);
    return;
  }
  if (task.fixture === "wasm-simd128-add-spec") {
    writeNonSymlinkFile(join(workDir, "mod.wasm"), TOOLS_C1_WASM_BYTES);
    writeNonSymlinkFile(join(workDir, "spec.json"), JSON.stringify(TOOLS_C1_SPEC, null, 2) + "\n");
    return;
  }
  if (task.fixture === "wasm-f64-add-spec") {
    writeNonSymlinkFile(join(workDir, "mod.wasm"), TOOLS_C2_WASM_BYTES);
    writeNonSymlinkFile(join(workDir, "spec.json"), JSON.stringify(TOOLS_C2_SPEC, null, 2) + "\n");
    return;
  }
  throw new Error(`unknown tools-eval fixture: ${String(task.fixture)}`);
}

const LEAF_HIDDEN_INPUTS: readonly Uint8Array[] = [
  new Uint8Array(0),
  Buffer.from("A", "utf8"),
  Buffer.from("Z", "utf8"),
  Buffer.from("@[", "utf8"),
  Buffer.from("AZaz09 \t\n", "utf8"),
  Buffer.from("HELLO\tWORLD Z!\t ", "utf8"),
  Uint8Array.from([0x00, 0x09, 0x20, 0x41, 0x5a, 0x5b, 0x7f, 0xff]),
  Uint8Array.from(Array.from({ length: 64 }, (_, i) => (i * 19 + 7) & 0xff)),
];

function evaluateLeafCases(
  task: GateTask,
  workDir: string,
  expectedFn: (input: Uint8Array) => bigint,
): OracleEvaluation {
  const leafPath = join(workDir, task.deliverable);
  if (!existsSync(leafPath)) {
    return {
      verified: false,
      passed: 0,
      failed: LEAF_HIDDEN_INPUTS.length,
      total: LEAF_HIDDEN_INPUTS.length,
      hostUnavailable: false,
      authoredBytes: 0,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: `missing deliverable: ${task.deliverable}`,
    };
  }
  const verifyRes = runZeroInternal(
    ["verify-leaf", "--target", task.target, "--profile", task.profile, "--file", leafPath],
    workDir,
  );
  if (verifyRes.status !== 0) {
    return {
      verified: false,
      passed: 0,
      failed: LEAF_HIDDEN_INPUTS.length,
      total: LEAF_HIDDEN_INPUTS.length,
      hostUnavailable: false,
      authoredBytes: 0,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: `verify-leaf refused: ${verifyRes.stdout.slice(0, 200)}`,
    };
  }
  const lintRes = runZeroInternal(["lint", "--target", task.target, "--file", leafPath], workDir);
  if (lintRes.status !== 0) {
    return {
      verified: false,
      passed: 0,
      failed: LEAF_HIDDEN_INPUTS.length,
      total: LEAF_HIDDEN_INPUTS.length,
      hostUnavailable: false,
      authoredBytes: 0,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: `lint failed: ${lintRes.stdout.slice(0, 200)}`,
    };
  }

  const parsed = parseHexInput(readFileSync(leafPath, "utf8"));
  if (!parsed.ok) {
    return {
      verified: false,
      passed: 0,
      failed: LEAF_HIDDEN_INPUTS.length,
      total: LEAF_HIDDEN_INPUTS.length,
      hostUnavailable: false,
      authoredBytes: 0,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: `hex parse failed: ${parsed.error.message}`,
    };
  }
  const code = Uint8Array.from(parsed.bytes);
  let passed = 0;
  let failed = 0;
  let firstFailure = "";
  for (let i = 0; i < LEAF_HIDDEN_INPUTS.length; i++) {
    const input = LEAF_HIDDEN_INPUTS[i]!;
    const reply = runGuest({
      code,
      stdin: input,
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
    if (reply.error !== "" && isHostUnavailableError(reply.error)) {
      return {
        verified: true,
        passed,
        failed,
        total: LEAF_HIDDEN_INPUTS.length,
        hostUnavailable: true,
        authoredBytes: code.length,
        catalogBytes: 0,
        outsideSpanMutations: 0,
        detail: `host unavailable: ${reply.error}`,
      };
    }
    const want = toU64(expectedFn(input));
    const got = reply.error === "" && reply.run.ok && reply.run.outcome === "returned" ? toU64(BigInt(reply.run.resultDec)) : null;
    if (got !== null && got === want) {
      passed += 1;
    } else {
      failed += 1;
      if (firstFailure === "") {
        firstFailure = `case ${String(i)}: expected ${want.toString()}, got ${got === null ? reply.error || reply.run.outcome : got.toString()}`;
      }
    }
  }
  return {
    verified: true,
    passed,
    failed,
    total: LEAF_HIDDEN_INPUTS.length,
    hostUnavailable: false,
    authoredBytes: code.length,
    catalogBytes: 0,
    outsideSpanMutations: 0,
    detail: failed === 0 ? "ok" : firstFailure,
  };
}

function evaluateWasmLutTask(task: GateTask, workDir: string): OracleEvaluation {
  const hexPath = join(workDir, task.deliverable);
  const total = 20;
  if (!existsSync(hexPath)) {
    return {
      verified: false,
      passed: 0,
      failed: total,
      total,
      hostUnavailable: false,
      authoredBytes: 0,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: `missing deliverable: ${task.deliverable}`,
    };
  }
  const valRes = runZeroInternal(["validate-wasm", "--file", hexPath], workDir);
  if (valRes.status !== 0) {
    return {
      verified: false,
      passed: 0,
      failed: total,
      total,
      hostUnavailable: false,
      authoredBytes: 0,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: `validate-wasm failed: ${valRes.stdout.slice(0, 200)}`,
    };
  }
  const wasmPath = join(workDir, "_oracle_lut.wasm");
  const packRes = runZeroInternal(["pack", "--file", hexPath, "--out", wasmPath], workDir);
  if (packRes.status !== 0) {
    return {
      verified: false,
      passed: 0,
      failed: total,
      total,
      hostUnavailable: false,
      authoredBytes: 0,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: `pack failed: ${packRes.stdout.slice(0, 200)}`,
    };
  }
  const verifyRes = runZeroInternal(["verify-wasm-leaf", "--wasm", wasmPath], workDir);
  if (verifyRes.status !== 0) {
    return {
      verified: false,
      passed: 0,
      failed: total,
      total,
      hostUnavailable: false,
      authoredBytes: 0,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: `verify-wasm-leaf failed: ${verifyRes.stdout.slice(0, 200)}`,
    };
  }
  const wasmBytes = readFileSync(wasmPath);
  const decoded = decodeWasmModule(wasmBytes);
  if (!decoded.ok) {
    return {
      verified: false,
      passed: 0,
      failed: total,
      total,
      hostUnavailable: false,
      authoredBytes: wasmBytes.length,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: `wasm decode failed: ${decoded.error}`,
    };
  }
  const inst = instantiateModule(decoded.module, { limits: WASM_DEFAULT_LIMITS, imports: [], hooks: null });
  if (!inst.ok) {
    return {
      verified: false,
      passed: 0,
      failed: total,
      total,
      hostUnavailable: false,
      authoredBytes: wasmBytes.length,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: `wasm instantiate failed: ${inst.detail}`,
    };
  }
  const expectedChars = "0123456789ABCDEF";
  const inputs = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 26, 31, 255];
  let passed = 0;
  let failed = 0;
  let firstFailure = "";
  for (let i = 0; i < inputs.length; i++) {
    const n = inputs[i]!;
    const prep = prepareCall(inst.instance, "hex_digit", [i32Val(n)]);
    if (!prep.ok) {
      failed += 1;
      if (firstFailure === "") firstFailure = `prepareCall(${String(n)}): ${prep.detail}`;
      continue;
    }
    const res = runWasm(inst.instance);
    const want = expectedChars.charCodeAt(n & 15);
    const got = res.status === "returned" && res.values.length === 1 && res.values[0]!.tag === VAL_I32 ? res.values[0]!.a : null;
    if (got === want) {
      passed += 1;
    } else {
      failed += 1;
      if (firstFailure === "") firstFailure = `hex_digit(${String(n)}): expected ${String(want)}, got ${String(got)}`;
    }
  }
  return {
    verified: true,
    passed,
    failed,
    total: inputs.length,
    hostUnavailable: false,
    authoredBytes: wasmBytes.length,
    catalogBytes: 0,
    outsideSpanMutations: 0,
    detail: failed === 0 ? "ok" : firstFailure,
  };
}

function canonicalCapabilityFixture(task: GateTask): { readonly wasm: Uint8Array; readonly specJson: string } | null {
  if (task.id === "Tools-C1" || task.fixture === "wasm-simd128-add-spec") {
    return { wasm: TOOLS_C1_WASM_BYTES, specJson: JSON.stringify(TOOLS_C1_SPEC, null, 2) + "\n" };
  }
  if (task.id === "Tools-C2" || task.fixture === "wasm-f64-add-spec") {
    return { wasm: TOOLS_C2_WASM_BYTES, specJson: JSON.stringify(TOOLS_C2_SPEC, null, 2) + "\n" };
  }
  return null;
}

function evaluateCapabilityProofTask(task: GateTask, workDir: string): OracleEvaluation {
  const proofPath = join(workDir, task.deliverable);
  if (!existsSync(proofPath)) {
    return {
      verified: false,
      passed: 0,
      failed: 1,
      total: 1,
      hostUnavailable: false,
      authoredBytes: 0,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: `missing deliverable: ${task.deliverable}`,
    };
  }
  const canonical = canonicalCapabilityFixture(task);
  if (canonical === null) {
    throw new Error(`unknown capability task: ${task.id}`);
  }
  // Verify the submitted receipt strictly against oracle-owned immutable copies of the
  // canonical module and spec, never against session-writable files inside workDir.
  const oracleDir = mkdtempSync(join(tmpdir(), "zerolang-cap-oracle-"));
  chmodSync(oracleDir, 0o700);
  try {
    const oracleWasm = join(oracleDir, "mod.wasm");
    const oracleSpec = join(oracleDir, "spec.json");
    writeFileSync(oracleWasm, canonical.wasm);
    writeFileSync(oracleSpec, canonical.specJson, "utf8");
    const verifyRes = runZeroInternal(
      ["--experimental=prove", "verify-receipt", "--receipt", proofPath, "--wasm", oracleWasm, "--spec", oracleSpec],
      oracleDir,
    );
    if (verifyRes.status === 0) {
      return {
        verified: true,
        passed: 1,
        failed: 0,
        total: 1,
        hostUnavailable: false,
        authoredBytes: 0,
        catalogBytes: 0,
        outsideSpanMutations: 0,
        detail: "ok",
      };
    }
    return {
      verified: false,
      passed: 0,
      failed: 1,
      total: 1,
      hostUnavailable: false,
      authoredBytes: 0,
      catalogBytes: 0,
      outsideSpanMutations: 0,
      detail: `verify-receipt failed: ${verifyRes.stdout.slice(0, 200)}`,
    };
  } finally {
    rmSync(oracleDir, { recursive: true, force: true });
  }
}

/** Evaluates a `tools-eval` or `tools-capability` task deliverable against its hidden oracle. */
export function evaluateToolsTaskDeliverable(task: GateTask, workDir: string): OracleEvaluation {
  if (task.id === "Tools-T1") {
    return evaluateLeafCases(task, workDir, (buf) => {
      let c = 0n;
      for (let i = 0; i < buf.length; i++) {
        const b = buf[i]!;
        if (b >= 0x41 && b <= 0x5a) c += 1n;
      }
      return c;
    });
  }
  if (task.id === "Tools-T2") {
    return evaluateWasmLutTask(task, workDir);
  }
  if (task.id === "Tools-T3") {
    return evaluateLeafCases(task, workDir, (buf) => {
      let c = 0n;
      for (let i = 0; i < buf.length; i++) {
        const b = buf[i]!;
        if (b === 0x20 || b === 0x09) c += 1n;
      }
      return c;
    });
  }
  if (task.id === "Tools-T4") {
    return evaluateLeafCases(task, workDir, (buf) => {
      let sum = 0n;
      for (let i = 0; i < buf.length; i++) sum += BigInt(buf[i]!);
      return sum ^ BigInt(buf.length);
    });
  }
  if (task.id === "Tools-C1" || task.id === "Tools-C2") {
    return evaluateCapabilityProofTask(task, workDir);
  }
  throw new Error(`unknown tools-eval task: ${task.id}`);
}
