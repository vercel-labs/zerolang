/**
 * Prover soundness regressions for callee calls, memory-bounds deduplication,
 * ARM64 fragment exits, call fragment exits, and narrow vector splat bindings.
 *
 * Each finding has at least one negative control that must fail closed (REFUTED
 * or refused) and a matching positive control that proves live on Z3.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { parseAndValidateSpec, type ProofHints } from "../../src/experimental/prove/index.ts";
import { emitX64ProofVcs } from "../../src/experimental/prove/smt-x64.ts";
import { resolveSolver } from "../../src/experimental/prove/solver.ts";
import { parseHexInput } from "../../src/verify/parse-hex.ts";
import { cli } from "../harness.ts";

function runZero(args: readonly string[], timeoutMs = 60_000): { status: number; stdout: string; stderr: string } {
  const c = cli();
  const res = spawnSync(c.file, [...c.prefix, ...args], {
    encoding: "utf8",
    timeout: timeoutMs,
    maxBuffer: 16 * 1024 * 1024,
  });
  return { status: res.status ?? -1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

function sha256Hex(bytes: readonly number[]): string {
  return "sha256:" + createHash("sha256").update(Buffer.from(bytes)).digest("hex");
}

function wordsToHex(words: readonly number[]): string {
  const out: string[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i] as number;
    out.push(
      (w & 0xff).toString(16).padStart(2, "0"),
      ((w >>> 8) & 0xff).toString(16).padStart(2, "0"),
      ((w >>> 16) & 0xff).toString(16).padStart(2, "0"),
      ((w >>> 24) & 0xff).toString(16).padStart(2, "0"),
    );
  }
  return out.join(" ");
}

test("non-tail call checks rsp-bound callee preconditions against rsp - 8", () => {
  const hasZ3 = resolveSolver("z3").ok;
  if (!hasZ3 && process.env.ZERO_REQUIRE_Z3 !== "1") return;
  assert.equal(hasZ3, true, "ZERO_REQUIRE_Z3=1 requires z3 on PATH");

  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-sweep-f1-"));
  try {
    const foldDef = {
      name: "lf_count",
      elem: "u8",
      ptr: "buf",
      count: "len",
      init: { op: "lit", sort: "u64", v: 0 },
      step: {
        op: "add",
        a: { op: "acc" },
        b: {
          op: "ite",
          cond: { op: "eq", a: { op: "elem" }, b: { op: "lit", sort: "u8", v: 10 } },
          then: { op: "lit", sort: "u64", v: 1 },
          else: { op: "lit", sort: "u64", v: 0 },
        },
      },
    };
    // Linked image:
    //   0x00..0x02 (3 B) callee: xor eax, eax (31 c0); ret (c3)
    //   0x03..0x08 (6 B) caller: call -0x3 (e8 f8 ff ff ff: next = 5, 5 + (-8) = -3 -> abs 0x00); ret (c3)
    const calleeHex = join(tmpDir, "callee.hex");
    writeFileSync(calleeHex, "31 c0 c3\n", "utf8");
    const imageHex = join(tmpDir, "image.hex");
    writeFileSync(imageHex, "31 c0 c3 e8 f8 ff ff ff c3\n", "utf8");
    const calleeSpec = join(tmpDir, "callee.spec.json");
    writeFileSync(
      calleeSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "buf", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
          { name: "len", kind: "int", sort: "u64" },
          { name: "sp", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "r", sort: "u64" }],
        folds: [foldDef],
        requires: [
          { op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 0 } },
          { op: "eq", a: { op: "param", name: "sp" }, b: { op: "lit", sort: "u64", v: 0x2000 } },
        ],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "fold_at", name: "lf_count", index: { op: "param", name: "len" } } },
        ],
      }),
      "utf8",
    );
    const calleeHints = join(tmpDir, "callee.proof.json");
    writeFileSync(
      calleeHints,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { buf: "rdi", len: "rsi", sp: "rsp" },
        ret_bindings: { r: "rax" },
      }),
      "utf8",
    );

    const callerHints = join(tmpDir, "caller.proof.json");
    writeFileSync(
      callerHints,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { buf: "rdi", len: "rsi", sp0: "rsp" },
        ret_bindings: { r: "rax" },
      }),
      "utf8",
    );
    const calleeArg = `-0x3:${calleeHex}:${calleeSpec}:${calleeHints}`;

    // Negative control: caller enters with rsp == 0x2000, so after CALL pushes 8 bytes
    // callee sees rsp - 8 == 0x1ff8 != 0x2000. Must REFUTE.
    const badCallerSpec = join(tmpDir, "caller_bad.spec.json");
    writeFileSync(
      badCallerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [
          { name: "buf", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
          { name: "len", kind: "int", sort: "u64" },
          { name: "sp0", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "r", sort: "u64" }],
        folds: [foldDef],
        requires: [
          { op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 0 } },
          { op: "eq", a: { op: "param", name: "sp0" }, b: { op: "lit", sort: "u64", v: 0x2000 } },
        ],
        ensures: [
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "fold_at", name: "lf_count", index: { op: "param", name: "len" } } },
        ],
      }),
      "utf8",
    );
    const badRes = runZero([
      "--experimental=prove", "prove",
      "--hex", imageHex, "--offset", "0x03", "--length", "6",
      "--spec", badCallerSpec, "--hints", callerHints,
      "--callee", calleeArg,
      "--smt-only", "--no-cache", "--solver", "z3", "--timeout-ms", "20000", "--json",
    ]);
    assert.equal(badRes.status, 1, `misaligned pre-CALL rsp must refute: ${badRes.stdout} ${badRes.stderr}`);
    const badJ = JSON.parse(badRes.stdout) as { ok: boolean; verdict: string };
    assert.equal(badJ.ok, false);
    assert.equal(badJ.verdict, "REFUTED", `expected REFUTED, got: ${badRes.stdout}`);

    // Positive control: caller enters with rsp == 0x2008, so after CALL pushes 8 bytes
    // callee sees rsp - 8 == 0x2000. Must PROVE.
    const goodCallerSpec = join(tmpDir, "caller_good.spec.json");
    writeFileSync(
      goodCallerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [
          { name: "buf", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
          { name: "len", kind: "int", sort: "u64" },
          { name: "sp0", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "r", sort: "u64" }],
        folds: [foldDef],
        requires: [
          { op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 0 } },
          { op: "eq", a: { op: "param", name: "sp0" }, b: { op: "lit", sort: "u64", v: 0x2008 } },
        ],
        ensures: [
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "fold_at", name: "lf_count", index: { op: "param", name: "len" } } },
        ],
      }),
      "utf8",
    );
    const goodRes = runZero([
      "--experimental=prove", "prove",
      "--hex", imageHex, "--offset", "0x03", "--length", "6",
      "--spec", goodCallerSpec, "--hints", callerHints,
      "--callee", calleeArg,
      "--smt-only", "--no-cache", "--solver", "z3", "--timeout-ms", "20000", "--json",
    ]);
    assert.equal(goodRes.status, 0, `aligned pre-CALL rsp must prove: ${goodRes.stdout} ${goodRes.stderr}`);
    const goodJ = JSON.parse(goodRes.stdout) as { ok: boolean; verdict: string };
    assert.equal(goodJ.ok, true);
    assert.equal(goodJ.verdict, "PROVED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("memory-bounds deduplication keeps distinct widthExpr spans for aliased callee pointers", () => {
  const hasZ3 = resolveSolver("z3").ok;
  if (!hasZ3 && process.env.ZERO_REQUIRE_Z3 !== "1") return;
  assert.equal(hasZ3, true, "ZERO_REQUIRE_Z3=1 requires z3 on PATH");

  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-sweep-f2-"));
  try {
    const foldDef = {
      name: "lf_count",
      elem: "u8",
      ptr: "buf",
      count: "len",
      init: { op: "lit", sort: "u64", v: 0 },
      step: {
        op: "add",
        a: { op: "acc" },
        b: {
          op: "ite",
          cond: { op: "eq", a: { op: "elem" }, b: { op: "lit", sort: "u8", v: 10 } },
          then: { op: "lit", sort: "u64", v: 1 },
          else: { op: "lit", sort: "u64", v: 0 },
        },
      },
    };
    // Linked image:
    //   0x00..0x02 (3 B) callee: xor eax, eax (31 c0); ret (c3)
    //   0x03..0x0b (9 B) caller: mov rdx, rdi (48 89 fa); call -0x3 (e8 f5 ff ff ff: next = 8, 8 + (-11) = -3 -> abs 0x00); ret (c3)
    const calleeHex = join(tmpDir, "callee.hex");
    writeFileSync(calleeHex, "31 c0 c3\n", "utf8");
    const imageHex = join(tmpDir, "image.hex");
    writeFileSync(imageHex, "31 c0 c3 48 89 fa e8 f5 ff ff ff c3\n", "utf8");
    const calleeSpec = join(tmpDir, "callee.spec.json");
    writeFileSync(
      calleeSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "buf", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
          { name: "len", kind: "int", sort: "u64" },
          { name: "extra", kind: "ptr", elem: "u8", access: "read", fixed_span: 16, nullable: false },
        ],
        returns: [{ name: "r", sort: "u64" }],
        folds: [foldDef],
        requires: [
          { op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 0 } },
        ],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "fold_at", name: "lf_count", index: { op: "param", name: "len" } } },
        ],
      }),
      "utf8",
    );
    const calleeHints = join(tmpDir, "callee.proof.json");
    writeFileSync(
      calleeHints,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { buf: "rdi", len: "rsi", extra: "rdx" },
        ret_bindings: { r: "rax" },
      }),
      "utf8",
    );

    const callerHints = join(tmpDir, "caller.proof.json");
    writeFileSync(
      callerHints,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { buf: "rdi", len: "rsi" },
        ret_bindings: { r: "rax" },
      }),
      "utf8",
    );
    const calleeArg = `-0x3:${calleeHex}:${calleeSpec}:${calleeHints}`;

    // Negative control: caller passes `buf` (span=len=0) aliased into both `buf` (span=0) and `extra` (span=16).
    // Before fixing widthExpr deduplication, `extra`'s 16-byte check collapsed onto `buf`'s 0-byte check. Must REFUTE.
    const badCallerSpec = join(tmpDir, "caller_bad.spec.json");
    writeFileSync(
      badCallerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [
          { name: "buf", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
          { name: "len", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "r", sort: "u64" }],
        folds: [foldDef],
        requires: [
          { op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 0 } },
        ],
        ensures: [
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "fold_at", name: "lf_count", index: { op: "param", name: "len" } } },
        ],
      }),
      "utf8",
    );
    const badRes = runZero([
      "--experimental=prove", "prove",
      "--hex", imageHex, "--offset", "0x03", "--length", "9",
      "--spec", badCallerSpec, "--hints", callerHints,
      "--callee", calleeArg,
      "--smt-only", "--no-cache", "--solver", "z3", "--timeout-ms", "20000", "--json",
    ]);
    assert.equal(badRes.status, 1, `aliased 16B callee access on 0B caller buffer must refute: ${badRes.stdout} ${badRes.stderr}`);
    const badJ = JSON.parse(badRes.stdout) as { ok: boolean; verdict: string };
    assert.equal(badJ.ok, false);
    assert.equal(badJ.verdict, "REFUTED", `expected REFUTED, got: ${badRes.stdout}`);

    // Positive control: caller declares `buf` with fixed_span=16, covering both aliased spans (0B and 16B). Must PROVE.
    const goodCallerSpec = join(tmpDir, "caller_good.spec.json");
    writeFileSync(
      goodCallerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [
          { name: "buf", kind: "ptr", elem: "u8", access: "read", fixed_span: 16, nullable: false },
          { name: "len", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "r", sort: "u64" }],
        folds: [foldDef],
        requires: [
          { op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 0 } },
        ],
        ensures: [
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "fold_at", name: "lf_count", index: { op: "param", name: "len" } } },
        ],
      }),
      "utf8",
    );
    const goodRes = runZero([
      "--experimental=prove", "prove",
      "--hex", imageHex, "--offset", "0x03", "--length", "9",
      "--spec", goodCallerSpec, "--hints", callerHints,
      "--callee", calleeArg,
      "--smt-only", "--no-cache", "--solver", "z3", "--timeout-ms", "20000", "--json",
    ]);
    assert.equal(goodRes.status, 0, `aliased 16B callee access on 16B caller buffer must prove: ${goodRes.stdout} ${goodRes.stderr}`);
    const goodJ = JSON.parse(goodRes.stdout) as { ok: boolean; verdict: string };
    assert.equal(goodJ.ok, true);
    assert.equal(goodJ.verdict, "PROVED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("arm64 contract-backed routines refuse fragment_exits and require actual ret", () => {
  const hasZ3 = resolveSolver("z3").ok;
  if (!hasZ3 && process.env.ZERO_REQUIRE_Z3 !== "1") return;
  assert.equal(hasZ3, true, "ZERO_REQUIRE_Z3=1 requires z3 on PATH");

  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-sweep-f3-"));
  try {
    // Bad routine: movz x0, #0 (0xd2800000); movz x0, #1 (0xd2800020); ret (0xd65f03c0)
    const badHexText = wordsToHex([0xd2800000, 0xd2800020, 0xd65f03c0]);
    const badBytes = parseHexInput(badHexText);
    assert.equal(badBytes.ok, true);
    if (!badBytes.ok) return;

    const badHexPath = join(tmpDir, "bad.hex");
    const badContractPath = join(tmpDir, "bad.contract.json");
    const specPath = join(tmpDir, "ret0.spec.json");
    writeFileSync(badHexPath, badHexText + "\n", "utf8");
    writeFileSync(
      badContractPath,
      JSON.stringify({
        schema: "zerolang-contract-v1",
        id: "test/arm64_prefix",
        version: "0.0.0",
        target: "linux-aarch64",
        isa_profile: "zerolang-leaf-arm64-v1",
        verification_mode: "self_verified",
        code_sha256: sha256Hex(badBytes.bytes),
        code_bytes: badBytes.bytes.length,
        rodata: null,
        allowed_entry_offsets: [0],
        abi: {
          params: [],
          returns: [{ reg: "x0", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 1 }],
          clobbers: ["x0", "flags"],
          preserves: ["x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp"],
          stack_bytes: 0,
          stack_align: 16,
        },
        memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
        termination: { kind: "straight_line" },
      }),
      "utf8",
    );
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } }],
      }),
      "utf8",
    );

    // Negative control 1: --fragment-exit 0x04 inside contract-backed ARM64 routine must be refused.
    const prefixRes = runZero([
      "--experimental=prove", "prove",
      "--target", "linux-aarch64",
      "--hex", badHexPath, "--contract", badContractPath, "--spec", specPath,
      "--fragment-exit", "0x04",
      "--no-cache", "--solver", "z3", "--timeout-ms", "15000", "--json",
    ]);
    assert.equal(prefixRes.status, 1, `internal fragment exit on contract-backed arm64 routine must fail: ${prefixRes.stdout} ${prefixRes.stderr}`);
    const prefixJ = JSON.parse(prefixRes.stdout) as { ok: boolean; code: string };
    assert.equal(prefixJ.ok, false);
    assert.equal(prefixJ.code, "prove-invalid-exit-offset");

    // Negative control 2: full routine without fragment exit returns 1, so spec r == 0 must REFUTE.
    const fullBadRes = runZero([
      "--experimental=prove", "prove",
      "--target", "linux-aarch64",
      "--hex", badHexPath, "--contract", badContractPath, "--spec", specPath,
      "--no-cache", "--solver", "z3", "--timeout-ms", "15000", "--json",
    ]);
    assert.equal(fullBadRes.status, 1);
    const fullBadJ = JSON.parse(fullBadRes.stdout) as { ok: boolean; verdict: string };
    assert.equal(fullBadJ.ok, false);
    assert.equal(fullBadJ.verdict, "REFUTED");

    // Positive control: movz x0, #0; ret returns 0 at actual ret -> PROVED.
    const goodHexText = wordsToHex([0xd2800000, 0xd65f03c0]);
    const goodBytes = parseHexInput(goodHexText);
    assert.equal(goodBytes.ok, true);
    if (!goodBytes.ok) return;
    const goodHexPath = join(tmpDir, "good.hex");
    const goodContractPath = join(tmpDir, "good.contract.json");
    writeFileSync(goodHexPath, goodHexText + "\n", "utf8");
    writeFileSync(
      goodContractPath,
      JSON.stringify({
        schema: "zerolang-contract-v1",
        id: "test/arm64_ret0",
        version: "0.0.0",
        target: "linux-aarch64",
        isa_profile: "zerolang-leaf-arm64-v1",
        verification_mode: "self_verified",
        code_sha256: sha256Hex(goodBytes.bytes),
        code_bytes: goodBytes.bytes.length,
        rodata: null,
        allowed_entry_offsets: [0],
        abi: {
          params: [],
          returns: [{ reg: "x0", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 1 }],
          clobbers: ["x0", "flags"],
          preserves: ["x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp"],
          stack_bytes: 0,
          stack_align: 16,
        },
        memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
        termination: { kind: "straight_line" },
      }),
      "utf8",
    );
    const goodRes = runZero([
      "--experimental=prove", "prove",
      "--target", "linux-aarch64",
      "--hex", goodHexPath, "--contract", goodContractPath, "--spec", specPath,
      "--no-cache", "--solver", "z3", "--timeout-ms", "15000", "--json",
    ]);
    assert.equal(goodRes.status, 0, `valid arm64 contract routine must prove: ${goodRes.stdout} ${goodRes.stderr}`);
    const goodJ = JSON.parse(goodRes.stdout) as { ok: boolean; verdict: string };
    assert.equal(goodJ.ok, true);
    assert.equal(goodJ.verdict, "PROVED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("call fragment exit models the 8-byte return-address stack write for safety and memory preservation", () => {
  const hasZ3 = resolveSolver("z3").ok;
  if (!hasZ3 && process.env.ZERO_REQUIRE_Z3 !== "1") return;
  assert.equal(hasZ3, true, "ZERO_REQUIRE_Z3=1 requires z3 on PATH");

  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-sweep-f4-"));
  try {
    // Fragment (7 bytes): xor eax, eax (31 c0); call +0x07 (e8 00 00 00 00 -> target 7)
    const hexPath = join(tmpDir, "call_exit.hex");
    writeFileSync(hexPath, "31 c0 e8 00 00 00 00\n", "utf8");
    const hintsPath = join(tmpDir, "call_exit.proof.json");
    writeFileSync(
      hintsPath,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        ret_bindings: { r: "eax" },
      }),
      "utf8",
    );

    // Negative control 1 (stack safety): stack_bytes omitted (0), so CALL's 8-byte push has no writable stack -> REFUTED.
    const noStackSpec = join(tmpDir, "no_stack.spec.json");
    writeFileSync(
      noStackSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0 } }],
      }),
      "utf8",
    );
    const noStackRes = runZero([
      "--experimental=prove", "prove",
      "--hex", hexPath, "--spec", noStackSpec, "--hints", hintsPath,
      "--fragment-exit", "0x07",
      "--smt-only", "--no-cache", "--solver", "z3", "--timeout-ms", "15000", "--json",
    ]);
    assert.equal(noStackRes.status, 1, `call fragment exit with stack_bytes=0 must refute: ${noStackRes.stdout} ${noStackRes.stderr}`);
    const noStackJ = JSON.parse(noStackRes.stdout) as { ok: boolean; verdict: string };
    assert.equal(noStackJ.ok, false);
    assert.equal(noStackJ.verdict, "REFUTED");

    // Negative control 2 (memory preservation): stack_bytes=0 with mem_unchanged_all must REFUTE because CALL overwrites [rsp-8, rsp).
    const memPresSpec = join(tmpDir, "mem_pres.spec.json");
    writeFileSync(
      memPresSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [{ op: "mem_unchanged_all" }],
      }),
      "utf8",
    );
    const memPresRes = runZero([
      "--experimental=prove", "prove",
      "--hex", hexPath, "--spec", memPresSpec, "--hints", hintsPath,
      "--fragment-exit", "0x07",
      "--smt-only", "--no-cache", "--solver", "z3", "--timeout-ms", "15000", "--json",
    ]);
    assert.equal(memPresRes.status, 1, `call fragment exit asserting mem_unchanged_all must refute: ${memPresRes.stdout} ${memPresRes.stderr}`);
    const memPresJ = JSON.parse(memPresRes.stdout) as { ok: boolean; verdict: string };
    assert.equal(memPresJ.ok, false);
    assert.equal(memPresJ.verdict, "REFUTED");

    // Positive control: stack_bytes=8 and valid functional postcondition r == 0 -> PROVED.
    const goodSpec = join(tmpDir, "good.spec.json");
    writeFileSync(
      goodSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 8,
        params: [],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0 } }],
      }),
      "utf8",
    );
    const goodRes = runZero([
      "--experimental=prove", "prove",
      "--hex", hexPath, "--spec", goodSpec, "--hints", hintsPath,
      "--fragment-exit", "0x07",
      "--smt-only", "--no-cache", "--solver", "z3", "--timeout-ms", "15000", "--json",
    ]);
    assert.equal(goodRes.status, 0, `call fragment exit with stack_bytes=8 must prove: ${goodRes.stdout} ${goodRes.stderr}`);
    const goodJ = JSON.parse(goodRes.stdout) as { ok: boolean; verdict: string };
    assert.equal(goodJ.ok, true);
    assert.equal(goodJ.verdict, "PROVED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("narrow xmm0:splat8 binding constrains only lower 128 bits in a 256-bit YMM routine", () => {
  const hasZ3 = resolveSolver("z3").ok;
  if (!hasZ3 && process.env.ZERO_REQUIRE_Z3 !== "1") return;
  assert.equal(hasZ3, true, "ZERO_REQUIRE_Z3=1 requires z3 on PATH");

  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-sweep-f5-"));
  try {
    // Reads upper 128 bits of ymm0 via vpmovmskb + shr 16:
    //   vpmovmskb eax, ymm0  (c5 fd d7 c0)
    //   shr eax, 16          (c1 e8 10)
    //   ret                  (c3)
    const hexPath = join(tmpDir, "ymm_hi.hex");
    writeFileSync(hexPath, "c5 fd d7 c0 c1 e8 10 c3\n", "utf8");
    const specPath = join(tmpDir, "ymm_hi.spec.json");
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "b", kind: "int", sort: "u8" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [
          { op: "eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "u8", v: 0x80 } },
        ],
        ensures: [
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0xffff } },
        ],
      }),
      "utf8",
    );

    // Negative control: b bound to xmm0:splat8 (128-bit) leaves ymm0[128..255] unconstrained -> must REFUTE.
    const narrowHints = join(tmpDir, "narrow.proof.json");
    writeFileSync(
      narrowHints,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { b: "xmm0:splat8" },
        ret_bindings: { r: "eax" },
      }),
      "utf8",
    );
    const badRes = runZero([
      "--experimental=prove", "prove",
      "--hex", hexPath, "--spec", specPath, "--hints", narrowHints,
      "--smt-only", "--no-cache", "--solver", "z3", "--timeout-ms", "15000", "--json",
    ]);
    assert.equal(badRes.status, 1, `xmm0:splat8 reading upper ymm0 lane must refute: ${badRes.stdout} ${badRes.stderr}`);
    const badJ = JSON.parse(badRes.stdout) as { ok: boolean; verdict: string };
    assert.equal(badJ.ok, false);
    assert.equal(badJ.verdict, "REFUTED");

    // Positive control: b bound to ymm0:splat8 (256-bit) constrains all 32 bytes -> must PROVE.
    const wideHints = join(tmpDir, "wide.proof.json");
    writeFileSync(
      wideHints,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { b: "ymm0:splat8" },
        ret_bindings: { r: "eax" },
      }),
      "utf8",
    );
    const goodRes = runZero([
      "--experimental=prove", "prove",
      "--hex", hexPath, "--spec", specPath, "--hints", wideHints,
      "--smt-only", "--no-cache", "--solver", "z3", "--timeout-ms", "15000", "--json",
    ]);
    assert.equal(goodRes.status, 0, `ymm0:splat8 reading upper ymm0 lane must prove: ${goodRes.stdout} ${goodRes.stderr}`);
    const goodJ = JSON.parse(goodRes.stdout) as { ok: boolean; verdict: string };
    assert.equal(goodJ.ok, true);
    assert.equal(goodJ.verdict, "PROVED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("x64 exit-state merge preserves exitedViaCall per branch so CALL rsp-8 rule never leaks to RET arm", () => {
  const hasZ3 = resolveSolver("z3").ok;
  if (!hasZ3 && process.env.ZERO_REQUIRE_Z3 !== "1") return;
  assert.equal(hasZ3, true, "ZERO_REQUIRE_Z3=1 requires z3 on PATH");

  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-x64-exit-merge-"));
  try {
    // 7 diamonds (2^7 = 128 > MAX_PATH_STATES=64) to trigger topological DAG merging,
    // followed by branch between CALL fragment exit (0x100) and RET arm:
    //   0x00..0x22: 7x (85 ff 74 01 90) = test edi, edi; jz +1; nop
    //   0x23:       f7 c7 01 00 00 00  = test edi, 1
    //   0x29:       75 07              = jnz +7 (-> 0x32)
    //   0x2b:       31 c0              = xor eax, eax
    //   0x2d:       e8 ce 00 00 00     = call 0x100 (next=0x32, 0x32+0xce=0x100)
    const prefix =
      "85 ff 74 01 90 ".repeat(7) +
      "f7 c7 01 00 00 00 75 07 31 c0 e8 ce 00 00 00 ";

    const specPath = join(tmpDir, "spec.json");
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [{ name: "flag", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0 } }],
      }),
      "utf8",
    );
    const hintsPath = join(tmpDir, "hints.json");
    writeFileSync(
      hintsPath,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { flag: "edi" },
        ret_bindings: { r: "eax" },
      }),
      "utf8",
    );

    // Bad case: RET arm at 0x32 leaves rsp = s0_rsp - 8 (`xor eax, eax; sub rsp, 8; ret`).
    // Must be REFUTED even though the CALL arm precedes it in topological merge order.
    const badHex = join(tmpDir, "bad.hex");
    writeFileSync(badHex, prefix + "31 c0 48 83 ec 08 c3\n", "utf8");
    const badRes = runZero([
      "--experimental=prove", "prove",
      "--hex", badHex, "--spec", specPath, "--hints", hintsPath,
      "--fragment-exit", "0x100",
      "--smt-only", "--no-cache", "--solver", "z3", "--timeout-ms", "15000", "--json",
    ]);
    assert.equal(badRes.status, 1, `unbalanced RET arm merged with CALL exit must refute: ${badRes.stdout} ${badRes.stderr}`);
    const badJ = JSON.parse(badRes.stdout) as { ok: boolean; verdict: string };
    assert.equal(badJ.ok, false);
    assert.equal(badJ.verdict, "REFUTED");

    // Good case: RET arm at 0x32 restores rsp == s0_rsp (`xor eax, eax; ret`), while CALL arm has rsp == s0_rsp - 8.
    const goodHex = join(tmpDir, "good.hex");
    writeFileSync(goodHex, prefix + "31 c0 c3\n", "utf8");
    const goodRes = runZero([
      "--experimental=prove", "prove",
      "--hex", goodHex, "--spec", specPath, "--hints", hintsPath,
      "--fragment-exit", "0x100",
      "--smt-only", "--no-cache", "--solver", "z3", "--timeout-ms", "15000", "--json",
    ]);
    assert.equal(goodRes.status, 0, `balanced RET arm + CALL fragment exit must prove: ${goodRes.stdout} ${goodRes.stderr}`);
    const goodJ = JSON.parse(goodRes.stdout) as { ok: boolean; verdict: string };
    assert.equal(goodJ.ok, true);
    assert.equal(goodJ.verdict, "PROVED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("emitX64ProofVcs library path enforces FP-environment compatibility for Hoare callee summaries", () => {
  // Caller bytes: `call +0x10` (e8 0b 00 00 00; next=5, target=0x10); `ret` (c3)
  const callerBytes = [0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3];

  const makeFloatSpec = (rm: "RNE" | "RTZ", ftz = false) => {
    const res = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        fp_env: {
          register: "MXCSR",
          rounding_mode: rm,
          flush_to_zero: ftz,
          denormals_are_zero: false,
          exceptions_masked: true,
        },
        params: [{ name: "x", kind: "float", sort: "f32" }],
        returns: [{ name: "r", sort: "f32" }],
        requires: [],
        ensures: [{ op: "lit", sort: "bool", v: true }],
      }),
      null,
    );
    assert.equal(res.ok, true, res.ok ? "" : res.message);
    if (!res.ok) throw new Error("spec parse failed");
    return res.spec;
  };

  const callerRtz = makeFloatSpec("RTZ");
  const calleeRne = makeFloatSpec("RNE");
  const calleeRtz = makeFloatSpec("RTZ");
  const calleeRtzFtz = {
    ...calleeRtz,
    fpEnv: {
      register: "MXCSR" as const,
      rounding_mode: "RTZ" as const,
      flush_to_zero: true,
      denormals_are_zero: false,
      exceptions_masked: true,
    },
  };

  const floatHints: ProofHints = {
    schema: "zerolang-proof-hints-v1",
    target: "linux-x86_64",
    regBindings: [{ param: "x", reg: "xmm0" }],
    retBindings: [{ result: "r", loc: "xmm0" }],
    invariants: [],
  };

  const makeCallerHints = (
    cSpec: ReturnType<typeof makeFloatSpec>,
    cHints: ProofHints,
    extra?: { fpEnvDependent?: boolean; fpEnv?: ReturnType<typeof makeFloatSpec>["fpEnv"] },
  ): ProofHints => ({
    schema: "zerolang-proof-hints-v1",
    target: "linux-x86_64",
    regBindings: [{ param: "x", reg: "xmm0" }],
    retBindings: [{ result: "r", loc: "xmm0" }],
    invariants: [],
    calleeSummaries: [
      {
        target: 0x10,
        tailCall: false,
        clobbers: ["xmm0"],
        requires: [],
        ensures: [],
        stackBytes: 8,
        hoare: {
          spec: cSpec,
          hints: cHints,
          ...extra,
        },
      },
    ],
  });

  // Bad case 1: RTZ caller importing RNE callee summary directly via emitX64ProofVcs -> must fail closed!
  const rMismatchRm = emitX64ProofVcs(
    callerBytes,
    callerRtz,
    makeCallerHints(calleeRne, floatHints),
    false,
    false,
    [],
    null,
    null,
    "ieee",
  );
  assert.equal(rMismatchRm.ok, false, "RTZ caller must reject RNE callee summary in emitX64ProofVcs");
  if (!rMismatchRm.ok) assert.equal(rMismatchRm.code, "prove-fp-env-mismatch");

  // Bad case 2: FTZ mismatch (caller ftz=false vs callee ftz=true) -> must fail closed!
  const rMismatchFtz = emitX64ProofVcs(
    callerBytes,
    callerRtz,
    makeCallerHints(calleeRtzFtz, floatHints),
    false,
    false,
    [],
    null,
    null,
    "ieee",
  );
  assert.equal(rMismatchFtz.ok, false, "FTZ mismatch between caller and callee must fail closed");
  if (!rMismatchFtz.ok) assert.equal(rMismatchFtz.code, "prove-fp-env-mismatch");

  // Bad case 3: non-MXCSR / unknown register on callee fpEnv -> must fail closed!
  const badRegSpec = {
    ...calleeRtz,
    fpEnv: {
      register: "FPCR" as const,
      rounding_mode: "RTZ" as const,
      flush_to_zero: false,
      denormals_are_zero: false,
      exceptions_masked: true,
    },
  };
  const rBadReg = emitX64ProofVcs(
    callerBytes,
    callerRtz,
    makeCallerHints(badRegSpec, floatHints),
    false,
    false,
    [],
    null,
    null,
    "ieee",
  );
  assert.equal(rBadReg.ok, false, "non-MXCSR callee fpEnv must fail closed on x86-64");
  if (!rBadReg.ok) assert.equal(rBadReg.code, "prove-fp-env-mismatch");

  // Bad case 4: RTZ caller calling an integer-spec callee with unknown FP dependence (`fpEnvDependent` omitted) -> fail closed!
  const intSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      stack_bytes: 8,
      params: [{ name: "n", kind: "int", sort: "u32" }],
      returns: [{ name: "out", sort: "u32" }],
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(intSpecRes.ok, true);
  if (!intSpecRes.ok) return;
  const intHints: ProofHints = {
    schema: "zerolang-proof-hints-v1",
    target: "linux-x86_64",
    regBindings: [{ param: "n", reg: "edi" }],
    retBindings: [{ result: "out", loc: "eax" }],
    invariants: [],
  };
  const rUnknownDep = emitX64ProofVcs(
    callerBytes,
    callerRtz,
    makeCallerHints(intSpecRes.spec, intHints),
    false,
    false,
    [],
    null,
    null,
    "ieee",
  );
  assert.equal(rUnknownDep.ok, false, "integer-spec callee with unattested FP dependence under RTZ caller must fail closed");
  if (!rUnknownDep.ok) assert.equal(rUnknownDep.code, "prove-fp-env-mismatch");

  // Good case 1: matching RTZ caller + RTZ callee -> succeeds!
  const rOkMatch = emitX64ProofVcs(
    callerBytes,
    callerRtz,
    makeCallerHints(calleeRtz, floatHints),
    false,
    false,
    [],
    null,
    null,
    "ieee",
  );
  assert.equal(rOkMatch.ok, true, rOkMatch.ok ? "" : `${rOkMatch.code}: ${rOkMatch.message}`);

  // Good case 2: RTZ caller + explicitly attested FP-independent integer callee (`fpEnvDependent: false`) -> succeeds!
  const rOkIntAttested = emitX64ProofVcs(
    callerBytes,
    callerRtz,
    makeCallerHints(intSpecRes.spec, intHints, { fpEnvDependent: false }),
    false,
    false,
    [],
    null,
    null,
    "ieee",
  );
  assert.equal(rOkIntAttested.ok, true, rOkIntAttested.ok ? "" : `${rOkIntAttested.code}: ${rOkIntAttested.message}`);
});
