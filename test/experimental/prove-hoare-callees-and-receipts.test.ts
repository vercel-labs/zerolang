/**
 * Positive and negative tests for:
 *  1. General native `--callee` Hoare summaries on x86-64 and AArch64 (memory-writing with
 *     `frame_outside` + `disjoint_pairs`, non-additive memory-reading, FP callees with
 *     `--fp-model ieee` and fail-closed refusal under default `--fp-model refuse`).
 *  2. Strictly bound receipt-based composition (`receipt:<target|func>:<receipt>:<spec>[:<hints>[:<contract>]]`)
 *     matching exact `code_sha256`, target/ABI/contract/spec/hints digests, lowering/ir_schema
 *     version fingerprint, solver policy, HMAC seal, conditional isolation, and propagated
 *     `assumption_ledger`.
 *  3. Raised transitive callee depth cap (32) with cycle checks on native and Wasm.
 *  4. Wasm `--callee` extensions for `f32`/`f64`/`v128` (`vec4f`), multi-value returns,
 *     and ranked recursive calls (`recursion_ranking`, Floyd 1967 / Hoare 1971).
 *
 * Supports `ZERO_BIN` so both Node 24 and compiled `dist/zero` (`scriptc --strict`) are tested.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

import { ROOT } from "../harness.ts";
import { buildProofSealPayload, computeProofReceiptSeal, type ProofSealPayload } from "../../src/experimental/prove/attestation.ts";
import { verifyCalleeReceiptForComposition, verifyProofReceiptFile } from "../../src/experimental/prove/verify-receipt.ts";
import { deriveUniqueElfExecutableVaForSlice, parseForeignElf } from "../../src/foreign/elf-symbols.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
const REQUIRE_Z3 = process.env["ZERO_REQUIRE_Z3"] === "1";

function runZeroProve(args: string[], envOverrides?: Record<string, string>) {
  const env = { ...process.env, ...(envOverrides ?? {}) };
  const bin = process.env["ZERO_BIN"];
  if (bin !== undefined && bin.length > 0) {
    return spawnSync(resolve(ROOT, bin), ["prove", ...args], {
      cwd: ROOT,
      encoding: "utf8",
      timeout: 60_000,
      env,
    });
  }
  return spawnSync(process.execPath, [join(ROOT, "src", "cli.ts"), "prove", ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 60_000,
    env,
  });
}

function uleb128(n: number): number[] {
  const out: number[] = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

function sleb128(n: number): number[] {
  const out: number[] = [];
  let v = n | 0;
  let more = true;
  while (more) {
    let b = v & 0x7f;
    v >>= 7;
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) {
      more = false;
    } else {
      b |= 0x80;
    }
    out.push(b);
  }
  return out;
}

function wasmSec(id: number, payload: number[]): number[] {
  return [id, ...uleb128(payload.length), ...payload];
}

function wasmStr(s: string): number[] {
  const bytes = Array.from(Buffer.from(s, "utf8"));
  return [...uleb128(bytes.length), ...bytes];
}

const VT_I32 = 0x7f;
const VT_F32 = 0x7d;
const VT_V128 = 0x7b;

type WasmFuncDef = {
  params: number[];
  results: number[];
  exportName?: string;
  locals?: { count: number; type: number }[];
  body: number[];
};

function buildWasmModule(funcs: WasmFuncDef[], memPages: number = 1): Uint8Array {
  const typeEntries: number[] = [];
  const funcTypeIndices: number[] = [];
  const exports: number[] = [];
  let exportCount = 0;
  const bodies: number[] = [];

  for (let i = 0; i < funcs.length; i++) {
    const f = funcs[i]!;
    typeEntries.push(0x60, ...uleb128(f.params.length), ...f.params, ...uleb128(f.results.length), ...f.results);
    funcTypeIndices.push(...uleb128(i));
    if (f.exportName !== undefined) {
      exports.push(...wasmStr(f.exportName), 0x00, ...uleb128(i));
      exportCount += 1;
    }
    const locals = f.locals ?? [];
    const localBytes: number[] = [...uleb128(locals.length)];
    for (let j = 0; j < locals.length; j++) {
      const ld = locals[j]!;
      localBytes.push(...uleb128(ld.count), ld.type);
    }
    const fullBody = [...localBytes, ...f.body, 0x0b];
    bodies.push(...uleb128(fullBody.length), ...fullBody);
  }

  const out: number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...wasmSec(1, [...uleb128(funcs.length), ...typeEntries]),
    ...wasmSec(3, [...uleb128(funcs.length), ...funcTypeIndices]),
    ...wasmSec(5, [1, 0x01, ...uleb128(memPages), ...uleb128(memPages)]),
    ...wasmSec(7, [...uleb128(exportCount), ...exports]),
    ...wasmSec(10, [...uleb128(funcs.length), ...bodies]),
  ];
  return new Uint8Array(out);
}

// ============================================================================
// 1. General Native Hoare Callee Summaries (x86-64)
// ============================================================================

test("x86-64 Hoare callee: memory-writing callee with frame_outside & disjoint_pairs, plus negative tests", (t) => {
  if (!HAS_Z3 && !REQUIRE_Z3) {
    t.skip("z3 not installed");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zl-hoare-x64-mem-"));
  try {
    // Callee: dst[0] = src[0] ^ 0x55; ret  (8 bytes: 0f b6 06 34 55 88 07 c3)
    const calleeHex = join(dir, "write_xor.hex");
    writeFileSync(calleeHex, "0f b6 06 34 55 88 07 c3\n", "utf8");

    // Caller (8 bytes): call +3 (target=8); xor eax, eax; ret
    const callerLinkedHex = join(dir, "caller.hex");
    writeFileSync(
      callerLinkedHex,
      "e8 03 00 00 00 31 c0 c3 0f b6 06 34 55 88 07 c3\n",
      "utf8",
    );

    // Negative caller (11 bytes): mov rdi, rsi; call +3 (target=11); xor eax, eax; ret  (aliases dst == src!)
    const overlapLinkedHex = join(dir, "caller-overlap.hex");
    writeFileSync(
      overlapLinkedHex,
      "48 89 f7 e8 03 00 00 00 31 c0 c3 0f b6 06 34 55 88 07 c3\n",
      "utf8",
    );

    // Negative caller violating requires len >= 1 (10 bytes): xor edx, edx; call +3 (target=10); xor eax, eax; ret
    const badReqLinkedHex = join(dir, "caller-badreq.hex");
    writeFileSync(
      badReqLinkedHex,
      "31 d2 e8 03 00 00 00 31 c0 c3 0f b6 06 34 55 88 07 c3\n",
      "utf8",
    );

    const calleeContract = join(dir, "write_xor.contract.json");
    writeFileSync(
      calleeContract,
      JSON.stringify({
        schema: "zerolang-contract-v1",
        id: "test/write_xor",
        version: "0.0.0",
        target: "linux-x86_64",
        isa_profile: "zerolang-func-v2",
        verification_mode: "self_verified",
        code_sha256: "sha256:" + "0".repeat(64),
        code_bytes: 8,
        rodata: null,
        allowed_entry_offsets: [0],
        abi: {
          params: [
            { reg: "rdi", name: "dst", kind: "ptr", access: "write", regions: ["buf"], span_bytes: { op: "param", reg: "rdx" }, align: 1, nullable: false },
            { reg: "rsi", name: "src", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "rdx" }, align: 1, nullable: false },
            { reg: "rdx", name: "len", kind: "int", width: 64, signed: false, min: 1, max: 4096 },
          ],
          returns: [],
          clobbers: ["rax", "flags"],
          preserves: ["rbx", "rbp", "rcx", "rdi", "rsi", "rdx", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rsp"],
          stack_bytes: 0,
          stack_align: 8,
        },
        memory: {
          side_effect_class: "mem_write",
          disjoint_pairs: [["rdi", "rsi"]],
          writes_only_declared_params: true,
        },
        termination: { kind: "straight_line", max_iterations: null },
      }),
      "utf8",
    );

    const calleeSpec = join(dir, "write_xor.spec.json");
    writeFileSync(
      calleeSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        requires: [],
        ensures: [
          {
            op: "frame_outside",
            ptr: "dst",
            off: { op: "lit", sort: "u64", v: 0 },
            len: { op: "lit", sort: "u64", v: 1 },
          },
          {
            op: "eq",
            a: { op: "load_u8", mem: "post", ptr: "dst", off: { op: "lit", sort: "u64", v: 0 } },
            b: {
              op: "bitxor",
              a: { op: "load_u8", mem: "pre", ptr: "src", off: { op: "lit", sort: "u64", v: 0 } },
              b: { op: "lit", sort: "u8", v: 0x55 },
            },
          },
        ],
      }),
      "utf8",
    );

    // Callee spec WITHOUT frame_outside (to verify memory outside dst[0] is properly havoced!)
    const calleeNoFrameSpec = join(dir, "write_xor_noframe.spec.json");
    writeFileSync(
      calleeNoFrameSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        requires: [],
        ensures: [
          {
            op: "eq",
            a: { op: "load_u8", mem: "post", ptr: "dst", off: { op: "lit", sort: "u64", v: 0 } },
            b: {
              op: "bitxor",
              a: { op: "load_u8", mem: "pre", ptr: "src", off: { op: "lit", sort: "u64", v: 0 } },
              b: { op: "lit", sort: "u8", v: 0x55 },
            },
          },
        ],
      }),
      "utf8",
    );

    const callerSpec = join(dir, "caller.spec.json");
    writeFileSync(
      callerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [
          { name: "dst", kind: "ptr", elem: "u8", access: "write", span_param: "len", nullable: false },
          { name: "src", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
          { name: "len", kind: "int", sort: "u64" },
          { name: "other", kind: "ptr", elem: "u8", access: "read", fixed_span: 1, nullable: false },
        ],
        returns: [{ name: "r", sort: "u32" }],
        requires: [
          { op: "uge", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 1 } },
          { op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 4096 } },
          {
            op: "or",
            args: [
              { op: "ule", a: { op: "add", a: { op: "param", name: "dst" }, b: { op: "param", name: "len" } }, b: { op: "param", name: "src" } },
              { op: "ule", a: { op: "add", a: { op: "param", name: "src" }, b: { op: "param", name: "len" } }, b: { op: "param", name: "dst" } },
            ],
          },
          {
            op: "or",
            args: [
              { op: "ule", a: { op: "add", a: { op: "param", name: "dst" }, b: { op: "param", name: "len" } }, b: { op: "param", name: "other" } },
              { op: "ule", a: { op: "add", a: { op: "param", name: "other" }, b: { op: "lit", sort: "u64", v: 1 } }, b: { op: "param", name: "dst" } },
            ],
          },
        ],
        ensures: [
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0 } },
          {
            op: "eq",
            a: { op: "load_u8", mem: "post", ptr: "dst", off: { op: "lit", sort: "u64", v: 0 } },
            b: {
              op: "bitxor",
              a: { op: "load_u8", mem: "pre", ptr: "src", off: { op: "lit", sort: "u64", v: 0 } },
              b: { op: "lit", sort: "u8", v: 0x55 },
            },
          },
          {
            op: "eq",
            a: { op: "load_u8", mem: "post", ptr: "other", off: { op: "lit", sort: "u64", v: 0 } },
            b: { op: "load_u8", mem: "pre", ptr: "other", off: { op: "lit", sort: "u64", v: 0 } },
          },
        ],
      }),
      "utf8",
    );

    // Positive: memory-writing callee with frame_outside & disjoint_pairs proves!
    const okRes = runZeroProve([
      "--target", "linux-x86_64",
      "--hex", callerLinkedHex,
      "--offset", "0",
      "--length", "8",
      "--spec", callerSpec,
      "--callee", `8:${calleeHex}:${calleeSpec}::${calleeContract}`,
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(okRes.status, 0, okRes.stdout + okRes.stderr);
    const okJson = JSON.parse(okRes.stdout) as { ok: boolean; verdict: string };
    assert.equal(okJson.ok, true);
    assert.equal(okJson.verdict, "PROVED");

    // Negative 1: violating callee min bound (`len == 0`) is REFUTED!
    const badReqRes = runZeroProve([
      "--target", "linux-x86_64",
      "--hex", badReqLinkedHex,
      "--offset", "0",
      "--length", "10",
      "--spec", callerSpec,
      "--callee", `10:${calleeHex}:${calleeSpec}::${calleeContract}`,
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(badReqRes.status, 1, "caller violating callee requires/min bound must fail");
    const badReqJson = JSON.parse(badReqRes.stdout) as { ok: boolean; verdict: string };
    assert.equal(badReqJson.ok, false);
    assert.equal(badReqJson.verdict, "REFUTED");

    // Negative 2: overlapping dst == src violates callee disjoint_pairs -> REFUTED!
    const overlapRes = runZeroProve([
      "--target", "linux-x86_64",
      "--hex", overlapLinkedHex,
      "--offset", "0",
      "--length", "11",
      "--spec", callerSpec,
      "--callee", `11:${calleeHex}:${calleeSpec}::${calleeContract}`,
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(overlapRes.status, 1, "overlapping dst/src must fail callee disjoint_pairs");
    const overlapJson = JSON.parse(overlapRes.stdout) as { ok: boolean; verdict: string };
    assert.equal(overlapJson.ok, false);
    assert.equal(overlapJson.verdict, "REFUTED");

    // Negative 3: without frame_outside in callee ensures, caller cannot prove `other[0]` unchanged!
    const noFrameRes = runZeroProve([
      "--target", "linux-x86_64",
      "--hex", callerLinkedHex,
      "--offset", "0",
      "--length", "8",
      "--spec", callerSpec,
      "--callee", `8:${calleeHex}:${calleeNoFrameSpec}::${calleeContract}`,
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(noFrameRes.status, 1, "callee without frame_outside must havoc other[0]");
    const noFrameJson = JSON.parse(noFrameRes.stdout) as { ok: boolean; verdict: string };
    assert.equal(noFrameJson.ok, false);
    assert.equal(noFrameJson.verdict, "REFUTED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("x86-64 Hoare callee: non-additive memory-reading callee & FP callee (ieee vs refuse)", (t) => {
  if (!HAS_Z3 && !REQUIRE_Z3) {
    t.skip("z3 not installed");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zl-hoare-x64-fp-"));
  try {
    // Non-additive memory reader: movzx eax, byte ptr [rdi]; movzx ecx, byte ptr [rdi+1]; xor eax, ecx; ret
    const readerHex = join(dir, "xor2.hex");
    writeFileSync(readerHex, "0f b6 07 0f b6 4f 01 31 c8 c3\n", "utf8");
    // Caller (8 bytes): call +3 (target=8); xor al, 0xff; ret
    const readerCallerHex = join(dir, "xor2-caller.hex");
    writeFileSync(readerCallerHex, "e8 03 00 00 00 34 ff c3 0f b6 07 0f b6 4f 01 31 c8 c3\n", "utf8");

    const readerSpec = join(dir, "xor2.spec.json");
    writeFileSync(
      readerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
          { name: "len", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "r", sort: "u8" }],
        requires: [
          { op: "uge", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 2 } },
        ],
        ensures: [
          { op: "mem_unchanged_all" },
          {
            op: "eq",
            a: { op: "result", name: "r" },
            b: {
              op: "bitxor",
              a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } },
              b: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 1 } },
            },
          },
        ],
      }),
      "utf8",
    );

    const readerCallerSpec = join(dir, "xor2-caller.spec.json");
    writeFileSync(
      readerCallerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [
          { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
          { name: "len", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "r", sort: "u8" }],
        requires: [
          { op: "uge", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 2 } },
        ],
        ensures: [
          {
            op: "eq",
            a: { op: "result", name: "r" },
            b: {
              op: "bitxor",
              a: {
                op: "bitxor",
                a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } },
                b: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 1 } },
              },
              b: { op: "lit", sort: "u8", v: 0xff },
            },
          },
        ],
      }),
      "utf8",
    );

    const rRes = runZeroProve([
      "--target", "linux-x86_64",
      "--hex", readerCallerHex,
      "--offset", "0",
      "--length", "8",
      "--spec", readerCallerSpec,
      "--callee", `8:${readerHex}:${readerSpec}`,
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(rRes.status, 0, rRes.stdout + rRes.stderr);
    assert.equal((JSON.parse(rRes.stdout) as { verdict: string }).verdict, "PROVED");

    // FP callee: addss xmm0, xmm1; ret (5 bytes: f3 0f 58 c1 c3)
    const fpCalleeHex = join(dir, "fp_add.hex");
    writeFileSync(fpCalleeHex, "f3 0f 58 c1 c3\n", "utf8");
    // Caller (6 bytes): call +1 (target=6); ret
    const fpCallerHex = join(dir, "fp_caller.hex");
    writeFileSync(fpCallerHex, "e8 01 00 00 00 c3 f3 0f 58 c1 c3\n", "utf8");

    const fpCalleeSpec = join(dir, "fp_add_callee.spec.json");
    writeFileSync(
      fpCalleeSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "a", kind: "float", sort: "f32" },
          { name: "b", kind: "float", sort: "f32" },
        ],
        returns: [{ name: "r", sort: "f32" }],
        requires: [
          { op: "fp_is_finite", x: { op: "param", name: "a" } },
          { op: "fp_is_finite", x: { op: "param", name: "b" } },
        ],
        ensures: [
          { op: "mem_unchanged_all" },
          {
            op: "fp_eq",
            a: { op: "result", name: "r" },
            b: { op: "fp_add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
          },
        ],
      }),
      "utf8",
    );
    const fpSpec = join(dir, "fp_add.spec.json");
    writeFileSync(
      fpSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [
          { name: "a", kind: "float", sort: "f32" },
          { name: "b", kind: "float", sort: "f32" },
        ],
        returns: [{ name: "r", sort: "f32" }],
        requires: [
          { op: "fp_is_finite", x: { op: "param", name: "a" } },
          { op: "fp_is_finite", x: { op: "param", name: "b" } },
        ],
        ensures: [
          {
            op: "fp_eq",
            a: { op: "result", name: "r" },
            b: { op: "fp_add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
          },
        ],
      }),
      "utf8",
    );

    const fpOk = runZeroProve([
      "--target", "linux-x86_64",
      "--hex", fpCallerHex,
      "--offset", "0",
      "--length", "6",
      "--spec", fpSpec,
      "--callee", `6:${fpCalleeHex}:${fpCalleeSpec}`,
      "--fp-model", "ieee",
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(fpOk.status, 0, fpOk.stdout + fpOk.stderr);
    assert.equal((JSON.parse(fpOk.stdout) as { verdict: string }).verdict, "PROVED");

    // Negative: non-FP caller calling FP callee under default `--fp-model refuse` must fail closed!
    const nonFpCallerSpec = join(dir, "nonfp-caller.spec.json");
    writeFileSync(
      nonFpCallerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "x" } }],
      }),
      "utf8",
    );
    const fpRefused = runZeroProve([
      "--target", "linux-x86_64",
      "--hex", fpCallerHex,
      "--offset", "0",
      "--length", "6",
      "--spec", nonFpCallerSpec,
      "--callee", `6:${fpCalleeHex}:${fpSpec}`,
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(fpRefused.status, 1, "FP callee must be refused under default --fp-model refuse");
    assert.equal((JSON.parse(fpRefused.stdout) as { code: string }).code, "prove-fp-refused");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 2. General Native Hoare Callee Summaries (AArch64)
// ============================================================================

test("AArch64 Hoare callee: memory-writing callee with frame_outside + FP callee", (t) => {
  if (!HAS_Z3 && !REQUIRE_Z3) {
    t.skip("z3 not installed");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zl-hoare-arm64-"));
  try {
    // Callee (12 bytes): ldrb w9, [x1]; strb w9, [x0]; ret
    const copyHex = join(dir, "copy1.hex");
    writeFileSync(copyHex, "29 00 40 39 09 00 00 39 c0 03 5f d6\n", "utf8");

    // Caller (24 bytes): sub sp, sp, #16; str x30, [sp]; bl +16 (target=24); ldr x30, [sp]; add sp, sp, #16; ret
    const callerHex = join(dir, "caller.hex");
    writeFileSync(
      callerHex,
      "ff 43 00 d1 fe 03 00 f9 04 00 00 94 fe 03 40 f9 ff 43 00 91 c0 03 5f d6 29 00 40 39 09 00 00 39 c0 03 5f d6\n",
      "utf8",
    );

    const copyContract = join(dir, "copy1.contract.json");
    writeFileSync(
      copyContract,
      JSON.stringify({
        schema: "zerolang-contract-v1",
        id: "test/arm64_copy1",
        version: "0.0.0",
        target: "linux-aarch64",
        isa_profile: "zerolang-func-arm64-v2",
        verification_mode: "self_verified",
        code_sha256: "sha256:" + "0".repeat(64),
        code_bytes: 12,
        rodata: null,
        allowed_entry_offsets: [0],
        abi: {
          params: [
            { reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["buf"], span_bytes: { op: "param", reg: "x2" }, align: 1, nullable: false },
            { reg: "x1", name: "src", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "x2" }, align: 1, nullable: false },
            { reg: "x2", name: "len", kind: "int", width: 64, signed: false, min: 1, max: 4096 },
          ],
          returns: [],
          clobbers: ["x9", "flags"],
          preserves: [
            "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x10", "x11", "x12", "x13", "x14",
            "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27",
            "x28", "x29", "x30", "sp",
          ],
          stack_bytes: 0,
          stack_align: 16,
        },
        memory: {
          side_effect_class: "mem_write",
          disjoint_pairs: [["x0", "x1"]],
          writes_only_declared_params: true,
        },
        termination: { kind: "straight_line", max_iterations: null },
      }),
      "utf8",
    );

    const copySpec = join(dir, "copy1.spec.json");
    writeFileSync(
      copySpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        requires: [],
        ensures: [
          {
            op: "frame_outside",
            ptr: "dst",
            off: { op: "lit", sort: "u64", v: 0 },
            len: { op: "lit", sort: "u64", v: 1 },
          },
          {
            op: "eq",
            a: { op: "load_u8", mem: "post", ptr: "dst", off: { op: "lit", sort: "u64", v: 0 } },
            b: { op: "load_u8", mem: "pre", ptr: "src", off: { op: "lit", sort: "u64", v: 0 } },
          },
        ],
      }),
      "utf8",
    );

    const callerSpec = join(dir, "caller.spec.json");
    writeFileSync(
      callerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [
          { name: "dst", kind: "ptr", elem: "u8", access: "write", span_param: "len", nullable: false },
          { name: "src", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
          { name: "len", kind: "int", sort: "u64" },
          { name: "other", kind: "ptr", elem: "u8", access: "read", fixed_span: 1, nullable: false },
        ],
        returns: [],
        requires: [
          { op: "uge", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 1 } },
          { op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 4096 } },
          {
            op: "or",
            args: [
              { op: "ule", a: { op: "add", a: { op: "param", name: "dst" }, b: { op: "param", name: "len" } }, b: { op: "param", name: "src" } },
              { op: "ule", a: { op: "add", a: { op: "param", name: "src" }, b: { op: "param", name: "len" } }, b: { op: "param", name: "dst" } },
            ],
          },
          {
            op: "or",
            args: [
              { op: "ule", a: { op: "add", a: { op: "param", name: "dst" }, b: { op: "param", name: "len" } }, b: { op: "param", name: "other" } },
              { op: "ule", a: { op: "add", a: { op: "param", name: "other" }, b: { op: "lit", sort: "u64", v: 1 } }, b: { op: "param", name: "dst" } },
            ],
          },
        ],
        ensures: [
          {
            op: "eq",
            a: { op: "load_u8", mem: "post", ptr: "dst", off: { op: "lit", sort: "u64", v: 0 } },
            b: { op: "load_u8", mem: "pre", ptr: "src", off: { op: "lit", sort: "u64", v: 0 } },
          },
          {
            op: "eq",
            a: { op: "load_u8", mem: "post", ptr: "other", off: { op: "lit", sort: "u64", v: 0 } },
            b: { op: "load_u8", mem: "pre", ptr: "other", off: { op: "lit", sort: "u64", v: 0 } },
          },
        ],
      }),
      "utf8",
    );

    const okArm = runZeroProve([
      "--target", "linux-aarch64",
      "--hex", callerHex,
      "--offset", "0",
      "--length", "24",
      "--spec", callerSpec,
      "--callee", `24:${copyHex}:${copySpec}::${copyContract}`,
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(okArm.status, 0, okArm.stdout + okArm.stderr);
    assert.equal((JSON.parse(okArm.stdout) as { verdict: string }).verdict, "PROVED");

    // AArch64 FP callee: fadd s0, s0, s1; ret (8 bytes: 00 28 21 1e c0 03 5f d6)
    const fpCalleeHex = join(dir, "fadd.hex");
    writeFileSync(fpCalleeHex, "00 28 21 1e c0 03 5f d6\n", "utf8");
    const fpCallerHex = join(dir, "fadd-caller.hex");
    writeFileSync(
      fpCallerHex,
      "ff 43 00 d1 fe 03 00 f9 04 00 00 94 fe 03 40 f9 ff 43 00 91 c0 03 5f d6 00 28 21 1e c0 03 5f d6\n",
      "utf8",
    );
    const fpCalleeSpec = join(dir, "fadd_callee.spec.json");
    writeFileSync(
      fpCalleeSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "a", kind: "float", sort: "f32" },
          { name: "b", kind: "float", sort: "f32" },
        ],
        returns: [{ name: "r", sort: "f32" }],
        requires: [
          { op: "fp_is_finite", x: { op: "param", name: "a" } },
          { op: "fp_is_finite", x: { op: "param", name: "b" } },
        ],
        ensures: [
          { op: "mem_unchanged_all" },
          {
            op: "fp_eq",
            a: { op: "result", name: "r" },
            b: { op: "fp_add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
          },
        ],
      }),
      "utf8",
    );
    const fpSpec = join(dir, "fadd.spec.json");
    writeFileSync(
      fpSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [
          { name: "a", kind: "float", sort: "f32" },
          { name: "b", kind: "float", sort: "f32" },
        ],
        returns: [{ name: "r", sort: "f32" }],
        requires: [
          { op: "fp_is_finite", x: { op: "param", name: "a" } },
          { op: "fp_is_finite", x: { op: "param", name: "b" } },
        ],
        ensures: [
          {
            op: "fp_eq",
            a: { op: "result", name: "r" },
            b: { op: "fp_add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
          },
        ],
      }),
      "utf8",
    );

    const fpArmOk = runZeroProve([
      "--target", "linux-aarch64",
      "--hex", fpCallerHex,
      "--offset", "0",
      "--length", "24",
      "--spec", fpSpec,
      "--callee", `24:${fpCalleeHex}:${fpCalleeSpec}`,
      "--fp-model", "ieee",
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(fpArmOk.status, 0, fpArmOk.stdout + fpArmOk.stderr);
    assert.equal((JSON.parse(fpArmOk.stdout) as { verdict: string }).verdict, "PROVED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 3. Strictly Bound Receipt-Based Composition (Native & Wasm)
// ============================================================================

test("receipt-based callee composition: strict seal, code_sha256, version, spec, solver policy, conditional isolation, and assumption_ledger propagation", (t) => {
  if (!HAS_Z3 && !REQUIRE_Z3) {
    t.skip("z3 not installed");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zl-rcpt-comp-"));
  const homeDir = join(dir, "home");
  try {
    // Native x86-64 callee: lea rax, [rdi+1]; ret (5 bytes)
    const calleeHex = join(dir, "inc1.hex");
    writeFileSync(calleeHex, "48 8d 47 01 c3\n", "utf8");
    const calleeSpec = join(dir, "inc1.spec.json");
    writeFileSync(
      calleeSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 1 } } },
        ],
      }),
      "utf8",
    );

    // Step 1: Prove callee standalone (NOT --smt-only!) to produce a sealed receipt.
    const proveCallee = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", calleeHex,
        "--spec", calleeSpec,
        "--solver", "z3",
        "--no-cache",
      ],
      { HOME: homeDir },
    );
    assert.equal(proveCallee.status, 0, proveCallee.stdout + proveCallee.stderr);
    const calleeReceipt = JSON.parse(proveCallee.stdout) as Record<string, unknown>;
    assert.equal(calleeReceipt["verdict"], "PROVED");
    assert.equal(typeof calleeReceipt["seal"], "string");
    const receiptPath = join(dir, "inc1.receipt.json");
    writeFileSync(receiptPath, proveCallee.stdout, "utf8");

    // Caller (10 bytes): call +5 (target=10); lea rax, [rax+1]; ret; followed by callee bytes
    const callerHex = join(dir, "inc2.hex");
    writeFileSync(callerHex, "e8 05 00 00 00 48 8d 40 01 c3 48 8d 47 01 c3\n", "utf8");
    const callerSpec = join(dir, "inc2.spec.json");
    writeFileSync(
      callerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 2 } } },
        ],
      }),
      "utf8",
    );

    // Positive: compose callee using sealed receipt!
    const okComp = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", callerHex,
        "--offset", "0",
        "--length", "10",
        "--spec", callerSpec,
        "--callee", `receipt:10:${receiptPath}:${calleeSpec}`,
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      { HOME: homeDir },
    );
    assert.equal(okComp.status, 0, okComp.stdout + okComp.stderr);
    const okCompJson = JSON.parse(okComp.stdout) as {
      ok: boolean;
      verdict: string;
      assumption_ledger: { id: string }[];
    };
    assert.equal(okCompJson.ok, true);
    assert.equal(okCompJson.verdict, "PROVED");
    assert.ok(
      okCompJson.assumption_ledger.some((e) => e.id === "speculation_unmodeled"),
      "caller must preserve/propagate assumption_ledger entries",
    );

    // Negative 1: mutated callee byte in linked image -> prove-callee-bytes-mismatch!
    const badCodeHex = join(dir, "inc2-mutated.hex");
    writeFileSync(badCodeHex, "e8 05 00 00 00 48 8d 40 01 c3 48 8d 47 02 c3\n", "utf8");
    const mutRes = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", badCodeHex,
        "--offset", "0",
        "--length", "10",
        "--spec", callerSpec,
        "--callee", `receipt:10:${receiptPath}:${calleeSpec}`,
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      { HOME: homeDir },
    );
    assert.equal(mutRes.status, 1);
    assert.equal((JSON.parse(mutRes.stdout) as { code: string }).code, "prove-callee-bytes-mismatch");

    // Negative 2: tampered HMAC seal -> prove-callee-receipt-bad-seal!
    const origSeal = calleeReceipt["seal"] as string;
    const flippedHex = origSeal.endsWith("0") ? "1" : "0";
    const badSealPath = join(dir, "inc1-badseal.receipt.json");
    writeFileSync(
      badSealPath,
      JSON.stringify({ ...calleeReceipt, seal: origSeal.slice(0, -1) + flippedHex }),
      "utf8",
    );
    const badSealRes = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", callerHex,
        "--offset", "0",
        "--length", "10",
        "--spec", callerSpec,
        "--callee", `receipt:10:${badSealPath}:${calleeSpec}`,
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      { HOME: homeDir },
    );
    assert.equal(badSealRes.status, 1);
    assert.equal((JSON.parse(badSealRes.stdout) as { code: string }).code, "prove-callee-receipt-bad-seal");

    // Negative 3: tampered lowering/version fingerprint -> prove-callee-receipt-version-mismatch!
    const badVerPath = join(dir, "inc1-badver.receipt.json");
    writeFileSync(
      badVerPath,
      JSON.stringify({ ...calleeReceipt, lowering: "x64-ir-v0" }),
      "utf8",
    );
    const badVerRes = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", callerHex,
        "--offset", "0",
        "--length", "10",
        "--spec", callerSpec,
        "--callee", `receipt:10:${badVerPath}:${calleeSpec}`,
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      { HOME: homeDir },
    );
    assert.equal(badVerRes.status, 1);
    assert.equal((JSON.parse(badVerRes.stdout) as { code: string }).code, "prove-callee-receipt-version-mismatch");

    // Negative 4: mismatched spec_sha256 -> prove-callee-receipt-mismatch!
    const badSpecRes = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", callerHex,
        "--offset", "0",
        "--length", "10",
        "--spec", callerSpec,
        "--callee", `receipt:10:${receiptPath}:${callerSpec}`,
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      { HOME: homeDir },
    );
    assert.equal(badSpecRes.status, 1);
    assert.equal((JSON.parse(badSpecRes.stdout) as { code: string }).code, "prove-callee-receipt-mismatch");

    // Negative 5: solver policy mismatch (--require-trusted-solver on unpinned receipt)!
    const badPolicyRes = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", callerHex,
        "--offset", "0",
        "--length", "10",
        "--spec", callerSpec,
        "--callee", `receipt:10:${receiptPath}:${calleeSpec}`,
        "--require-trusted-solver",
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      { HOME: homeDir },
    );
    assert.equal(badPolicyRes.status, 1);

    // Negative 6: self-recursion via receipt (target 0 -> callerStart) must be refused!
    const selfRcptRes = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", callerHex,
        "--offset", "0",
        "--length", "10",
        "--spec", callerSpec,
        "--callee", `receipt:0:${receiptPath}:${calleeSpec}`,
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      { HOME: homeDir },
    );
    assert.equal(selfRcptRes.status, 1);
    assert.equal((JSON.parse(selfRcptRes.stdout) as { code: string }).code, "prove-unverified-callee");

    // Negative 7: CONDITIONAL_PROVED Wasm callee receipt refused inside unconditional caller!
    // Build Wasm module: func 0 = leaf (x + 1), func 1 = mid (call 0 + 1), func 2 = top (call 1 + 1)
    const wasmMod = buildWasmModule([
      { params: [VT_I32], results: [VT_I32], exportName: "f0", body: [0x20, 0x00, 0x41, 0x01, 0x6a] },
      { params: [VT_I32], results: [VT_I32], exportName: "f1", body: [0x20, 0x00, 0x10, 0x00, 0x41, 0x01, 0x6a] },
      { params: [VT_I32], results: [VT_I32], exportName: "f2", body: [0x20, 0x00, 0x10, 0x01, 0x41, 0x01, 0x6a] },
    ]);
    const wasmPath = join(dir, "cond.wasm");
    writeFileSync(wasmPath, wasmMod);
    const makeWasmAddSpec = (k: number) =>
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: k } } },
        ],
      });
    const ws0 = join(dir, "w0.spec.json");
    const ws1 = join(dir, "w1.spec.json");
    const ws2 = join(dir, "w2.spec.json");
    writeFileSync(ws0, makeWasmAddSpec(1), "utf8");
    writeFileSync(ws1, makeWasmAddSpec(2), "utf8");
    writeFileSync(ws2, makeWasmAddSpec(3), "utf8");

    // Prove f0 unconditionally into a sealed receipt and compose into f1 via `receipt:` (Positive Wasm receipt!)
    const wf0Res = runZeroProve(
      ["--target", "wasm32", "--wasm", wasmPath, "--func", "f0", "--spec", ws0, "--solver", "z3", "--no-cache"],
      { HOME: homeDir },
    );
    assert.equal(wf0Res.status, 0, wf0Res.stdout + wf0Res.stderr);
    const wf0Rcpt = join(dir, "wf0.receipt.json");
    writeFileSync(wf0Rcpt, wf0Res.stdout, "utf8");

    const wf1Ok = runZeroProve(
      [
        "--target", "wasm32",
        "--wasm", wasmPath,
        "--func", "f1",
        "--spec", ws1,
        "--callee", `receipt:f0:${wf0Rcpt}:${ws0}`,
        "--solver", "z3",
        "--no-cache",
      ],
      { HOME: homeDir },
    );
    assert.equal(wf1Ok.status, 0, wf1Ok.stdout + wf1Ok.stderr);
    assert.equal((JSON.parse(wf1Ok.stdout) as { verdict: string }).verdict, "PROVED");

    // Now prove f1 CONDITIONALLY via `assume:f0` -> CONDITIONAL_PROVED sealed receipt
    const wf1Cond = runZeroProve(
      [
        "--target", "wasm32",
        "--wasm", wasmPath,
        "--func", "f1",
        "--spec", ws1,
        "--callee", `assume:f0:${ws0}`,
        "--solver", "z3",
        "--no-cache",
      ],
      { HOME: homeDir },
    );
    assert.equal(wf1Cond.status, 0, wf1Cond.stdout + wf1Cond.stderr);
    assert.equal((JSON.parse(wf1Cond.stdout) as { verdict: string }).verdict, "CONDITIONAL_PROVED");
    const wf1CondRcpt = join(dir, "wf1-cond.receipt.json");
    writeFileSync(wf1CondRcpt, wf1Cond.stdout, "utf8");

    // Unconditional f2 trying to reuse CONDITIONAL_PROVED receipt of f1 MUST be refused!
    const wf2Refused = runZeroProve(
      [
        "--target", "wasm32",
        "--wasm", wasmPath,
        "--func", "f2",
        "--spec", ws2,
        "--callee", `receipt:f1:${wf1CondRcpt}:${ws1}`,
        "--solver", "z3",
        "--no-cache",
      ],
      { HOME: homeDir },
    );
    assert.equal(wf2Refused.status, 1, "CONDITIONAL_PROVED callee receipt must be refused inside unconditional caller");
    assert.equal((JSON.parse(wf2Refused.stdout) as { code: string }).code, "prove-conditional-callee-refused");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 4. Raised Transitive Callee Depth Cap (32) + Cycle Detection
// ============================================================================

test("transitive callee nesting depth > 4 succeeds (depth 6 native x86-64 & Wasm) and cycles / depth > 32 fail closed", (t) => {
  if (!HAS_Z3 && !REQUIRE_Z3) {
    t.skip("z3 not installed");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zl-depth-"));
  try {
    // Native x86-64 6-deep chain: f0 -> f1 -> f2 -> f3 -> f4 -> f5 -> f6 (nested chain depth = 5 > old cap 4!)
    // Each non-leaf (10 bytes): call +5; lea rax, [rax+1]; ret  (e8 05 00 00 00 48 8d 40 01 c3)
    // Leaf f6 (5 bytes): lea rax, [rdi+1]; ret  (48 8d 47 01 c3)
    const levels = 7; // f0..f6
    const hexParts: string[] = [];
    const hexPaths: string[] = [];
    const specPaths: string[] = [];
    for (let i = 0; i < levels; i++) {
      const isLeaf = i === levels - 1;
      const bodyHex = isLeaf ? "48 8d 47 01 c3" : "e8 05 00 00 00 48 8d 40 01 c3";
      hexParts.push(bodyHex);
      const hp = join(dir, `f${String(i)}.hex`);
      writeFileSync(hp, bodyHex + "\n", "utf8");
      hexPaths.push(hp);
      const sp = join(dir, `f${String(i)}.spec.json`);
      const delta = levels - i;
      writeFileSync(
        sp,
        JSON.stringify({
          schema: "zerolang-spec-v1",
          stack_bytes: isLeaf ? 0 : 160 * (levels - i),
          params: [{ name: "x", kind: "int", sort: "u64" }],
          returns: [{ name: "r", sort: "u64" }],
          requires: [],
          ensures: [
            { op: "mem_unchanged_all" },
            { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: delta } } },
          ],
        }),
        "utf8",
      );
      specPaths.push(sp);
    }
    const linkedHex = join(dir, "chain.hex");
    writeFileSync(linkedHex, hexParts.join(" ") + "\n", "utf8");
    // Build nested pipe chain from f1..f6 (depth 0..5, exceeding old cap of 4!)
    const chainArgs: string[] = [];
    for (let i = 1; i < levels; i++) {
      chainArgs.push(`10:${hexPaths[i]}:${specPaths[i]}`);
    }
    const deepRes = runZeroProve([
      "--target", "linux-x86_64",
      "--hex", linkedHex,
      "--offset", "0",
      "--length", "10",
      "--spec", specPaths[0]!,
      "--callee", chainArgs.join("|"),
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(deepRes.status, 0, deepRes.stdout + deepRes.stderr);
    assert.equal((JSON.parse(deepRes.stdout) as { verdict: string }).verdict, "PROVED");

    // Negative: native cycle (f0 -> f1 -> f0 at target -10) must fail closed!
    const cycleRes = runZeroProve([
      "--target", "linux-x86_64",
      "--hex", linkedHex,
      "--offset", "0",
      "--length", "10",
      "--spec", specPaths[0]!,
      "--callee", `10:${hexPaths[1]}:${specPaths[1]}|-10:${hexPaths[0]}:${specPaths[0]}`,
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(cycleRes.status, 1, "native recursion cycle must be refused");
    assert.equal((JSON.parse(cycleRes.stdout) as { code: string }).code, "prove-unverified-callee");

    // Negative: Wasm chain exceeding max depth 32 (34 segments -> depth 33) must fail closed!
    const wasmFuncs: WasmFuncDef[] = [];
    const wSpecs: string[] = [];
    for (let i = 0; i < 35; i++) {
      wasmFuncs.push({
        params: [VT_I32],
        results: [VT_I32],
        exportName: `w${String(i)}`,
        body: i === 34 ? [0x20, 0x00, 0x41, 0x01, 0x6a] : [0x20, 0x00, 0x10, ...uleb128(i + 1), 0x41, 0x01, 0x6a],
      });
      const wp = join(dir, `w${String(i)}.spec.json`);
      writeFileSync(
        wp,
        JSON.stringify({
          schema: "zerolang-spec-v1",
          params: [{ name: "x", kind: "int", sort: "u32" }],
          returns: [{ name: "r", sort: "u32" }],
          requires: [],
          ensures: [
            { op: "mem_unchanged_all" },
            { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 35 - i } } },
          ],
        }),
        "utf8",
      );
      wSpecs.push(wp);
    }
    const deepWasm = join(dir, "deep.wasm");
    writeFileSync(deepWasm, buildWasmModule(wasmFuncs));
    const tooDeepChain: string[] = [];
    for (let i = 1; i <= 34; i++) {
      tooDeepChain.push(`w${String(i)}:${wSpecs[i]}`);
    }
    const over32 = runZeroProve([
      "--target", "wasm32",
      "--wasm", deepWasm,
      "--func", "w0",
      "--spec", wSpecs[0]!,
      "--callee", tooDeepChain.join("|"),
      "--solver", "none",
      "--no-cache",
    ]);
    assert.equal(over32.status, 1, "nesting depth > 32 must fail closed");
    assert.match(over32.stdout, /exceeded max depth 32/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 5. Wasm `--callee`: f32/f64, v128 (vec4f), Multi-Value, and Ranked Recursion
// ============================================================================

test("Wasm --callee: f32, v128 (vec4f), and multi-value callees with negative controls", (t) => {
  if (!HAS_Z3 && !REQUIRE_Z3) {
    t.skip("z3 not installed");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zl-wasm-ext-"));
  try {
    // Module A: f32 callee + caller
    // func 0 (fadd): (param f32 f32) (result f32) -> local.get 0; local.get 1; f32.add (0x92)
    // func 1 (caller_fadd): (param f32 f32) (result f32) -> local.get 0; local.get 1; call 0
    const modFp = buildWasmModule([
      { params: [VT_F32, VT_F32], results: [VT_F32], exportName: "fadd", body: [0x20, 0x00, 0x20, 0x01, 0x92] },
      { params: [VT_F32, VT_F32], results: [VT_F32], exportName: "caller_fadd", body: [0x20, 0x00, 0x20, 0x01, 0x10, 0x00] },
    ]);
    const fpWasm = join(dir, "fp.wasm");
    writeFileSync(fpWasm, modFp);
    const fpSpec = join(dir, "fadd.spec.json");
    writeFileSync(
      fpSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "a", kind: "float", sort: "f32" },
          { name: "b", kind: "float", sort: "f32" },
        ],
        returns: [{ name: "r", sort: "f32" }],
        requires: [
          { op: "fp_is_finite", x: { op: "param", name: "a" } },
          { op: "fp_is_finite", x: { op: "param", name: "b" } },
        ],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "fp_eq", a: { op: "result", name: "r" }, b: { op: "fp_add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } } },
        ],
      }),
      "utf8",
    );

    const fpOk = runZeroProve([
      "--target", "wasm32",
      "--wasm", fpWasm,
      "--func", "caller_fadd",
      "--spec", fpSpec,
      "--callee", `fadd:${fpSpec}`,
      "--fp-model", "ieee",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(fpOk.status, 0, fpOk.stdout + fpOk.stderr);
    assert.equal((JSON.parse(fpOk.stdout) as { verdict: string }).verdict, "PROVED");

    // Negative: explicit `--fp-model refuse` must refuse f32 callee!
    const fpRef = runZeroProve([
      "--target", "wasm32",
      "--wasm", fpWasm,
      "--func", "caller_fadd",
      "--spec", fpSpec,
      "--callee", `fadd:${fpSpec}`,
      "--fp-model", "refuse",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(fpRef.status, 1, "f32 callee must fail under --fp-model refuse");

    // Module B: v128 (`vec4f`) callee + caller
    // func 0 (vadd): (param v128 v128) (result v128) -> local.get 0; local.get 1; v128.xor (0xfd 0x51)
    // Simpler: func 0 (vid): (param v128) (result v128) -> local.get 0
    // func 1 (caller_vid): (param v128) (result v128) -> local.get 0; call 0
    const modV128 = buildWasmModule([
      { params: [VT_V128], results: [VT_V128], exportName: "vid", body: [0x20, 0x00] },
      { params: [VT_V128], results: [VT_V128], exportName: "caller_vid", body: [0x20, 0x00, 0x10, 0x00] },
    ]);
    const v128Wasm = join(dir, "v128.wasm");
    writeFileSync(v128Wasm, modV128);
    const v128Spec = join(dir, "vid.spec.json");
    writeFileSync(
      v128Spec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "v", kind: "float", sort: "vec4f" }],
        returns: [{ name: "r", sort: "vec4f" }],
        requires: [],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "v" } },
        ],
      }),
      "utf8",
    );
    const v128Ok = runZeroProve([
      "--target", "wasm32",
      "--wasm", v128Wasm,
      "--func", "caller_vid",
      "--spec", v128Spec,
      "--callee", `vid:${v128Spec}`,
      "--fp-model", "ieee",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(v128Ok.status, 0, v128Ok.stdout + v128Ok.stderr);
    assert.equal((JSON.parse(v128Ok.stdout) as { verdict: string }).verdict, "PROVED");

    // Negative v128: claiming lane 0 == lane 1 when caller just passes v through must be REFUTED!
    const v128BadSpec = join(dir, "vid-bad.spec.json");
    writeFileSync(
      v128BadSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "v", kind: "float", sort: "vec4f" }],
        returns: [{ name: "r", sort: "vec4f" }],
        requires: [],
        ensures: [
          {
            op: "fp_bit_eq",
            a: { op: "vec4f_lane", x: { op: "result", name: "r" }, lane: 0 },
            b: { op: "vec4f_lane", x: { op: "param", name: "v" }, lane: 1 },
          },
        ],
      }),
      "utf8",
    );
    const v128Bad = runZeroProve([
      "--target", "wasm32",
      "--wasm", v128Wasm,
      "--func", "caller_vid",
      "--spec", v128BadSpec,
      "--callee", `vid:${v128Spec}`,
      "--fp-model", "ieee",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(v128Bad.status, 1, "unsound vec4f_lane claim must be refuted");
    assert.equal((JSON.parse(v128Bad.stdout) as { verdict: string }).verdict, "REFUTED");

    // Module C: Multi-value callee `(param i32 i32) (result i32 i32)` returning (a+b, a-b)
    // func 0 (sum_diff): local.get 0; local.get 1; i32.add; local.get 0; local.get 1; i32.sub
    // func 1 (caller_mv): local.get 0; local.get 1; call 0; i32.add  -> (a+b) + (a-b) = 2*a!
    const modMv = buildWasmModule([
      { params: [VT_I32, VT_I32], results: [VT_I32, VT_I32], exportName: "sum_diff", body: [0x20, 0x00, 0x20, 0x01, 0x6a, 0x20, 0x00, 0x20, 0x01, 0x6b] },
      { params: [VT_I32, VT_I32], results: [VT_I32], exportName: "caller_mv", body: [0x20, 0x00, 0x20, 0x01, 0x10, 0x00, 0x6a] },
    ]);
    const mvWasm = join(dir, "mv.wasm");
    writeFileSync(mvWasm, modMv);
    const mvCalleeSpec = join(dir, "sum_diff.spec.json");
    writeFileSync(
      mvCalleeSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "a", kind: "int", sort: "u32" },
          { name: "b", kind: "int", sort: "u32" },
        ],
        returns: [
          { name: "s", sort: "u32" },
          { name: "d", sort: "u32" },
        ],
        requires: [],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "s" }, b: { op: "add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } } },
          { op: "eq", a: { op: "result", name: "d" }, b: { op: "sub", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } } },
        ],
      }),
      "utf8",
    );
    const mvCallerSpec = join(dir, "caller_mv.spec.json");
    writeFileSync(
      mvCallerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "a", kind: "int", sort: "u32" },
          { name: "b", kind: "int", sort: "u32" },
        ],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "a" }, b: { op: "param", name: "a" } } },
        ],
      }),
      "utf8",
    );
    const mvOk = runZeroProve([
      "--target", "wasm32",
      "--wasm", mvWasm,
      "--func", "caller_mv",
      "--spec", mvCallerSpec,
      "--callee", `sum_diff:${mvCalleeSpec}`,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(mvOk.status, 0, mvOk.stdout + mvOk.stderr);
    assert.equal((JSON.parse(mvOk.stdout) as { verdict: string }).verdict, "PROVED");

    // Negative multi-value: wrong postcondition claiming 2*b instead of 2*a -> REFUTED!
    const mvBadSpec = join(dir, "caller_mv_bad.spec.json");
    writeFileSync(
      mvBadSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "a", kind: "int", sort: "u32" },
          { name: "b", kind: "int", sort: "u32" },
        ],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "b" }, b: { op: "param", name: "b" } } },
        ],
      }),
      "utf8",
    );
    const mvBad = runZeroProve([
      "--target", "wasm32",
      "--wasm", mvWasm,
      "--func", "caller_mv",
      "--spec", mvBadSpec,
      "--callee", `sum_diff:${mvCalleeSpec}`,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(mvBad.status, 1, "wrong multi-value claim must be refuted");
    assert.equal((JSON.parse(mvBad.stdout) as { verdict: string }).verdict, "REFUTED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Wasm ranked recursive calls: sound sum_to(n) proves & composes; unranked, non-decreasing, missing-base-case, and assume-self fail closed", (t) => {
  if (!HAS_Z3 && !REQUIRE_Z3) {
    t.skip("z3 not installed");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zl-wasm-rec-"));
  try {
    // func 0 (sum_to): if (n == 0) return 0; else return n + sum_to(n - 1)
    //   local.get 0; i32.eqz (0x45); if (0x04) i32 (0x7f) i32.const 0 (0x41 0x00)
    //   else (0x05) local.get 0; local.get 0; i32.const 1; i32.sub (0x6b); call 0 (0x10 0x00); i32.add (0x6a)
    //   end (0x0b)
    // func 1 (caller_sum): local.get 0; call 0
    // func 2 (non_dec): if (n == 0) return 0; else return sum_to_self(n)  (calls func 2 with SAME n -> rank does not decrease!)
    // func 3 (no_base): return n + no_base(n - 1)  (missing base case -> at n=0 wraps to 0xffffffff > 0!)
    const modRec = buildWasmModule([
      {
        params: [VT_I32],
        results: [VT_I32],
        exportName: "sum_to",
        body: [
          0x20, 0x00, 0x45,
          0x04, VT_I32,
          0x41, 0x00,
          0x05,
          0x20, 0x00, 0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00, 0x6a,
          0x0b,
        ],
      },
      {
        params: [VT_I32],
        results: [VT_I32],
        exportName: "caller_sum",
        body: [0x20, 0x00, 0x10, 0x00],
      },
      {
        params: [VT_I32],
        results: [VT_I32],
        exportName: "non_dec",
        body: [
          0x20, 0x00, 0x45,
          0x04, VT_I32,
          0x41, 0x00,
          0x05,
          0x20, 0x00, 0x10, 0x02,
          0x0b,
        ],
      },
      {
        params: [VT_I32],
        results: [VT_I32],
        exportName: "no_base",
        body: [0x20, 0x00, 0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x03, 0x6a],
      },
    ]);
    const recWasm = join(dir, "rec.wasm");
    writeFileSync(recWasm, modRec);

    const sumSpec = join(dir, "sum_to.spec.json");
    writeFileSync(
      sumSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "n", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [
          { op: "ule", a: { op: "param", name: "n" }, b: { op: "lit", sort: "u32", v: 1000 } },
        ],
        ensures: [
          { op: "mem_unchanged_all" },
          {
            op: "eq",
            a: { op: "result", name: "r" },
            b: {
              op: "udiv",
              a: {
                op: "mul",
                a: { op: "param", name: "n" },
                b: { op: "add", a: { op: "param", name: "n" }, b: { op: "lit", sort: "u32", v: 1 } },
              },
              b: { op: "lit", sort: "u32", v: 2 },
            },
          },
        ],
      }),
      "utf8",
    );

    const sumHints = join(dir, "sum_to.hints.json");
    writeFileSync(
      sumHints,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "wasm32",
        recursion_ranking: { op: "param", name: "n" },
      }),
      "utf8",
    );

    // Positive 1: ranked self-recursive `sum_to` proves directly!
    const recOk = runZeroProve([
      "--target", "wasm32",
      "--wasm", recWasm,
      "--func", "sum_to",
      "--spec", sumSpec,
      "--hints", sumHints,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(recOk.status, 0, recOk.stdout + recOk.stderr);
    assert.equal((JSON.parse(recOk.stdout) as { verdict: string }).verdict, "PROVED");

    // Positive 2: caller composing the proved ranked-recursive `sum_to` via `--callee` proves!
    const callerOk = runZeroProve([
      "--target", "wasm32",
      "--wasm", recWasm,
      "--func", "caller_sum",
      "--spec", sumSpec,
      "--callee", `sum_to:${sumSpec}:${sumHints}`,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(callerOk.status, 0, callerOk.stdout + callerOk.stderr);
    assert.equal((JSON.parse(callerOk.stdout) as { verdict: string }).verdict, "PROVED");

    // Negative 1: unranked recursive call (no recursion_ranking) is REFUSED fail-closed!
    const unranked = runZeroProve([
      "--target", "wasm32",
      "--wasm", recWasm,
      "--func", "sum_to",
      "--spec", sumSpec,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(unranked.status, 1, "unranked self-recursion must be refused");
    assert.equal((JSON.parse(unranked.stdout) as { code: string }).code, "prove-unmodeled-insn");

    // Negative 2: non-decreasing recursive call (`non_dec(n)` calls `non_dec(n)`) is REFUTED!
    const nonDecSpec = join(dir, "non_dec.spec.json");
    writeFileSync(
      nonDecSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "n", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0 } }],
      }),
      "utf8",
    );
    const nonDecRes = runZeroProve([
      "--target", "wasm32",
      "--wasm", recWasm,
      "--func", "non_dec",
      "--spec", nonDecSpec,
      "--hints", sumHints,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(nonDecRes.status, 1, "non-decreasing recursion rank must be refuted");
    assert.equal((JSON.parse(nonDecRes.stdout) as { verdict: string }).verdict, "REFUTED");

    // Negative 3: missing base case (`no_base(0)` calls `no_base(0xffffffff)`) is REFUTED!
    const noBaseRes = runZeroProve([
      "--target", "wasm32",
      "--wasm", recWasm,
      "--func", "no_base",
      "--spec", sumSpec,
      "--hints", sumHints,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(noBaseRes.status, 1, "missing base case must be refuted by rank underflow");
    assert.equal((JSON.parse(noBaseRes.stdout) as { verdict: string }).verdict, "REFUTED");

    // Negative 4: bootstrapping self-recursion from `assume:` must be refused!
    const assumeSelf = runZeroProve([
      "--target", "wasm32",
      "--wasm", recWasm,
      "--func", "sum_to",
      "--spec", sumSpec,
      "--callee", `assume:sum_to:${sumSpec}`,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(assumeSelf.status, 1, "assume: self-callee must be refused");
    assert.equal((JSON.parse(assumeSelf.stdout) as { code: string }).code, "prove-unverified-callee");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 6. Security Review Regressions
// ============================================================================

test("Security Review finding 1: relabeling a single-solver receipt as crosschecked breaks the HMAC seal", (t) => {
  if (!HAS_Z3 && !REQUIRE_Z3) {
    t.skip("z3 not installed");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zl-sec-cc-"));
  const keyPath = join(dir, "eval.key");
  writeFileSync(keyPath, "0123456789abcdef".repeat(4) + "\n", "utf8");
  try {
    const calleeHex = join(dir, "inc1.hex");
    writeFileSync(calleeHex, "48 8d 47 01 c3\n", "utf8");
    const calleeSpec = join(dir, "inc1.spec.json");
    const calleeSpecText = JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 1 } } },
      ],
    });
    writeFileSync(calleeSpec, calleeSpecText, "utf8");

    // Prove callee with single solver (`z3`, crosscheck disabled) -> valid sealed receipt.
    const proveCallee = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", calleeHex,
        "--spec", calleeSpec,
        "--solver", "z3",
        "--no-cache",
      ],
      { ZEROLANG_KEY_FILE: keyPath },
    );
    assert.equal(proveCallee.status, 0, proveCallee.stdout + proveCallee.stderr);
    const singleReceipt = JSON.parse(proveCallee.stdout) as Record<string, unknown>;
    assert.equal(singleReceipt["verdict"], "PROVED");
    assert.equal(typeof singleReceipt["seal"], "string");

    // Relabel the single-solver receipt as crosschecked WITHOUT re-sealing.
    const relabeledPath = join(dir, "inc1-relabeled-cc.receipt.json");
    writeFileSync(
      relabeledPath,
      JSON.stringify({
        ...singleReceipt,
        secondary_solver: "bitwuzla",
        secondary_solver_version: "0.8.0",
        crosscheck: { enabled: true, agreed: 1, disagreed: 0, ineligible: 0 },
      }),
      "utf8",
    );

    // 1. CLI receipt composition must reject the relabeled receipt with bad seal!
    const callerHex = join(dir, "inc2.hex");
    writeFileSync(callerHex, "e8 05 00 00 00 48 8d 40 01 c3 48 8d 47 01 c3\n", "utf8");
    const callerSpec = join(dir, "inc2.spec.json");
    writeFileSync(
      callerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 2 } } },
        ],
      }),
      "utf8",
    );
    const cliRes = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", callerHex,
        "--offset", "0",
        "--length", "10",
        "--spec", callerSpec,
        "--callee", `receipt:10:${relabeledPath}:${calleeSpec}`,
        "--callee-key", keyPath,
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      { ZEROLANG_KEY_FILE: keyPath },
    );
    assert.equal(cliRes.status, 1, "relabeled crosscheck receipt must be rejected by CLI");
    assert.equal((JSON.parse(cliRes.stdout) as { code: string }).code, "prove-callee-receipt-bad-seal");

    // 2. Direct verifyCalleeReceiptForComposition: unmodified single-solver receipt verifies
    // under crosscheckSolver=false, fails solver policy under crosscheckSolver=true, and the
    // relabeled receipt fails HMAC seal verification (`prove-callee-receipt-bad-seal`).
    const origPath = join(dir, "inc1-orig.receipt.json");
    writeFileSync(origPath, proveCallee.stdout, "utf8");
    const specSha = "sha256:" + createHash("sha256").update(calleeSpecText, "utf8").digest("hex");
    const baseOpts = {
      keyPath,
      expectedTarget: "linux-x86_64",
      expectedLowering: "x64-ir-v1",
      expectedIrSchema: "zerolang-ir-x64-v1",
      expectedAbiId: "zerolang-func-v2",
      expectedSpecSha256: specSha,
      expectedHintsSha256: null,
      expectedContractSha256: null,
      expectedRodataSha256: null,
      expectedWasmFuncIndex: null,
      expectedCodeSha256: null,
      resolveNativeLiveBytes: () => ({ ok: true as const, bytes: [0x48, 0x8d, 0x47, 0x01, 0xc3] }),
      callerIsConditional: false,
      requireTrustedSolver: false,
      expectedFpModel: "refuse" as const,
      calleeSpecUsesFp: false,
    };
    const origOk = verifyCalleeReceiptForComposition({ ...baseOpts, receiptPath: origPath, crosscheckSolver: false });
    assert.equal(origOk.ok, true, origOk.ok ? "" : origOk.message);
    const origNoCc = verifyCalleeReceiptForComposition({ ...baseOpts, receiptPath: origPath, crosscheckSolver: true });
    assert.equal(origNoCc.ok, false);
    if (!origNoCc.ok) {
      assert.equal(origNoCc.code, "prove-callee-receipt-solver-policy");
    }
    const directRes = verifyCalleeReceiptForComposition({ ...baseOpts, receiptPath: relabeledPath, crosscheckSolver: true });
    assert.equal(directRes.ok, false);
    if (!directRes.ok) {
      assert.equal(directRes.code, "prove-callee-receipt-bad-seal");
    }

    // 3. Standalone verify-receipt must also reject the relabeled receipt with bad seal!
    const vr = verifyProofReceiptFile({
      receiptPath: relabeledPath,
      hexPath: calleeHex,
      wasmPath: null,
      specPath: calleeSpec,
      contractPath: null,
      hintsPath: null,
      keyPath,
      requireTrustedSolver: false,
      disallowCacheHit: false,
    });
    assert.equal(vr.ok, false);
    if (!vr.ok) {
      assert.equal(vr.code, "verify-receipt-bad-seal");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Security Review finding 2: x86-64 Hoare callee rejects stack params overlapping return-address slot and reads disp>=8 from post-CALL memory", (t) => {
  if (!HAS_Z3 && !REQUIRE_Z3) {
    t.skip("z3 not installed");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zl-sec-x64-stk-"));
  try {
    // Negative: caller writes 0x42 to [rsp - 8] (which CALL overwrites with the return address!)
    // then calls callee whose stack param `x` binds `stack:+0` (aliasing [calleeRsp, calleeRsp+1)).
    // Callee (5 bytes): movzx eax, byte ptr [rsp]; ret  (0f b6 04 24 c3)
    const badCalleeHex = join(dir, "read_ret_slot.hex");
    writeFileSync(badCalleeHex, "0f b6 04 24 c3\n", "utf8");
    // Caller (11 bytes): mov byte ptr [rsp-8], 0x42; call +1 (target=11); ret
    const badCallerHex = join(dir, "bad_stack_caller.hex");
    writeFileSync(badCallerHex, "c6 44 24 f8 42 e8 01 00 00 00 c3 0f b6 04 24 c3\n", "utf8");

    const badCalleeSpec = join(dir, "read_ret_slot.spec.json");
    writeFileSync(
      badCalleeSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 1, nullable: false },
          { name: "x", kind: "int", sort: "u8" },
        ],
        returns: [{ name: "r", sort: "u8" }],
        requires: [],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "x" } },
        ],
      }),
      "utf8",
    );
    const badCalleeHints = join(dir, "read_ret_slot.hints.json");
    writeFileSync(
      badCalleeHints,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { p: "rdi", x: "stack:+0" },
      }),
      "utf8",
    );
    const badCallerSpec = join(dir, "bad_stack_caller.spec.json");
    writeFileSync(
      badCallerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [{ name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 1, nullable: false }],
        returns: [{ name: "r", sort: "u8" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u8", v: 0x42 } }],
      }),
      "utf8",
    );

    const overlapRes = runZeroProve([
      "--target", "linux-x86_64",
      "--hex", badCallerHex,
      "--offset", "0",
      "--length", "11",
      "--spec", badCallerSpec,
      "--callee", `11:${badCalleeHex}:${badCalleeSpec}:${badCalleeHints}`,
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(overlapRes.status, 1, "stack:+0 parameter overlapping CALL return-address slot must fail closed");
    assert.equal((JSON.parse(overlapRes.stdout) as { code: string }).code, "prove-callee-binding-mismatch");

    // Positive: callee stack_u64:+8 parameter (above the 8-byte return-address slot) proves cleanly!
    // Callee (9 bytes): mov rax, qword ptr [rsp+8]; inc rax; ret  (48 8b 44 24 08 48 ff c0 c3)
    const okCalleeHex = join(dir, "inc_stack8.hex");
    writeFileSync(okCalleeHex, "48 8b 44 24 08 48 ff c0 c3\n", "utf8");
    // Caller (18 bytes): sub rsp, 16; mov qword ptr [rsp], rsi; call +5 (target=18); add rsp, 16; ret
    //   48 83 ec 10 | 48 89 34 24 | e8 05 00 00 00 | 48 83 c4 10 | c3
    const okCallerHex = join(dir, "ok_stack_caller.hex");
    writeFileSync(
      okCallerHex,
      "48 83 ec 10 48 89 34 24 e8 05 00 00 00 48 83 c4 10 c3 48 8b 44 24 08 48 ff c0 c3\n",
      "utf8",
    );
    const okCalleeSpec = join(dir, "inc_stack8.spec.json");
    writeFileSync(
      okCalleeSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 1, nullable: false },
          { name: "x", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 1 } } },
        ],
      }),
      "utf8",
    );
    const okCalleeHints = join(dir, "inc_stack8.hints.json");
    writeFileSync(
      okCalleeHints,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { p: "rdi", x: "stack_u64:+8" },
      }),
      "utf8",
    );
    const okCallerSpec = join(dir, "ok_stack_caller.spec.json");
    writeFileSync(
      okCallerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 32,
        params: [
          { name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 1, nullable: false },
          { name: "x", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 1 } } },
        ],
      }),
      "utf8",
    );
    const okRes = runZeroProve([
      "--target", "linux-x86_64",
      "--hex", okCallerHex,
      "--offset", "0",
      "--length", "18",
      "--spec", okCallerSpec,
      "--callee", `18:${okCalleeHex}:${okCalleeSpec}:${okCalleeHints}`,
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(okRes.status, 0, okRes.stdout + okRes.stderr);
    assert.equal((JSON.parse(okRes.stdout) as { verdict: string }).verdict, "PROVED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Review regressions: Wasm callee FP lets/requires NaN decls, native FP rounding-mode mismatch, and PC-relative receipt VA binding", (t) => {
  if (!HAS_Z3 && !REQUIRE_Z3) {
    t.skip("z3 not installed");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zl-rev-reg-"));
  try {
    // 1. Wasm callee with FP arithmetic in `lets` and `requires` must declare `spec_fpnan_*` in precond VCs!
    const modFp = buildWasmModule([
      { params: [VT_F32, VT_F32], results: [VT_F32], exportName: "fadd", body: [0x20, 0x00, 0x20, 0x01, 0x92] },
      { params: [VT_F32, VT_F32], results: [VT_F32], exportName: "caller_fadd", body: [0x20, 0x00, 0x20, 0x01, 0x10, 0x00] },
    ]);
    const fpWasm = join(dir, "fp-precond.wasm");
    writeFileSync(fpWasm, modFp);
    const calleeFpLetSpec = join(dir, "fadd-let.spec.json");
    writeFileSync(
      calleeFpLetSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "a", kind: "float", sort: "f32" },
          { name: "b", kind: "float", sort: "f32" },
        ],
        returns: [{ name: "r", sort: "f32" }],
        lets: {
          s: { op: "fp_add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
        },
        requires: [
          { op: "fp_is_finite", x: { op: "let", name: "s" } },
        ],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "fp_eq", a: { op: "result", name: "r" }, b: { op: "let", name: "s" } },
        ],
      }),
      "utf8",
    );
    const wasmFpRes = runZeroProve([
      "--target", "wasm32",
      "--wasm", fpWasm,
      "--func", "caller_fadd",
      "--spec", calleeFpLetSpec,
      "--callee", `fadd:${calleeFpLetSpec}`,
      "--fp-model", "ieee",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(wasmFpRes.status, 0, wasmFpRes.stdout + wasmFpRes.stderr);
    assert.equal((JSON.parse(wasmFpRes.stdout) as { verdict: string }).verdict, "PROVED");

    // 2. Native Hoare composition must refuse callees proved under a different FP rounding mode from caller!
    const fpCalleeHex = join(dir, "addss.hex");
    writeFileSync(fpCalleeHex, "f3 0f 58 c1 c3\n", "utf8");
    const fpCallerHex = join(dir, "addss-caller.hex");
    writeFileSync(fpCallerHex, "e8 01 00 00 00 c3 f3 0f 58 c1 c3\n", "utf8");

    const makeNativeFpSpec = (rm: "RNE" | "RTZ", stackBytes: number) =>
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: stackBytes,
        fp_env: {
          register: "MXCSR",
          rounding_mode: rm,
          flush_to_zero: false,
          denormals_are_zero: false,
          exceptions_masked: true,
        },
        params: [
          { name: "a", kind: "float", sort: "f32" },
          { name: "b", kind: "float", sort: "f32" },
        ],
        returns: [{ name: "r", sort: "f32" }],
        requires: [
          { op: "fp_is_finite", x: { op: "param", name: "a" } },
          { op: "fp_is_finite", x: { op: "param", name: "b" } },
        ],
        ensures: [
          ...(stackBytes === 0 ? [{ op: "mem_unchanged_all" }] : []),
          {
            op: "fp_eq",
            a: { op: "result", name: "r" },
            b: { op: "fp_add", rm, a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
          },
        ],
      });
    const calleeRtzSpec = join(dir, "callee-rtz.spec.json");
    const callerRneSpec = join(dir, "caller-rne.spec.json");
    const callerRtzSpec = join(dir, "caller-rtz.spec.json");
    writeFileSync(calleeRtzSpec, makeNativeFpSpec("RTZ", 0), "utf8");
    writeFileSync(callerRneSpec, makeNativeFpSpec("RNE", 16), "utf8");
    writeFileSync(callerRtzSpec, makeNativeFpSpec("RTZ", 16), "utf8");

    // Mismatched rounding mode (RNE caller vs RTZ callee) -> prove-fp-env-mismatch!
    const mismatchRm = runZeroProve([
      "--target", "linux-x86_64",
      "--hex", fpCallerHex,
      "--offset", "0",
      "--length", "6",
      "--spec", callerRneSpec,
      "--callee", `6:${fpCalleeHex}:${calleeRtzSpec}`,
      "--fp-model", "ieee",
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(mismatchRm.status, 1, "mismatched FP rounding mode between caller and callee must fail closed");
    assert.equal((JSON.parse(mismatchRm.stdout) as { code: string }).code, "prove-fp-env-mismatch");

    // Matching rounding mode (RTZ caller vs RTZ callee) -> PROVED!
    const matchRm = runZeroProve([
      "--target", "linux-x86_64",
      "--hex", fpCallerHex,
      "--offset", "0",
      "--length", "6",
      "--spec", callerRtzSpec,
      "--callee", `6:${fpCalleeHex}:${calleeRtzSpec}`,
      "--fp-model", "ieee",
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(matchRm.status, 0, matchRm.stdout + matchRm.stderr);
    assert.equal((JSON.parse(matchRm.stdout) as { verdict: string }).verdict, "PROVED");

    // 3. Native `receipt:` composition must refuse PC-relative callees moved to a different image or offset!
    // Callee (13 bytes): lea rax, [rip + 0x10]; mov eax, 1; ret  (48 8d 05 10 00 00 00 b8 01 00 00 00 c3)
    const pcrelBytes = [0x48, 0x8d, 0x05, 0x10, 0x00, 0x00, 0x00, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3];
    // Caller (6 bytes): call +1 (target=6); ret  (e8 01 00 00 00 c3) followed by pcrelBytes at offset 6
    const pcrelCallerHex = join(dir, "pcrel-caller.hex");
    const pcrelLinkedBytes = [0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3, ...pcrelBytes];
    writeFileSync(
      pcrelCallerHex,
      pcrelLinkedBytes.map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n",
      "utf8",
    );
    const pcrelCalleeSpecText = JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 1 } },
      ],
    });
    const pcrelCalleeSpec = join(dir, "pcrel-callee.spec.json");
    writeFileSync(pcrelCalleeSpec, pcrelCalleeSpecText, "utf8");
    const pcrelCallerSpec = join(dir, "pcrel-caller.spec.json");
    writeFileSync(
      pcrelCallerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 1 } }],
      }),
      "utf8",
    );
    const keyHex = "0123456789abcdef".repeat(4);
    const keyPath = join(dir, "pcrel.key");
    writeFileSync(keyPath, keyHex + "\n", "utf8");
    const shaHex = (buf: Uint8Array | string) => "sha256:" + createHash("sha256").update(buf).digest("hex");
    const codeSha = shaHex(Uint8Array.from(pcrelBytes));
    const specSha = shaHex(pcrelCalleeSpecText);
    const vcSha = "sha256:" + "a".repeat(64);
    const qSha = "sha256:" + "b".repeat(64);
    const makeSealedPcrelReceipt = (imageSha: string, sliceOffset: number) => {
      const ledger = [
        {
          id: "speculation_unmodeled",
          category: "model_exclusion" as const,
          attested: false,
          summary: "Transient and speculative microarchitectural execution is outside the ISA proof model.",
        },
      ];
      const subject = {
        image_sha256: imageSha,
        slice_offset: sliceOffset,
        slice_length: pcrelBytes.length,
        wasm_func_index: null,
        fragment_exits: [] as number[],
      };
      const pathCoverage = {
        mode: "routine-only" as const,
        feasible_insns: [] as number[],
        feasible_arms: [],
        infeasible_arms: [],
        unknown_arms: [],
      };
      const sealPayload = buildProofSealPayload({
        schema: "zerolang-proof-receipt-v2",
        lowering: "x64-ir-v1",
        ir_schema: "zerolang-ir-x64-v1",
        ok: true,
        verdict: "PROVED",
        target: "linux-x86_64",
        proof_mode: "full",
        profile: "zerolang-func-v2",
        abi: "zerolang-leaf-v1",
        resolved_bindings: {
          reg_bindings: [],
          ret_bindings: [{ result: "r", loc: "eax" }],
        },
        fp_env: {
          dependent: false,
          rounding_mode: "RNE",
          flush_to_zero: false,
          denormals_are_zero: false,
          exceptions_masked: true,
        },
        caller_stack_window: {
          forbidden_prefix_bytes: 0,
          window_bytes: 0,
          writable: false,
        },
        code_sha256: codeSha,
        code_va: null,
        rodata_va: null,
        rodata_bytes: null,
        rodata_pie: null,
        rodata_sha256: null,
        contract_sha256: null,
        spec_sha256: specSha,
        hints_sha256: null,
        bindings_sha256: null,
        vc_set_sha256: vcSha,
        solved_query_set_sha256: qSha,
        solver: "z3",
        solver_version: "5.4.1",
        solver_mode: "single",
        solver_binary_sha256: null,
        solver_trusted: false,
        rlimit: null,
        side_channel: { checked: false },
        subject,
        path_coverage: pathCoverage,
        threads: null,
        assumed_callees: null,
        caller_premises: null,
        assumption_ledger: ledger,
        solver_provenance: "unpinned_path",
        secondary_solver: null,
        secondary_solver_version: null,
        crosscheck: null,
      });
      const { threads: _t, assumed_callees: _a, caller_premises: _cp, ...receiptBase } = sealPayload;
      void _t;
      void _a;
      void _cp;
      return JSON.stringify({
        ...receiptBase,
        code: "ok",
        code_bytes: pcrelBytes.length,
        insn_count: 3,
        code_va: null,
        rodata_va: null,
        rodata_offset: null,
        rodata_bytes: null,
        elf_segment_align: null,
        secondary_solver: null,
        secondary_solver_version: null,
        crosscheck: { enabled: false, agreed: 0, disagreed: 0, ineligible: 0 },
        cache: { enabled: false, hit: false, key: null },
        counterexample: null,
        vcs: [
          {
            name: "vc_non_vacuity",
            kind: "non_vacuity",
            status: "sat",
            ms: 1,
            sha256: vcSha,
            reduction_checked: false,
            reduction_status: "none",
            solved_query_digests: [vcSha],
          },
          {
            name: "vc_entry_0_ret",
            kind: "proof",
            status: "unsat",
            ms: 1,
            sha256: qSha,
            reduction_checked: false,
            reduction_status: "none",
            solved_query_digests: [qSha],
          },
        ],
        solved_queries: [
          {
            vc_name: "vc_non_vacuity",
            role: "non_vacuity",
            part_index: null,
            query_sha256: vcSha,
            solver: "z3",
            status: "sat",
            ms: 1,
            reduction_checked: false,
            callee_target: null,
          },
          {
            vc_name: "vc_entry_0_ret",
            role: "original",
            part_index: null,
            query_sha256: qSha,
            solver: "z3",
            status: "unsat",
            ms: 1,
            reduction_checked: false,
            callee_target: null,
          },
        ],
        seal: computeProofReceiptSeal(sealPayload, keyHex),
      });
    };

    // Receipt sealed for standalone image at offset 0 -> refused when composed at offset 6 in linked image!
    const movedRcpt = join(dir, "pcrel-moved.receipt.json");
    writeFileSync(movedRcpt, makeSealedPcrelReceipt(codeSha, 0), "utf8");
    const movedRes = runZeroProve([
      "--target", "linux-x86_64",
      "--hex", pcrelCallerHex,
      "--offset", "0",
      "--length", "6",
      "--spec", pcrelCallerSpec,
      "--callee", `receipt:6:${movedRcpt}:${pcrelCalleeSpec}`,
      "--callee-key", keyPath,
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(movedRes.status, 1, "PC-relative callee receipt at different image/offset must be refused");
    assert.equal(
      (JSON.parse(movedRes.stdout) as { code: string }).code,
      "prove-callee-receipt-address-mismatch",
      movedRes.stdout,
    );

    // Receipt sealed for the EXACT SAME linked image and offset 6 -> accepted & PROVED!
    const sameImgSha = shaHex(Uint8Array.from(pcrelLinkedBytes));
    const exactRcpt = join(dir, "pcrel-exact.receipt.json");
    writeFileSync(exactRcpt, makeSealedPcrelReceipt(sameImgSha, 6), "utf8");
    const exactRes = runZeroProve([
      "--target", "linux-x86_64",
      "--hex", pcrelCallerHex,
      "--offset", "0",
      "--length", "6",
      "--spec", pcrelCallerSpec,
      "--callee", `receipt:6:${exactRcpt}:${pcrelCalleeSpec}`,
      "--callee-key", keyPath,
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(exactRes.status, 0, exactRes.stdout + exactRes.stderr);
    assert.equal((JSON.parse(exactRes.stdout) as { verdict: string }).verdict, "PROVED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Security Review 5d03f54 finding 1: integer-only spec callee with FP instructions must enforce FP-environment matching", (t) => {
  if (!HAS_Z3 && !REQUIRE_Z3) {
    t.skip("z3 not installed");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zl-sec-fpinsn-"));
  try {
    // Callee (9 bytes): cvtsi2ss xmm0, edi; cvttss2si eax, xmm0; ret  (f3 0f 2a c7 f3 0f 2c c0 c3)
    // Spec is PURELY INTEGER (no float params/returns, no fp_env!), yet cvtsi2ss depends on MXCSR rounding:
    // for x = 16777217 (2^24 + 1), RNE rounds to 16777216 while RTP rounds to 16777218!
    const calleeHex = join(dir, "round-int.hex");
    writeFileSync(calleeHex, "f3 0f 2a c7 f3 0f 2c c0 c3\n", "utf8");
    const callerHex = join(dir, "round-caller.hex");
    // call +1 (target=6); ret; followed by callee bytes at offset 6
    writeFileSync(callerHex, "e8 01 00 00 00 c3 f3 0f 2a c7 f3 0f 2c c0 c3\n", "utf8");

    const intOnlyCalleeSpec = join(dir, "round-int.spec.json");
    writeFileSync(
      intOnlyCalleeSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [{ op: "eq", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 16777217 } }],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 16777216 } },
        ],
      }),
      "utf8",
    );

    const makeCallerSpec = (rm: "RNE" | "RTP") =>
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        fp_env: {
          register: "MXCSR",
          rounding_mode: rm,
          flush_to_zero: false,
          denormals_are_zero: false,
          exceptions_masked: true,
        },
        params: [{ name: "x", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [{ op: "eq", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 16777217 } }],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 16777216 } }],
      });
    const rtpCallerSpec = join(dir, "caller-rtp.spec.json");
    const rneCallerSpec = join(dir, "caller-rne.spec.json");
    writeFileSync(rtpCallerSpec, makeCallerSpec("RTP"), "utf8");
    writeFileSync(rneCallerSpec, makeCallerSpec("RNE"), "utf8");

    // 1. Live composition: RTP caller composing integer-spec FP-insn callee (proved under default RNE) -> MUST FAIL CLOSED!
    const badLive = runZeroProve([
      "--target", "linux-x86_64",
      "--hex", callerHex,
      "--offset", "0",
      "--length", "6",
      "--spec", rtpCallerSpec,
      "--callee", `6:${calleeHex}:${intOnlyCalleeSpec}`,
      "--fp-model", "ieee",
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(badLive.status, 1, "RTP caller must refuse integer-spec callee executing FP instructions under default RNE");
    assert.equal((JSON.parse(badLive.stdout) as { code: string }).code, "prove-fp-env-mismatch");

    // 2. Positive control: matching RNE caller composing the same integer-spec FP-insn callee -> PROVED!
    const okLive = runZeroProve([
      "--target", "linux-x86_64",
      "--hex", callerHex,
      "--offset", "0",
      "--length", "6",
      "--spec", rneCallerSpec,
      "--callee", `6:${calleeHex}:${intOnlyCalleeSpec}`,
      "--fp-model", "ieee",
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(okLive.status, 0, okLive.stdout + okLive.stderr);
    assert.equal((JSON.parse(okLive.stdout) as { verdict: string }).verdict, "PROVED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Security Review 5d03f54 finding 2: Win64 native receipt cannot be reused as SysV proof and binds abi + resolved_bindings in seal", (t) => {
  if (!HAS_Z3 && !REQUIRE_Z3) {
    t.skip("z3 not installed");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zl-sec-abi-"));
  const homeDir = join(dir, "home");
  try {
    // Win64 identity routine: mov rax, rcx; ret  (48 89 c8 c3) — returns Win64 arg0 (rcx), NOT SysV arg0 (rdi)!
    const win64CalleeHex = join(dir, "win64-id.hex");
    writeFileSync(win64CalleeHex, "48 89 c8 c3\n", "utf8");
    // SysV caller (6 bytes): call +1 (target=6); ret; followed by win64-id bytes at offset 6
    const sysvCallerHex = join(dir, "sysv-caller.hex");
    writeFileSync(sysvCallerHex, "e8 01 00 00 00 c3 48 89 c8 c3\n", "utf8");

    const idSpec = join(dir, "id.spec.json");
    writeFileSync(
      idSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "x" } },
        ],
      }),
      "utf8",
    );
    const callerSpec = join(dir, "caller.spec.json");
    writeFileSync(
      callerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "x" } }],
      }),
      "utf8",
    );

    const keyHex = "fedcba9876543210".repeat(4);
    const keyPath = join(dir, "abi-eval.key");
    writeFileSync(keyPath, keyHex + "\n", "utf8");
    const envWithKey = { ...process.env, HOME: homeDir, ZEROLANG_KEY_FILE: keyPath };

    // 1. Produce a genuinely sealed Win64 proof receipt with NO --hints file (hints_sha256: null, --abi win64 --signature u64_to_u64).
    const win64Prove = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", win64CalleeHex,
        "--spec", idSpec,
        "--abi", "win64",
        "--signature", "u64-to-u64",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(win64Prove.status, 0, win64Prove.stdout + win64Prove.stderr);
    const win64Rcpt = JSON.parse(win64Prove.stdout) as Record<string, unknown>;
    assert.equal(win64Rcpt["verdict"], "PROVED");
    assert.equal(win64Rcpt["hints_sha256"], null);
    assert.equal(win64Rcpt["abi"], "win64");
    assert.deepEqual(win64Rcpt["resolved_bindings"], {
      reg_bindings: [{ param: "x", reg: "rcx" }],
      ret_bindings: [{ result: "r", loc: "rax" }],
    });
    assert.equal(typeof win64Rcpt["seal"], "string");
    const win64RcptPath = join(dir, "win64.receipt.json");
    writeFileSync(win64RcptPath, win64Prove.stdout, "utf8");

    // 2. SysV caller trying to compose the sealed Win64 receipt (same spec, same hints_sha256=null) -> MUST FAIL CLOSED!
    const crossAbi = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", sysvCallerHex,
        "--offset", "0",
        "--length", "6",
        "--spec", callerSpec,
        "--callee", `receipt:6:${win64RcptPath}:${idSpec}`,
        "--callee-key", keyPath,
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(crossAbi.status, 1, "Win64 receipt must NOT be reusable under SysV caller ABI");
    assert.equal((JSON.parse(crossAbi.stdout) as { code: string }).code, "prove-callee-receipt-mismatch");

    // 3. Tampering with `abi` and `resolved_bindings` on the Win64 receipt to mimic SysV -> MUST break HMAC seal!
    const tampered = {
      ...win64Rcpt,
      abi: "zerolang-leaf-v1",
      resolved_bindings: {
        reg_bindings: [{ param: "x", reg: "rdi" }],
        ret_bindings: [{ result: "r", loc: "rax" }],
      },
    };
    const tamperedPath = join(dir, "win64-tampered.receipt.json");
    writeFileSync(tamperedPath, JSON.stringify(tampered), "utf8");
    const tamperedComp = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", sysvCallerHex,
        "--offset", "0",
        "--length", "6",
        "--spec", callerSpec,
        "--callee", `receipt:6:${tamperedPath}:${idSpec}`,
        "--callee-key", keyPath,
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(tamperedComp.status, 1, "tampering with abi/resolved_bindings must break HMAC seal");
    assert.equal((JSON.parse(tamperedComp.stdout) as { code: string }).code, "prove-callee-receipt-bad-seal");

    const vrTampered = verifyProofReceiptFile({
      receiptPath: tamperedPath,
      hexPath: null,
      wasmPath: null,
      contractPath: null,
      specPath: null,
      hintsPath: null,
      keyPath,
      requireTrustedSolver: false,
      disallowCacheHit: false,
      hwAttestationPath: null,
      policy: null,
    });
    assert.equal(vrTampered.ok, false);
    if (!vrTampered.ok) {
      assert.equal(vrTampered.code, "verify-receipt-bad-seal");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Security Review 72300bb finding 1: FP-environment dependence is transitive through integer-only wrappers and sealed receipts", (t) => {
  if (!HAS_Z3 && !REQUIRE_Z3) {
    t.skip("z3 not installed");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zl-sec-72300bb-fp-"));
  const homeDir = join(dir, "home");
  try {
    // Leaf B (9 B): cvtsi2ss xmm0, edi; cvttss2si eax, xmm0; ret (rounds 16777217 -> 16777216 under RNE, 16777218 under RTP).
    const leafBHex = join(dir, "leafB.hex");
    writeFileSync(leafBHex, "f3 0f 2a c7 f3 0f 2c c0 c3\n", "utf8");
    // Wrapper A (6 B): call +1 (offset 6 = leafB); ret — contains NO FP instructions!
    const wrapAHex = join(dir, "wrapA.hex");
    writeFileSync(wrapAHex, "e8 01 00 00 00 c3\n", "utf8");
    const wrapALinkedHex = join(dir, "wrapA-linked.hex");
    writeFileSync(wrapALinkedHex, "e8 01 00 00 00 c3 f3 0f 2a c7 f3 0f 2c c0 c3\n", "utf8");
    // Outer C (6 B): call +1 (offset 6 = wrapA); ret; followed by wrapA (6 B) and leafB (9 B).
    const outerLinkedHex = join(dir, "outer-linked.hex");
    writeFileSync(outerLinkedHex, "e8 01 00 00 00 c3 e8 01 00 00 00 c3 f3 0f 2a c7 f3 0f 2c c0 c3\n", "utf8");

    const leafBSpec = join(dir, "leafB.spec.json");
    writeFileSync(
      leafBSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [{ op: "eq", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 16777217 } }],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 16777216 } },
        ],
      }),
      "utf8",
    );
    const wrapASpec = join(dir, "wrapA.spec.json");
    writeFileSync(
      wrapASpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 160,
        params: [{ name: "x", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [{ op: "eq", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 16777217 } }],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 16777216 } },
        ],
      }),
      "utf8",
    );
    const makeOuterSpec = (rm: "RNE" | "RTP") =>
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 320,
        fp_env: {
          register: "MXCSR",
          rounding_mode: rm,
          flush_to_zero: false,
          denormals_are_zero: false,
          exceptions_masked: true,
        },
        params: [{ name: "x", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [{ op: "eq", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 16777217 } }],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 16777216 } }],
      });
    const outerRtpSpec = join(dir, "outer-rtp.spec.json");
    const outerRneSpec = join(dir, "outer-rne.spec.json");
    writeFileSync(outerRtpSpec, makeOuterSpec("RTP"), "utf8");
    writeFileSync(outerRneSpec, makeOuterSpec("RNE"), "utf8");

    // 1. Live nested chain: RTP outer -> integer-only wrapper A -> FP-insn leaf B MUST fail closed!
    const badLiveChain = runZeroProve([
      "--target", "linux-x86_64",
      "--hex", outerLinkedHex,
      "--offset", "0",
      "--length", "6",
      "--spec", outerRtpSpec,
      "--callee", `6:${wrapAHex}:${wrapASpec}|6:${leafBHex}:${leafBSpec}`,
      "--fp-model", "ieee",
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(badLiveChain.status, 1, "RTP caller must refuse integer-only wrapper over rounding-sensitive callee");
    assert.equal((JSON.parse(badLiveChain.stdout) as { code: string }).code, "prove-fp-env-mismatch");

    // 2. Sealed receipt composition: prove wrapper A standalone (with callee leaf B) -> receipt seals fp_env.dependent=true, RNE.
    const keyHex = "1122334455667788".repeat(4);
    const keyPath = join(dir, "fp-trans.key");
    writeFileSync(keyPath, keyHex + "\n", "utf8");
    const envWithKey = { ...process.env, HOME: homeDir, ZEROLANG_KEY_FILE: keyPath };

    const wrapAProve = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", wrapALinkedHex,
        "--offset", "0",
        "--length", "6",
        "--spec", wrapASpec,
        "--callee", `6:${leafBHex}:${leafBSpec}`,
        "--fp-model", "ieee",
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(wrapAProve.status, 0, wrapAProve.stdout + wrapAProve.stderr);
    const wrapARcpt = JSON.parse(wrapAProve.stdout) as Record<string, unknown>;
    assert.equal(wrapARcpt["verdict"], "PROVED");
    assert.deepEqual(wrapARcpt["fp_env"], {
      dependent: true,
      rounding_mode: "RNE",
      flush_to_zero: false,
      denormals_are_zero: false,
      exceptions_masked: true,
    });

    // Prove wrapA at offset 6 inside outerLinkedHex so its subject image/offset match, then seal it with test key.
    const wrapAInOuter = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", outerLinkedHex,
        "--offset", "6",
        "--length", "6",
        "--spec", wrapASpec,
        "--callee", `6:${leafBHex}:${leafBSpec}`,
        "--fp-model", "ieee",
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(wrapAInOuter.status, 0, wrapAInOuter.stdout + wrapAInOuter.stderr);
    const wrapAInOuterObj: Record<string, unknown> = {
      ...(JSON.parse(wrapAInOuter.stdout) as Record<string, unknown>),
      profile: "zerolang-func-v2",
    };
    const wrapASealPayload = buildProofSealPayload({
      schema: String(wrapAInOuterObj["schema"]),
      lowering: String(wrapAInOuterObj["lowering"]),
      ir_schema: (wrapAInOuterObj["ir_schema"] as string | null) ?? null,
      ok: Boolean(wrapAInOuterObj["ok"]),
      verdict: String(wrapAInOuterObj["verdict"]),
      target: String(wrapAInOuterObj["target"]),
      proof_mode: String(wrapAInOuterObj["proof_mode"]),
      profile: "zerolang-func-v2",
      abi: (wrapAInOuterObj["abi"] as string | null) ?? null,
      resolved_bindings: (wrapAInOuterObj["resolved_bindings"] as ProofSealPayload["resolved_bindings"]) ?? null,
      fp_env: (wrapAInOuterObj["fp_env"] as ProofSealPayload["fp_env"]) ?? null,
      caller_stack_window: (wrapAInOuterObj["caller_stack_window"] as ProofSealPayload["caller_stack_window"]) ?? null,
      code_sha256: String(wrapAInOuterObj["code_sha256"]),
      code_va: (wrapAInOuterObj["code_va"] as number | null) ?? null,
      rodata_va: (wrapAInOuterObj["rodata_va"] as number | null) ?? null,
      rodata_bytes: (wrapAInOuterObj["rodata_bytes"] as number | null) ?? null,
      rodata_pie: (wrapAInOuterObj["rodata_pie"] as boolean | null) ?? null,
      rodata_sha256: (wrapAInOuterObj["rodata_sha256"] as string | null) ?? null,
      contract_sha256: (wrapAInOuterObj["contract_sha256"] as string | null) ?? null,
      spec_sha256: String(wrapAInOuterObj["spec_sha256"]),
      hints_sha256: (wrapAInOuterObj["hints_sha256"] as string | null) ?? null,
      bindings_sha256: (wrapAInOuterObj["bindings_sha256"] as string | null) ?? null,
      vc_set_sha256: String(wrapAInOuterObj["vc_set_sha256"]),
      solved_query_set_sha256: (wrapAInOuterObj["solved_query_set_sha256"] as string | null) ?? null,
      solver: String(wrapAInOuterObj["solver"]),
      solver_version: (wrapAInOuterObj["solver_version"] as string | null) ?? null,
      solver_mode: String(wrapAInOuterObj["solver_mode"]),
      solver_binary_sha256: (wrapAInOuterObj["solver_binary_sha256"] as string | null) ?? null,
      solver_trusted: Boolean(wrapAInOuterObj["solver_trusted"]),
      rlimit: (wrapAInOuterObj["rlimit"] as number | null) ?? null,
      side_channel: wrapAInOuterObj["side_channel"] as ProofSealPayload["side_channel"],
      subject: wrapAInOuterObj["subject"] as ProofSealPayload["subject"],
      path_coverage: wrapAInOuterObj["path_coverage"] as ProofSealPayload["path_coverage"],
      threads: null,
      assumed_callees: null,
      caller_premises: (wrapAInOuterObj["caller_premises"] as ProofSealPayload["caller_premises"]) ?? null,
      assumption_ledger: (wrapAInOuterObj["assumption_ledger"] as ProofSealPayload["assumption_ledger"]) ?? null,
      solver_provenance: (wrapAInOuterObj["solver_provenance"] as ProofSealPayload["solver_provenance"]) ?? null,
      secondary_solver: (wrapAInOuterObj["secondary_solver"] as string | null) ?? null,
      secondary_solver_version: (wrapAInOuterObj["secondary_solver_version"] as string | null) ?? null,
      crosscheck: (wrapAInOuterObj["crosscheck"] as ProofSealPayload["crosscheck"]) ?? null,
    });
    wrapAInOuterObj["seal"] = computeProofReceiptSeal(wrapASealPayload, keyHex);
    const wrapAInOuterPath = join(dir, "wrapA-in-outer.receipt.json");
    writeFileSync(wrapAInOuterPath, JSON.stringify(wrapAInOuterObj), "utf8");

    // 2a. RTP outer composing sealed receipt of wrapA -> MUST fail closed with prove-fp-env-mismatch!
    const badRcptOuter = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", outerLinkedHex,
        "--offset", "0",
        "--length", "6",
        "--spec", outerRtpSpec,
        "--callee", `receipt:6:${wrapAInOuterPath}:${wrapASpec}`,
        "--callee-key", keyPath,
        "--fp-model", "ieee",
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(badRcptOuter.status, 1, "RTP caller must refuse sealed receipt of FP-dependent integer wrapper");
    assert.equal((JSON.parse(badRcptOuter.stdout) as { code: string }).code, "prove-fp-env-mismatch");

    // 2b. Tampering with `fp_env.dependent = false` breaks HMAC seal!
    const tamperedFpPath = join(dir, "wrapA-tampered-fp.receipt.json");
    writeFileSync(
      tamperedFpPath,
      JSON.stringify({ ...wrapAInOuterObj, fp_env: { ...(wrapAInOuterObj["fp_env"] as object), dependent: false } }),
      "utf8",
    );
    const badTamper = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", outerLinkedHex,
        "--offset", "0",
        "--length", "6",
        "--spec", outerRtpSpec,
        "--callee", `receipt:6:${tamperedFpPath}:${wrapASpec}`,
        "--callee-key", keyPath,
        "--fp-model", "ieee",
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(badTamper.status, 1);
    assert.equal((JSON.parse(badTamper.stdout) as { code: string }).code, "prove-callee-receipt-bad-seal");

    // 3. Positive control: matching RNE outer composing wrapA's sealed receipt -> PROVED!
    const okRneOuter = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", outerLinkedHex,
        "--offset", "0",
        "--length", "6",
        "--spec", outerRneSpec,
        "--callee", `receipt:6:${wrapAInOuterPath}:${wrapASpec}`,
        "--callee-key", keyPath,
        "--fp-model", "ieee",
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(okRneOuter.status, 0, okRneOuter.stdout + okRneOuter.stderr);
    assert.equal((JSON.parse(okRneOuter.stdout) as { verdict: string }).verdict, "PROVED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Security Review 72300bb finding 2: native receipt seals writable caller_stack_window and havocs caller stack on composition", (t) => {
  if (!HAS_Z3 && !REQUIRE_Z3) {
    t.skip("z3 not installed");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zl-sec-72300bb-csw-"));
  const homeDir = join(dir, "home");
  try {
    // Go-ABI callee (12 B): mov qword ptr [rsp+8], 42; xor eax, eax; ret  (48 c7 44 24 08 2a 00 00 00 31 c0 c3)
    // Writes 42 into caller's stack slot [callee_rsp + 8] while proving `mem_unchanged_all` under `--abi go-internal --caller-stack-bytes 16`!
    const calleeBytes = "48 c7 44 24 08 2a 00 00 00 31 c0 c3";
    const calleeHex = join(dir, "go-clobber.hex");
    writeFileSync(calleeHex, calleeBytes + "\n", "utf8");

    const calleeSpec = join(dir, "go-clobber.spec.json");
    writeFileSync(
      calleeSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } },
        ],
      }),
      "utf8",
    );

    const calleeHints = join(dir, "go-clobber.hints.json");
    writeFileSync(
      calleeHints,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { x: "rax" },
        ret_bindings: { r: "rax" },
      }),
      "utf8",
    );

    const keyHex = "9988776655443322".repeat(4);
    const keyPath = join(dir, "csw.key");
    writeFileSync(keyPath, keyHex + "\n", "utf8");
    const envWithKey = { ...process.env, HOME: homeDir, ZEROLANG_KEY_FILE: keyPath };

    // 1. Prove the Go-ABI callee with a 16-byte writable caller stack window.
    const calleeProve = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", calleeHex,
        "--spec", calleeSpec,
        "--hints", calleeHints,
        "--abi", "go-internal",
        "--signature", "u64-to-u64",
        "--caller-stack-bytes", "16",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(calleeProve.status, 0, calleeProve.stdout + calleeProve.stderr);
    const calleeRcpt = JSON.parse(calleeProve.stdout) as Record<string, unknown>;
    assert.equal(calleeRcpt["verdict"], "PROVED");
    assert.deepEqual(calleeRcpt["caller_stack_window"], {
      forbidden_prefix_bytes: 8,
      window_bytes: 16,
      writable: true,
    });
    const calleeRcptPath = join(dir, "go-clobber.receipt.json");
    writeFileSync(calleeRcptPath, calleeProve.stdout, "utf8");

    // 2. Caller (26 B) allocates 24 B stack, writes 99 at [rsp+0] (INSIDE callee's [callee_rsp+8, callee_rsp+24) writable window!),
    //    calls go-clobber, reloads rax = [rsp+0], cleans stack, returns.
    //    sub rsp, 24        : 48 83 ec 18                  (4 B, off 0)
    //    mov qword [rsp], 99: 48 c7 04 24 63 00 00 00      (8 B, off 4)
    //    call +9 (off 26)   : e8 09 00 00 00               (5 B, off 12 -> next=17, 17+9=26)
    //    mov rax, [rsp]     : 48 8b 04 24                  (4 B, off 17)
    //    add rsp, 24        : 48 83 c4 18                  (4 B, off 21)
    //    ret                : c3                           (1 B, off 25)
    //    go-clobber         : at off 26 (12 B)
    const badCallerHex = join(dir, "go-bad-caller.hex");
    writeFileSync(
      badCallerHex,
      "48 83 ec 18 48 c7 04 24 63 00 00 00 e8 09 00 00 00 48 8b 04 24 48 83 c4 18 c3 " + calleeBytes + "\n",
      "utf8",
    );
    const badCallerSpec = join(dir, "go-bad-caller.spec.json");
    writeFileSync(
      badCallerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 40,
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 99 } }],
      }),
      "utf8",
    );
    const badCallerHints = join(dir, "go-callee-bindings.hints.json");
    writeFileSync(
      badCallerHints,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: [{ param: "x", reg: "rax" }],
        ret_bindings: [{ result: "r", loc: "rax" }],
      }),
      "utf8",
    );

    // Note: callee receipt has hints_sha256: null (bound via --abi go-internal --signature u64-to-u64),
    // and caller runs under --abi go-internal --signature u64-to-u64 too!
    void badCallerHints;
    const refutedCaller = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", badCallerHex,
        "--offset", "0",
        "--length", "26",
        "--spec", badCallerSpec,
        "--abi", "go-internal",
        "--signature", "u64-to-u64",
        "--callee", `receipt:26:${calleeRcptPath}:${calleeSpec}:${calleeHints}`,
        "--callee-key", keyPath,
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(refutedCaller.status, 1, "caller relying on clobbered [rsp+0] slot inside callee writable window MUST NOT prove");
    assert.equal((JSON.parse(refutedCaller.stdout) as { verdict: string }).verdict, "REFUTED", refutedCaller.stdout);

    // 3. Positive control: caller stores 99 at [rsp+16] (OUTSIDE callee's 16-byte writable window [rsp+0, rsp+16)!) and reloads [rsp+16] -> PROVED!
    //    sub rsp, 24           : 48 83 ec 18                     (4 B, off 0)
    //    mov qword [rsp+16], 99: 48 c7 44 24 10 63 00 00 00      (9 B, off 4)
    //    call +10 (off 28)     : e8 0a 00 00 00                  (5 B, off 13 -> next=18, 18+10=28)
    //    mov rax, [rsp+16]     : 48 8b 44 24 10                  (5 B, off 18)
    //    add rsp, 24           : 48 83 c4 18                     (4 B, off 23)
    //    ret                   : c3                              (1 B, off 27)
    //    go-clobber            : at off 28 (12 B)
    const okCallerHex = join(dir, "go-ok-caller.hex");
    writeFileSync(
      okCallerHex,
      "48 83 ec 18 48 c7 44 24 10 63 00 00 00 e8 0a 00 00 00 48 8b 44 24 10 48 83 c4 18 c3 " + calleeBytes + "\n",
      "utf8",
    );
    const okCaller = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", okCallerHex,
        "--offset", "0",
        "--length", "28",
        "--spec", badCallerSpec,
        "--abi", "go-internal",
        "--signature", "u64-to-u64",
        "--callee", `receipt:28:${calleeRcptPath}:${calleeSpec}:${calleeHints}`,
        "--callee-key", keyPath,
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(okCaller.status, 0, okCaller.stdout + okCaller.stderr);
    assert.equal((JSON.parse(okCaller.stdout) as { verdict: string }).verdict, "PROVED");

    // 4. Tampering with `caller_stack_window.writable = false` breaks the HMAC seal!
    const tamperedCswPath = join(dir, "go-clobber-tampered.receipt.json");
    writeFileSync(
      tamperedCswPath,
      JSON.stringify({
        ...calleeRcpt,
        caller_stack_window: { forbidden_prefix_bytes: 0, window_bytes: 0, writable: false },
      }),
      "utf8",
    );
    const badSealCsw = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", okCallerHex,
        "--offset", "0",
        "--length", "28",
        "--spec", badCallerSpec,
        "--abi", "go-internal",
        "--signature", "u64-to-u64",
        "--callee", `receipt:28:${tamperedCswPath}:${calleeSpec}:${calleeHints}`,
        "--callee-key", keyPath,
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(badSealCsw.status, 1);
    assert.equal((JSON.parse(badSealCsw.stdout) as { code: string }).code, "prove-callee-receipt-bad-seal");

    // 4b. Tampering `bindings_sha256` in a sealed callee receipt MUST invalidate the HMAC seal.
    const tamperedBindingsPath = join(dir, "go-clobber-tampered-bindings.receipt.json");
    writeFileSync(
      tamperedBindingsPath,
      JSON.stringify({
        ...calleeRcpt,
        bindings_sha256: "sha256:" + "0".repeat(64),
      }),
      "utf8",
    );
    const badSealBindings = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", okCallerHex,
        "--offset", "0",
        "--length", "28",
        "--spec", badCallerSpec,
        "--abi", "go-internal",
        "--signature", "u64-to-u64",
        "--callee", `receipt:28:${tamperedBindingsPath}:${calleeSpec}:${calleeHints}`,
        "--callee-key", keyPath,
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(badSealBindings.status, 1);
    assert.equal((JSON.parse(badSealBindings.stdout) as { code: string }).code, "prove-callee-receipt-bad-seal");

    // 5. Legacy/synthetic native receipt omitting `caller_stack_window` (or `fp_env`) MUST fail closed even if validly sealed!
    const noCswObj: Record<string, unknown> = { ...calleeRcpt };
    delete noCswObj["caller_stack_window"];
    const noCswPayload = buildProofSealPayload({
      schema: String(noCswObj["schema"]),
      lowering: String(noCswObj["lowering"]),
      ir_schema: (noCswObj["ir_schema"] as string | null) ?? null,
      ok: Boolean(noCswObj["ok"]),
      verdict: String(noCswObj["verdict"]),
      target: String(noCswObj["target"]),
      proof_mode: String(noCswObj["proof_mode"]),
      profile: String(noCswObj["profile"]),
      abi: (noCswObj["abi"] as string | null) ?? null,
      resolved_bindings: (noCswObj["resolved_bindings"] as ProofSealPayload["resolved_bindings"]) ?? null,
      fp_env: (noCswObj["fp_env"] as ProofSealPayload["fp_env"]) ?? null,
      caller_stack_window: null,
      code_sha256: String(noCswObj["code_sha256"]),
      code_va: (noCswObj["code_va"] as number | null) ?? null,
      rodata_va: (noCswObj["rodata_va"] as number | null) ?? null,
      rodata_bytes: (noCswObj["rodata_bytes"] as number | null) ?? null,
      rodata_pie: (noCswObj["rodata_pie"] as boolean | null) ?? null,
      rodata_sha256: (noCswObj["rodata_sha256"] as string | null) ?? null,
      contract_sha256: (noCswObj["contract_sha256"] as string | null) ?? null,
      spec_sha256: String(noCswObj["spec_sha256"]),
      hints_sha256: (noCswObj["hints_sha256"] as string | null) ?? null,
      bindings_sha256: (noCswObj["bindings_sha256"] as string | null) ?? null,
      vc_set_sha256: String(noCswObj["vc_set_sha256"]),
      solved_query_set_sha256: (noCswObj["solved_query_set_sha256"] as string | null) ?? null,
      solver: String(noCswObj["solver"]),
      solver_version: (noCswObj["solver_version"] as string | null) ?? null,
      solver_mode: String(noCswObj["solver_mode"]),
      solver_binary_sha256: (noCswObj["solver_binary_sha256"] as string | null) ?? null,
      solver_trusted: Boolean(noCswObj["solver_trusted"]),
      rlimit: (noCswObj["rlimit"] as number | null) ?? null,
      side_channel: noCswObj["side_channel"] as ProofSealPayload["side_channel"],
      subject: noCswObj["subject"] as ProofSealPayload["subject"],
      path_coverage: noCswObj["path_coverage"] as ProofSealPayload["path_coverage"],
      threads: null,
      assumed_callees: null,
      caller_premises: (noCswObj["caller_premises"] as ProofSealPayload["caller_premises"]) ?? null,
      assumption_ledger: (noCswObj["assumption_ledger"] as ProofSealPayload["assumption_ledger"]) ?? null,
      solver_provenance: (noCswObj["solver_provenance"] as ProofSealPayload["solver_provenance"]) ?? null,
      secondary_solver: (noCswObj["secondary_solver"] as string | null) ?? null,
      secondary_solver_version: (noCswObj["secondary_solver_version"] as string | null) ?? null,
      crosscheck: (noCswObj["crosscheck"] as ProofSealPayload["crosscheck"]) ?? null,
    });
    noCswObj["seal"] = computeProofReceiptSeal(noCswPayload, keyHex);
    const noCswPath = join(dir, "go-clobber-no-csw.receipt.json");
    writeFileSync(noCswPath, JSON.stringify(noCswObj), "utf8");
    const badNoCsw = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", okCallerHex,
        "--offset", "0",
        "--length", "28",
        "--spec", badCallerSpec,
        "--abi", "go-internal",
        "--signature", "u64-to-u64",
        "--callee", `receipt:28:${noCswPath}:${calleeSpec}:${calleeHints}`,
        "--callee-key", keyPath,
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(badNoCsw.status, 1, "native receipt missing caller_stack_window must fail closed");
    assert.equal((JSON.parse(badNoCsw.stdout) as { code: string }).code, "prove-callee-receipt-mismatch");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Security Review 206dfe7 finding: read-only caller_stack_window records reads and proves pointer disjointness on composition", (t) => {
  if (!HAS_Z3 && !REQUIRE_Z3) {
    t.skip("z3 not installed");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zl-sec-206dfe7-rocsw-"));
  const homeDir = join(dir, "home");
  try {
    // 0. Soundness strengthening: a callee that reloads [rsp+8] after writing through [rdi]
    //    (without proving `dst` disjoint from the caller stack window) MUST now be REFUTED directly!
    //    movzx eax, byte ptr [rsp + 8]; mov byte ptr [rdi], 0; movzx edx, byte ptr [rsp + 8]; sub eax, edx; and eax, 0xff; ret
    const unsoundCalleeBytes = "0f b6 44 24 08 c6 07 00 0f b6 54 24 08 29 d0 25 ff 00 00 00 c3";
    const unsoundCalleeHex = join(dir, "ro-csw-unsound-callee.hex");
    writeFileSync(unsoundCalleeHex, unsoundCalleeBytes + "\n", "utf8");

    // Sound SysV callee (11 B) with READ-ONLY caller stack window (`--abi sysv --caller-stack-bytes 8`, writable=false):
    //   movzx edx, byte ptr [rsp + 8] : 0f b6 54 24 08   (reads caller's stack slot)
    //   mov byte ptr [rdi], 0         : c6 07 00         (writes 1 B through writable pointer `dst`)
    //   xor eax, eax                  : 31 c0            (returns 0 unconditionally, independent of aliasing)
    //   ret                           : c3
    const calleeBytes = "0f b6 54 24 08 c6 07 00 31 c0 c3";
    const calleeHex = join(dir, "ro-csw-callee.hex");
    writeFileSync(calleeHex, calleeBytes + "\n", "utf8");

    const makeCalleeContract = (codeLen: number) =>
      JSON.stringify({
        schema: "zerolang-contract-v1",
        id: "test/ro_csw_callee",
        version: "0.0.0",
        target: "linux-x86_64",
        isa_profile: "zerolang-func-v2",
        verification_mode: "self_verified",
        code_sha256: "sha256:" + "0".repeat(64),
        code_bytes: codeLen,
        rodata: null,
        allowed_entry_offsets: [0],
        abi: {
          params: [
            { reg: "rdi", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 1 }, align: 1, nullable: false },
          ],
          returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
          clobbers: ["rax", "rdx", "flags"],
          preserves: ["rbx", "rbp", "rcx", "rdi", "rsi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rsp"],
          stack_bytes: 0,
          stack_align: 8,
        },
        memory: {
          side_effect_class: "mem_write",
          disjoint_pairs: [],
          writes_only_declared_params: true,
        },
        termination: { kind: "straight_line", max_iterations: null },
      });
    const unsoundCalleeContract = join(dir, "ro-csw-unsound-callee.contract.json");
    writeFileSync(unsoundCalleeContract, makeCalleeContract(21), "utf8");
    const calleeContract = join(dir, "ro-csw-callee.contract.json");
    writeFileSync(calleeContract, makeCalleeContract(11), "utf8");
    const calleeSpec = join(dir, "ro-csw-callee.spec.json");
    writeFileSync(
      calleeSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        requires: [],
        ensures: [
          { op: "frame_outside", ptr: "dst", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "lit", sort: "u64", v: 1 } },
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } },
        ],
      }),
      "utf8",
    );

    const keyHex = "aabbccddeeff0011".repeat(4);
    const keyPath = join(dir, "rocsw.key");
    writeFileSync(keyPath, keyHex + "\n", "utf8");
    const envWithKey = { ...process.env, HOME: homeDir, ZEROLANG_KEY_FILE: keyPath };

    const unsoundCalleeProve = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", unsoundCalleeHex,
        "--contract", unsoundCalleeContract,
        "--spec", calleeSpec,
        "--abi", "sysv",
        "--caller-stack-bytes", "8",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(unsoundCalleeProve.status, 1, "callee relying on unassumed pointer/window disjointness must refute");
    assert.equal((JSON.parse(unsoundCalleeProve.stdout) as { verdict: string }).verdict, "REFUTED");

    // 1. Prove the sound SysV callee with a READ-ONLY 8-byte caller stack window.
    const calleeProve = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", calleeHex,
        "--contract", calleeContract,
        "--spec", calleeSpec,
        "--abi", "sysv",
        "--caller-stack-bytes", "8",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(calleeProve.status, 0, calleeProve.stdout + calleeProve.stderr);
    const calleeRcpt = JSON.parse(calleeProve.stdout) as Record<string, unknown>;
    assert.equal(calleeRcpt["verdict"], "PROVED");
    assert.deepEqual(calleeRcpt["caller_stack_window"], {
      forbidden_prefix_bytes: 8,
      window_bytes: 8,
      writable: false,
    });
    const calleeRcptPath = join(dir, "ro-csw-callee.receipt.json");
    writeFileSync(calleeRcptPath, calleeProve.stdout, "utf8");

    // 2. Aliasing caller (25 B): allocates 16 B stack, writes 99 at [rsp+0], passes rdi = rsp (ALIASING the read-only
    //    caller stack window [callee_rsp+8, callee_rsp+16)!), calls callee, returns rax.
    //    At runtime callee returns 99, NOT 0! Caller MUST NOT prove `r == 0`!
    const aliasCallerHex = join(dir, "alias-caller.hex");
    writeFileSync(
      aliasCallerHex,
      "48 83 ec 10 48 c7 04 24 63 00 00 00 48 89 e7 e8 05 00 00 00 48 83 c4 10 c3 " + calleeBytes + "\n",
      "utf8",
    );
    const callerSpec = join(dir, "caller.spec.json");
    writeFileSync(
      callerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 160,
        params: [],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } }],
      }),
      "utf8",
    );
    const aliasRes = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", aliasCallerHex,
        "--offset", "0",
        "--length", "25",
        "--spec", callerSpec,
        "--abi", "sysv",
        "--callee", `receipt:25:${calleeRcptPath}:${calleeSpec}::${calleeContract}`,
        "--callee-key", keyPath,
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(aliasRes.status, 1, "caller passing writable pointer aliasing read-only caller_stack_window MUST NOT prove");
    assert.equal((JSON.parse(aliasRes.stdout) as { verdict: string }).verdict, "REFUTED", aliasRes.stdout);

    // 3. Positive control: caller allocates 16 B stack, writes 99 at [rsp+0] (read-only window), passes rdi = rsp+8
    //    (DISJOINT from [rsp+0, rsp+8)!), calls callee, adds [rsp+0] to rax -> returns 0 + 99 == 99!
    const disjointCallerHex = join(dir, "disjoint-caller.hex");
    writeFileSync(
      disjointCallerHex,
      "48 83 ec 10 48 c7 04 24 63 00 00 00 48 8d 7c 24 08 e8 09 00 00 00 48 03 04 24 48 83 c4 10 c3 " + calleeBytes + "\n",
      "utf8",
    );
    const disjointCallerSpec = join(dir, "disjoint-caller.spec.json");
    writeFileSync(
      disjointCallerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 160,
        params: [],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 99 } }],
      }),
      "utf8",
    );
    const okDisjoint = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", disjointCallerHex,
        "--offset", "0",
        "--length", "31",
        "--spec", disjointCallerSpec,
        "--abi", "sysv",
        "--callee", `receipt:31:${calleeRcptPath}:${calleeSpec}::${calleeContract}`,
        "--callee-key", keyPath,
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(okDisjoint.status, 0, okDisjoint.stdout + okDisjoint.stderr);
    assert.equal((JSON.parse(okDisjoint.stdout) as { verdict: string }).verdict, "PROVED");

    // 4. Read-footprint check: caller does NOT allocate stack (`call +1; ret`, so `[callee_rsp+8, callee_rsp+16)` reads
    //    `[s0_rsp, s0_rsp+8)` outside caller's private stack frame!) -> MUST be REFUTED on memory bounds!
    const oobReadCallerHex = join(dir, "oob-read-caller.hex");
    writeFileSync(oobReadCallerHex, "e8 01 00 00 00 c3 " + calleeBytes + "\n", "utf8");
    const oobReadCallerSpec = join(dir, "oob-read-caller.spec.json");
    writeFileSync(
      oobReadCallerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 160,
        params: [{ name: "dst", kind: "ptr", access: "write", nullable: false, fixed_span: 1 }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } }],
      }),
      "utf8",
    );
    const oobReadRes = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", oobReadCallerHex,
        "--offset", "0",
        "--length", "6",
        "--spec", oobReadCallerSpec,
        "--abi", "sysv",
        "--callee", `receipt:6:${calleeRcptPath}:${calleeSpec}::${calleeContract}`,
        "--callee-key", keyPath,
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(oobReadRes.status, 1, "caller whose stack lacks callee's read-only caller_stack_window must fail memory bounds");
    assert.equal((JSON.parse(oobReadRes.stdout) as { verdict: string }).verdict, "REFUTED", oobReadRes.stdout);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Security Review e544d13 finding: native receipt composition enforces callee contract pointer alignment on x86-64 and AArch64", (t) => {
  if (!HAS_Z3 && !REQUIRE_Z3) {
    t.skip("z3 not installed");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zl-sec-e544d13-align-"));
  const homeDir = join(dir, "home");
  try {
    const keyHex = "1234567890abcdef".repeat(4);
    const keyPath = join(dir, "align.key");
    writeFileSync(keyPath, keyHex + "\n", "utf8");
    const envWithKey = { ...process.env, HOME: homeDir, ZEROLANG_KEY_FILE: keyPath };

    // --- Part 1: x86-64 aligned SIMD load (`movaps xmm0, [rdi]; xor eax, eax; ret`) ---
    const x64CalleeBytes = "0f 28 07 31 c0 c3";
    const x64CalleeHex = join(dir, "x64-aligned.hex");
    writeFileSync(x64CalleeHex, x64CalleeBytes + "\n", "utf8");

    const x64CalleeContract = join(dir, "x64-aligned.contract.json");
    writeFileSync(
      x64CalleeContract,
      JSON.stringify({
        schema: "zerolang-contract-v1",
        id: "test/x64_aligned_load",
        version: "0.0.0",
        target: "linux-x86_64",
        isa_profile: "zerolang-simd-v1",
        verification_mode: "self_verified",
        code_sha256: "sha256:" + "0".repeat(64),
        code_bytes: 6,
        rodata: null,
        allowed_entry_offsets: [0],
        abi: {
          params: [
            { reg: "rdi", name: "src", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 16 }, align: 16, nullable: false },
          ],
          returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
          clobbers: ["rax", "flags"],
          preserves: ["rbx", "rbp", "rcx", "rdi", "rsi", "rdx", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rsp"],
          stack_bytes: 0,
          stack_align: 8,
        },
        memory: {
          side_effect_class: "pure",
          disjoint_pairs: [],
          writes_only_declared_params: true,
        },
        termination: { kind: "straight_line", max_iterations: null },
      }),
      "utf8",
    );
    const x64CalleeSpec = join(dir, "x64-aligned.spec.json");
    writeFileSync(
      x64CalleeSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        requires: [],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } },
        ],
      }),
      "utf8",
    );

    const x64CalleeProve = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--profile", "zerolang-simd-v1",
        "--hex", x64CalleeHex,
        "--contract", x64CalleeContract,
        "--spec", x64CalleeSpec,
        "--fp-model", "ieee",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(x64CalleeProve.status, 0, x64CalleeProve.stdout + x64CalleeProve.stderr);
    const x64CalleeRcptPath = join(dir, "x64-aligned.receipt.json");
    writeFileSync(x64CalleeRcptPath, x64CalleeProve.stdout, "utf8");

    const x64CallerSpec = join(dir, "x64-caller.spec.json");
    writeFileSync(
      x64CallerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 160,
        params: [{ name: "buf", kind: "ptr", access: "read", nullable: false, fixed_span: 32 }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [
          {
            op: "eq",
            a: { op: "bitand", a: { op: "param", name: "buf" }, b: { op: "lit", sort: "u64", v: 15 } },
            b: { op: "lit", sort: "u64", v: 0 },
          },
        ],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } }],
      }),
      "utf8",
    );

    // 1a. Negative: caller passes `buf + 1` (in-bounds 31>=16 B, but MISALIGNED for align:16!) -> MUST be REFUTED!
    //     lea rdi, [rdi + 1] : 48 8d 7f 01  (4 B)
    //     call +1 (off 10)   : e8 01 00 00 00 (5 B)
    //     ret                : c3           (1 B)
    const x64BadCallerHex = join(dir, "x64-bad-caller.hex");
    writeFileSync(x64BadCallerHex, "48 8d 7f 01 e8 01 00 00 00 c3 " + x64CalleeBytes + "\n", "utf8");
    const x64Bad = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", x64BadCallerHex,
        "--offset", "0",
        "--length", "10",
        "--spec", x64CallerSpec,
        "--callee", `receipt:10:${x64CalleeRcptPath}:${x64CalleeSpec}::${x64CalleeContract}`,
        "--callee-key", keyPath,
        "--fp-model", "ieee",
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(x64Bad.status, 1, "x86-64 caller passing misaligned buf+1 to align:16 callee MUST NOT prove: " + x64Bad.stdout + x64Bad.stderr);
    assert.equal((JSON.parse(x64Bad.stdout) as { verdict: string }).verdict, "REFUTED", x64Bad.stdout);

    // 1b. Positive: caller passes `buf + 16` (in-bounds AND 16-byte aligned!) -> PROVED!
    //     lea rdi, [rdi + 16] : 48 8d 7f 10  (4 B)
    const x64OkCallerHex = join(dir, "x64-ok-caller.hex");
    writeFileSync(x64OkCallerHex, "48 8d 7f 10 e8 01 00 00 00 c3 " + x64CalleeBytes + "\n", "utf8");
    const x64Ok = runZeroProve(
      [
        "--target", "linux-x86_64",
        "--hex", x64OkCallerHex,
        "--offset", "0",
        "--length", "10",
        "--spec", x64CallerSpec,
        "--callee", `receipt:10:${x64CalleeRcptPath}:${x64CalleeSpec}::${x64CalleeContract}`,
        "--callee-key", keyPath,
        "--fp-model", "ieee",
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(x64Ok.status, 0, x64Ok.stdout + x64Ok.stderr);
    assert.equal((JSON.parse(x64Ok.stdout) as { verdict: string }).verdict, "PROVED");

    // --- Part 2: AArch64 align:16 callee receipt composition ---
    // Callee (12 B): ldr q0, [x0]; mov x0, #0; ret  (3dc00000 -> 00 00 c0 3d, d2800000 -> 00 00 80 d2, d65f03c0 -> c0 03 5f d6)
    const armCalleeBytes = "00 00 c0 3d 00 00 80 d2 c0 03 5f d6";
    const armCalleeHex = join(dir, "arm-aligned.hex");
    writeFileSync(armCalleeHex, armCalleeBytes + "\n", "utf8");
    const armCalleeContract = join(dir, "arm-aligned.contract.json");
    writeFileSync(
      armCalleeContract,
      JSON.stringify({
        schema: "zerolang-contract-v1",
        id: "test/arm_aligned_load",
        version: "0.0.0",
        target: "linux-aarch64",
        isa_profile: "zerolang-neon-arm64-v1",
        verification_mode: "self_verified",
        code_sha256: "sha256:" + "0".repeat(64),
        code_bytes: 12,
        rodata: null,
        allowed_entry_offsets: [0],
        abi: {
          params: [
            { reg: "x0", name: "src", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 16 }, align: 16, nullable: false },
          ],
          returns: [{ reg: "x0", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
          clobbers: ["x0", "flags"],
          preserves: [
            "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18",
            "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp",
          ],
          stack_bytes: 0,
          stack_align: 16,
        },
        memory: {
          side_effect_class: "pure",
          disjoint_pairs: [],
          writes_only_declared_params: true,
        },
        termination: { kind: "straight_line", max_iterations: null },
      }),
      "utf8",
    );
    const armCalleeProve = runZeroProve(
      [
        "--target", "linux-aarch64",
        "--profile", "zerolang-neon-arm64-v1",
        "--hex", armCalleeHex,
        "--contract", armCalleeContract,
        "--spec", x64CalleeSpec,
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(armCalleeProve.status, 0, armCalleeProve.stdout + armCalleeProve.stderr);
    const armCalleeRcptPath = join(dir, "arm-aligned.receipt.json");
    writeFileSync(armCalleeRcptPath, armCalleeProve.stdout, "utf8");

    // Caller (28 B):
    //   sub sp, sp, #16    : ff 43 00 d1 (off 0)
    //   str x30, [sp]      : fe 03 00 f9 (off 4)
    //   add x0, x0, #1/#16 : 00 04 00 91 (bad) / 00 40 00 91 (ok) (off 8)
    //   bl +12 (off 24)    : 03 00 00 94 (off 12 -> +12 = 24)
    //   ldr x30, [sp]      : fe 03 40 f9 (off 16)
    //   add sp, sp, #16    : ff 43 00 91 (off 20)
    //   ret                : c0 03 5f d6 (off 24)  -> wait: put callee at off 28 (bl +16 = 04 00 00 94)!
    const armBadCallerHex = join(dir, "arm-bad-caller.hex");
    writeFileSync(
      armBadCallerHex,
      "ff 43 00 d1 fe 03 00 f9 00 04 00 91 04 00 00 94 fe 03 40 f9 ff 43 00 91 c0 03 5f d6 " + armCalleeBytes + "\n",
      "utf8",
    );
    const armBad = runZeroProve(
      [
        "--target", "linux-aarch64",
        "--hex", armBadCallerHex,
        "--offset", "0",
        "--length", "28",
        "--spec", x64CallerSpec,
        "--callee", `receipt:28:${armCalleeRcptPath}:${x64CalleeSpec}::${armCalleeContract}`,
        "--callee-key", keyPath,
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(armBad.status, 1, "AArch64 caller passing misaligned buf+1 to align:16 callee MUST NOT prove: " + armBad.stdout + armBad.stderr);
    assert.equal((JSON.parse(armBad.stdout) as { verdict: string }).verdict, "REFUTED", armBad.stdout);

    const armOkCallerHex = join(dir, "arm-ok-caller.hex");
    writeFileSync(
      armOkCallerHex,
      "ff 43 00 d1 fe 03 00 f9 00 40 00 91 04 00 00 94 fe 03 40 f9 ff 43 00 91 c0 03 5f d6 " + armCalleeBytes + "\n",
      "utf8",
    );
    const armOk = runZeroProve(
      [
        "--target", "linux-aarch64",
        "--hex", armOkCallerHex,
        "--offset", "0",
        "--length", "28",
        "--spec", x64CallerSpec,
        "--callee", `receipt:28:${armCalleeRcptPath}:${x64CalleeSpec}::${armCalleeContract}`,
        "--callee-key", keyPath,
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ],
      envWithKey,
    );
    assert.equal(armOk.status, 0, armOk.stdout + armOk.stderr);
    assert.equal((JSON.parse(armOk.stdout) as { verdict: string }).verdict, "PROVED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Security regression: ELF callee receipt reuse never trusts unsealed elf_symbol VA and rejects ambiguous multi-mapped slices", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-elf-multimap-callee-"));
  try {
    const keyHex = "e".repeat(64);
    const keyPath = join(dir, "eval.key");
    writeFileSync(keyPath, keyHex + "\n", "utf8");

    // Position-dependent x86-64 callee (7 bytes): `mov eax, dword ptr [rip + 0x1000]; ret` (8b 05 00 10 00 00 c3)
    const calleeBytes = [0x8b, 0x05, 0x00, 0x10, 0x00, 0x00, 0xc3];
    // Caller at 0x401000 calling targetVa via `call rel32; ret` (6 bytes)
    const makeCallerBytes = (callerVa: number, targetVa: number): number[] => {
      const rel = targetVa - (callerVa + 5);
      return [
        0xe8,
        rel & 0xff,
        (rel >>> 8) & 0xff,
        (rel >>> 16) & 0xff,
        (rel >>> 24) & 0xff,
        0xc3,
      ];
    };

    // Build an ELF64 x86-64 binary with symbol table (`caller` at 0x401000, 6 B) and either:
    //  - multiMapped = true: TWO PF_R|PF_X PT_LOAD segments mapping the SAME file slice 0x1000..0x1100
    //    at VA 0x401000 AND VA 0x402000 (caller calls VA 0x402010!)
    //  - multiMapped = false: ONE PF_R|PF_X PT_LOAD segment mapping 0x1000..0x1100 at VA 0x401000 only
    //    (caller calls VA 0x401010!)
    const buildTestElf = (multiMapped: boolean): Uint8Array => {
      const callerVa = 0x401000;
      const calleeVa = multiMapped ? 0x402010 : 0x401010;
      const callerCode = makeCallerBytes(callerVa, calleeVa);
      // Layout:
      //   0x0000..0x0040: ELF64 header
      //   0x0040..0x0120: Program headers (2 or 3 PT_LOAD)
      //   0x1000..0x1006: caller
      //   0x1010..0x1017: callee
      //   0x2000..0x2040: .shstrtab ("\0.text\0.symtab\0.strtab\0.shstrtab\0")
      //   0x2040..0x2080: .strtab ("\0caller\0callee\0")
      //   0x2080..0x20c8: .symtab (3 Elf64_Sym entries = 72 B)
      //   0x2100..0x2240: 5 section headers (null, .text, .symtab, .strtab, .shstrtab)
      const buf = new Uint8Array(0x2300);
      const dv = new DataView(buf.buffer);
      const phnum = multiMapped ? 2 : 1;

      buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
      buf[4] = 2; buf[5] = 1; buf[6] = 1;
      dv.setUint16(16, 2, true); // ET_EXEC
      dv.setUint16(18, 62, true); // EM_X86_64
      dv.setUint32(20, 1, true);
      dv.setBigUint64(24, BigInt(callerVa), true);
      dv.setBigUint64(32, 64n, true); // e_phoff
      dv.setBigUint64(40, 0x2100n, true); // e_shoff
      dv.setUint16(52, 64, true);
      dv.setUint16(54, 56, true);
      dv.setUint16(56, phnum, true);
      dv.setUint16(58, 64, true);
      dv.setUint16(60, 5, true); // e_shnum
      dv.setUint16(62, 4, true); // e_shstrndx = 4

      const writePhdr = (idx: number, off: bigint, va: bigint, sz: bigint): void => {
        const b = 64 + idx * 56;
        dv.setUint32(b + 0, 1, true); // PT_LOAD
        dv.setUint32(b + 4, 5, true); // PF_R | PF_X
        dv.setBigUint64(b + 8, off, true);
        dv.setBigUint64(b + 16, va, true);
        dv.setBigUint64(b + 24, va, true);
        dv.setBigUint64(b + 32, sz, true);
        dv.setBigUint64(b + 40, sz, true);
        dv.setBigUint64(b + 48, 0x1000n, true);
      };
      writePhdr(0, 0x1000n, 0x401000n, 0x100n);
      if (multiMapped) {
        // Maps the EXACT SAME file slice [0x1000, 0x1100) to a second non-overlapping VA 0x402000!
        writePhdr(1, 0x1000n, 0x402000n, 0x100n);
      }

      for (let i = 0; i < callerCode.length; i++) buf[0x1000 + i] = callerCode[i] as number;
      for (let i = 0; i < calleeBytes.length; i++) buf[0x1010 + i] = calleeBytes[i] as number;

      const writeCstr = (off: number, s: string): number => {
        for (let i = 0; i < s.length; i++) buf[off + i] = s.charCodeAt(i);
        buf[off + s.length] = 0;
        return s.length + 1;
      };
      const shstrOff = 0x2000;
      let p = shstrOff + 1;
      const shTextName = p - shstrOff; p += writeCstr(p, ".text");
      const shSymtabName = p - shstrOff; p += writeCstr(p, ".symtab");
      const shStrtabName = p - shstrOff; p += writeCstr(p, ".strtab");
      const shShstrtabName = p - shstrOff; p += writeCstr(p, ".shstrtab");
      const shstrSize = p - shstrOff;

      const strOff = 0x2040;
      p = strOff + 1;
      const symCallerName = p - strOff; p += writeCstr(p, "caller");
      const symCalleeName = p - strOff; p += writeCstr(p, "callee");
      const strSize = p - strOff;

      const symOff = 0x2080;
      // sym 1: caller (STB_GLOBAL=1, STT_FUNC=2 -> 0x12), shndx=1, value=0x401000, size=6
      dv.setUint32(symOff + 24 + 0, symCallerName, true);
      buf[symOff + 24 + 4] = 0x12;
      dv.setUint16(symOff + 24 + 6, 1, true);
      dv.setBigUint64(symOff + 24 + 8, BigInt(callerVa), true);
      dv.setBigUint64(symOff + 24 + 16, BigInt(callerCode.length), true);
      // sym 2: callee, shndx=1, value=0x401010, size=7
      dv.setUint32(symOff + 48 + 0, symCalleeName, true);
      buf[symOff + 48 + 4] = 0x12;
      dv.setUint16(symOff + 48 + 6, 1, true);
      dv.setBigUint64(symOff + 48 + 8, 0x401010n, true);
      dv.setBigUint64(symOff + 48 + 16, BigInt(calleeBytes.length), true);

      const writeShdr = (
        idx: number,
        name: number,
        type: number,
        flags: bigint,
        addr: bigint,
        off: bigint,
        size: bigint,
        link: number,
        info: number,
        entsize: bigint,
      ): void => {
        const b = 0x2100 + idx * 64;
        dv.setUint32(b + 0, name, true);
        dv.setUint32(b + 4, type, true);
        dv.setBigUint64(b + 8, flags, true);
        dv.setBigUint64(b + 16, addr, true);
        dv.setBigUint64(b + 24, off, true);
        dv.setBigUint64(b + 32, size, true);
        dv.setUint32(b + 40, link, true);
        dv.setUint32(b + 44, info, true);
        dv.setBigUint64(b + 48, 8n, true);
        dv.setBigUint64(b + 56, entsize, true);
      };
      // 1: .text
      writeShdr(1, shTextName, 1, 6n, 0x401000n, 0x1000n, 0x100n, 0, 0, 0n);
      // 2: .symtab (link=.strtab=3, info=1)
      writeShdr(2, shSymtabName, 2, 0n, 0n, BigInt(symOff), 72n, 3, 1, 24n);
      // 3: .strtab
      writeShdr(3, shStrtabName, 3, 0n, 0n, BigInt(strOff), BigInt(strSize), 0, 0, 0n);
      // 4: .shstrtab
      writeShdr(4, shShstrtabName, 3, 0n, 0n, BigInt(shstrOff), BigInt(shstrSize), 0, 0, 0n);
      return buf;
    };

    const multiElf = buildTestElf(true);
    const singleElf = buildTestElf(false);

    // 1. Direct unit check: deriveUniqueElfExecutableVaForSlice rejects multi-mapped slice and resolves unique slice.
    const parsedMulti = parseForeignElf(multiElf);
    assert.equal(parsedMulti.ok, true, parsedMulti.ok ? "" : parsedMulti.message);
    if (parsedMulti.ok) {
      assert.equal(
        deriveUniqueElfExecutableVaForSlice(parsedMulti.elf, 0x1010, calleeBytes.length),
        null,
        "multi-mapped ELF file slice must yield null (ambiguous)",
      );
    }
    const parsedSingle = parseForeignElf(singleElf);
    assert.equal(parsedSingle.ok, true, parsedSingle.ok ? "" : parsedSingle.message);
    if (parsedSingle.ok) {
      assert.equal(
        deriveUniqueElfExecutableVaForSlice(parsedSingle.elf, 0x1010, calleeBytes.length),
        0x401010,
        "single-mapped ELF file slice must uniquely derive VA 0x401010",
      );
    }

    // 2. End-to-end CLI check: callee receipt proved at file offset 0x1010 of multi-mapped ELF MUST be
    //    refused with prove-callee-receipt-address-mismatch at VA 0x402010 even when unsealed
    //    `elf_symbol.vaddr` is edited to 0x402010 OR omitted completely!
    const multiElfPath = join(dir, "multi.elf");
    const singleElfPath = join(dir, "single.elf");
    writeFileSync(multiElfPath, multiElf);
    writeFileSync(singleElfPath, singleElf);

    const specJson = JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 42 } }],
    });
    const specPath = join(dir, "spec.json");
    writeFileSync(specPath, specJson, "utf8");
    const shaHex = (b: Uint8Array | string) => "sha256:" + createHash("sha256").update(b).digest("hex");
    const codeSha = shaHex(Uint8Array.from(calleeBytes));
    const specSha = shaHex(specJson);
    const vcSha = "sha256:" + "a".repeat(64);
    const qSha = "sha256:" + "b".repeat(64);

    const makeElfCalleeReceipt = (
      elfBytes: Uint8Array,
      unsealedElfSymbolVaddr: number | null,
    ): string => {
      const imgSha = shaHex(elfBytes);
      const sealPayload: ProofSealPayload = {
        schema: "zerolang-proof-receipt-v2",
        lowering: "x64-ir-v1",
        ir_schema: "zerolang-ir-x64-v1",
        ok: true,
        verdict: "PROVED",
        target: "linux-x86_64",
        proof_mode: "full",
        profile: "zerolang-func-v2",
        abi: "zerolang-leaf-v1",
        resolved_bindings: {
          reg_bindings: [],
          ret_bindings: [{ result: "r", loc: "eax" }],
        },
        fp_env: {
          dependent: false,
          rounding_mode: "RNE",
          flush_to_zero: false,
          denormals_are_zero: false,
          exceptions_masked: true,
        },
        caller_stack_window: {
          forbidden_prefix_bytes: 0,
          window_bytes: 0,
          writable: false,
        },
        code_sha256: codeSha,
        rodata_sha256: null,
        contract_sha256: null,
        spec_sha256: specSha,
        hints_sha256: null,
        vc_set_sha256: vcSha,
        solved_query_set_sha256: qSha,
        solver: "z3",
        solver_version: "5.4.1",
        solver_mode: "single",
        solver_binary_sha256: null,
        solver_trusted: false,
        rlimit: null,
        side_channel: { checked: false },
        subject: {
          image_sha256: imgSha,
          slice_offset: 0x1010,
          slice_length: calleeBytes.length,
          wasm_func_index: null,
          fragment_exits: [],
        },
        path_coverage: {
          mode: "routine-only",
          feasible_insns: [],
          feasible_arms: [],
          infeasible_arms: [],
          unknown_arms: [],
        },
        threads: null,
        assumed_callees: null,
        assumption_ledger: [
          {
            id: "speculation_unmodeled",
            category: "model_exclusion" as const,
            attested: false,
            summary: "Transient and speculative microarchitectural execution is outside the ISA proof model.",
          },
        ],
        solver_provenance: "unpinned_path",
      };
      const { threads: _t, assumed_callees: _a, ...base } = sealPayload;
      void _t;
      void _a;
      return JSON.stringify({
        ...base,
        code: "ok",
        code_bytes: calleeBytes.length,
        insn_count: 2,
        code_va: null,
        rodata_va: null,
        rodata_offset: null,
        rodata_bytes: null,
        elf_segment_align: null,
        ...(unsealedElfSymbolVaddr !== null
          ? {
              elf_symbol: {
                symbol: "callee",
                vaddr: unsealedElfSymbolVaddr,
                file_offset: 0x1010,
                size: calleeBytes.length,
                abi: "zerolang-func-v2",
              },
            }
          : {}),
        secondary_solver: null,
        secondary_solver_version: null,
        crosscheck: { enabled: false, agreed: 0, disagreed: 0, ineligible: 0 },
        cache: { enabled: false, hit: false, key: null },
        counterexample: null,
        vcs: [
          {
            name: "vc_non_vacuity",
            kind: "non_vacuity",
            status: "sat",
            ms: 1,
            sha256: vcSha,
            reduction_checked: false,
            reduction_status: "none",
            solved_query_digests: [vcSha],
          },
          {
            name: "vc_entry_0_ret",
            kind: "proof",
            status: "unsat",
            ms: 1,
            sha256: qSha,
            reduction_checked: false,
            reduction_status: "none",
            solved_query_digests: [qSha],
          },
        ],
        solved_queries: [
          {
            vc_name: "vc_non_vacuity",
            role: "non_vacuity",
            part_index: null,
            query_sha256: vcSha,
            solver: "z3",
            status: "sat",
            ms: 1,
            reduction_checked: false,
            callee_target: null,
          },
          {
            vc_name: "vc_entry_0_ret",
            role: "original",
            part_index: null,
            query_sha256: qSha,
            solver: "z3",
            status: "unsat",
            ms: 1,
            reduction_checked: false,
            callee_target: null,
          },
        ],
        seal: computeProofReceiptSeal(sealPayload, keyHex),
      });
    };

    // Multi-mapped ELF with tampered unsealed `elf_symbol.vaddr = 0x402010` -> MUST BE REFUSED!
    const multiTamperedRcpt = join(dir, "multi-tampered.receipt.json");
    writeFileSync(multiTamperedRcpt, makeElfCalleeReceipt(multiElf, 0x402010), "utf8");
    const rMultiTampered = runZeroProve([
      "--target", "linux-x86_64",
      "--elf", multiElfPath,
      "--symbol", "caller",
      "--spec", specPath,
      "--callee", `receipt:0x1010:${multiTamperedRcpt}:${specPath}`,
      "--callee-key", keyPath,
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(rMultiTampered.status, 1, "multi-mapped ELF callee receipt with tampered elf_symbol.vaddr must be refused");
    assert.equal(
      (JSON.parse(rMultiTampered.stdout) as { code: string }).code,
      "prove-callee-receipt-address-mismatch",
      rMultiTampered.stdout,
    );

    // Multi-mapped ELF with `elf_symbol` deleted entirely -> MUST STILL BE REFUSED!
    const multiNoSymRcpt = join(dir, "multi-nosym.receipt.json");
    writeFileSync(multiNoSymRcpt, makeElfCalleeReceipt(multiElf, null), "utf8");
    const rMultiNoSym = runZeroProve([
      "--target", "linux-x86_64",
      "--elf", multiElfPath,
      "--symbol", "caller",
      "--spec", specPath,
      "--callee", `receipt:0x1010:${multiNoSymRcpt}:${specPath}`,
      "--callee-key", keyPath,
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(rMultiNoSym.status, 1, "multi-mapped ELF callee receipt without elf_symbol must be refused");
    assert.equal(
      (JSON.parse(rMultiNoSym.stdout) as { code: string }).code,
      "prove-callee-receipt-address-mismatch",
      rMultiNoSym.stdout,
    );

    // Single-mapped ELF at unique VA 0x401010: even if unsealed `elf_symbol.vaddr` is altered,
    // derivation from PT_LOAD uniquely authenticates 0x401010 (so it passes address binding;
    // when Z3 is available it proves cleanly, otherwise it does NOT fail with address-mismatch).
    const singleRcpt = join(dir, "single.receipt.json");
    writeFileSync(singleRcpt, makeElfCalleeReceipt(singleElf, 0xdeadbeef), "utf8");
    const rSingle = runZeroProve([
      "--target", "linux-x86_64",
      "--elf", singleElfPath,
      "--symbol", "caller",
      "--spec", specPath,
      "--callee", `receipt:0x10:${singleRcpt}:${specPath}`,
      "--callee-key", keyPath,
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    const singleOut = JSON.parse(rSingle.stdout) as { code?: string; verdict?: string };
    assert.equal(
      String(singleOut.code ?? "").startsWith("prove-callee-"),
      false,
      `single-mapped ELF callee must pass all callee receipt checks regardless of unsealed elf_symbol.vaddr, got: ${rSingle.stdout}`,
    );
    if (HAS_Z3) {
      assert.equal(rSingle.status, 0, rSingle.stdout + rSingle.stderr);
      assert.equal(singleOut.verdict, "PROVED");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
