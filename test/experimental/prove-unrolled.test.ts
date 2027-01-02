/**
 * Toolchain-free tests for compositional unrolled-loop fold splitting (`unrolled-fold-split.ts`)
 * wired into both `smt-x64.ts` and `smt-arm64.ts` under Gate 0's standalone `checkVcReduction`.
 *
 * Covers:
 * - 8x unrolled x86-64 FNV-1a (PROVED with `reduction_checked: true` on every part)
 * - 4x unrolled x86-64 byte-sum (index-counter induction variable, PROVED)
 * - 4x unrolled AArch64 FNV-1a (PROVED via `smt-arm64.ts` multi-part `qfParts`)
 * - Mutated constant in step 5 of 8x unrolled FNV-1a (REFUTED after original-VC confirmation)
 * - Unprovable loop invariant claim (fails closed, never false pass)
 * - Five independent adversarial `checkVcReduction` rejections (omitted premise, missing
 *   j=0 base equality, mismatched SSA symbol, wrong stride, invalid ground instantiation)
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  checkVcReduction,
  emitArm64ProofVcs,
  emitX64ProofVcs,
  parseAndValidateSpec,
  parseProofHints,
  resolveSolver,
  solveVcBatchWithEvidence,
  type VcSolveInput,
} from "../../src/experimental/prove/index.ts";
import { buildUnrolledFoldChainParts, MAX_UNROLL_K } from "../../src/experimental/prove/unrolled-fold-split.ts";
import { runCli } from "../harness.ts";

const HAS_Z3 = resolveSolver("z3").ok;
const REQUIRE_Z3 = process.env["ZERO_REQUIRE_Z3"] === "1";

function hexBytes(hex: string): number[] {
  return hex.trim().split(/\s+/).filter(Boolean).map((p) => Number.parseInt(p, 16));
}

function wordsToLeBytes(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i] as number;
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

function formatHex(bytes: readonly number[]): string {
  return bytes.map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n";
}

/**
 * Hand-authored 8x unrolled x86-64 FNV-1a leaf (`rdi = buf`, `rsi = len`, returns `rax`).
 * Optional `mutateStep5` flips one bit in step 5's XOR result to create a subtle bug.
 */
function buildUnrolled8xFnv1aX64(mutateStep5: boolean = false): number[] {
  const bytes: number[] = [
    // 0x00: movabs rax, 0xcbf29ce484222325
    0x48, 0xb8, 0x25, 0x23, 0x22, 0x84, 0xe4, 0x9c, 0xf2, 0xcb,
    // 0x0a: movabs r10, 0x00000100000001b3
    0x49, 0xba, 0xb3, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
    // 0x14: mov rcx, rdi
    0x48, 0x89, 0xf9,
    // 0x17: cmp rsi, 8; jb tail (placeholder rel8)
    0x48, 0x83, 0xfe, 0x08,
    0x72, 0x00,
  ];
  const jbRelPos = bytes.length - 1;
  const jbNextOff = bytes.length;
  for (let j = 0; j < 8; j++) {
    if (j === 0) {
      bytes.push(0x0f, 0xb6, 0x11); // movzx edx, byte [rcx]
    } else {
      bytes.push(0x0f, 0xb6, 0x51, j); // movzx edx, byte [rcx + j]
    }
    if (mutateStep5 && j === 5) {
      bytes.push(0x83, 0xf2, 0x01); // xor edx, 1 (subtle constant mutation in step 5)
    }
    bytes.push(0x48, 0x31, 0xd0); // xor rax, rdx
    bytes.push(0x49, 0x0f, 0xaf, 0xc2); // imul rax, r10
  }
  bytes.push(0x48, 0x83, 0xc1, 0x08); // add rcx, 8
  bytes.push(0x48, 0x83, 0xee, 0x08); // sub rsi, 8
  const backJumpOff = bytes.length;
  bytes.push(0xeb, (0x17 - (backJumpOff + 2)) & 0xff); // jmp 0x17
  const tailOff = bytes.length;
  bytes[jbRelPos] = (tailOff - jbNextOff) & 0xff;
  // 1x tail loop at `tailOff`
  bytes.push(0x48, 0x85, 0xf6); // test rsi, rsi
  bytes.push(0x74, 0x14); // jz ret (+20)
  bytes.push(0x0f, 0xb6, 0x11); // movzx edx, byte [rcx]
  bytes.push(0x48, 0x31, 0xd0); // xor rax, rdx
  bytes.push(0x49, 0x0f, 0xaf, 0xc2); // imul rax, r10
  bytes.push(0x48, 0x83, 0xc1, 0x01); // add rcx, 1
  bytes.push(0x48, 0x83, 0xee, 0x01); // sub rsi, 1
  bytes.push(0xeb, 0xe7); // jmp tailOff (-25)
  bytes.push(0xc3); // ret
  return bytes;
}

const FNV1A_SPEC_JSON = JSON.stringify({
  schema: "zerolang-spec-v1",
  params: [
    { name: "buf", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
    { name: "len", kind: "int", sort: "u64" },
  ],
  returns: [{ name: "h", sort: "u64" }],
  folds: [
    {
      name: "fnv",
      elem: "u8",
      ptr: "buf",
      count: "len",
      init: { op: "lit", sort: "u64", v: "0xcbf29ce484222325" },
      step: {
        op: "mul",
        a: { op: "bitxor", a: { op: "acc" }, b: { op: "zext", target: "u64", x: { op: "elem" } } },
        b: { op: "lit", sort: "u64", v: "0x00000100000001b3" },
      },
    },
  ],
  requires: [],
  ensures: [
    { op: "eq", a: { op: "result", name: "h" }, b: { op: "fold_at", name: "fnv", index: { op: "param", name: "len" } } },
  ],
});

function buildFnv1aX64Hints(tailOff: number, unroll?: number): string {
  const loopInv = {
    op: "and",
    args: [
      { op: "ule", a: { op: "reg", name: "rsi" }, b: { op: "param", name: "len" } },
      {
        op: "eq",
        a: { op: "reg", name: "rcx" },
        b: { op: "add", a: { op: "param", name: "buf" }, b: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "rsi" } } },
      },
      { op: "eq", a: { op: "reg", name: "r10" }, b: { op: "lit", sort: "u64", v: "0x00000100000001b3" } },
      {
        op: "eq",
        a: { op: "reg", name: "rax" },
        b: { op: "fold_at", name: "fnv", index: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "rsi" } } },
      },
    ],
  };
  const inv0: Record<string, unknown> = {
    offset: 0x17,
    expr: loopInv,
    ranking: { op: "reg", name: "rsi" },
  };
  if (unroll !== undefined) inv0["unroll"] = unroll;
  return JSON.stringify({
    schema: "zerolang-proof-hints-v1",
    target: "linux-x86_64",
    reg_bindings: { buf: "rdi", len: "rsi" },
    ret_bindings: { h: "rax" },
    invariants: [
      inv0,
      {
        offset: tailOff,
        expr: loopInv,
        ranking: { op: "reg", name: "rsi" },
      },
    ],
  });
}

test("8x unrolled x86-64 FNV-1a splits compositionally, passes checkVcReduction, and proves fast in Z3", { skip: !HAS_Z3 && !REQUIRE_Z3 }, () => {
  const bytes = buildUnrolled8xFnv1aX64(false);
  const tailOff = bytes.length - 26;
  const specRes = parseAndValidateSpec(FNV1A_SPEC_JSON, null);
  assert.equal(specRes.ok, true);
  if (!specRes.ok) return;
  const hintsRes = parseProofHints(buildFnv1aX64Hints(tailOff, 8), specRes.spec);
  assert.equal(hintsRes.ok, true, hintsRes.ok ? "" : hintsRes.message);
  if (!hintsRes.ok) return;

  const emitted = emitX64ProofVcs(bytes, specRes.spec, hintsRes.hints);
  assert.equal(emitted.ok, true, emitted.ok ? "" : emitted.message);
  if (!emitted.ok) return;

  const unrolledVc = emitted.vcs.find((v) => v.name.startsWith("vc_loop_17_") && v.name.endsWith("_inv_17"));
  assert.notEqual(unrolledVc, undefined, "expected 8x loop preservation VC");
  assert.notEqual(unrolledVc?.qfParts, undefined, "expected multi-part qfParts for 8x unrolled loop");
  assert.equal((unrolledVc?.qfParts?.length ?? 0) >= 10, true, `expected >= 10 parts (K+2), got ${String(unrolledVc?.qfParts?.length)}`);

  const red = checkVcReduction(unrolledVc!.smt2, unrolledVc!.qfParts!);
  assert.equal(red.ok, true, red.ok ? "" : `${red.code}: ${red.message}`);
  if (red.ok) {
    assert.equal(red.instantiationsChecked >= 8, true);
    assert.equal(red.chainedGoalsUsed >= 8, true);
  }

  const batch = solveVcBatchWithEvidence({
    solver: "z3",
    vcs: emitted.vcs as readonly VcSolveInput[],
    timeoutMs: 15_000,
    rlimit: null,
    roleScope: "main",
    calleeTarget: null,
    evidenceSink: [],
  });
  assert.equal(batch.ok, true, `expected PROVED on 8x unrolled FNV-1a, got ${batch.verdict} (${batch.code})`);
  const loopOutcome = batch.vcResults.find((r) => r.name === unrolledVc!.name);
  assert.equal(loopOutcome?.result.reductionChecked, true);
  assert.equal(loopOutcome?.result.reductionStatus, "checked");
});

test("4x unrolled x86-64 byte-sum (index-counter induction variable) splits and proves via CLI", { skip: !HAS_Z3 && !REQUIRE_Z3 }, () => {
  // Hand-authored 4x unrolled byte-sum (`rdi = buf`, `rsi = len`, `rcx = idx`, `r8 = len - 4`,
  // `rax = acc`, `r9 = rax + 1` derived from accumulator without feeding back into `accK`):
  //   0x00: xor eax, eax; xor ecx, ecx; cmp rsi, 4; jb 0x40; lea r8, [rsi - 4]; lea r9, [rax + 1]
  //   0x12: cmp rcx, r8; ja 0x40; <4x movzx+add>; lea r9, [rax + 1]; add rcx, 4; jmp 0x12
  //   0x40: cmp rcx, rsi; jae 0x52; movzx+add; add rcx, 1; jmp 0x40; ret
  const bytes = hexBytes(
    "31 c0 31 c9 48 83 fe 04 72 36 4c 8d 46 fc 4c 8d 48 01 " +
    "4c 39 c1 77 29 " +
    "0f b6 14 0f 48 01 d0 " +
    "0f b6 54 0f 01 48 01 d0 " +
    "0f b6 54 0f 02 48 01 d0 " +
    "0f b6 54 0f 03 48 01 d0 " +
    "4c 8d 48 01 48 83 c1 04 eb d2 " +
    "48 39 f1 73 0d " +
    "0f b6 14 0f 48 01 d0 " +
    "48 83 c1 01 eb ee c3",
  );
  const dir = mkdtempSync(join(tmpdir(), "zerolang-unrolled-sum-"));
  try {
    const hexPath = join(dir, "sum4x.hex");
    writeFileSync(hexPath, formatHex(bytes), "utf8");
    const specPath = join(dir, "sum4x.spec.json");
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "buf", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
          { name: "len", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "s", sort: "u64" }],
        folds: [
          {
            name: "bsum",
            elem: "u8",
            ptr: "buf",
            count: "len",
            init: { op: "lit", sort: "u64", v: 0 },
            step: { op: "add", a: { op: "acc" }, b: { op: "zext", target: "u64", x: { op: "elem" } } },
          },
        ],
        requires: [
          { op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 65536 } },
        ],
        ensures: [
          { op: "eq", a: { op: "result", name: "s" }, b: { op: "fold_at", name: "bsum", index: { op: "param", name: "len" } } },
        ],
      }),
      "utf8",
    );
    const mainInvExpr = {
      op: "and",
      args: [
        { op: "eq", a: { op: "reg", name: "rdi" }, b: { op: "param", name: "buf" } },
        { op: "eq", a: { op: "reg", name: "rsi" }, b: { op: "param", name: "len" } },
        { op: "uge", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 4 } },
        { op: "eq", a: { op: "reg", name: "r8" }, b: { op: "sub", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 4 } } },
        { op: "ule", a: { op: "reg", name: "rcx" }, b: { op: "param", name: "len" } },
        // Extra accumulator and derived-register bound invariants (review thread r5032848762):
        // `r9 = rax + 1` is derived from the accumulator without feeding back into `accK`, so
        // `r9 <= (rcx << 8) + 1` verifies all accumulator-derived SSA defs are retained.
        { op: "ule", a: { op: "reg", name: "rax" }, b: { op: "shl", a: { op: "reg", name: "rcx" }, b: { op: "lit", sort: "u64", v: 8 } } },
        { op: "ule", a: { op: "reg", name: "r9" }, b: { op: "add", a: { op: "shl", a: { op: "reg", name: "rcx" }, b: { op: "lit", sort: "u64", v: 8 } }, b: { op: "lit", sort: "u64", v: 1 } } },
        { op: "eq", a: { op: "reg", name: "rax" }, b: { op: "fold_at", name: "bsum", index: { op: "reg", name: "rcx" } } },
      ],
    };
    const tailInvExpr = {
      op: "and",
      args: [
        { op: "eq", a: { op: "reg", name: "rdi" }, b: { op: "param", name: "buf" } },
        { op: "eq", a: { op: "reg", name: "rsi" }, b: { op: "param", name: "len" } },
        { op: "ule", a: { op: "reg", name: "rcx" }, b: { op: "param", name: "len" } },
        { op: "eq", a: { op: "reg", name: "rax" }, b: { op: "fold_at", name: "bsum", index: { op: "reg", name: "rcx" } } },
      ],
    };
    const hintsPath = join(dir, "sum4x.proof.json");
    writeFileSync(
      hintsPath,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { buf: "rdi", len: "rsi" },
        ret_bindings: { s: "rax" },
        invariants: [
          { offset: 0x12, expr: mainInvExpr, ranking: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "rcx" } } },
          { offset: 0x40, expr: tailInvExpr, ranking: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "rcx" } } },
        ],
      }),
      "utf8",
    );
    const res = runCli([
      "--experimental=prove",
      "prove",
      "--hex",
      hexPath,
      "--spec",
      specPath,
      "--hints",
      hintsPath,
      "--solver",
      "z3",
      "--no-cache",
    ]);
    assert.equal(res.status, 0, res.stderr + res.stdout);
    const json = JSON.parse(res.stdout) as { ok: boolean; verdict: string; vcs: { name: string; reduction_checked: boolean }[] };
    assert.equal(json.ok, true);
    assert.equal(json.verdict, "PROVED");
    const loopVc = json.vcs.find((v) => v.name.startsWith("vc_loop_12_") && v.name.endsWith("_inv_12"));
    assert.equal(loopVc?.reduction_checked, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("4x unrolled AArch64 FNV-1a splits via smt-arm64.ts qfParts, passes checkVcReduction, and proves in Z3", { skip: !HAS_Z3 && !REQUIRE_Z3 }, () => {
  const words = [
    0xaa0003e3, // 0x00: mov x3, x0
    0xd28464a0, // 0x04: movz x0, #0x2325
    0xf2b08440, // 0x08: movk x0, #0x8422, lsl #16
    0xf2d39c80, // 0x0c: movk x0, #0x9ce4, lsl #32
    0xf2f97e40, // 0x10: movk x0, #0xcbf2, lsl #48
    0xd2803664, // 0x14: movz x4, #0x01b3
    0xf2c02004, // 0x18: movk x4, #0x0100, lsl #32
    // 0x1c (word 7): 4x loop header
    0xf100103f, // 0x1c: cmp x1, #4
    0x54000203, // 0x20: b.lo 0x60 (+16 words)
    0x39400062, 0xca020000, 0x9b047c00, // step 0: ldrb w2, [x3,#0]; eor x0,x0,x2; mul x0,x0,x4
    0x39400462, 0xca020000, 0x9b047c00, // step 1: ldrb w2, [x3,#1]; eor; mul
    0x39400862, 0xca020000, 0x9b047c00, // step 2: ldrb w2, [x3,#2]; eor; mul
    0x39400c62, 0xca020000, 0x9b047c00, // step 3: ldrb w2, [x3,#3]; eor; mul
    0x91001063, // 0x54: add x3, x3, #4
    0xd1001021, // 0x58: sub x1, x1, #4
    0x17fffff0, // 0x5c: b 0x1c (-16 words)
    // 0x60 (word 24): 1x tail loop
    0xb40000e1, // 0x60: cbz x1, 0x7c (+7 words)
    0x39400062, // 0x64: ldrb w2, [x3, #0]
    0xca020000, // 0x68: eor x0, x0, x2
    0x9b047c00, // 0x6c: mul x0, x0, x4
    0x91000463, // 0x70: add x3, x3, #1
    0xd1000421, // 0x74: sub x1, x1, #1
    0x17fffffa, // 0x78: b 0x60 (-6 words)
    0xd65f03c0, // 0x7c: ret
  ];
  const bytes = wordsToLeBytes(words);
  const specRes = parseAndValidateSpec(FNV1A_SPEC_JSON, null);
  assert.equal(specRes.ok, true);
  if (!specRes.ok) return;
  const armInv = {
    op: "and",
    args: [
      { op: "mem_unchanged_all" },
      { op: "ule", a: { op: "reg", name: "x1" }, b: { op: "param", name: "len" } },
      {
        op: "eq",
        a: { op: "reg", name: "x3" },
        b: { op: "add", a: { op: "param", name: "buf" }, b: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "x1" } } },
      },
      { op: "eq", a: { op: "reg", name: "x4" }, b: { op: "lit", sort: "u64", v: "0x00000100000001b3" } },
      {
        op: "eq",
        a: { op: "reg", name: "x0" },
        b: { op: "fold_at", name: "fnv", index: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "x1" } } },
      },
    ],
  };
  const hintsRes = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-aarch64",
      reg_bindings: { buf: "x0", len: "x1" },
      ret_bindings: { h: "x0" },
      invariants: [
        { offset: 0x1c, unroll: 4, expr: armInv, ranking: { op: "reg", name: "x1" } },
        { offset: 0x60, expr: armInv, ranking: { op: "reg", name: "x1" } },
      ],
    }),
    specRes.spec,
  );
  assert.equal(hintsRes.ok, true, hintsRes.ok ? "" : hintsRes.message);
  if (!hintsRes.ok) return;

  const emitted = emitArm64ProofVcs(bytes, specRes.spec, hintsRes.hints);
  assert.equal(emitted.ok, true, emitted.ok ? "" : emitted.message);
  if (!emitted.ok) return;

  const unrolledVc = emitted.vcs.find((v) => v.name.startsWith("vc_loop_1c_") && v.name.endsWith("_inv_1c"));
  assert.notEqual(unrolledVc, undefined);
  assert.notEqual(unrolledVc?.qfParts, undefined, "expected multi-part qfParts for arm64 4x unrolled loop");
  const red = checkVcReduction(unrolledVc!.smt2, unrolledVc!.qfParts!);
  assert.equal(red.ok, true, red.ok ? "" : `${red.code}: ${red.message}`);

  const batch = solveVcBatchWithEvidence({
    solver: "z3",
    vcs: emitted.vcs as readonly VcSolveInput[],
    timeoutMs: 15_000,
    rlimit: null,
    roleScope: "main",
    calleeTarget: null,
    evidenceSink: [],
  });
  assert.equal(batch.ok, true, `expected PROVED on arm64 4x FNV-1a, got ${batch.verdict} (${batch.code})`);
  const loopOutcome = batch.vcResults.find((r) => r.name === unrolledVc!.name);
  assert.equal(loopOutcome?.result.reductionChecked, true);
});

test("negative: mutating step 5 in 8x unrolled FNV-1a returns REFUTED (never PROVED) and unprovable loop fails closed", { skip: !HAS_Z3 && !REQUIRE_Z3 }, () => {
  const badBytes = buildUnrolled8xFnv1aX64(true);
  const tailOff = badBytes.length - 26;
  const specRes = parseAndValidateSpec(FNV1A_SPEC_JSON, null);
  assert.equal(specRes.ok, true);
  if (!specRes.ok) return;
  const hintsRes = parseProofHints(buildFnv1aX64Hints(tailOff, 8), specRes.spec);
  assert.equal(hintsRes.ok, true);
  if (!hintsRes.ok) return;

  const emitted = emitX64ProofVcs(badBytes, specRes.spec, hintsRes.hints);
  assert.equal(emitted.ok, true);
  if (!emitted.ok) return;

  const batch = solveVcBatchWithEvidence({
    solver: "z3",
    vcs: emitted.vcs as readonly VcSolveInput[],
    timeoutMs: 15_000,
    rlimit: null,
    roleScope: "main",
    calleeTarget: null,
    evidenceSink: [],
  });
  assert.equal(batch.ok, false, "mutated step 5 must NOT prove");
  assert.equal(batch.verdict === "REFUTED" || batch.verdict === "UNKNOWN", true, `unexpected verdict ${batch.verdict}`);

  // Unprovable loop: bogus extra invariant claim (`rax == 0` at every loop entry) fails closed.
  const goodBytes = buildUnrolled8xFnv1aX64(false);
  const goodTail = goodBytes.length - 26;
  const bogusHintsObj = JSON.parse(buildFnv1aX64Hints(goodTail, 8)) as {
    invariants: { expr: { args: unknown[] } }[];
  };
  bogusHintsObj.invariants[0]!.expr.args.push({
    op: "eq",
    a: { op: "reg", name: "rax" },
    b: { op: "lit", sort: "u64", v: 0 },
  });
  const bogusHintsRes = parseProofHints(JSON.stringify(bogusHintsObj), specRes.spec);
  assert.equal(bogusHintsRes.ok, true);
  if (!bogusHintsRes.ok) return;
  const bogusEmit = emitX64ProofVcs(goodBytes, specRes.spec, bogusHintsRes.hints);
  assert.equal(bogusEmit.ok, true);
  if (!bogusEmit.ok) return;
  const bogusBatch = solveVcBatchWithEvidence({
    solver: "z3",
    vcs: bogusEmit.vcs as readonly VcSolveInput[],
    timeoutMs: 10_000,
    rlimit: null,
    roleScope: "main",
    calleeTarget: null,
    evidenceSink: [],
  });
  assert.equal(bogusBatch.ok, false, "unprovable invariant must fail closed");
});

test("negative: independent reduction-check.ts rejects omitted premise, missing j=0 base equality, mismatched SSA symbol, wrong stride, and invalid ground instance", () => {
  const bytes = buildUnrolled8xFnv1aX64(false);
  const tailOff = bytes.length - 26;
  const specRes = parseAndValidateSpec(FNV1A_SPEC_JSON, null);
  assert.equal(specRes.ok, true);
  if (!specRes.ok) return;
  const hintsRes = parseProofHints(buildFnv1aX64Hints(tailOff, 8), specRes.spec);
  assert.equal(hintsRes.ok, true);
  if (!hintsRes.ok) return;

  const emitted = emitX64ProofVcs(bytes, specRes.spec, hintsRes.hints);
  assert.equal(emitted.ok, true);
  if (!emitted.ok) return;

  const vc = emitted.vcs.find((v) => v.name.startsWith("vc_loop_17_") && v.name.endsWith("_inv_17"));
  assert.notEqual(vc, undefined);
  assert.notEqual(vc?.qfParts, undefined);
  const orig = vc!.smt2;
  const goodParts = [...vc!.qfParts!];
  assert.equal(checkVcReduction(orig, goodParts).ok, true);

  // 1. Injected unproved premise (omitted justification) in Part 1
  const badPremise = [...goodParts];
  badPremise[1] = badPremise[1]!.replace("(check-sat)", "(assert (= s0_rsi #x0000000000000008))\n(check-sat)");
  assert.equal(checkVcReduction(orig, badPremise).ok, false, "unproved premise must be rejected");

  // 2. Missing base equality for j = 0 (asserting an unproved equality in Part 1 instead of V's invariant)
  const badBase = [...goodParts];
  badBase[1] = badBase[1]!.replace("(assert (= sl_17_rax (fold_0 ", "(assert (= s0_rax (fold_0 ");
  assert.equal(checkVcReduction(orig, badBase).ok, false, "missing/altered j=0 base equality must be rejected");

  // 3. Mismatched SSA symbol in step chain (Part 3 asserts an unproved symbol instead of Part 2's goal)
  const badSsa = [...goodParts];
  const p2GoalMatch = badSsa[2]!.match(/\(assert \(not \(= (t_\d+) \(fold_0/);
  assert.notEqual(p2GoalMatch, null);
  const p2Sym = p2GoalMatch![1]!;
  badSsa[3] = badSsa[3]!.replace(`(assert (= ${p2Sym} (fold_0 `, `(assert (= s0_rdi (fold_0 `);
  assert.equal(checkVcReduction(orig, badSsa).ok, false, "mismatched SSA symbol in chain must be rejected");

  // 4. Wrong stride (dropping the final fold goal part leaves V's top-level fold goal conjunct uncovered)
  const badStride = goodParts.slice(0, goodParts.length - 2);
  assert.equal(checkVcReduction(orig, badStride).ok, false, "wrong stride leaving goal uncovered must be rejected");

  // 5. Invalid ground instantiation of `forall` (corrupting the body of `(let ((...)) ...)` in Part 1)
  const badInst = [...goodParts];
  badInst[1] = badInst[1]!.replace("#x00000100000001b3", "#x00000100000001b5");
  assert.equal(checkVcReduction(orig, badInst).ok, false, "corrupted ground forall instantiation must be rejected");
});

const BYTESUM64_SPEC_JSON = JSON.stringify({
  schema: "zerolang-spec-v1",
  params: [
    { name: "buf", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
    { name: "len", kind: "int", sort: "u64" },
  ],
  returns: [{ name: "s", sort: "u64" }],
  folds: [
    {
      name: "bsum",
      elem: "u8",
      ptr: "buf",
      count: "len",
      init: { op: "lit", sort: "u64", v: 0 },
      step: { op: "add", a: { op: "acc" }, b: { op: "zext", target: "u64", x: { op: "elem" } } },
    },
  ],
  requires: [],
  ensures: [
    { op: "eq", a: { op: "result", name: "s" }, b: { op: "fold_at", name: "bsum", index: { op: "param", name: "len" } } },
  ],
});

function pushRel32(bytes: number[], rel: number): void {
  const v = rel | 0;
  bytes.push(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff);
}

/**
 * Hand-authored 64x unrolled x86-64 byte-sum leaf (`rdi = buf`, `rsi = len`, returns `rax`).
 * Optional `mutateStep50` flips bit 0 in step 50's loaded byte to verify K=64 refutation.
 */
function buildUnrolled64xByteSumX64(mutateStep50: boolean = false): { bytes: number[]; loopOff: number; tailOff: number } {
  const bytes: number[] = [
    0x31, 0xc0, // 0x00: xor eax, eax
    0x48, 0x89, 0xf9, // 0x02: mov rcx, rdi
  ];
  const loopOff = bytes.length; // 0x05
  bytes.push(0x48, 0x83, 0xfe, 0x40); // cmp rsi, 64
  bytes.push(0x0f, 0x82, 0x00, 0x00, 0x00, 0x00); // jb rel32 tailOff
  const jbDispPos = bytes.length - 4;
  const jbNextOff = bytes.length;
  for (let j = 0; j < 64; j++) {
    if (j === 0) {
      bytes.push(0x0f, 0xb6, 0x11); // movzx edx, byte [rcx]
    } else {
      bytes.push(0x0f, 0xb6, 0x51, j); // movzx edx, byte [rcx + j]
    }
    if (mutateStep50 && j === 50) {
      bytes.push(0x83, 0xf2, 0x01); // xor edx, 1
    }
    bytes.push(0x48, 0x01, 0xd0); // add rax, rdx
  }
  bytes.push(0x48, 0x83, 0xc1, 0x40); // add rcx, 64
  bytes.push(0x48, 0x83, 0xee, 0x40); // sub rsi, 64
  const jmpOff = bytes.length;
  bytes.push(0xe9);
  pushRel32(bytes, loopOff - (jmpOff + 5)); // jmp rel32 loopOff
  const tailOff = bytes.length;
  const jbRel = (tailOff - jbNextOff) | 0;
  bytes[jbDispPos] = jbRel & 0xff;
  bytes[jbDispPos + 1] = (jbRel >>> 8) & 0xff;
  bytes[jbDispPos + 2] = (jbRel >>> 16) & 0xff;
  bytes[jbDispPos + 3] = (jbRel >>> 24) & 0xff;
  // 1x tail loop at `tailOff`
  bytes.push(0x48, 0x85, 0xf6); // test rsi, rsi
  bytes.push(0x74, 0x10); // jz ret (+16)
  bytes.push(0x0f, 0xb6, 0x11); // movzx edx, byte [rcx]
  bytes.push(0x48, 0x01, 0xd0); // add rax, rdx
  bytes.push(0x48, 0x83, 0xc1, 0x01); // add rcx, 1
  bytes.push(0x48, 0x83, 0xee, 0x01); // sub rsi, 1
  bytes.push(0xeb, 0xeb); // jmp tailOff (-21)
  bytes.push(0xc3); // ret
  return { bytes, loopOff, tailOff };
}

/**
 * Hand-authored 64x unrolled AArch64 byte-sum leaf (`x0 = buf`, `x1 = len`, returns `x0`).
 * Optional `mutateStep50` reads offset 51 instead of 50 in step 50.
 */
function buildUnrolled64xByteSumArm64(mutateStep50: boolean = false): { bytes: number[]; loopOff: number; tailOff: number } {
  const words: number[] = [
    0xaa0003e3, // 0x00: mov x3, x0
    0xd2800000, // 0x04: movz x0, #0
  ];
  const loopWord = words.length; // 2 -> 0x08
  words.push(0xf101003f); // cmp x1, #64
  const bloIdx = words.length;
  words.push(0x54000003); // b.lo tailWord (patched below)
  for (let j = 0; j < 64; j++) {
    const off = mutateStep50 && j === 50 ? 51 : j;
    words.push(0x39400062 | (off << 10)); // ldrb w2, [x3, #off]
    words.push(0x8b020000); // add x0, x0, x2
  }
  words.push(0x91010063); // add x3, x3, #64
  words.push(0xd1010021); // sub x1, x1, #64
  const backIdx = words.length;
  words.push(0x14000000 | ((loopWord - backIdx) & 0x03ffffff)); // b loopWord
  const tailWord = words.length;
  words[bloIdx] = 0x54000003 | (((tailWord - bloIdx) & 0x7ffff) << 5);
  // 1x tail loop
  words.push(0xb40000c1); // cbz x1, ret (+6 words)
  words.push(0x39400062); // ldrb w2, [x3, #0]
  words.push(0x8b020000); // add x0, x0, x2
  words.push(0x91000463); // add x3, x3, #1
  words.push(0xd1000421); // sub x1, x1, #1
  words.push(0x17fffffb); // b tailWord (-5 words)
  words.push(0xd65f03c0); // ret
  return { bytes: wordsToLeBytes(words), loopOff: loopWord * 4, tailOff: tailWord * 4 };
}

test("64x unrolled x86-64 and AArch64 byte-sum folds split compositionally (K=64), pass checkVcReduction, prove in Z3, and refute step-50 mutation", { skip: !HAS_Z3 && !REQUIRE_Z3 }, () => {
  assert.equal(MAX_UNROLL_K, 64);
  const specRes = parseAndValidateSpec(BYTESUM64_SPEC_JSON, null);
  assert.equal(specRes.ok, true);
  if (!specRes.ok) return;

  // 1. x86-64 K=64 positive
  const x64 = buildUnrolled64xByteSumX64(false);
  const x64Inv = {
    op: "and",
    args: [
      { op: "ule", a: { op: "reg", name: "rsi" }, b: { op: "param", name: "len" } },
      {
        op: "eq",
        a: { op: "reg", name: "rcx" },
        b: { op: "add", a: { op: "param", name: "buf" }, b: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "rsi" } } },
      },
      {
        op: "eq",
        a: { op: "reg", name: "rax" },
        b: { op: "fold_at", name: "bsum", index: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "rsi" } } },
      },
    ],
  };
  const x64Hints = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      reg_bindings: { buf: "rdi", len: "rsi" },
      ret_bindings: { s: "rax" },
      invariants: [
        { offset: x64.loopOff, unroll: 64, expr: x64Inv, ranking: { op: "reg", name: "rsi" } },
        { offset: x64.tailOff, expr: x64Inv, ranking: { op: "reg", name: "rsi" } },
      ],
    }),
    specRes.spec,
  );
  assert.equal(x64Hints.ok, true, x64Hints.ok ? "" : x64Hints.message);
  if (!x64Hints.ok) return;

  const x64Emit = emitX64ProofVcs(x64.bytes, specRes.spec, x64Hints.hints);
  assert.equal(x64Emit.ok, true, x64Emit.ok ? "" : x64Emit.message);
  if (!x64Emit.ok) return;

  const x64LoopTag = x64.loopOff.toString(16);
  const x64LoopVc = x64Emit.vcs.find((v) => v.name.startsWith(`vc_loop_${x64LoopTag}_`) && v.name.endsWith(`_inv_${x64LoopTag}`));
  assert.notEqual(x64LoopVc, undefined, "expected 64x x86-64 loop preservation VC");
  assert.notEqual(x64LoopVc?.qfParts, undefined, "expected K=64 qfParts");
  assert.equal((x64LoopVc?.qfParts?.length ?? 0) >= 66, true, `expected >= 66 parts (K+2), got ${String(x64LoopVc?.qfParts?.length)}`);

  const x64Red = checkVcReduction(x64LoopVc!.smt2, x64LoopVc!.qfParts!);
  assert.equal(x64Red.ok, true, x64Red.ok ? "" : `${x64Red.code}: ${x64Red.message}`);
  if (x64Red.ok) {
    assert.equal(x64Red.instantiationsChecked >= 64, true);
    assert.equal(x64Red.chainedGoalsUsed >= 64, true);
  }

  // Tampering with part 40 on the K=64 split MUST still be rejected by checkVcReduction
  const tampered64 = [...x64LoopVc!.qfParts!];
  tampered64[40] = tampered64[40]!.replace("(check-sat)", "(assert (= s0_rsi #x0000000000000040))\n(check-sat)");
  assert.equal(checkVcReduction(x64LoopVc!.smt2, tampered64).ok, false, "tampered K=64 part must fail checkVcReduction");

  const x64Batch = solveVcBatchWithEvidence({
    solver: "z3",
    vcs: x64Emit.vcs as readonly VcSolveInput[],
    timeoutMs: 25_000,
    rlimit: null,
    roleScope: "main",
    calleeTarget: null,
    evidenceSink: [],
  });
  assert.equal(x64Batch.ok, true, `expected PROVED on 64x x86-64 byte-sum, got ${x64Batch.verdict} (${x64Batch.code})`);
  assert.equal(x64Batch.vcResults.find((r) => r.name === x64LoopVc!.name)?.result.reductionChecked, true);

  // 2. x86-64 K=64 negative (mutated step 50) MUST NOT prove
  const x64Bad = buildUnrolled64xByteSumX64(true);
  const x64BadHints = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      reg_bindings: { buf: "rdi", len: "rsi" },
      ret_bindings: { s: "rax" },
      invariants: [
        { offset: x64Bad.loopOff, unroll: 64, expr: x64Inv, ranking: { op: "reg", name: "rsi" } },
        { offset: x64Bad.tailOff, expr: x64Inv, ranking: { op: "reg", name: "rsi" } },
      ],
    }),
    specRes.spec,
  );
  assert.equal(x64BadHints.ok, true);
  if (!x64BadHints.ok) return;
  const x64BadEmit = emitX64ProofVcs(x64Bad.bytes, specRes.spec, x64BadHints.hints);
  assert.equal(x64BadEmit.ok, true);
  if (!x64BadEmit.ok) return;
  const x64BadBatch = solveVcBatchWithEvidence({
    solver: "z3",
    vcs: x64BadEmit.vcs as readonly VcSolveInput[],
    timeoutMs: 20_000,
    rlimit: null,
    roleScope: "main",
    calleeTarget: null,
    evidenceSink: [],
  });
  assert.equal(x64BadBatch.ok, false, "mutated step 50 in 64x x86-64 loop must NOT prove");
  assert.equal(x64BadBatch.verdict === "REFUTED" || x64BadBatch.verdict === "UNKNOWN", true);

  // 3. AArch64 K=64 positive (x86-64/arm64 parity)
  const arm = buildUnrolled64xByteSumArm64(false);
  const armInv = {
    op: "and",
    args: [
      { op: "mem_unchanged_all" },
      { op: "ule", a: { op: "reg", name: "x1" }, b: { op: "param", name: "len" } },
      {
        op: "eq",
        a: { op: "reg", name: "x3" },
        b: { op: "add", a: { op: "param", name: "buf" }, b: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "x1" } } },
      },
      {
        op: "eq",
        a: { op: "reg", name: "x0" },
        b: { op: "fold_at", name: "bsum", index: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "x1" } } },
      },
    ],
  };
  const armHints = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-aarch64",
      reg_bindings: { buf: "x0", len: "x1" },
      ret_bindings: { s: "x0" },
      invariants: [
        { offset: arm.loopOff, unroll: 64, expr: armInv, ranking: { op: "reg", name: "x1" } },
        { offset: arm.tailOff, expr: armInv, ranking: { op: "reg", name: "x1" } },
      ],
    }),
    specRes.spec,
  );
  assert.equal(armHints.ok, true, armHints.ok ? "" : armHints.message);
  if (!armHints.ok) return;

  const armEmit = emitArm64ProofVcs(arm.bytes, specRes.spec, armHints.hints);
  assert.equal(armEmit.ok, true, armEmit.ok ? "" : armEmit.message);
  if (!armEmit.ok) return;

  const armLoopTag = arm.loopOff.toString(16);
  const armLoopVc = armEmit.vcs.find((v) => v.name.startsWith(`vc_loop_${armLoopTag}_`) && v.name.endsWith(`_inv_${armLoopTag}`));
  assert.notEqual(armLoopVc, undefined, "expected 64x arm64 loop preservation VC");
  assert.notEqual(armLoopVc?.qfParts, undefined, "expected K=64 arm64 qfParts");
  assert.equal((armLoopVc?.qfParts?.length ?? 0) >= 66, true);
  const armRed = checkVcReduction(armLoopVc!.smt2, armLoopVc!.qfParts!);
  assert.equal(armRed.ok, true, armRed.ok ? "" : `${armRed.code}: ${armRed.message}`);

  const armBatch = solveVcBatchWithEvidence({
    solver: "z3",
    vcs: armEmit.vcs as readonly VcSolveInput[],
    timeoutMs: 25_000,
    rlimit: null,
    roleScope: "main",
    calleeTarget: null,
    evidenceSink: [],
  });
  assert.equal(armBatch.ok, true, `expected PROVED on 64x arm64 byte-sum, got ${armBatch.verdict} (${armBatch.code})`);
  assert.equal(armBatch.vcResults.find((r) => r.name === armLoopVc!.name)?.result.reductionChecked, true);

  // 4. AArch64 K=64 negative (mutated step 50) MUST NOT prove
  const armBad = buildUnrolled64xByteSumArm64(true);
  const armBadEmit = emitArm64ProofVcs(armBad.bytes, specRes.spec, armHints.hints);
  assert.equal(armBadEmit.ok, true);
  if (!armBadEmit.ok) return;
  const armBadBatch = solveVcBatchWithEvidence({
    solver: "z3",
    vcs: armBadEmit.vcs as readonly VcSolveInput[],
    timeoutMs: 20_000,
    rlimit: null,
    roleScope: "main",
    calleeTarget: null,
    evidenceSink: [],
  });
  assert.equal(armBadBatch.ok, false, "mutated step 50 in 64x arm64 loop must NOT prove");
});

test("negative: buildUnrolledFoldChainParts enforces MAX_UNROLL_K=64 cap (accepts K=64, declines K=65)", () => {
  function makeSyntheticFold(k: number) {
    const headerDecls: string[] = [
      "(set-logic AUFBV)",
      "(declare-const s0_mem (Array (_ BitVec 64) (_ BitVec 8)))",
      "(declare-const buf (_ BitVec 64))",
      "(declare-const len (_ BitVec 64))",
      "(declare-const idx (_ BitVec 64))",
      "(declare-const acc0 (_ BitVec 64))",
      "(declare-fun fold_0 ((_ BitVec 64)) (_ BitVec 64))",
    ];
    const defs: string[] = [];
    let prev = "acc0";
    for (let j = 0; j < k; j++) {
      const ld = `ld_${String(j)}`;
      const ac = `acc_${String(j + 1)}`;
      headerDecls.push(`(declare-const ${ld} (_ BitVec 64))`);
      headerDecls.push(`(declare-const ${ac} (_ BitVec 64))`);
      const offHex = "#x" + j.toString(16).padStart(16, "0");
      defs.push(`(= ${ld} ((_ zero_extend 56) (select s0_mem (bvadd (bvadd buf idx) ${offHex}))))`);
      defs.push(`(= ${ac} (bvadd ${prev} ${ld}))`);
      prev = ac;
    }
    const kHex = "#x" + k.toString(16).padStart(16, "0");
    return buildUnrolledFoldChainParts({
      headerDecls,
      preAsserts: ["(bvult len #xffffffffffffffff)"],
      foldInfos: [
        {
          fnName: "fold_0",
          stepIdx: "fn_0",
          baseAssert: "(= (fold_0 #x0000000000000000) #x0000000000000000)",
          stepBody: "(=> (bvult fn_0 len) (= (fold_0 (bvadd fn_0 #x0000000000000001)) (bvadd (fold_0 fn_0) ((_ zero_extend 56) (select s0_mem (bvadd buf fn_0))))))",
        },
      ],
      preInv: `(and (bvule idx len) (= acc0 (fold_0 idx)))`,
      defs,
      path: [`(bvuge (bvsub len idx) ${kHex})`],
      goal: `(= ${prev} (fold_0 (bvadd idx ${kHex})))`,
      hintUnroll: k,
      maxVcChars: 8_388_608,
    });
  }

  const ok64 = makeSyntheticFold(64);
  assert.notEqual(ok64, null, "K=64 synthetic fold must split");
  assert.equal(ok64?.length, 66);

  const fail65 = makeSyntheticFold(65);
  assert.equal(fail65, null, "K=65 must exceed MAX_UNROLL_K=64 and return null");
});

const DUAL_ACC_SPEC_JSON = JSON.stringify({
  schema: "zerolang-spec-v1",
  params: [
    { name: "buf", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
    { name: "len", kind: "int", sort: "u64" },
  ],
  returns: [{ name: "out", sort: "u64" }],
  folds: [
    {
      name: "bsum",
      elem: "u8",
      ptr: "buf",
      count: "len",
      init: { op: "lit", sort: "u64", v: 0 },
      step: { op: "add", a: { op: "acc" }, b: { op: "zext", target: "u64", x: { op: "elem" } } },
    },
    {
      name: "bxor",
      elem: "u8",
      ptr: "buf",
      count: "len",
      init: { op: "lit", sort: "u64", v: 0 },
      step: { op: "bitxor", a: { op: "acc" }, b: { op: "zext", target: "u64", x: { op: "elem" } } },
    },
  ],
  requires: [],
  ensures: [
    {
      op: "eq",
      a: { op: "result", name: "out" },
      b: {
        op: "add",
        a: { op: "fold_at", name: "bsum", index: { op: "param", name: "len" } },
        b: { op: "fold_at", name: "bxor", index: { op: "param", name: "len" } },
      },
    },
  ],
});

function buildDualAcc4xX64(mutateSecondAccStep2: boolean = false): { bytes: number[]; loopOff: number; tailOff: number } {
  const bytes: number[] = [
    0x31, 0xc0, // 0x00: xor eax, eax
    0x45, 0x31, 0xc0, // 0x02: xor r8d, r8d
    0x48, 0x89, 0xf9, // 0x05: mov rcx, rdi
  ];
  const loopOff = bytes.length; // 0x08
  bytes.push(0x48, 0x83, 0xfe, 0x04); // cmp rsi, 4
  bytes.push(0x72, 0x00); // jb rel8 tailOff
  const jbRelPos = bytes.length - 1;
  const jbNextOff = bytes.length;
  for (let j = 0; j < 4; j++) {
    if (j === 0) bytes.push(0x0f, 0xb6, 0x11);
    else bytes.push(0x0f, 0xb6, 0x51, j);
    bytes.push(0x48, 0x01, 0xd0); // add rax, rdx
    if (mutateSecondAccStep2 && j === 2) bytes.push(0x83, 0xf2, 0x01); // xor edx, 1
    bytes.push(0x49, 0x31, 0xd0); // xor r8, rdx
  }
  bytes.push(0x48, 0x83, 0xc1, 0x04); // add rcx, 4
  bytes.push(0x48, 0x83, 0xee, 0x04); // sub rsi, 4
  const backOff = bytes.length;
  bytes.push(0xeb, (loopOff - (backOff + 2)) & 0xff); // jmp loopOff
  const tailOff = bytes.length;
  bytes[jbRelPos] = (tailOff - jbNextOff) & 0xff;
  // 1x tail loop
  bytes.push(0x48, 0x85, 0xf6); // test rsi, rsi
  bytes.push(0x74, 0x13); // jz done (+19)
  bytes.push(0x0f, 0xb6, 0x11); // movzx edx, byte [rcx]
  bytes.push(0x48, 0x01, 0xd0); // add rax, rdx
  bytes.push(0x49, 0x31, 0xd0); // xor r8, rdx
  bytes.push(0x48, 0x83, 0xc1, 0x01); // add rcx, 1
  bytes.push(0x48, 0x83, 0xee, 0x01); // sub rsi, 1
  bytes.push(0xeb, 0xe8); // jmp tailOff (-24)
  bytes.push(0x4c, 0x01, 0xc0); // add rax, r8
  bytes.push(0xc3); // ret
  return { bytes, loopOff, tailOff };
}

function buildDualAcc4xArm64(): { bytes: number[]; loopOff: number; tailOff: number } {
  const words: number[] = [
    0xaa0003e3, // mov x3, x0
    0xd2800000, // movz x0, #0
    0xd2800004, // movz x4, #0
  ];
  const loopWord = words.length;
  words.push(0xf100103f); // cmp x1, #4
  const bloIdx = words.length;
  words.push(0x54000003); // b.lo tailWord
  for (let j = 0; j < 4; j++) {
    words.push(0x39400062 | (j << 10)); // ldrb w2, [x3, #j]
    words.push(0x8b020000); // add x0, x0, x2
    words.push(0xca020084); // eor x4, x4, x2
  }
  words.push(0x91001063); // add x3, x3, #4
  words.push(0xd1001021); // sub x1, x1, #4
  const backIdx = words.length;
  words.push(0x14000000 | ((loopWord - backIdx) & 0x03ffffff));
  const tailWord = words.length;
  words[bloIdx] = 0x54000003 | (((tailWord - bloIdx) & 0x7ffff) << 5);
  words.push(0xb40000e1); // cbz x1, done (+7 words)
  words.push(0x39400062); // ldrb w2, [x3, #0]
  words.push(0x8b020000); // add x0, x0, x2
  words.push(0xca020084); // eor x4, x4, x2
  words.push(0x91000463); // add x3, x3, #1
  words.push(0xd1000421); // sub x1, x1, #1
  words.push(0x17fffffa); // b tailWord (-6 words)
  words.push(0x8b040000); // add x0, x0, x4
  words.push(0xd65f03c0); // ret
  return { bytes: wordsToLeBytes(words), loopOff: loopWord * 4, tailOff: tailWord * 4 };
}

test("multi-accumulator 4x unrolled folds (x86-64 and AArch64) split per accumulator, pass checkVcReduction, prove in Z3, and fail closed on mutation or coupling", { skip: !HAS_Z3 && !REQUIRE_Z3 }, () => {
  const specRes = parseAndValidateSpec(DUAL_ACC_SPEC_JSON, null);
  assert.equal(specRes.ok, true, specRes.ok ? "" : specRes.message);
  if (!specRes.ok) return;

  // 1. x86-64 dual-accumulator positive
  const x64 = buildDualAcc4xX64(false);
  const x64Inv = {
    op: "and",
    args: [
      { op: "ule", a: { op: "reg", name: "rsi" }, b: { op: "param", name: "len" } },
      {
        op: "eq",
        a: { op: "reg", name: "rcx" },
        b: { op: "add", a: { op: "param", name: "buf" }, b: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "rsi" } } },
      },
      {
        op: "eq",
        a: { op: "reg", name: "rax" },
        b: { op: "fold_at", name: "bsum", index: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "rsi" } } },
      },
      {
        op: "eq",
        a: { op: "reg", name: "r8" },
        b: { op: "fold_at", name: "bxor", index: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "rsi" } } },
      },
    ],
  };
  const x64Hints = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      reg_bindings: { buf: "rdi", len: "rsi" },
      ret_bindings: { out: "rax" },
      invariants: [
        { offset: x64.loopOff, unroll: 4, expr: x64Inv, ranking: { op: "reg", name: "rsi" } },
        { offset: x64.tailOff, expr: x64Inv, ranking: { op: "reg", name: "rsi" } },
      ],
    }),
    specRes.spec,
  );
  assert.equal(x64Hints.ok, true, x64Hints.ok ? "" : x64Hints.message);
  if (!x64Hints.ok) return;

  const x64Emit = emitX64ProofVcs(x64.bytes, specRes.spec, x64Hints.hints);
  assert.equal(x64Emit.ok, true, x64Emit.ok ? "" : x64Emit.message);
  if (!x64Emit.ok) return;

  const tag = x64.loopOff.toString(16);
  const loopVc = x64Emit.vcs.find((v) => v.name.startsWith(`vc_loop_${tag}_`) && v.name.endsWith(`_inv_${tag}`));
  assert.notEqual(loopVc, undefined);
  assert.notEqual(loopVc?.qfParts, undefined, "expected multi-accumulator per-spine qfParts");
  assert.equal((loopVc?.qfParts?.length ?? 0) >= 12, true, `expected >= 12 parts (1 + 2*5 + 1), got ${String(loopVc?.qfParts?.length)}`);
  const red = checkVcReduction(loopVc!.smt2, loopVc!.qfParts!);
  assert.equal(red.ok, true, red.ok ? "" : `${red.code}: ${red.message}`);

  const x64Batch = solveVcBatchWithEvidence({
    solver: "z3",
    vcs: x64Emit.vcs as readonly VcSolveInput[],
    timeoutMs: 15_000,
    rlimit: null,
    roleScope: "main",
    calleeTarget: null,
    evidenceSink: [],
  });
  assert.equal(x64Batch.ok, true, `expected PROVED on dual-acc x86-64, got ${x64Batch.verdict} (${x64Batch.code})`);
  assert.equal(x64Batch.vcResults.find((r) => r.name === loopVc!.name)?.result.reductionChecked, true);

  // 2. x86-64 dual-accumulator negative (mutate second accumulator at step 2)
  const x64Bad = buildDualAcc4xX64(true);
  const x64BadHints = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      reg_bindings: { buf: "rdi", len: "rsi" },
      ret_bindings: { out: "rax" },
      invariants: [
        { offset: x64Bad.loopOff, unroll: 4, expr: x64Inv, ranking: { op: "reg", name: "rsi" } },
        { offset: x64Bad.tailOff, expr: x64Inv, ranking: { op: "reg", name: "rsi" } },
      ],
    }),
    specRes.spec,
  );
  assert.equal(x64BadHints.ok, true);
  if (!x64BadHints.ok) return;
  const x64BadEmit = emitX64ProofVcs(x64Bad.bytes, specRes.spec, x64BadHints.hints);
  assert.equal(x64BadEmit.ok, true);
  if (!x64BadEmit.ok) return;
  const x64BadBatch = solveVcBatchWithEvidence({
    solver: "z3",
    vcs: x64BadEmit.vcs as readonly VcSolveInput[],
    timeoutMs: 15_000,
    rlimit: null,
    roleScope: "main",
    calleeTarget: null,
    evidenceSink: [],
  });
  assert.equal(x64BadBatch.ok, false, "mutated second accumulator must NOT prove");

  // 3. AArch64 dual-accumulator positive (x86-64/arm64 parity)
  const arm = buildDualAcc4xArm64();
  const armInv = {
    op: "and",
    args: [
      { op: "mem_unchanged_all" },
      { op: "ule", a: { op: "reg", name: "x1" }, b: { op: "param", name: "len" } },
      {
        op: "eq",
        a: { op: "reg", name: "x3" },
        b: { op: "add", a: { op: "param", name: "buf" }, b: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "x1" } } },
      },
      {
        op: "eq",
        a: { op: "reg", name: "x0" },
        b: { op: "fold_at", name: "bsum", index: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "x1" } } },
      },
      {
        op: "eq",
        a: { op: "reg", name: "x4" },
        b: { op: "fold_at", name: "bxor", index: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "x1" } } },
      },
    ],
  };
  const armHints = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-aarch64",
      reg_bindings: { buf: "x0", len: "x1" },
      ret_bindings: { out: "x0" },
      invariants: [
        { offset: arm.loopOff, unroll: 4, expr: armInv, ranking: { op: "reg", name: "x1" } },
        { offset: arm.tailOff, expr: armInv, ranking: { op: "reg", name: "x1" } },
      ],
    }),
    specRes.spec,
  );
  assert.equal(armHints.ok, true, armHints.ok ? "" : armHints.message);
  if (!armHints.ok) return;
  const armEmit = emitArm64ProofVcs(arm.bytes, specRes.spec, armHints.hints);
  assert.equal(armEmit.ok, true, armEmit.ok ? "" : armEmit.message);
  if (!armEmit.ok) return;
  const armTag = arm.loopOff.toString(16);
  const armLoopVc = armEmit.vcs.find((v) => v.name.startsWith(`vc_loop_${armTag}_`) && v.name.endsWith(`_inv_${armTag}`));
  assert.notEqual(armLoopVc, undefined);
  assert.notEqual(armLoopVc?.qfParts, undefined);
  assert.equal(checkVcReduction(armLoopVc!.smt2, armLoopVc!.qfParts!).ok, true);
  const armBatch = solveVcBatchWithEvidence({
    solver: "z3",
    vcs: armEmit.vcs as readonly VcSolveInput[],
    timeoutMs: 15_000,
    rlimit: null,
    roleScope: "main",
    calleeTarget: null,
    evidenceSink: [],
  });
  assert.equal(armBatch.ok, true, `expected PROVED on dual-acc arm64, got ${armBatch.verdict} (${armBatch.code})`);
  assert.equal(armBatch.vcResults.find((r) => r.name === armLoopVc!.name)?.result.reductionChecked, true);
});

test("separate quantified conjunct splitting + coupled multi-acc negative check pass/fail checkVcReduction soundly", () => {
  // 1. Unrolled fold WITH a quantified precondition AND a quantified goal conjunct splits the
  //    fold chain into QF parts and the quantified conjunct into its own AUFBV part.
  const headerDecls = [
    "(set-logic AUFBV)",
    "(declare-const s0_mem (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-const buf (_ BitVec 64))",
    "(declare-const len (_ BitVec 64))",
    "(declare-const idx (_ BitVec 64))",
    "(declare-const acc0 (_ BitVec 64))",
    "(declare-const ld_0 (_ BitVec 64))",
    "(declare-const acc_1 (_ BitVec 64))",
    "(declare-const ld_1 (_ BitVec 64))",
    "(declare-const acc_2 (_ BitVec 64))",
    "(declare-fun fold_0 ((_ BitVec 64)) (_ BitVec 64))",
  ];
  const quantConj = "(forall ((q (_ BitVec 64))) (=> (bvult q len) (not (= (select s0_mem (bvadd buf q)) #x00))))";
  const foldInfo = {
    fnName: "fold_0",
    stepIdx: "fn_0",
    baseAssert: "(= (fold_0 #x0000000000000000) #x0000000000000000)",
    stepBody: "(=> (bvult fn_0 len) (= (fold_0 (bvadd fn_0 #x0000000000000001)) (bvadd (fold_0 fn_0) ((_ zero_extend 56) (select s0_mem (bvadd buf fn_0))))))",
  };
  const defs = [
    "(= ld_0 ((_ zero_extend 56) (select s0_mem (bvadd (bvadd buf idx) #x0000000000000000))))",
    "(= acc_1 (bvadd acc0 ld_0))",
    "(= ld_1 ((_ zero_extend 56) (select s0_mem (bvadd (bvadd buf idx) #x0000000000000001))))",
    "(= acc_2 (bvadd acc_1 ld_1))",
  ];
  const preAsserts = ["(bvult len #xffffffffffffffff)", quantConj];
  const preInv = "(and (bvule idx len) (= acc0 (fold_0 idx)))";
  const path = ["(bvuge (bvsub len idx) #x0000000000000002)"];
  const goal = `(and (= acc_2 (fold_0 (bvadd idx #x0000000000000002))) ${quantConj})`;

  const parts = buildUnrolledFoldChainParts({
    headerDecls,
    preAsserts,
    foldInfos: [foldInfo],
    preInv,
    defs,
    path,
    goal,
    maxVcChars: 8_388_608,
  });
  assert.notEqual(parts, null, "unrolled fold with quantified conjunct should split");
  const renderedParts = parts!.map((p) => p.join("\n") + "\n");
  assert.equal(renderedParts[0]!.includes("(set-logic QF_AUFBV)"), true, "fold parts must stay QF_AUFBV");
  assert.equal(renderedParts[renderedParts.length - 1]!.includes("(set-logic AUFBV)"), true, "quantified conjunct part must use AUFBV");

  const origSmt2 = [
    ...headerDecls,
    ...preAsserts.map((a) => `(assert ${a})`),
    `(assert ${foldInfo.baseAssert})`,
    `(assert (forall ((${foldInfo.stepIdx} (_ BitVec 64))) ${foldInfo.stepBody}))`,
    `(assert ${preInv})`,
    ...defs.map((d) => `(assert ${d})`),
    ...path.map((p) => `(assert ${p})`),
    `(assert (not ${goal}))`,
    "(check-sat)",
  ].join("\n") + "\n";

  const redOk = checkVcReduction(origSmt2, renderedParts);
  assert.equal(redOk.ok, true, redOk.ok ? "" : `${redOk.code}: ${redOk.message}`);

  // Negative: dropping the quantified conjunct part MUST fail checkVcReduction
  const droppedQuant = renderedParts.slice(0, renderedParts.length - 1);
  assert.equal(checkVcReduction(origSmt2, droppedQuant).ok, false, "dropping quantified conjunct part must fail checkVcReduction");

  // 2. Negative: coupled two-accumulator fold where accB reads accA's intermediate step MUST decline
  const coupledDecls = [
    ...headerDecls,
    "(declare-const accB0 (_ BitVec 64))",
    "(declare-const accB_1 (_ BitVec 64))",
    "(declare-const accB_2 (_ BitVec 64))",
    "(declare-fun fold_1 ((_ BitVec 64)) (_ BitVec 64))",
  ];
  const coupledDefs = [
    ...defs,
    "(= accB_1 (bvadd accB0 acc_1))", // coupled to fold_0's intermediate step acc_1!
    "(= accB_2 (bvadd accB_1 ld_1))",
  ];
  const coupledRes = buildUnrolledFoldChainParts({
    headerDecls: coupledDecls,
    preAsserts: ["(bvult len #xffffffffffffffff)"],
    foldInfos: [
      foldInfo,
      {
        fnName: "fold_1",
        stepIdx: "fn_1",
        baseAssert: "(= (fold_1 #x0000000000000000) #x0000000000000000)",
        stepBody: "(=> (bvult fn_1 len) (= (fold_1 (bvadd fn_1 #x0000000000000001)) (bvadd (fold_1 fn_1) ((_ zero_extend 56) (select s0_mem (bvadd buf fn_1))))))",
      },
    ],
    preInv: "(and (bvule idx len) (= acc0 (fold_0 idx)) (= accB0 (fold_1 idx)))",
    defs: coupledDefs,
    path,
    goal: "(and (= acc_2 (fold_0 (bvadd idx #x0000000000000002))) (= accB_2 (fold_1 (bvadd idx #x0000000000000002))))",
    maxVcChars: 8_388_608,
  });
  assert.equal(coupledRes, null, "coupled multi-accumulator fold must decline fail-closed");
});
