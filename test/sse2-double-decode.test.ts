/**
 * Toolchain-free semantic-effect matrix, dual-decoder parity, Zydis third-decoder
 * cross-check, profile admission, alignment, havoc lifting, and constant-time tests
 * for x86-64 SSE2 scalar double-precision and bitwise/compare companion instructions.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { checkCases } from "../scripts/third-decoder/check.ts";
import { disassemble, oracleBinary } from "../scripts/third-decoder/oracle.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { parseAndValidateSpec, verifySideChannelX64, lookupX64Latency } from "../src/experimental/prove/index.ts";
import { crossCheck } from "../src/verify/cross-check.ts";
import { decodeLeaf, type DecodedInsn, type FlagEffect } from "../src/verify/decode-x64.ts";
import { verifyLeaf, verifyLeafWithStates } from "../src/verify/index.ts";
import { deriveX64FormKeyFromDecoded, deriveX64FormKeyFromOracle, lookupX64FormPolicy } from "../src/verify/isa-policy.ts";
import { LEAF_PROFILE, SIMD_PROFILE } from "../src/verify/isa-profile.ts";
import { assertLifterMatchesDecoder, liftX64Insn } from "../src/verify/lift-x64.ts";
import { decodeWithOracle } from "../src/verify/oracle-x64.ts";
import { runCli } from "./harness.ts";

function hexBytes(hex: string): number[] {
  return hex.trim().split(/\s+/).map((part) => Number.parseInt(part, 16));
}

function decodeOne(hex: string): DecodedInsn {
  const bytes = hexBytes(hex);
  const res = decodeLeaf(bytes);
  assert.equal(res.ok, true, `expected ${hex} to decode: ${res.ok ? "" : res.message}`);
  assert.equal(res.insns.length, 1, `expected 1 insn for ${hex}, got ${String(res.insns.length)}`);
  return res.insns[0] as DecodedInsn;
}

type MatrixRow = {
  label: string;
  hex: string;
  opClass: string;
  opName: string;
  readsRegs: readonly string[];
  writesRegs: readonly string[];
  memKind: "read" | "write" | null;
  memWidth: number | null;
  memAlign: number | null;
  flagEffect: FlagEffect;
  latency: "fixed_all" | "variable";
};

const MATRIX: readonly MatrixRow[] = [
  // movsd: m64 zeros upper 64 bits (dst write-only), xmm preserves upper 64 bits (reads dst)
  {
    label: "movsd xmm0, [rdi]",
    hex: "f2 0f 10 07",
    opClass: "sse_mov",
    opName: "movsd",
    readsRegs: ["rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 8,
    memAlign: 1,
    flagEffect: "none",
    latency: "fixed_all",
  },
  {
    label: "movsd xmm0, xmm1 (0x10)",
    hex: "f2 0f 10 c1",
    opClass: "sse_mov",
    opName: "movsd",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    flagEffect: "none",
    latency: "fixed_all",
  },
  {
    label: "movsd xmm1, xmm0 (0x11)",
    hex: "f2 0f 11 c1",
    opClass: "sse_mov",
    opName: "movsd",
    readsRegs: ["xmm1", "xmm0"],
    writesRegs: ["xmm1"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    flagEffect: "none",
    latency: "fixed_all",
  },
  {
    label: "movsd [rdi], xmm0",
    hex: "f2 0f 11 07",
    opClass: "sse_mov",
    opName: "movsd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: [],
    memKind: "write",
    memWidth: 8,
    memAlign: 1,
    flagEffect: "none",
    latency: "fixed_all",
  },
  {
    label: "movsd xmm9, [r8] (REX.RB)",
    hex: "f2 45 0f 10 08",
    opClass: "sse_mov",
    opName: "movsd",
    readsRegs: ["r8"],
    writesRegs: ["xmm9"],
    memKind: "read",
    memWidth: 8,
    memAlign: 1,
    flagEffect: "none",
    latency: "fixed_all",
  },
  // movlpd / movhpd: memory-only loads preserve other 64-bit half
  {
    label: "movlpd xmm0, [rdi]",
    hex: "66 0f 12 07",
    opClass: "sse_mov",
    opName: "movlpd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 8,
    memAlign: 1,
    flagEffect: "none",
    latency: "fixed_all",
  },
  {
    label: "movlpd [rdi], xmm0",
    hex: "66 0f 13 07",
    opClass: "sse_mov",
    opName: "movlpd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: [],
    memKind: "write",
    memWidth: 8,
    memAlign: 1,
    flagEffect: "none",
    latency: "fixed_all",
  },
  {
    label: "movhpd xmm0, [rdi]",
    hex: "66 0f 16 07",
    opClass: "sse_mov",
    opName: "movhpd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 8,
    memAlign: 1,
    flagEffect: "none",
    latency: "fixed_all",
  },
  {
    label: "movhpd [rdi], xmm0",
    hex: "66 0f 17 07",
    opClass: "sse_mov",
    opName: "movhpd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: [],
    memKind: "write",
    memWidth: 8,
    memAlign: 1,
    flagEffect: "none",
    latency: "fixed_all",
  },
  // movupd (align 1) / movapd (align 16)
  {
    label: "movupd xmm0, [rdi]",
    hex: "66 0f 10 07",
    opClass: "sse_mov",
    opName: "movupd",
    readsRegs: ["rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 1,
    flagEffect: "none",
    latency: "fixed_all",
  },
  {
    label: "movupd [rdi], xmm0",
    hex: "66 0f 11 07",
    opClass: "sse_mov",
    opName: "movupd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: [],
    memKind: "write",
    memWidth: 16,
    memAlign: 1,
    flagEffect: "none",
    latency: "fixed_all",
  },
  {
    label: "movapd xmm0, [rdi]",
    hex: "66 0f 28 07",
    opClass: "sse_mov",
    opName: "movapd",
    readsRegs: ["rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    flagEffect: "none",
    latency: "fixed_all",
  },
  {
    label: "movapd [rdi], xmm0",
    hex: "66 0f 29 07",
    opClass: "sse_mov",
    opName: "movapd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: [],
    memKind: "write",
    memWidth: 16,
    memAlign: 16,
    flagEffect: "none",
    latency: "fixed_all",
  },
  // bitwise companions: 16-byte aligned memory operands, full 128-bit RMW
  {
    label: "andpd xmm0, [rdi]",
    hex: "66 0f 54 07",
    opClass: "sse_bitwise",
    opName: "andpd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    flagEffect: "none",
    latency: "fixed_all",
  },
  {
    label: "andnpd xmm0, xmm1",
    hex: "66 0f 55 c1",
    opClass: "sse_bitwise",
    opName: "andnpd",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    flagEffect: "none",
    latency: "fixed_all",
  },
  {
    label: "orpd xmm0, xmm1",
    hex: "66 0f 56 c1",
    opClass: "sse_bitwise",
    opName: "orpd",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    flagEffect: "none",
    latency: "fixed_all",
  },
  {
    label: "xorpd xmm0, xmm0",
    hex: "66 0f 57 c0",
    opClass: "sse_bitwise",
    opName: "xorpd",
    readsRegs: ["xmm0", "xmm0"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    flagEffect: "none",
    latency: "fixed_all",
  },
  // ucomisd / comisd: clobber flags, write no XMM register
  {
    label: "ucomisd xmm0, xmm1",
    hex: "66 0f 2e c1",
    opClass: "sse_cmp",
    opName: "ucomisd",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: [],
    memKind: null,
    memWidth: null,
    memAlign: null,
    flagEffect: "clobber",
    latency: "variable",
  },
  {
    label: "comisd xmm0, [rdi]",
    hex: "66 0f 2f 07",
    opClass: "sse_cmp",
    opName: "comisd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: [],
    memKind: "read",
    memWidth: 8,
    memAlign: 1,
    flagEffect: "clobber",
    latency: "variable",
  },
  // scalar double arithmetic & compare
  {
    label: "addsd xmm0, xmm1",
    hex: "f2 0f 58 c1",
    opClass: "sse_arith",
    opName: "addsd",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    flagEffect: "none",
    latency: "variable",
  },
  {
    label: "subsd xmm0, [rdi]",
    hex: "f2 0f 5c 07",
    opClass: "sse_arith",
    opName: "subsd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 8,
    memAlign: 1,
    flagEffect: "none",
    latency: "variable",
  },
  {
    label: "mulsd xmm0, xmm1",
    hex: "f2 0f 59 c1",
    opClass: "sse_arith",
    opName: "mulsd",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    flagEffect: "none",
    latency: "variable",
  },
  {
    label: "divsd xmm0, xmm1",
    hex: "f2 0f 5e c1",
    opClass: "sse_arith",
    opName: "divsd",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    flagEffect: "none",
    latency: "variable",
  },
  {
    label: "sqrtsd xmm0, [rdi]",
    hex: "f2 0f 51 07",
    opClass: "sse_arith",
    opName: "sqrtsd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 8,
    memAlign: 1,
    flagEffect: "none",
    latency: "variable",
  },
  {
    label: "minsd xmm0, xmm1",
    hex: "f2 0f 5d c1",
    opClass: "sse_arith",
    opName: "minsd",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    flagEffect: "none",
    latency: "variable",
  },
  {
    label: "maxsd xmm0, xmm1",
    hex: "f2 0f 5f c1",
    opClass: "sse_arith",
    opName: "maxsd",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    flagEffect: "none",
    latency: "variable",
  },
  {
    label: "cmpsd xmm0, xmm1, 1",
    hex: "f2 0f c2 c1 01",
    opClass: "sse_cmp",
    opName: "cmpsd",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    flagEffect: "none",
    latency: "variable",
  },
  // conversions: XMM-dst (cvtsi2sd, cvtsd2ss, cvtss2sd) vs GPR-dst (cvttsd2si, cvtsd2si)
  {
    label: "cvtsi2sd xmm0, eax (32-bit)",
    hex: "f2 0f 2a c0",
    opClass: "sse_cvt",
    opName: "cvtsi2sd",
    readsRegs: ["xmm0", "rax"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    flagEffect: "none",
    latency: "variable",
  },
  {
    label: "cvtsi2sd xmm0, rax (REX.W 64-bit)",
    hex: "f2 48 0f 2a c0",
    opClass: "sse_cvt",
    opName: "cvtsi2sd",
    readsRegs: ["xmm0", "rax"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    flagEffect: "none",
    latency: "variable",
  },
  {
    label: "cvtsi2sd xmm0, dword [rdi]",
    hex: "f2 0f 2a 07",
    opClass: "sse_cvt",
    opName: "cvtsi2sd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 4,
    memAlign: 1,
    flagEffect: "none",
    latency: "variable",
  },
  {
    label: "cvtsi2sd xmm0, qword [rdi] (REX.W)",
    hex: "f2 48 0f 2a 07",
    opClass: "sse_cvt",
    opName: "cvtsi2sd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 8,
    memAlign: 1,
    flagEffect: "none",
    latency: "variable",
  },
  {
    label: "cvttsd2si eax, xmm0 (32-bit GPR dst)",
    hex: "f2 0f 2c c0",
    opClass: "sse_cvt",
    opName: "cvttsd2si",
    readsRegs: ["xmm0"],
    writesRegs: ["rax"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    flagEffect: "none",
    latency: "variable",
  },
  {
    label: "cvttsd2si rax, [rdi] (REX.W 64-bit GPR dst)",
    hex: "f2 48 0f 2c 07",
    opClass: "sse_cvt",
    opName: "cvttsd2si",
    readsRegs: ["rdi"],
    writesRegs: ["rax"],
    memKind: "read",
    memWidth: 8,
    memAlign: 1,
    flagEffect: "none",
    latency: "variable",
  },
  {
    label: "cvtsd2si rax, xmm1 (REX.W 64-bit GPR dst)",
    hex: "f2 48 0f 2d c1",
    opClass: "sse_cvt",
    opName: "cvtsd2si",
    readsRegs: ["xmm1"],
    writesRegs: ["rax"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    flagEffect: "none",
    latency: "variable",
  },
  {
    label: "cvtsd2ss xmm0, [rdi]",
    hex: "f2 0f 5a 07",
    opClass: "sse_cvt",
    opName: "cvtsd2ss",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 8,
    memAlign: 1,
    flagEffect: "none",
    latency: "variable",
  },
  {
    label: "cvtss2sd xmm0, [rdi]",
    hex: "f3 0f 5a 07",
    opClass: "sse_cvt",
    opName: "cvtss2sd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 4,
    memAlign: 1,
    flagEffect: "none",
    latency: "variable",
  },
];

test("SSE2 scalar double semantic-effect matrix: decode, oracle parity, lifter havoc, policy, and latency", () => {
  for (const row of MATRIX) {
    const bytes = hexBytes(row.hex);
    const insn = decodeOne(row.hex);
    assert.equal(insn.opClass, row.opClass, `${row.label}: opClass`);
    assert.equal(insn.opName, row.opName, `${row.label}: opName`);
    assert.deepEqual(insn.readsRegs, row.readsRegs, `${row.label}: readsRegs`);
    assert.deepEqual(insn.writesRegs, row.writesRegs, `${row.label}: writesRegs`);
    assert.equal(insn.flagEffect, row.flagEffect, `${row.label}: flagEffect`);

    if (row.memKind === null) {
      assert.equal(insn.memAccess.length, 0, `${row.label}: expected no memAccess`);
    } else {
      assert.equal(insn.memAccess.length, 1, `${row.label}: expected 1 memAccess`);
      const m = insn.memAccess[0]!;
      assert.equal(m.kind, row.memKind, `${row.label}: memKind`);
      assert.equal(m.width, row.memWidth, `${row.label}: memWidth`);
      assert.equal(m.requiredAlign, row.memAlign, `${row.label}: memAlign`);
    }

    // Dual-decoder cross-check + independent formKey agreement
    const cc = crossCheck(bytes, [insn]);
    assert.equal(cc.ok, true, `${row.label}: crossCheck failed: ${cc.ok ? "" : cc.message}`);
    const oracle = decodeWithOracle(bytes);
    assert.equal(oracle.ok, true, `${row.label}: decodeWithOracle failed`);
    if (oracle.ok) {
      assert.equal(
        deriveX64FormKeyFromDecoded(insn),
        deriveX64FormKeyFromOracle(oracle.insns[0]!),
        `${row.label}: formKey mismatch`,
      );
    }

    // Policy entry: zerolang-simd-v1, x86-64-v1, proveExact: false
    const policy = lookupX64FormPolicy(insn);
    assert.notEqual(policy, null, `${row.label}: missing policy for ${insn.formKey}`);
    assert.equal(policy?.verifyProfileMin, "zerolang-simd-v1", `${row.label}: verifyProfileMin`);
    assert.equal(policy?.requiredCpuLevel, "x86-64-v1", `${row.label}: requiredCpuLevel`);
    assert.equal(policy?.proveExact, false, `${row.label}: proveExact must stay false`);

    // Lifter: havoc tier, exact semantic field match
    const lifted = liftX64Insn(insn);
    assert.equal(lifted.tier, "havoc", `${row.label}: lifter must stay havoc`);
    assertLifterMatchesDecoder(insn, lifted);

    // Side-channel latency table classification
    const lat = lookupX64Latency(insn, "x86_64-doitm-v1");
    assert.equal(lat, row.latency, `${row.label}: latency`);
  }
});

test("negative: zerolang-leaf-v1 refuses SSE2 scalar double forms with opcode-not-allowed and requiredProfile", () => {
  const leafRejected = [
    "f2 0f 10 c1 c3", // movsd xmm0, xmm1; ret
    "f2 0f 58 c1 c3", // addsd xmm0, xmm1; ret
    "66 0f 2e c1 c3", // ucomisd xmm0, xmm1; ret
    "66 0f 57 c0 c3", // xorpd xmm0, xmm0; ret
    "f2 0f 2a c0 c3", // cvtsi2sd xmm0, eax; ret
    "f2 0f 2c c0 c3", // cvttsd2si eax, xmm0; ret
    "f3 0f 5a c1 c3", // cvtss2sd xmm0, xmm1; ret
  ];
  for (const hex of leafRejected) {
    const res = verifyLeaf(hexBytes(hex), LEAF_PROFILE);
    assert.equal(res.ok, false, `zerolang-leaf-v1 must refuse ${hex}`);
    assert.equal(res.code, "opcode-not-allowed", `${hex}: expected opcode-not-allowed`);
    assert.equal(res.requiredProfile, "zerolang-simd-v1", `${hex}: expected requiredProfile zerolang-simd-v1`);
  }
});

test("negative: illegal register-register movlpd/movhpd fail decode in both decoders", () => {
  const illegal = [
    "66 0f 12 c1", // movlpd xmm0, xmm1 (#UD)
    "66 0f 13 c1", // movlpd xmm1, xmm0 (#UD)
    "66 0f 16 c1", // movhpd xmm0, xmm1 (#UD)
    "66 0f 17 c1", // movhpd xmm1, xmm0 (#UD)
  ];
  for (const hex of illegal) {
    const bytes = hexBytes(hex);
    const prim = decodeLeaf(bytes);
    assert.equal(prim.ok, false, `primary decoder must refuse ${hex}`);
    assert.equal(prim.code, "undecodable", `${hex}: expected undecodable`);
    const orac = decodeWithOracle(bytes);
    assert.equal(orac.ok, false, `oracle decoder must refuse ${hex}`);
  }
});

test("alignment: misaligned movapd fails alignment under zerolang-simd-v1 while movupd and movsd pass", () => {
  // Guard rsi >= 24, then load from [rdi + 8] (misaligned for 16-byte aligned movapd).
  // cmp rsi, 24 (48 83 fe 18); jb out (72 <len>); <load [rdi+8]>; ret (c3)
  const misalignedMovapd = hexBytes("48 83 fe 18 72 05 66 0f 28 47 08 c3");
  const badRes = verifyLeaf(misalignedMovapd, SIMD_PROFILE);
  assert.equal(badRes.ok, false, "misaligned movapd [rdi+8] must fail alignment");
  assert.equal(badRes.code, "unaligned-memory-access");

  const unalignedMovupd = hexBytes("48 83 fe 18 72 05 66 0f 10 47 08 c3");
  const okMovupd = verifyLeaf(unalignedMovupd, SIMD_PROFILE);
  assert.equal(okMovupd.ok, true, `movupd [rdi+8] should pass: ${okMovupd.message}`);

  const unalignedMovsd = hexBytes("48 83 fe 18 72 05 f2 0f 10 47 08 c3");
  const okMovsd = verifyLeaf(unalignedMovsd, SIMD_PROFILE);
  assert.equal(okMovsd.ok, true, `movsd [rdi+8] should pass: ${okMovsd.message}`);
});

test("negative: functional prove refuses havoc float routines and side-channel refuses secret divsd/sqrtsd/addsd", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-sse2-double-"));
  try {
    const hexPath = join(dir, "fp.hex");
    // xorpd xmm0, xmm0; cvtsi2sd xmm0, rdi; addsd xmm0, xmm0; cvttsd2si rax, xmm0; ret
    writeFileSync(hexPath, "66 0f 57 c0 f2 48 0f 2a c7 f2 0f 58 c0 f2 48 0f 2c c0 c3\n", "utf8");
    const specPath = join(dir, "fp.spec.json");
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "x" } }],
      }),
      "utf8",
    );
    const proveRes = runCli([
      "--experimental=prove",
      "prove",
      "--hex",
      hexPath,
      "--spec",
      specPath,
      "--profile",
      "zerolang-simd-v1",
      "--solver",
      "none",
    ]);
    assert.equal(proveRes.status, 1, "functional prove must refuse havoc float instructions");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  // Constant-time side-channel check: secret-dependent divsd, sqrtsd, addsd must fail as variable latency.
  const runSideChannel = (bytes: readonly number[]) => {
    const contractText = JSON.stringify({
      schema: "zerolang-contract-v1",
      id: "test/sse2_ct",
      version: "1.0.0",
      target: "linux-x86_64",
      isa_profile: "zerolang-simd-v1",
      verification_mode: "self_verified",
      code_sha256: "sha256:" + createHash("sha256").update(Buffer.from(bytes)).digest("hex"),
      code_bytes: bytes.length,
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [
          {
            reg: "rdi",
            name: "p",
            kind: "ptr",
            access: "read",
            regions: ["buf"],
            span_bytes: { op: "const", value: 8 },
            align: 1,
            nullable: false,
          },
        ],
        returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
        clobbers: ["rax", "flags"],
        preserves: ["rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
        stack_bytes: 0,
        stack_align: 8,
      },
      memory: {
        side_effect_class: "pure",
        disjoint_pairs: [],
        writes_only_declared_params: true,
      },
      termination: { kind: "straight_line" },
    });
    const cJson = parseJson(contractText);
    if (!cJson.ok) throw new Error(cJson.message);
    const parsedContract = validateContract(cJson.value);
    if (!parsedContract.ok) throw new Error(JSON.stringify(parsedContract.errors));
    const parsedSpec = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        secrets: { params: [{ name: "p", scope: "pointee" }], erase: {} },
        requires: [],
        ensures: [{ op: "lit", sort: "bool", v: true }],
      }),
      contractText,
    );
    if (!parsedSpec.ok) throw new Error(parsedSpec.message);
    const verified = verifyLeafWithStates(bytes, SIMD_PROFILE, null, parsedContract.value);
    if (!verified.ok) throw new Error(verified.result.message);
    return verifySideChannelX64(
      verified.insns,
      verified.states,
      parsedSpec.spec,
      parsedContract.value,
      null,
      SIMD_PROFILE,
      "x86_64-doitm-v1",
    );
  };

  const cases: { name: string; hex: string }[] = [
    // movsd xmm0, [rdi]; divsd xmm0, xmm0; xorpd xmm0, xmm0; xor eax, eax; ret
    { name: "divsd", hex: "f2 0f 10 07 f2 0f 5e c0 66 0f 57 c0 31 c0 c3" },
    // movsd xmm0, [rdi]; sqrtsd xmm0, xmm0; xorpd xmm0, xmm0; xor eax, eax; ret
    { name: "sqrtsd", hex: "f2 0f 10 07 f2 0f 51 c0 66 0f 57 c0 31 c0 c3" },
    // movsd xmm0, [rdi]; addsd xmm0, xmm0; xorpd xmm0, xmm0; xor eax, eax; ret
    { name: "addsd", hex: "f2 0f 10 07 f2 0f 58 c0 66 0f 57 c0 31 c0 c3" },
  ];
  for (const c of cases) {
    const sc = runSideChannel(hexBytes(c.hex));
    assert.equal(sc.ok, false, `secret-dependent ${c.name} must fail constant-time check`);
    if (!sc.ok) assert.equal(sc.code, "ct-secret-var-latency", `${c.name}: expected ct-secret-var-latency`);
  }

  // Positive control: load secret into xmm0 via movsd (fixed_all), self-clear via xorpd xmm0, xmm0, return 0.
  const cleanClear = runSideChannel(hexBytes("f2 0f 10 07 66 0f 57 c0 31 c0 c3"));
  assert.equal(cleanClear.ok, true, `movsd + xorpd self-clear should pass CT + erasure: ${cleanClear.ok ? "" : cleanClear.message}`);

  // Review fix 1: public ucomisd and comisd overwrite all 6 arithmetic flags, clearing stale secret flag taint.
  // movzx eax, byte [rdi]; add eax, 1 (taints flags); mov eax, 0 (clears eax, flags stay tainted);
  // ucomisd/comisd xmm1, xmm2 (public -> clears flags); ret
  const ucomisdClear = runSideChannel(hexBytes("0f b6 07 83 c0 01 b8 00 00 00 00 66 0f 2e ca c3"));
  assert.equal(ucomisdClear.ok, true, `public ucomisd must clear stale secret flag taint: ${ucomisdClear.ok ? "" : ucomisdClear.message}`);

  const comisdClear = runSideChannel(hexBytes("0f b6 07 83 c0 01 b8 00 00 00 00 66 0f 2f ca c3"));
  assert.equal(comisdClear.ok, true, `public comisd must clear stale secret flag taint: ${comisdClear.ok ? "" : comisdClear.message}`);

  // Negative control for review fix 1: without public ucomisd/comisd, stale secret flags fail erasure;
  // and secret ucomisd/comisd fails constant-time as variable latency.
  const staleFlags = runSideChannel(hexBytes("0f b6 07 83 c0 01 b8 00 00 00 00 c3"));
  assert.equal(staleFlags.ok, false, "without ucomisd/comisd, stale secret flags must fail erasure");
  const secretUcomisd = runSideChannel(hexBytes("f2 0f 10 07 66 0f 2e c1 66 0f 57 c0 31 c0 c3"));
  assert.equal(secretUcomisd.ok, false, "secret ucomisd must fail constant-time check");
  if (!secretUcomisd.ok) assert.equal(secretUcomisd.code, "ct-secret-var-latency");

  // Review fix 2: overwriting secret xmm0 with public xmm1 via movapd or movupd clears xmm0 taint.
  // movsd xmm0, [rdi] (taints xmm0); movapd/movupd xmm0, xmm1 (public overwrite); mov eax, 0; ret
  const movapdClear = runSideChannel(hexBytes("f2 0f 10 07 66 0f 28 c1 b8 00 00 00 00 c3"));
  assert.equal(movapdClear.ok, true, `movapd with public source must clear secret xmm0 taint: ${movapdClear.ok ? "" : movapdClear.message}`);

  const movupdClear = runSideChannel(hexBytes("f2 0f 10 07 66 0f 10 c1 b8 00 00 00 00 c3"));
  assert.equal(movupdClear.ok, true, `movupd with public source must clear secret xmm0 taint: ${movupdClear.ok ? "" : movupdClear.message}`);

  // Negative control for review fix 2: partial register-register movsd xmm0, xmm1 preserves upper
  // 64 bits of secret xmm0 and MUST fail secret-erasure verification.
  const movsdPartialLeak = runSideChannel(hexBytes("f2 0f 10 07 f2 0f 10 c1 b8 00 00 00 00 c3"));
  assert.equal(movsdPartialLeak.ok, false, "register-register movsd preserves upper 64 bits and must fail erasure");
});

test("string homonym preservation: a5 (movsd) and a7 (cmpsd) stay opClass=string and enc=base", () => {
  for (const [hex, name] of [
    ["a5", "movsd"],
    ["a7", "cmpsd"],
  ] as const) {
    const insn = decodeOne(hex);
    assert.equal(insn.opClass, "string");
    assert.equal(insn.opName, name);
    const key = deriveX64FormKeyFromDecoded(insn);
    assert.equal(key.startsWith("base:"), true, `${hex} must stay base encoding, got ${key}`);
    const orac = decodeWithOracle(hexBytes(hex));
    assert.equal(orac.ok, true);
    if (orac.ok) {
      assert.equal(deriveX64FormKeyFromOracle(orac.insns[0]!), key);
    }
  }
});

const zydis = oracleBinary();
test(
  "Zydis third-decoder cross-check agrees 100% on all positive SSE2 scalar-double encodings and rejects illegal movlpd/movhpd",
  { skip: zydis.ok === false ? `Zydis not installed: ${zydis.message}` : false },
  () => {
    if (zydis.ok === false) return;
    const cases = MATRIX.map((row) => hexBytes(row.hex));
    const report = checkCases(cases);
    assert.equal(report.ok, true, report.ok ? "" : report.message);
    if (report.ok) {
      assert.deepEqual(report.batch.disagreements, [], `Zydis disagreements: ${JSON.stringify(report.batch.disagreements)}`);
    }

    const badBatch = disassemble(["66 0f 12 c1", "66 0f 13 c1", "66 0f 16 c1", "66 0f 17 c1"].map(hexBytes));
    assert.equal(badBatch.ok, true);
    if (badBatch.ok) {
      for (const item of badBatch.cases) {
        assert.equal(item.ok, false, `Zydis must reject illegal movlpd/movhpd encoding`);
      }
    }
  },
);
