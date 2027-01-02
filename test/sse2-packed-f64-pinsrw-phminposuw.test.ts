/**
 * Positive and negative tests for x86-64 SSE2 packed f64x2 (`sse_fp`, 13 forms),
 * SSE2 `pinsrw`, and SSE4.1 `phminposuw`:
 * - Semantic-effect matrix, dual-decoder cross-check, and formKey parity
 * - Profile admission (`zerolang-simd-v1`, `zerolang-simd-v2`, `zerolang-sse4-v1`, `zerolang-avx2-v1`)
 * - Fail-closed refusals (`zerolang-leaf-v1`, `zerolang-func-v2`, `zerolang-func-v3`,
 *   `zerolang-simd-v1` for `phminposuw`, `zerolang-kernel-avx512-v1`/`v2` for legacy SSE FP compute)
 * - Shadow IR (`verifyLeafIr`) parity, havoc lifting, 16-byte alignment vs 2-byte `pinsrw` alignment,
 *   memory bounds, callee-saved checks, constant-time/erasure checks, and Zydis cross-check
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
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import {
  lookupX64FlagSpec,
  lookupX64Latency,
  parseAndValidateSpec,
  verifySideChannelX64,
} from "../src/experimental/prove/index.ts";
import { crossCheck } from "../src/verify/cross-check.ts";
import { decodeLeaf, x64DecodedForms, type DecodedInsn, type FlagEffect } from "../src/verify/decode-x64.ts";
import { verifyLeaf, verifyLeafWithStates } from "../src/verify/index.ts";
import {
  deriveX64FormKeyFromDecoded,
  deriveX64FormKeyFromOracle,
  isFormDeniedByProfile,
  lookupX64FormPolicy,
} from "../src/verify/isa-policy.ts";
import {
  AVX2_PROFILE,
  FUNC_V2_PROFILE,
  FUNC_V3_PROFILE,
  KERNEL_AVX512_PROFILE,
  KERNEL_AVX512_V2_PROFILE,
  LEAF_PROFILE,
  SIMD_PROFILE,
  SIMD_V2_PROFILE,
  SSE4_PROFILE,
  SSE4_V2_PROFILE,
} from "../src/verify/isa-profile.ts";
import { assertLifterMatchesDecoder, liftX64Insn } from "../src/verify/lift-x64.ts";
import { decodeWithOracle } from "../src/verify/oracle-x64.ts";
import { verifyLeafIr } from "../src/verify/shadow-ir.ts";
import { runCli } from "./harness.ts";

function hexBytes(hex: string): number[] {
  return hex
    .trim()
    .split(/\s+/)
    .map((part) => Number.parseInt(part, 16));
}

function decodeOne(hex: string): DecodedInsn {
  const bytes = hexBytes(hex);
  const res = decodeLeaf(bytes);
  assert.equal(res.ok, true, `expected ${hex} to decode: ${res.ok ? "" : res.message}`);
  assert.equal(res.insns.length, 1, `expected 1 insn for ${hex}, got ${String(res.insns.length)}`);
  return res.insns[0] as DecodedInsn;
}

function makeBufContract(opts: {
  bytes: readonly number[];
  profile: string;
  spanBytes: number;
  align: number;
  clobbers?: readonly string[];
}): { text: string; contract: RoutineContract } {
  const text = JSON.stringify({
    schema: "zerolang-contract-v1",
    id: "test/sse2_packed_f64",
    version: "1.0.0",
    target: "linux-x86_64",
    isa_profile: opts.profile,
    verification_mode: "self_verified",
    code_sha256: "sha256:" + createHash("sha256").update(Buffer.from(opts.bytes)).digest("hex"),
    code_bytes: opts.bytes.length,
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
          span_bytes: { op: "const", value: opts.spanBytes },
          align: opts.align,
          nullable: false,
        },
      ],
      returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
      clobbers: opts.clobbers ?? ["rax", "flags"],
      preserves: [
        "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
      ],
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
  const parsed = parseJson(text);
  if (!parsed.ok) assert.fail(`parseJson failed: ${parsed.message}`);
  const validated = validateContract(parsed.value);
  if (!validated.ok) assert.fail(`validateContract failed: ${JSON.stringify(validated.errors)}`);
  return { text, contract: validated.value };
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
  immediate: number | null;
  flagEffect: FlagEffect;
  profileMin: "zerolang-simd-v1" | "zerolang-sse4-v1";
  cpuLevel: "x86-64-v1" | "x86-64-v2";
  latencyV2: "fixed_all" | "variable";
};

const MATRIX: readonly MatrixRow[] = [
  // 13 SSE2 packed f64x2 (`sse_fp`) forms
  {
    label: "unpcklpd xmm0, xmm1",
    hex: "66 0f 14 c1",
    opClass: "sse_fp",
    opName: "unpcklpd",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "fixed_all",
  },
  {
    label: "unpcklpd xmm0, [rdi]",
    hex: "66 0f 14 07",
    opClass: "sse_fp",
    opName: "unpcklpd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "fixed_all",
  },
  {
    label: "unpckhpd xmm0, xmm1",
    hex: "66 0f 15 c1",
    opClass: "sse_fp",
    opName: "unpckhpd",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "fixed_all",
  },
  {
    label: "unpckhpd xmm0, [rdi]",
    hex: "66 0f 15 07",
    opClass: "sse_fp",
    opName: "unpckhpd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "fixed_all",
  },
  {
    label: "movmskpd eax, xmm0",
    hex: "66 0f 50 c0",
    opClass: "sse_fp",
    opName: "movmskpd",
    readsRegs: ["xmm0"],
    writesRegs: ["rax"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "fixed_all",
  },
  {
    label: "movmskpd r8d, xmm9 (REX.RB)",
    hex: "66 45 0f 50 c1",
    opClass: "sse_fp",
    opName: "movmskpd",
    readsRegs: ["xmm9"],
    writesRegs: ["r8"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "fixed_all",
  },
  {
    label: "sqrtpd xmm0, xmm1",
    hex: "66 0f 51 c1",
    opClass: "sse_fp",
    opName: "sqrtpd",
    readsRegs: ["xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "variable",
  },
  {
    label: "sqrtpd xmm0, [rdi]",
    hex: "66 0f 51 07",
    opClass: "sse_fp",
    opName: "sqrtpd",
    readsRegs: ["rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "variable",
  },
  {
    label: "addpd xmm0, xmm1",
    hex: "66 0f 58 c1",
    opClass: "sse_fp",
    opName: "addpd",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "variable",
  },
  {
    label: "addpd xmm9, [r8] (REX.RB)",
    hex: "66 45 0f 58 08",
    opClass: "sse_fp",
    opName: "addpd",
    readsRegs: ["xmm9", "r8"],
    writesRegs: ["xmm9"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "variable",
  },
  {
    label: "mulpd xmm0, xmm1",
    hex: "66 0f 59 c1",
    opClass: "sse_fp",
    opName: "mulpd",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "variable",
  },
  {
    label: "mulpd xmm0, [rdi]",
    hex: "66 0f 59 07",
    opClass: "sse_fp",
    opName: "mulpd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "variable",
  },
  {
    label: "cvtpd2ps xmm0, xmm1",
    hex: "66 0f 5a c1",
    opClass: "sse_fp",
    opName: "cvtpd2ps",
    readsRegs: ["xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "variable",
  },
  {
    label: "cvtpd2ps xmm0, [rdi]",
    hex: "66 0f 5a 07",
    opClass: "sse_fp",
    opName: "cvtpd2ps",
    readsRegs: ["rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "variable",
  },
  {
    label: "subpd xmm0, xmm1",
    hex: "66 0f 5c c1",
    opClass: "sse_fp",
    opName: "subpd",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "variable",
  },
  {
    label: "subpd xmm0, [rdi]",
    hex: "66 0f 5c 07",
    opClass: "sse_fp",
    opName: "subpd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "variable",
  },
  {
    label: "minpd xmm0, xmm1",
    hex: "66 0f 5d c1",
    opClass: "sse_fp",
    opName: "minpd",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "variable",
  },
  {
    label: "minpd xmm0, [rdi]",
    hex: "66 0f 5d 07",
    opClass: "sse_fp",
    opName: "minpd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "variable",
  },
  {
    label: "divpd xmm0, xmm1",
    hex: "66 0f 5e c1",
    opClass: "sse_fp",
    opName: "divpd",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "variable",
  },
  {
    label: "divpd xmm0, [rdi]",
    hex: "66 0f 5e 07",
    opClass: "sse_fp",
    opName: "divpd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "variable",
  },
  {
    label: "maxpd xmm0, xmm1",
    hex: "66 0f 5f c1",
    opClass: "sse_fp",
    opName: "maxpd",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "variable",
  },
  {
    label: "maxpd xmm0, [rdi]",
    hex: "66 0f 5f 07",
    opClass: "sse_fp",
    opName: "maxpd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "variable",
  },
  {
    label: "cmppd xmm0, xmm1, 1",
    hex: "66 0f c2 c1 01",
    opClass: "sse_fp",
    opName: "cmppd",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    immediate: 1,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "variable",
  },
  {
    label: "cmppd xmm0, [rdi], 2",
    hex: "66 0f c2 07 02",
    opClass: "sse_fp",
    opName: "cmppd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    immediate: 2,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "variable",
  },
  {
    label: "shufpd xmm0, xmm1, 1",
    hex: "66 0f c6 c1 01",
    opClass: "sse_fp",
    opName: "shufpd",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    immediate: 1,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "fixed_all",
  },
  {
    label: "shufpd xmm0, [rdi], 3",
    hex: "66 0f c6 07 03",
    opClass: "sse_fp",
    opName: "shufpd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    immediate: 3,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "fixed_all",
  },
  // SSE2 `pinsrw`
  {
    label: "pinsrw xmm0, eax, 3",
    hex: "66 0f c4 c0 03",
    opClass: "sse_shuffle",
    opName: "pinsrw",
    readsRegs: ["xmm0", "rax"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    immediate: 3,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "fixed_all",
  },
  {
    label: "pinsrw xmm8, r9d, 7 (REX.RB)",
    hex: "66 45 0f c4 c1 07",
    opClass: "sse_shuffle",
    opName: "pinsrw",
    readsRegs: ["xmm8", "r9"],
    writesRegs: ["xmm8"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    immediate: 7,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "fixed_all",
  },
  {
    label: "pinsrw xmm0, word [rdi], 2",
    hex: "66 0f c4 07 02",
    opClass: "sse_shuffle",
    opName: "pinsrw",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 2,
    memAlign: 1,
    immediate: 2,
    flagEffect: "none",
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    latencyV2: "fixed_all",
  },
  // SSE4.1 `phminposuw`
  {
    label: "phminposuw xmm0, xmm1",
    hex: "66 0f 38 41 c1",
    opClass: "sse_arith",
    opName: "phminposuw",
    readsRegs: ["xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: null,
    memAlign: null,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    latencyV2: "fixed_all",
  },
  {
    label: "phminposuw xmm0, [rdi]",
    hex: "66 0f 38 41 07",
    opClass: "sse_arith",
    opName: "phminposuw",
    readsRegs: ["rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    latencyV2: "fixed_all",
  },
  {
    label: "phminposuw xmm10, [r11] (REX.RB)",
    hex: "66 45 0f 38 41 13",
    opClass: "sse_arith",
    opName: "phminposuw",
    readsRegs: ["r11"],
    writesRegs: ["xmm10"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    immediate: null,
    flagEffect: "none",
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    latencyV2: "fixed_all",
  },
];

test("semantic-effect matrix: all 13 sse_fp forms, pinsrw, and phminposuw match decoder, oracle, policy, lifter, and CT tables", () => {
  const catalogKeys = new Set(x64DecodedForms().map((f) => `${f.opClass}:${f.opName}:${f.countForm}`));

  for (const row of MATRIX) {
    const bytes = hexBytes(row.hex);
    const insn = decodeOne(row.hex);
    assert.equal(insn.opClass, row.opClass, `${row.label}: opClass`);
    assert.equal(insn.opName, row.opName, `${row.label}: opName`);
    assert.deepEqual(insn.readsRegs, row.readsRegs, `${row.label}: readsRegs`);
    assert.deepEqual(insn.writesRegs, row.writesRegs, `${row.label}: writesRegs`);
    assert.equal(insn.flagEffect, row.flagEffect, `${row.label}: flagEffect`);
    assert.equal(insn.immediate, row.immediate, `${row.label}: immediate`);

    if (row.memKind === null) {
      assert.equal(insn.memAccess.length, 0, `${row.label}: expected no memAccess`);
    } else {
      assert.equal(insn.memAccess.length, 1, `${row.label}: expected 1 memAccess`);
      const m = insn.memAccess[0]!;
      assert.equal(m.kind, row.memKind, `${row.label}: mem kind`);
      assert.equal(m.width, row.memWidth, `${row.label}: mem width`);
      assert.equal(m.requiredAlign, row.memAlign, `${row.label}: mem requiredAlign`);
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

    // Policy entry
    const policy = lookupX64FormPolicy(insn);
    assert.notEqual(policy, null, `${row.label}: missing policy for ${insn.formKey}`);
    assert.equal(policy?.verifyProfileMin, row.profileMin, `${row.label}: verifyProfileMin`);
    assert.equal(policy?.requiredCpuLevel, row.cpuLevel, `${row.label}: requiredCpuLevel`);
    assert.equal(policy?.proveExact, false, `${row.label}: proveExact must stay false`);
    assert.equal(policy?.ctEligible, true, `${row.label}: ctEligible`);

    // Lifter: havoc tier, exact semantic field match
    const lifted = liftX64Insn(insn);
    assert.equal(lifted.tier, "havoc", `${row.label}: lifter must stay havoc`);
    assertLifterMatchesDecoder(insn, lifted);

    // Decoded form catalog + side-channel latency & flag specs
    assert.equal(
      catalogKeys.has(`${row.opClass}:${row.opName}:any`),
      true,
      `${row.label}: missing from x64DecodedForms()`,
    );
    assert.equal(lookupX64Latency(insn, "x86_64-doitm-v2"), row.latencyV2, `${row.label}: doitm-v2 latency`);
    if (row.profileMin === "zerolang-simd-v1") {
      assert.equal(lookupX64Latency(insn, "x86_64-doitm-v1"), row.latencyV2, `${row.label}: doitm-v1 latency`);
    }
    assert.notEqual(lookupX64FlagSpec(insn), null, `${row.label}: missing flag spec`);
  }

  // Fail-closed: synthetic memory form of movmskpd has no policy entry.
  const syntheticMovmskpdMem: DecodedInsn = {
    ...decodeOne("66 0f 50 c0"),
    formKey: undefined,
    memAccess: [{ kind: "read", base: "rdi", index: null, scale: 1, disp: 0, width: 16, ripRelative: false }],
  };
  assert.equal(deriveX64FormKeyFromDecoded(syntheticMovmskpdMem), "sse:movmskpd:mem");
  assert.equal(lookupX64FormPolicy(syntheticMovmskpdMem), null, "sse:movmskpd:mem must fail closed");
});

test("positive: verifyLeaf and verifyLeafIr admit all 14 SSE2 forms under simd-v1/v2 and phminposuw under sse4-v1/v2/avx2-v1", () => {
  // All 13 sse_fp reg forms + pinsrw reg form + ret
  const sse2RegProg = hexBytes(
    "66 0f 14 c1 " +     // unpcklpd xmm0, xmm1
    "66 0f 15 c1 " +     // unpckhpd xmm0, xmm1
    "66 0f 51 c1 " +     // sqrtpd xmm0, xmm1
    "66 0f 58 c1 " +     // addpd xmm0, xmm1
    "66 0f 59 c1 " +     // mulpd xmm0, xmm1
    "66 0f 5a c1 " +     // cvtpd2ps xmm0, xmm1
    "66 0f 5c c1 " +     // subpd xmm0, xmm1
    "66 0f 5d c1 " +     // minpd xmm0, xmm1
    "66 0f 5e c1 " +     // divpd xmm0, xmm1
    "66 0f 5f c1 " +     // maxpd xmm0, xmm1
    "66 0f c2 c1 01 " +  // cmppd xmm0, xmm1, 1
    "66 0f c6 c1 01 " +  // shufpd xmm0, xmm1, 1
    "66 0f c4 c0 02 " +  // pinsrw xmm0, eax, 2
    "66 0f 50 c0 " +     // movmskpd eax, xmm0
    "c3",                // ret
  );
  for (const profile of [SIMD_PROFILE, SIMD_V2_PROFILE, SSE4_PROFILE, AVX2_PROFILE]) {
    const res = verifyLeaf(sse2RegProg, profile);
    assert.equal(res.ok, true, `${profile.id} must accept SSE2 packed f64 + pinsrw: ${res.message}`);
    const irRes = verifyLeafIr(sse2RegProg, profile);
    assert.equal(irRes.ok, true, `${profile.id} verifyLeafIr must accept SSE2 packed f64 + pinsrw: ${irRes.message}`);
  }

  // Aligned 16-byte memory forms of SSE2 packed f64 + 2-byte pinsrw [rdi+1] under a 16-byte aligned contract
  const sse2MemProg = hexBytes(
    "66 0f 58 07 " +     // addpd xmm0, [rdi]
    "66 0f c2 07 01 " +  // cmppd xmm0, [rdi], 1
    "66 0f c6 07 02 " +  // shufpd xmm0, [rdi], 2
    "66 0f c4 47 01 00 " + // pinsrw xmm0, word [rdi+1], 0 (2-byte unaligned load allowed!)
    "31 c0 " +           // xor eax, eax
    "c3",                // ret
  );
  const { contract: simdContract } = makeBufContract({
    bytes: sse2MemProg,
    profile: "zerolang-simd-v1",
    spanBytes: 16,
    align: 16,
  });
  const memOk = verifyLeaf(sse2MemProg, SIMD_PROFILE, null, simdContract);
  assert.equal(memOk.ok, true, `aligned SSE2 packed f64 + unaligned pinsrw m16 must pass: ${memOk.message}`);
  const memIrOk = verifyLeafIr(sse2MemProg, SIMD_PROFILE, null, simdContract);
  assert.equal(memIrOk.ok, true, `verifyLeafIr aligned SSE2 packed f64 + pinsrw must pass: ${memIrOk.message}`);

  // phminposuw reg + aligned mem under sse4-v1 / sse4-v2 / avx2-v1
  const phminProg = hexBytes(
    "66 0f 38 41 c1 " +  // phminposuw xmm0, xmm1
    "66 0f 38 41 07 " +  // phminposuw xmm0, [rdi]
    "31 c0 " +           // xor eax, eax
    "c3",                // ret
  );
  for (const profile of [SSE4_PROFILE, SSE4_V2_PROFILE, AVX2_PROFILE]) {
    const { contract } = makeBufContract({
      bytes: phminProg,
      profile: profile.id,
      spanBytes: 16,
      align: 16,
    });
    const res = verifyLeaf(phminProg, profile, null, contract);
    assert.equal(res.ok, true, `${profile.id} must accept phminposuw: ${res.message}`);
    const irRes = verifyLeafIr(phminProg, profile, null, contract);
    assert.equal(irRes.ok, true, `${profile.id} verifyLeafIr must accept phminposuw: ${irRes.message}`);
  }
});

test("negative: profile refusals for leaf-v1, func-v2, func-v3, simd-v1 (phminposuw), and kernel-avx512-v1/v2 (legacy SSE FP)", () => {
  const simdRequired = [
    "66 0f 14 c1 c3",     // unpcklpd
    "66 0f 15 c1 c3",     // unpckhpd
    "66 0f 50 c0 c3",     // movmskpd
    "66 0f 51 c1 c3",     // sqrtpd
    "66 0f 58 c1 c3",     // addpd
    "66 0f 59 c1 c3",     // mulpd
    "66 0f 5a c1 c3",     // cvtpd2ps
    "66 0f 5c c1 c3",     // subpd
    "66 0f 5d c1 c3",     // minpd
    "66 0f 5e c1 c3",     // divpd
    "66 0f 5f c1 c3",     // maxpd
    "66 0f c2 c1 01 c3",  // cmppd
    "66 0f c6 c1 01 c3",  // shufpd
    "66 0f c4 c0 01 c3",  // pinsrw
  ];
  for (const hex of simdRequired) {
    for (const profile of [LEAF_PROFILE, FUNC_V2_PROFILE, FUNC_V3_PROFILE]) {
      const res = verifyLeaf(hexBytes(hex), profile);
      assert.equal(res.ok, false, `${profile.id} must refuse ${hex}`);
      assert.equal(res.code, "opcode-not-allowed", `${profile.id} ${hex}: expected opcode-not-allowed`);
      assert.equal(res.requiredProfile, "zerolang-simd-v1", `${profile.id} ${hex}: expected requiredProfile zerolang-simd-v1`);
    }
  }

  // phminposuw refused below sse4-v1 with requiredProfile zerolang-sse4-v1
  const phminBytes = hexBytes("66 0f 38 41 c1 c3");
  for (const profile of [LEAF_PROFILE, FUNC_V2_PROFILE, FUNC_V3_PROFILE, SIMD_PROFILE, SIMD_V2_PROFILE]) {
    const res = verifyLeaf(phminBytes, profile);
    assert.equal(res.ok, false, `${profile.id} must refuse phminposuw`);
    assert.equal(res.code, "opcode-not-allowed", `${profile.id}: expected opcode-not-allowed`);
    assert.equal(res.requiredProfile, "zerolang-sse4-v1", `${profile.id}: expected requiredProfile zerolang-sse4-v1`);
  }

  // kernel-avx512-v1 and v2 deny legacy SSE2 packed FP compute/compare/convert forms
  const kernelDenied = [
    ["sse:addpd:reg", "66 0f 58 c1 c3"],
    ["sse:subpd:reg", "66 0f 5c c1 c3"],
    ["sse:mulpd:reg", "66 0f 59 c1 c3"],
    ["sse:divpd:reg", "66 0f 5e c1 c3"],
    ["sse:sqrtpd:reg", "66 0f 51 c1 c3"],
    ["sse:minpd:reg", "66 0f 5d c1 c3"],
    ["sse:maxpd:reg", "66 0f 5f c1 c3"],
    ["sse:cmppd:reg", "66 0f c2 c1 01 c3"],
    ["sse:cvtpd2ps:reg", "66 0f 5a c1 c3"],
  ] as const;
  for (const [formKey, hex] of kernelDenied) {
    assert.equal(isFormDeniedByProfile("zerolang-kernel-avx512-v1", formKey), true, `v1 must deny ${formKey}`);
    assert.equal(isFormDeniedByProfile("zerolang-kernel-avx512-v2", formKey), true, `v2 must deny ${formKey}`);
    const memFormKey = formKey.replace(/:reg$/, ":mem");
    assert.equal(isFormDeniedByProfile("zerolang-kernel-avx512-v1", memFormKey), true, `v1 must deny ${memFormKey}`);
    assert.equal(isFormDeniedByProfile("zerolang-kernel-avx512-v2", memFormKey), true, `v2 must deny ${memFormKey}`);
    for (const kp of [KERNEL_AVX512_PROFILE, KERNEL_AVX512_V2_PROFILE]) {
      const bytes = hexBytes(hex);
      const res = verifyLeaf(bytes, kp);
      assert.equal(res.ok, false, `${kp.id} must refuse ${formKey}`);
      assert.equal(res.code, "opcode-not-allowed", `${kp.id} ${formKey}: expected opcode-not-allowed`);
      const resIr = verifyLeafIr(bytes, kp);
      assert.equal(resIr.ok, false, `${kp.id} (IR) must refuse ${formKey}`);
      assert.equal(resIr.code, "opcode-not-allowed", `${kp.id} (IR) ${formKey}: expected opcode-not-allowed`);
    }
  }

  // Explicit memory-operand `divpd xmm0, [rdi]` refusal under both kernel-avx512 profiles (main + IR)
  const divpdMemBytes = hexBytes("66 0f 5e 07 31 c0 c3");
  for (const kp of [KERNEL_AVX512_PROFILE, KERNEL_AVX512_V2_PROFILE]) {
    const { contract } = makeBufContract({ bytes: divpdMemBytes, profile: kp.id, spanBytes: 32, align: 16 });
    const res = verifyLeaf(divpdMemBytes, kp, null, contract);
    assert.equal(res.ok, false, `${kp.id} must refuse sse:divpd:mem`);
    assert.equal(res.code, "opcode-not-allowed", `${kp.id} sse:divpd:mem: expected opcode-not-allowed`);
    const resIr = verifyLeafIr(divpdMemBytes, kp, null, contract);
    assert.equal(resIr.ok, false, `${kp.id} (IR) must refuse sse:divpd:mem`);
    assert.equal(resIr.code, "opcode-not-allowed", `${kp.id} (IR) sse:divpd:mem: expected opcode-not-allowed`);
  }
});

test("negative: alignment, out-of-bounds, callee-saved clobber, and illegal encodings fail closed", () => {
  // 1. Misaligned 16-byte memory accesses (`[rdi + 8]` with 16-byte aligned rdi) fail alignment.
  const misalignedCases: readonly { name: string; hex: string; profile: typeof SIMD_PROFILE }[] = [
    { name: "addpd [rdi+8]", hex: "66 0f 58 47 08 31 c0 c3", profile: SIMD_PROFILE },
    { name: "sqrtpd [rdi+8]", hex: "66 0f 51 47 08 31 c0 c3", profile: SIMD_PROFILE },
    { name: "cvtpd2ps [rdi+8]", hex: "66 0f 5a 47 08 31 c0 c3", profile: SIMD_PROFILE },
    { name: "shufpd [rdi+8], 1", hex: "66 0f c6 47 08 01 31 c0 c3", profile: SIMD_PROFILE },
    { name: "phminposuw [rdi+8]", hex: "66 0f 38 41 47 08 31 c0 c3", profile: SSE4_PROFILE },
  ];
  for (const c of misalignedCases) {
    const bytes = hexBytes(c.hex);
    const { contract } = makeBufContract({ bytes, profile: c.profile.id, spanBytes: 32, align: 16 });
    const res = verifyLeaf(bytes, c.profile, null, contract);
    assert.equal(res.ok, false, `misaligned ${c.name} must fail alignment`);
    assert.equal(res.code, "unaligned-memory-access", `${c.name}: expected unaligned-memory-access, got ${res.code}`);
  }

  // 2. Out-of-bounds memory accesses fail bounds check.
  const oobCases: readonly { name: string; hex: string; profile: typeof SIMD_PROFILE; span: number }[] = [
    { name: "addpd [rdi+16] with span 16", hex: "66 0f 58 47 10 31 c0 c3", profile: SIMD_PROFILE, span: 16 },
    { name: "pinsrw [rdi+15], 0 with span 16", hex: "66 0f c4 47 0f 00 31 c0 c3", profile: SIMD_PROFILE, span: 16 },
    { name: "phminposuw [rdi+16] with span 16", hex: "66 0f 38 41 47 10 31 c0 c3", profile: SSE4_PROFILE, span: 16 },
  ];
  for (const c of oobCases) {
    const bytes = hexBytes(c.hex);
    const { contract } = makeBufContract({ bytes, profile: c.profile.id, spanBytes: c.span, align: 16 });
    const res = verifyLeaf(bytes, c.profile, null, contract);
    assert.equal(res.ok, false, `OOB ${c.name} must fail bounds`);
    assert.equal(res.code, "illegal-memory-access", `${c.name}: expected illegal-memory-access, got ${res.code}`);
  }

  // 3. Callee-saved clobber via movmskpd ebx, xmm0 (66 0f 50 d8; ret) fails closed.
  const badClobber = verifyLeaf(hexBytes("66 0f 50 d8 c3"), SIMD_PROFILE);
  assert.equal(badClobber.ok, false, "movmskpd ebx, xmm0 without saving rbx must fail");
  assert.equal(badClobber.code, "stack-imbalance");
  assert.ok(badClobber.message.includes("rbx"), `expected message to name rbx, got: ${badClobber.message}`);

  // 4. Illegal encodings refused by both primary and oracle decoders.
  const illegalEncodings = [
    "66 0f 50 07",       // movmskpd eax, [rdi] (#UD memory source)
    "66 48 0f c4 c0 01", // REX.W on pinsrw
    "66 48 0f 38 41 c1", // REX.W on phminposuw
    "66 0f c2 c1",       // cmppd missing imm8
    "66 0f c6 c1",       // shufpd missing imm8
    "66 0f c4 c0",       // pinsrw missing imm8
  ];
  for (const hex of illegalEncodings) {
    const b = hexBytes(hex);
    assert.equal(decodeLeaf(b).ok, false, `primary must refuse illegal encoding ${hex}`);
    assert.equal(decodeWithOracle(b).ok, false, `oracle must refuse illegal encoding ${hex}`);
  }
});

test("functional prove refuses havoc packed f64/pinsrw/phminposuw, and side-channel checks CT + erasure", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-sse2-packed-f64-"));
  try {
    const specPath = join(dir, "spec.json");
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
    const havocCases: readonly [string, string, string][] = [
      ["addpd.hex", "66 0f 58 c1 31 c0 c3\n", "zerolang-simd-v1"],
      ["pinsrw.hex", "66 0f c4 c0 01 31 c0 c3\n", "zerolang-simd-v1"],
      ["phminposuw.hex", "66 0f 38 41 c1 31 c0 c3\n", "zerolang-sse4-v1"],
    ];
    for (const [fname, hex, profile] of havocCases) {
      const hexPath = join(dir, fname);
      writeFileSync(hexPath, hex, "utf8");
      const res = runCli([
        "--experimental=prove",
        "prove",
        "--hex",
        hexPath,
        "--spec",
        specPath,
        "--profile",
        profile,
        "--solver",
        "none",
      ]);
      assert.equal(res.status, 1, `functional prove must refuse havoc ${fname}`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  const runSideChannel = (
    bytes: readonly number[],
    profile: typeof SIMD_PROFILE,
    model: "x86_64-doitm-v1" | "x86_64-doitm-v2",
  ) => {
    const { text, contract } = makeBufContract({
      bytes,
      profile: profile.id,
      spanBytes: 16,
      align: 16,
    });
    const parsedSpec = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        secrets: { params: [{ name: "p", scope: "pointee" }], erase: {} },
        requires: [],
        ensures: [{ op: "lit", sort: "bool", v: true }],
      }),
      text,
    );
    if (!parsedSpec.ok) assert.fail(`parseAndValidateSpec failed: ${parsedSpec.message}`);
    const verified = verifyLeafWithStates(bytes, profile, null, contract);
    if (!verified.ok) assert.fail(`verifyLeafWithStates failed: ${verified.result.message}`);
    return verifySideChannelX64(
      verified.insns,
      verified.states,
      parsedSpec.spec,
      contract,
      null,
      profile,
      model,
    );
  };

  // Variable-latency packed FP ops on secret xmm0 must fail with ct-secret-var-latency.
  for (const [name, hex] of [
    ["addpd", "66 0f 28 07 66 0f 58 c0 66 0f 57 c0 31 c0 c3"],
    ["divpd", "66 0f 28 07 66 0f 5e c0 66 0f 57 c0 31 c0 c3"],
    ["sqrtpd", "66 0f 28 07 66 0f 51 c0 66 0f 57 c0 31 c0 c3"],
    ["cmppd", "66 0f 28 07 66 0f c2 c0 00 66 0f 57 c0 31 c0 c3"],
    ["cvtpd2ps", "66 0f 28 07 66 0f 5a c0 66 0f 57 c0 31 c0 c3"],
  ] as const) {
    const sc = runSideChannel(hexBytes(hex), SIMD_PROFILE, "x86_64-doitm-v1");
    assert.equal(sc.ok, false, `secret ${name} must fail CT`);
    if (!sc.ok) assert.equal(sc.code, "ct-secret-var-latency", `${name}: expected ct-secret-var-latency`);
  }

  // Positive fixed_all controls: shufpd/unpcklpd/movmskpd + self-clear pass CT & erasure.
  const fixedOk = runSideChannel(
    hexBytes("66 0f 28 07 66 0f c6 c0 01 66 0f 14 c0 66 0f 50 c0 66 0f 57 c0 31 c0 c3"),
    SIMD_PROFILE,
    "x86_64-doitm-v1",
  );
  assert.equal(fixedOk.ok, true, `fixed_all packed shufpd/unpcklpd/movmskpd + clear must pass: ${fixedOk.ok ? "" : fixedOk.message}`);

  // pinsrw is a partial lane-0 write: inserting a public word into secret xmm0 MUST NOT clear xmm0 taint.
  // movapd xmm0, [rdi] (secret); xor eax, eax (public); pinsrw xmm0, eax, 0; ret -> fails erasure!
  const pinsrwPartialLeak = runSideChannel(
    hexBytes("66 0f 28 07 31 c0 66 0f c4 c0 00 c3"),
    SIMD_PROFILE,
    "x86_64-doitm-v1",
  );
  assert.equal(pinsrwPartialLeak.ok, false, "pinsrw preserves 112 bits of secret xmm0 and must fail erasure");

  // phminposuw is fixed_all under x86_64-doitm-v2 and overwrites full lane 0 (zeros bits 127:19):
  // movapd xmm0, [rdi] (secret); phminposuw xmm0, xmm1 (public overwrite); xor eax, eax; ret -> passes!
  const phminClear = runSideChannel(
    hexBytes("66 0f 28 07 66 0f 38 41 c1 31 c0 c3"),
    SSE4_PROFILE,
    "x86_64-doitm-v2",
  );
  assert.equal(phminClear.ok, true, `public phminposuw under doitm-v2 must pass CT + clear xmm0: ${phminClear.ok ? "" : phminClear.message}`);

  // phminposuw on secret source + self-clear under doitm-v2 passes CT (Intel ID 768547: PHMINPOSUW 0x41).
  const phminSecret = runSideChannel(
    hexBytes("66 0f 38 41 07 66 0f 57 c0 31 c0 c3"),
    SSE4_PROFILE,
    "x86_64-doitm-v2",
  );
  assert.equal(phminSecret.ok, true, `secret phminposuw + xorpd clear must pass doitm-v2: ${phminSecret.ok ? "" : phminSecret.message}`);
});

const zydis = oracleBinary();
test(
  "Zydis third-decoder cross-check agrees 100% on all 15 forms and rejects illegal movmskpd mem",
  { skip: zydis.ok === false ? `Zydis not installed: ${zydis.message}` : false },
  () => {
    if (zydis.ok === false) return;
    const cases = MATRIX.map((row) => hexBytes(row.hex));
    const report = checkCases(cases);
    assert.equal(report.ok, true, report.ok ? "" : report.message);
    if (report.ok) {
      assert.deepEqual(
        report.batch.disagreements,
        [],
        `Zydis disagreements: ${JSON.stringify(report.batch.disagreements)}`,
      );
    }

    const badBatch = disassemble(["66 0f 50 07"].map(hexBytes));
    assert.equal(badBatch.ok, true);
    if (badBatch.ok) {
      for (const item of badBatch.cases) {
        assert.equal(item.ok, false, "Zydis must reject illegal movmskpd memory operand");
      }
    }
  },
);
