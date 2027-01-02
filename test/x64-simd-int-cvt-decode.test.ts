/**
 * Comprehensive verification matrix for x86-64 SSE2, SSSE3, SSE4.1, AVX2, and F16C
 * integer, extract/insert, blend, rounding, widening, permute, and conversion ops:
 *   - Primary decoder (`decode-x64.ts`) semantic fields (`opClass`, `opName`, register sets,
 *     implicit `xmm0` read on `pblendvb`, `ctrlReg` on `vpblendvb`, memory kind/width/alignment,
 *     immediate, `flagEffect`).
 *   - Independent second decoder (`oracle-x64.ts`) + `crossCheck` + independent `formKey`.
 *   - Policy table (`isa-policy-x64-simd.ts`), profile gating (`simd-v1`, `sse4-v1`, `avx2-v1`,
 *     `kernel-avx512-v1` legacy SSE FP denial), CPU level + raw byte scanner lockstep.
 *   - Two-tier lifter (`lift-x64.ts`) havoc tier + `assertLifterMatchesDecoder`.
 *   - Side-channel latency (`tables-x64.ts`) + flag specs.
 *   - Negative tests: lower-profile refusals, architecturally invalid encodings rejected by both
 *     decoders, truncated immediates, and 16-byte alignment enforcement on legacy SSE memory ops.
 *   - Zydis third-decoder cross-check on every positive encoding (when libzydis is installed).
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { checkCases } from "../scripts/third-decoder/check.ts";
import { disassemble, oracleBinary } from "../scripts/third-decoder/oracle.ts";
import { X86_64_ARCH } from "../src/arch/descriptor.ts";
import {
  lookupX64FlagSpec,
  lookupX64Latency,
} from "../src/experimental/prove/side-channel/tables-x64.ts";
import type { LatencyVerdict } from "../src/experimental/prove/side-channel/types.ts";
import { crossCheck } from "../src/verify/cross-check.ts";
import { decodeLeaf, type DecodedInsn } from "../src/verify/decode-x64.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import {
  deriveX64FormKeyFromDecoded,
  deriveX64FormKeyFromOracle,
  lookupX64FormPolicy,
  maxRequiredCpuLevel,
  scanX64RequiredIsaBytes,
} from "../src/verify/isa-policy.ts";
import {
  AVX2_PROFILE,
  KERNEL_AVX512_PROFILE,
  LEAF_PROFILE,
  SIMD_PROFILE,
  SSE4_PROFILE,
  type LeafProfile,
} from "../src/verify/isa-profile.ts";
import { assertLifterMatchesDecoder, liftX64Insn } from "../src/verify/lift-x64.ts";
import { decodeWithOracle } from "../src/verify/oracle-x64.ts";

function hexBytes(hex: string): number[] {
  return hex
    .trim()
    .split(/\s+/)
    .map((b) => Number.parseInt(b, 16));
}

function decodeOne(hex: string): DecodedInsn {
  const res = decodeLeaf(hexBytes(hex));
  assert.equal(res.ok, true, `decodeLeaf failed for "${hex}": ${res.ok ? "" : res.message}`);
  assert.equal(res.insns.length, 1, `expected 1 insn for "${hex}", got ${String(res.insns.length)}`);
  return res.insns[0]!;
}

type MatrixRow = {
  readonly label: string;
  readonly hex: string;
  readonly opClass: string;
  readonly opName: string;
  readonly readsRegs: readonly string[];
  readonly writesRegs: readonly string[];
  readonly ctrlReg?: string;
  readonly imm?: number | null;
  readonly memKind: "read" | "write" | null;
  readonly memWidth: number;
  readonly memAlign: 1 | 16;
  readonly profileMin: "zerolang-simd-v1" | "zerolang-sse4-v1" | "zerolang-avx2-v1";
  readonly cpuLevel: "x86-64-v1" | "x86-64-v2" | "x86-64-v3";
  readonly doitmV2: LatencyVerdict;
  readonly noMul?: LatencyVerdict;
};

const MATRIX: readonly MatrixRow[] = [
  // ---- SSE2 integer multiply/average (x86-64-v1, zerolang-simd-v1) ----
  {
    label: "pavgb xmm0, xmm1",
    hex: "66 0f e0 c1",
    opClass: "sse_arith",
    opName: "pavgb",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "pavgb xmm0, [rdi]",
    hex: "66 0f e0 07",
    opClass: "sse_arith",
    opName: "pavgb",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "pavgw xmm0, xmm1",
    hex: "66 0f e3 c1",
    opClass: "sse_arith",
    opName: "pavgw",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "pmulhuw xmm0, xmm1",
    hex: "66 0f e4 c1",
    opClass: "sse_arith",
    opName: "pmulhuw",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    doitmV2: "fixed_all",
    noMul: "variable",
  },
  {
    label: "pmulhw xmm0, [rdi]",
    hex: "66 0f e5 07",
    opClass: "sse_arith",
    opName: "pmulhw",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    doitmV2: "fixed_all",
    noMul: "variable",
  },
  {
    label: "pmaddwd xmm0, xmm1",
    hex: "66 0f f5 c1",
    opClass: "sse_arith",
    opName: "pmaddwd",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    doitmV2: "fixed_all",
    noMul: "variable",
  },
  {
    label: "pmaddwd xmm0, [rdi]",
    hex: "66 0f f5 07",
    opClass: "sse_arith",
    opName: "pmaddwd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    doitmV2: "fixed_all",
    noMul: "variable",
  },
  {
    label: "pextrw eax, xmm1, 2 (SSE2)",
    hex: "66 0f c5 c1 02",
    opClass: "sse_shuffle",
    opName: "pextrw",
    readsRegs: ["xmm1"],
    writesRegs: ["rax"],
    imm: 2,
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "pextrw r8d, xmm9, 7 (SSE2 REX.RB)",
    hex: "66 45 0f c5 c1 07",
    opClass: "sse_shuffle",
    opName: "pextrw",
    readsRegs: ["xmm9"],
    writesRegs: ["r8"],
    imm: 7,
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },

  // ---- SSE2 packed conversions (x86-64-v1, zerolang-simd-v1) ----
  {
    label: "cvtps2pd xmm0, xmm1",
    hex: "0f 5a c1",
    opClass: "sse_cvt",
    opName: "cvtps2pd",
    readsRegs: ["xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    doitmV2: "variable",
    noMul: "variable",
  },
  {
    label: "cvtps2pd xmm0, qword ptr [rdi]",
    hex: "0f 5a 07",
    opClass: "sse_cvt",
    opName: "cvtps2pd",
    readsRegs: ["rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 8,
    memAlign: 1,
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    doitmV2: "variable",
    noMul: "variable",
  },
  {
    label: "cvtdq2pd xmm0, xmm1",
    hex: "f3 0f e6 c1",
    opClass: "sse_cvt",
    opName: "cvtdq2pd",
    readsRegs: ["xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    doitmV2: "variable",
    noMul: "variable",
  },
  {
    label: "cvtdq2pd xmm0, qword ptr [rdi]",
    hex: "f3 0f e6 07",
    opClass: "sse_cvt",
    opName: "cvtdq2pd",
    readsRegs: ["rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 8,
    memAlign: 1,
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    doitmV2: "variable",
    noMul: "variable",
  },
  {
    label: "cvtpd2dq xmm0, xmm1",
    hex: "f2 0f e6 c1",
    opClass: "sse_cvt",
    opName: "cvtpd2dq",
    readsRegs: ["xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    doitmV2: "variable",
    noMul: "variable",
  },
  {
    label: "cvtpd2dq xmm0, [rdi]",
    hex: "f2 0f e6 07",
    opClass: "sse_cvt",
    opName: "cvtpd2dq",
    readsRegs: ["rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    doitmV2: "variable",
    noMul: "variable",
  },
  {
    label: "cvttpd2dq xmm0, xmm1",
    hex: "66 0f e6 c1",
    opClass: "sse_cvt",
    opName: "cvttpd2dq",
    readsRegs: ["xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    doitmV2: "variable",
    noMul: "variable",
  },
  {
    label: "cvttpd2dq xmm0, [rdi]",
    hex: "66 0f e6 07",
    opClass: "sse_cvt",
    opName: "cvttpd2dq",
    readsRegs: ["rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    profileMin: "zerolang-simd-v1",
    cpuLevel: "x86-64-v1",
    doitmV2: "variable",
    noMul: "variable",
  },

  // ---- SSSE3 / SSE4.1 (x86-64-v2, zerolang-sse4-v1) ----
  {
    label: "pmulhrsw xmm0, xmm1",
    hex: "66 0f 38 0b c1",
    opClass: "sse_arith",
    opName: "pmulhrsw",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "fixed_all",
  },
  {
    label: "pmulhrsw xmm0, [rdi]",
    hex: "66 0f 38 0b 07",
    opClass: "sse_arith",
    opName: "pmulhrsw",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "fixed_all",
  },
  {
    label: "pblendvb xmm1, xmm2 (implicit xmm0)",
    hex: "66 0f 38 10 ca",
    opClass: "sse_shuffle",
    opName: "pblendvb",
    readsRegs: ["xmm1", "xmm2", "xmm0"],
    writesRegs: ["xmm1"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "fixed_all",
  },
  {
    label: "pblendvb xmm1, [rdi] (implicit xmm0)",
    hex: "66 0f 38 10 0f",
    opClass: "sse_shuffle",
    opName: "pblendvb",
    readsRegs: ["xmm1", "rdi", "xmm0"],
    writesRegs: ["xmm1"],
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "fixed_all",
  },
  {
    label: "roundps xmm0, xmm1, 0",
    hex: "66 0f 3a 08 c1 00",
    opClass: "sse_cvt",
    opName: "roundps",
    readsRegs: ["xmm1"],
    writesRegs: ["xmm0"],
    imm: 0,
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "variable",
  },
  {
    label: "roundps xmm0, [rdi], 1",
    hex: "66 0f 3a 08 07 01",
    opClass: "sse_cvt",
    opName: "roundps",
    readsRegs: ["rdi"],
    writesRegs: ["xmm0"],
    imm: 1,
    memKind: "read",
    memWidth: 16,
    memAlign: 16,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "variable",
  },
  {
    label: "roundpd xmm0, xmm1, 2",
    hex: "66 0f 3a 09 c1 02",
    opClass: "sse_cvt",
    opName: "roundpd",
    readsRegs: ["xmm1"],
    writesRegs: ["xmm0"],
    imm: 2,
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "variable",
  },
  {
    label: "roundss xmm0, xmm1, 3",
    hex: "66 0f 3a 0a c1 03",
    opClass: "sse_cvt",
    opName: "roundss",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    imm: 3,
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "variable",
  },
  {
    label: "roundss xmm0, dword ptr [rdi], 3",
    hex: "66 0f 3a 0a 07 03",
    opClass: "sse_cvt",
    opName: "roundss",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    imm: 3,
    memKind: "read",
    memWidth: 4,
    memAlign: 1,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "variable",
  },
  {
    label: "roundsd xmm0, xmm1, 0",
    hex: "66 0f 3a 0b c1 00",
    opClass: "sse_cvt",
    opName: "roundsd",
    readsRegs: ["xmm0", "xmm1"],
    writesRegs: ["xmm0"],
    imm: 0,
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "variable",
  },
  {
    label: "roundsd xmm0, qword ptr [rdi], 0",
    hex: "66 0f 3a 0b 07 00",
    opClass: "sse_cvt",
    opName: "roundsd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    imm: 0,
    memKind: "read",
    memWidth: 8,
    memAlign: 1,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "variable",
  },
  {
    label: "pextrb eax, xmm1, 1",
    hex: "66 0f 3a 14 c8 01",
    opClass: "sse_shuffle",
    opName: "pextrb",
    readsRegs: ["xmm1"],
    writesRegs: ["rax"],
    imm: 1,
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "fixed_all",
  },
  {
    label: "pextrb byte ptr [rdi], xmm0, 15",
    hex: "66 0f 3a 14 07 0f",
    opClass: "sse_shuffle",
    opName: "pextrb",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: [],
    imm: 15,
    memKind: "write",
    memWidth: 1,
    memAlign: 1,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "fixed_all",
  },
  {
    label: "pextrw word ptr [rdi], xmm0, 3 (SSE4.1 mem)",
    hex: "66 0f 3a 15 07 03",
    opClass: "sse_shuffle",
    opName: "pextrw",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: [],
    imm: 3,
    memKind: "write",
    memWidth: 2,
    memAlign: 1,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "fixed_all",
  },
  {
    label: "pextrd eax, xmm1, 2",
    hex: "66 0f 3a 16 c8 02",
    opClass: "sse_shuffle",
    opName: "pextrd",
    readsRegs: ["xmm1"],
    writesRegs: ["rax"],
    imm: 2,
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "fixed_all",
  },
  {
    label: "pextrd dword ptr [rdi], xmm0, 3",
    hex: "66 0f 3a 16 07 03",
    opClass: "sse_shuffle",
    opName: "pextrd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: [],
    imm: 3,
    memKind: "write",
    memWidth: 4,
    memAlign: 1,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "fixed_all",
  },
  {
    label: "pextrq rax, xmm1, 1",
    hex: "66 48 0f 3a 16 c8 01",
    opClass: "sse_shuffle",
    opName: "pextrq",
    readsRegs: ["xmm1"],
    writesRegs: ["rax"],
    imm: 1,
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "fixed_all",
  },
  {
    label: "pextrq qword ptr [rdi], xmm0, 1",
    hex: "66 48 0f 3a 16 07 01",
    opClass: "sse_shuffle",
    opName: "pextrq",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: [],
    imm: 1,
    memKind: "write",
    memWidth: 8,
    memAlign: 1,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "fixed_all",
  },
  {
    label: "pinsrb xmm1, eax, 5",
    hex: "66 0f 3a 20 c8 05",
    opClass: "sse_shuffle",
    opName: "pinsrb",
    readsRegs: ["xmm1", "rax"],
    writesRegs: ["xmm1"],
    imm: 5,
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "fixed_all",
  },
  {
    label: "pinsrb xmm0, byte ptr [rdi], 5",
    hex: "66 0f 3a 20 07 05",
    opClass: "sse_shuffle",
    opName: "pinsrb",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    imm: 5,
    memKind: "read",
    memWidth: 1,
    memAlign: 1,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "fixed_all",
  },
  {
    label: "pinsrd xmm1, eax, 2",
    hex: "66 0f 3a 22 c8 02",
    opClass: "sse_shuffle",
    opName: "pinsrd",
    readsRegs: ["xmm1", "rax"],
    writesRegs: ["xmm1"],
    imm: 2,
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "fixed_all",
  },
  {
    label: "pinsrd xmm0, dword ptr [rdi], 2",
    hex: "66 0f 3a 22 07 02",
    opClass: "sse_shuffle",
    opName: "pinsrd",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    imm: 2,
    memKind: "read",
    memWidth: 4,
    memAlign: 1,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "fixed_all",
  },
  {
    label: "pinsrq xmm1, rax, 1",
    hex: "66 48 0f 3a 22 c8 01",
    opClass: "sse_shuffle",
    opName: "pinsrq",
    readsRegs: ["xmm1", "rax"],
    writesRegs: ["xmm1"],
    imm: 1,
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "fixed_all",
  },
  {
    label: "pinsrq xmm0, qword ptr [rdi], 1",
    hex: "66 48 0f 3a 22 07 01",
    opClass: "sse_shuffle",
    opName: "pinsrq",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: ["xmm0"],
    imm: 1,
    memKind: "read",
    memWidth: 8,
    memAlign: 1,
    profileMin: "zerolang-sse4-v1",
    cpuLevel: "x86-64-v2",
    doitmV2: "fixed_all",
  },

  // ---- VEX AVX2 integer arithmetic, abs, blend, permute (x86-64-v3, zerolang-avx2-v1) ----
  {
    label: "vpmaddwd xmm0, xmm1, xmm2",
    hex: "c5 f1 f5 c2",
    opClass: "avx_arith",
    opName: "vpmaddwd",
    readsRegs: ["xmm1", "xmm2"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "variable",
  },
  {
    label: "vpmaddwd ymm0, ymm1, [rdi]",
    hex: "c5 f5 f5 07",
    opClass: "avx_arith",
    opName: "vpmaddwd",
    readsRegs: ["ymm1", "rdi"],
    writesRegs: ["ymm0"],
    memKind: "read",
    memWidth: 32,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "variable",
  },
  {
    label: "vpmulhw ymm0, ymm1, ymm2",
    hex: "c5 f5 e5 c2",
    opClass: "avx_arith",
    opName: "vpmulhw",
    readsRegs: ["ymm1", "ymm2"],
    writesRegs: ["ymm0"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "variable",
  },
  {
    label: "vpmulhuw ymm0, ymm1, ymm2",
    hex: "c5 f5 e4 c2",
    opClass: "avx_arith",
    opName: "vpmulhuw",
    readsRegs: ["ymm1", "ymm2"],
    writesRegs: ["ymm0"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "variable",
  },
  {
    label: "vpmulhrsw ymm0, ymm1, ymm2",
    hex: "c4 e2 75 0b c2",
    opClass: "avx_arith",
    opName: "vpmulhrsw",
    readsRegs: ["ymm1", "ymm2"],
    writesRegs: ["ymm0"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "variable",
  },
  {
    label: "vpavgb ymm0, ymm1, ymm2",
    hex: "c5 f5 e0 c2",
    opClass: "avx_arith",
    opName: "vpavgb",
    readsRegs: ["ymm1", "ymm2"],
    writesRegs: ["ymm0"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpavgw ymm0, ymm1, [rdi]",
    hex: "c5 f5 e3 07",
    opClass: "avx_arith",
    opName: "vpavgw",
    readsRegs: ["ymm1", "rdi"],
    writesRegs: ["ymm0"],
    memKind: "read",
    memWidth: 32,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpabsb xmm0, xmm1",
    hex: "c4 e2 79 1c c1",
    opClass: "avx_arith",
    opName: "vpabsb",
    readsRegs: ["xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpabsw ymm0, ymm1",
    hex: "c4 e2 7d 1d c1",
    opClass: "avx_arith",
    opName: "vpabsw",
    readsRegs: ["ymm1"],
    writesRegs: ["ymm0"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpabsd ymm0, [rdi]",
    hex: "c4 e2 7d 1e 07",
    opClass: "avx_arith",
    opName: "vpabsd",
    readsRegs: ["rdi"],
    writesRegs: ["ymm0"],
    memKind: "read",
    memWidth: 32,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpblendw xmm0, xmm1, xmm2, 0xaa",
    hex: "c4 e3 71 0e c2 aa",
    opClass: "avx_shuffle",
    opName: "vpblendw",
    readsRegs: ["xmm1", "xmm2"],
    writesRegs: ["xmm0"],
    imm: 0xaa,
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpblendw ymm0, ymm1, [rdi], 0x55",
    hex: "c4 e3 75 0e 07 55",
    opClass: "avx_shuffle",
    opName: "vpblendw",
    readsRegs: ["ymm1", "rdi"],
    writesRegs: ["ymm0"],
    imm: 0x55,
    memKind: "read",
    memWidth: 32,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpblendvb xmm0, xmm1, xmm2, xmm3",
    hex: "c4 e3 71 4c c2 30",
    opClass: "avx_shuffle",
    opName: "vpblendvb",
    readsRegs: ["xmm1", "xmm2", "xmm3"],
    writesRegs: ["xmm0"],
    ctrlReg: "xmm3",
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpblendvb ymm0, ymm1, [rdi], ymm4",
    hex: "c4 e3 75 4c 07 40",
    opClass: "avx_shuffle",
    opName: "vpblendvb",
    readsRegs: ["ymm1", "rdi", "ymm4"],
    writesRegs: ["ymm0"],
    ctrlReg: "ymm4",
    memKind: "read",
    memWidth: 32,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpermps ymm0, ymm1, ymm2",
    hex: "c4 e2 75 16 c2",
    opClass: "avx_shuffle",
    opName: "vpermps",
    readsRegs: ["ymm1", "ymm2"],
    writesRegs: ["ymm0"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpermps ymm0, ymm1, [rdi]",
    hex: "c4 e2 75 16 07",
    opClass: "avx_shuffle",
    opName: "vpermps",
    readsRegs: ["ymm1", "rdi"],
    writesRegs: ["ymm0"],
    memKind: "read",
    memWidth: 32,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },

  // ---- VEX AVX2 widening sign/zero extends (128-bit and 256-bit, reg and mem) ----
  {
    label: "vpmovsxbw xmm0, [rdi] (m64)",
    hex: "c4 e2 79 20 07",
    opClass: "avx_cvt",
    opName: "vpmovsxbw",
    readsRegs: ["rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 8,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpmovsxbw ymm0, [rdi] (m128)",
    hex: "c4 e2 7d 20 07",
    opClass: "avx_cvt",
    opName: "vpmovsxbw",
    readsRegs: ["rdi"],
    writesRegs: ["ymm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpmovsxbd xmm0, [rdi] (m32)",
    hex: "c4 e2 79 21 07",
    opClass: "avx_cvt",
    opName: "vpmovsxbd",
    readsRegs: ["rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 4,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpmovsxbd ymm0, [rdi] (m64)",
    hex: "c4 e2 7d 21 07",
    opClass: "avx_cvt",
    opName: "vpmovsxbd",
    readsRegs: ["rdi"],
    writesRegs: ["ymm0"],
    memKind: "read",
    memWidth: 8,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpmovsxbq xmm0, xmm1",
    hex: "c4 e2 79 22 c1",
    opClass: "avx_cvt",
    opName: "vpmovsxbq",
    readsRegs: ["xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpmovsxbq xmm0, [rdi] (m16)",
    hex: "c4 e2 79 22 07",
    opClass: "avx_cvt",
    opName: "vpmovsxbq",
    readsRegs: ["rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 2,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpmovsxbq ymm0, [rdi] (m32)",
    hex: "c4 e2 7d 22 07",
    opClass: "avx_cvt",
    opName: "vpmovsxbq",
    readsRegs: ["rdi"],
    writesRegs: ["ymm0"],
    memKind: "read",
    memWidth: 4,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpmovsxwd ymm0, xmm1",
    hex: "c4 e2 7d 23 c1",
    opClass: "avx_cvt",
    opName: "vpmovsxwd",
    readsRegs: ["xmm1"],
    writesRegs: ["ymm0"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpmovsxwq ymm0, [rdi] (m64)",
    hex: "c4 e2 7d 24 07",
    opClass: "avx_cvt",
    opName: "vpmovsxwq",
    readsRegs: ["rdi"],
    writesRegs: ["ymm0"],
    memKind: "read",
    memWidth: 8,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpmovsxdq ymm0, [rdi] (m128)",
    hex: "c4 e2 7d 25 07",
    opClass: "avx_cvt",
    opName: "vpmovsxdq",
    readsRegs: ["rdi"],
    writesRegs: ["ymm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpmovzxbw ymm0, [rdi] (m128)",
    hex: "c4 e2 7d 30 07",
    opClass: "avx_cvt",
    opName: "vpmovzxbw",
    readsRegs: ["rdi"],
    writesRegs: ["ymm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpmovzxbd xmm0, [rdi] (m32)",
    hex: "c4 e2 79 31 07",
    opClass: "avx_cvt",
    opName: "vpmovzxbd",
    readsRegs: ["rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 4,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpmovzxbq ymm0, [rdi] (m32)",
    hex: "c4 e2 7d 32 07",
    opClass: "avx_cvt",
    opName: "vpmovzxbq",
    readsRegs: ["rdi"],
    writesRegs: ["ymm0"],
    memKind: "read",
    memWidth: 4,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpmovzxwd ymm0, [rdi] (m128)",
    hex: "c4 e2 7d 33 07",
    opClass: "avx_cvt",
    opName: "vpmovzxwd",
    readsRegs: ["rdi"],
    writesRegs: ["ymm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpmovzxwq xmm0, [rdi] (m32)",
    hex: "c4 e2 79 34 07",
    opClass: "avx_cvt",
    opName: "vpmovzxwq",
    readsRegs: ["rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 4,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },
  {
    label: "vpmovzxdq ymm0, xmm1",
    hex: "c4 e2 7d 35 c1",
    opClass: "avx_cvt",
    opName: "vpmovzxdq",
    readsRegs: ["xmm1"],
    writesRegs: ["ymm0"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "fixed_all",
    noMul: "fixed_all",
  },

  // ---- VEX F16C conversions (x86-64-v3, zerolang-avx2-v1) ----
  {
    label: "vcvtph2ps xmm0, xmm1",
    hex: "c4 e2 79 13 c1",
    opClass: "avx_cvt",
    opName: "vcvtph2ps",
    readsRegs: ["xmm1"],
    writesRegs: ["xmm0"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "variable",
    noMul: "variable",
  },
  {
    label: "vcvtph2ps xmm0, qword ptr [rdi]",
    hex: "c4 e2 79 13 07",
    opClass: "avx_cvt",
    opName: "vcvtph2ps",
    readsRegs: ["rdi"],
    writesRegs: ["xmm0"],
    memKind: "read",
    memWidth: 8,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "variable",
    noMul: "variable",
  },
  {
    label: "vcvtph2ps ymm0, xmm1",
    hex: "c4 e2 7d 13 c1",
    opClass: "avx_cvt",
    opName: "vcvtph2ps",
    readsRegs: ["xmm1"],
    writesRegs: ["ymm0"],
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "variable",
    noMul: "variable",
  },
  {
    label: "vcvtph2ps ymm0, [rdi] (m128)",
    hex: "c4 e2 7d 13 07",
    opClass: "avx_cvt",
    opName: "vcvtph2ps",
    readsRegs: ["rdi"],
    writesRegs: ["ymm0"],
    memKind: "read",
    memWidth: 16,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "variable",
    noMul: "variable",
  },
  {
    label: "vcvtps2ph xmm0, xmm1, 0",
    hex: "c4 e3 79 1d c8 00",
    opClass: "avx_cvt",
    opName: "vcvtps2ph",
    readsRegs: ["xmm1"],
    writesRegs: ["xmm0"],
    imm: 0,
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "variable",
    noMul: "variable",
  },
  {
    label: "vcvtps2ph qword ptr [rdi], xmm0, 4",
    hex: "c4 e3 79 1d 07 04",
    opClass: "avx_cvt",
    opName: "vcvtps2ph",
    readsRegs: ["xmm0", "rdi"],
    writesRegs: [],
    imm: 4,
    memKind: "write",
    memWidth: 8,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "variable",
    noMul: "variable",
  },
  {
    label: "vcvtps2ph xmm0, ymm1, 0",
    hex: "c4 e3 7d 1d c8 00",
    opClass: "avx_cvt",
    opName: "vcvtps2ph",
    readsRegs: ["ymm1"],
    writesRegs: ["xmm0"],
    imm: 0,
    memKind: null,
    memWidth: 0,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "variable",
    noMul: "variable",
  },
  {
    label: "vcvtps2ph [rdi], ymm0, 0 (m128)",
    hex: "c4 e3 7d 1d 07 00",
    opClass: "avx_cvt",
    opName: "vcvtps2ph",
    readsRegs: ["ymm0", "rdi"],
    writesRegs: [],
    imm: 0,
    memKind: "write",
    memWidth: 16,
    memAlign: 1,
    profileMin: "zerolang-avx2-v1",
    cpuLevel: "x86-64-v3",
    doitmV2: "variable",
    noMul: "variable",
  },
];

test("SSE2/SSSE3/SSE4/AVX2/F16C matrix: primary decode, oracle parity, formKey, policy, scanner, lifter, latency", () => {
  for (const row of MATRIX) {
    const bytes = hexBytes(row.hex);
    const insn = decodeOne(row.hex);
    assert.equal(insn.opClass, row.opClass, `${row.label}: opClass`);
    assert.equal(insn.opName, row.opName, `${row.label}: opName`);
    assert.deepEqual(insn.readsRegs, row.readsRegs, `${row.label}: readsRegs`);
    assert.deepEqual(insn.writesRegs, row.writesRegs, `${row.label}: writesRegs`);
    assert.equal(insn.flagEffect, "none", `${row.label}: flagEffect`);
    if (row.ctrlReg !== undefined) {
      assert.equal(insn.ctrlReg, row.ctrlReg, `${row.label}: ctrlReg`);
    }
    if (row.imm !== undefined) {
      assert.equal(insn.immediate, row.imm, `${row.label}: immediate`);
    }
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
    const orac = decodeWithOracle(bytes);
    assert.equal(orac.ok, true, `${row.label}: decodeWithOracle failed`);
    if (orac.ok) {
      assert.equal(
        deriveX64FormKeyFromDecoded(insn),
        deriveX64FormKeyFromOracle(orac.insns[0]!),
        `${row.label}: formKey mismatch`,
      );
    }

    // Policy entry + CPU level + raw byte scanner lockstep
    const pol = lookupX64FormPolicy(insn);
    assert.notEqual(pol, null, `${row.label}: missing policy for ${insn.formKey}`);
    assert.equal(pol?.verifyProfileMin, row.profileMin, `${row.label}: verifyProfileMin`);
    assert.equal(pol?.requiredCpuLevel, row.cpuLevel, `${row.label}: requiredCpuLevel`);
    assert.equal(pol?.proveExact, false, `${row.label}: proveExact must be false`);
    assert.equal(maxRequiredCpuLevel([insn], X86_64_ARCH.id), row.cpuLevel, `${row.label}: maxRequiredCpuLevel`);
    const scanned = scanX64RequiredIsaBytes(bytes, true);
    assert.equal(scanned.ok, true, `${row.label}: scanX64RequiredIsaBytes failed`);
    if (scanned.ok) {
      assert.equal(scanned.level, row.cpuLevel, `${row.label}: scanner CPU level mismatch`);
    }

    // Lifter havoc + metadata match
    const lifted = liftX64Insn(insn);
    assert.equal(lifted.tier, "havoc", `${row.label}: expected havoc tier`);
    const lm = assertLifterMatchesDecoder(insn, lifted);
    assert.equal(lm.ok, true, `${row.label}: lifter metadata mismatch`);

    // Side-channel latency + flag tables
    assert.equal(lookupX64Latency(insn, "x86_64-doitm-v2"), row.doitmV2, `${row.label}: doitm-v2 latency`);
    if (row.noMul !== undefined) {
      assert.equal(lookupX64Latency(insn, "x86_64-no-mul-v1"), row.noMul, `${row.label}: no-mul latency`);
    }
    assert.notEqual(lookupX64FlagSpec(insn), null, `${row.label}: missing flag spec`);
  }
});

test("profile gating: positive acceptance under target profile and negative refusals under lower/kernel profiles", () => {
  const profileFor = (id: MatrixRow["profileMin"]): LeafProfile =>
    id === "zerolang-simd-v1" ? SIMD_PROFILE : id === "zerolang-sse4-v1" ? SSE4_PROFILE : AVX2_PROFILE;
  const lowerProfileFor = (id: MatrixRow["profileMin"]): LeafProfile =>
    id === "zerolang-simd-v1" ? LEAF_PROFILE : id === "zerolang-sse4-v1" ? SIMD_PROFILE : SSE4_PROFILE;

  // Test register-only forms end-to-end with verifyLeaf (append `ret` = 0xc3).
  for (const row of MATRIX) {
    if (row.memKind !== null) continue;
    const bytes = hexBytes(row.hex + " c3");
    const okRes = verifyLeaf(bytes, profileFor(row.profileMin));
    assert.equal(okRes.ok, true, `${row.label} must verify under ${row.profileMin}: ${okRes.message}`);

    const badRes = verifyLeaf(bytes, lowerProfileFor(row.profileMin));
    assert.equal(badRes.ok, false, `${row.label} must be refused under lower profile`);
    assert.equal(badRes.code, "opcode-not-allowed", `${row.label}: expected opcode-not-allowed`);
    assert.equal(badRes.requiredProfile, row.profileMin, `${row.label}: expected requiredProfile ${row.profileMin}`);
  }

  // Kernel AVX-512 profile must continue denying all legacy SSE FP conversion and rounding forms.
  const kernelDenied = [
    "0f 5a c1 c3",          // cvtps2pd xmm0, xmm1
    "f3 0f e6 c1 c3",       // cvtdq2pd xmm0, xmm1
    "f2 0f e6 c1 c3",       // cvtpd2dq xmm0, xmm1
    "66 0f e6 c1 c3",       // cvttpd2dq xmm0, xmm1
    "66 0f 3a 08 c1 00 c3", // roundps xmm0, xmm1, 0
    "66 0f 3a 09 c1 00 c3", // roundpd xmm0, xmm1, 0
    "66 0f 3a 0a c1 00 c3", // roundss xmm0, xmm1, 0
    "66 0f 3a 0b c1 00 c3", // roundsd xmm0, xmm1, 0
  ];
  for (const hex of kernelDenied) {
    const res = verifyLeaf(hexBytes(hex), KERNEL_AVX512_PROFILE);
    assert.equal(res.ok, false, `zerolang-kernel-avx512-v1 must deny legacy SSE FP ${hex}`);
    assert.equal(res.code, "opcode-not-allowed", `${hex}: expected opcode-not-allowed`);
  }
});

test("negative: illegal encodings and truncated immediates fail closed in both primary and oracle decoders", () => {
  const illegal: readonly { name: string; hex: string }[] = [
    { name: "pextrw 66 0f c5 memory source (#UD)", hex: "66 0f c5 07 00" },
    { name: "pextrw 66 0f c5 with REX.W", hex: "66 48 0f c5 c1 00" },
    { name: "pextrw 66 0f 3a 15 register dst (must use 66 0f c5)", hex: "66 0f 3a 15 c8 00" },
    { name: "pextrw 66 0f 3a 15 with REX.W", hex: "66 48 0f 3a 15 07 00" },
    { name: "pextrb with REX.W", hex: "66 48 0f 3a 14 c8 00" },
    { name: "pinsrb with REX.W", hex: "66 48 0f 3a 20 c8 00" },
    { name: "roundps with REX.W", hex: "66 48 0f 3a 08 c1 00" },
    { name: "pmulhrsw with REX.W", hex: "66 48 0f 38 0b c1" },
    { name: "pblendvb with REX.W", hex: "66 48 0f 38 10 c1" },
    { name: "vpblendvb with VEX.W=1 (#UD)", hex: "c4 e3 f1 4c c2 30" },
    { name: "vpermps with VEX.L=0 (#UD)", hex: "c4 e2 71 16 c2" },
    { name: "vpermps with VEX.W=1 (#UD)", hex: "c4 e2 f5 16 c2" },
    { name: "vcvtph2ps with VEX.W=1 (#UD)", hex: "c4 e2 f9 13 c1" },
    { name: "vcvtph2ps with VEX.vvvv!=0 (#UD)", hex: "c4 e2 71 13 c1" },
    { name: "vcvtps2ph with VEX.W=1 (#UD)", hex: "c4 e3 f9 1d c8 00" },
    { name: "vcvtps2ph with VEX.vvvv!=0 (#UD)", hex: "c4 e3 71 1d c8 00" },
    { name: "vpabsb with VEX.vvvv!=0 (#UD)", hex: "c4 e2 71 1c c1" },
    { name: "vpmovsxbw with VEX.vvvv!=0 (#UD)", hex: "c4 e2 71 20 c1" },
    { name: "vpmovzxwd with VEX.vvvv!=0 (#UD)", hex: "c4 e2 71 33 c1" },
    { name: "truncated pextrw imm8", hex: "66 0f c5 c1" },
    { name: "truncated pextrb imm8", hex: "66 0f 3a 14 c8" },
    { name: "truncated pextrq imm8", hex: "66 48 0f 3a 16 c8" },
    { name: "truncated pinsrd imm8", hex: "66 0f 3a 22 c8" },
    { name: "truncated roundps imm8", hex: "66 0f 3a 08 c1" },
    { name: "truncated vpblendw imm8", hex: "c4 e3 71 0e c2" },
    { name: "truncated vpblendvb is4", hex: "c4 e3 71 4c c2" },
    { name: "truncated vcvtps2ph imm8", hex: "c4 e3 79 1d c8" },
  ];
  for (const c of illegal) {
    const bytes = hexBytes(c.hex);
    const prim = decodeLeaf(bytes);
    assert.equal(prim.ok, false, `primary decoder must refuse ${c.name} (${c.hex})`);
    const orac = decodeWithOracle(bytes);
    assert.equal(orac.ok, false, `oracle decoder must refuse ${c.name} (${c.hex})`);
  }
});

test("alignment: 16-byte legacy SSE memory operands require 16-byte alignment while sub-16-byte SSE and VEX allow byte alignment", () => {
  // Guard: cmp rsi, 48 (48 83 fe 30); jb +<insnLen> (72 <len>); <insn at [rdi+8]>; ret (c3)
  const guarded = (insnHex: string): number[] => {
    const body = hexBytes(insnHex);
    return [0x48, 0x83, 0xfe, 0x30, 0x72, body.length, ...body, 0xc3];
  };

  // Misaligned 16-byte legacy SSE loads must fail with unaligned-memory-access.
  const mustAlign: readonly { name: string; hex: string; profile: LeafProfile }[] = [
    { name: "pmaddwd xmm0, [rdi+8]", hex: "66 0f f5 47 08", profile: SIMD_PROFILE },
    { name: "pavgb xmm0, [rdi+8]", hex: "66 0f e0 47 08", profile: SIMD_PROFILE },
    { name: "cvtpd2dq xmm0, [rdi+8]", hex: "f2 0f e6 47 08", profile: SIMD_PROFILE },
    { name: "pblendvb xmm0, [rdi+8]", hex: "66 0f 38 10 47 08", profile: SSE4_PROFILE },
    { name: "roundps xmm0, [rdi+8], 0", hex: "66 0f 3a 08 47 08 00", profile: SSE4_PROFILE },
  ];
  for (const c of mustAlign) {
    const res = verifyLeaf(guarded(c.hex), c.profile);
    assert.equal(res.ok, false, `${c.name} must fail alignment`);
    assert.equal(res.code, "unaligned-memory-access", `${c.name}: expected unaligned-memory-access`);
  }

  // Sub-16-byte legacy SSE and VEX loads require only byte alignment.
  const byteAlignOk: readonly { name: string; hex: string; profile: LeafProfile }[] = [
    { name: "cvtps2pd xmm0, qword ptr [rdi+8]", hex: "0f 5a 47 08", profile: SIMD_PROFILE },
    { name: "cvtdq2pd xmm0, qword ptr [rdi+8]", hex: "f3 0f e6 47 08", profile: SIMD_PROFILE },
    { name: "roundss xmm0, dword ptr [rdi+8], 0", hex: "66 0f 3a 0a 47 08 00", profile: SSE4_PROFILE },
    { name: "pinsrb xmm0, byte ptr [rdi+8], 0", hex: "66 0f 3a 20 47 08 00", profile: SSE4_PROFILE },
    { name: "vpmaddwd ymm0, ymm1, [rdi+8]", hex: "c5 f5 f5 47 08", profile: AVX2_PROFILE },
    { name: "vcvtph2ps ymm0, [rdi+8]", hex: "c4 e2 7d 13 47 08", profile: AVX2_PROFILE },
  ];
  for (const c of byteAlignOk) {
    const res = verifyLeaf(guarded(c.hex), c.profile);
    assert.equal(res.ok, true, `${c.name} should pass byte-aligned: ${res.message}`);
  }
});

const zydis = oracleBinary();
test(
  "Zydis third-decoder cross-check agrees 100% on all positive SSE2/SSSE3/SSE4/AVX2/F16C encodings and rejects architecturally #UD encodings",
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

    const archUd = [
      "66 0f c5 07 00",     // pextrw 66 0f c5 mem (#UD)
      "c4 e3 f1 4c c2 30",  // vpblendvb W=1 (#UD)
      "c4 e2 71 16 c2",     // vpermps L=0 (#UD)
      "c4 e2 f5 16 c2",     // vpermps W=1 (#UD)
      "c4 e2 f9 13 c1",     // vcvtph2ps W=1 (#UD)
      "c4 e3 f9 1d c8 00",  // vcvtps2ph W=1 (#UD)
    ];
    const badBatch = disassemble(archUd.map(hexBytes));
    assert.equal(badBatch.ok, true);
    if (badBatch.ok) {
      for (let i = 0; i < badBatch.cases.length; i++) {
        assert.equal(badBatch.cases[i]!.ok, false, `Zydis must reject #UD encoding ${archUd[i]}`);
      }
    }
  },
);
