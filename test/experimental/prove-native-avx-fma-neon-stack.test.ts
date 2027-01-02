/**
 * Focused positive and negative tests for native `zero prove` extensions:
 *  - x86-64 VEX AVX/AVX2 & EVEX AVX-512 FP, FMA3 `(fp.fma rm ...)`, rounding (`vround*`),
 *    and packed/scalar `cvt*` (while preserving fail-closed `--fp-model refuse` default)
 *  - AArch64 NEON `cmode=15` (`fmov #imm`) and scalar `fmov #imm` per Arm DDI 0487 `AdvSIMDExpandImm`
 *  - Standalone ARM64 `adr`/`adrp` and x86-64 RIP-relative `.rodata` loads without jump tables
 *    (API + CLI `--rodata-hex`/`--rodata-va`/`--code-va`), with read-only & bounds enforcement
 *  - Float XMM/V `reg_bindings`/`ret_bindings` + `stack_u32`/`stack_f32`/`stack_f64`
 *  - Standard SysV AMD64 (>= 7 GPR / >= 9 XMM) and AAPCS64 (>= 9 GPR / >= 9 FP) positional
 *    stack-arg fallback, with return-address protection and read-only stack-arg enforcement
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { computeProofReceiptSeal, type ProofSealPayload } from "../../src/experimental/prove/attestation.ts";
import { parseProofHints } from "../../src/experimental/prove/hints.ts";
import { parseAndValidateSpec } from "../../src/experimental/prove/schema.ts";
import { emitArm64ProofVcs } from "../../src/experimental/prove/smt-arm64.ts";
import { expandArm64FpImm32, expandArm64FpImm64Hi } from "../../src/experimental/prove/smt-fp-native.ts";
import { emitX64ProofVcs } from "../../src/experimental/prove/smt-x64.ts";
import { resolveSolver, runSmt2 } from "../../src/experimental/prove/solver.ts";
import { readEvaluatorKey } from "../../src/receipt/key.ts";
import type { JumpTableContext } from "../../src/verify/jump-tables.ts";

const ROOT = dirname(dirname(dirname(fileURLToPath(import.meta.url))));
const ZERO_BIN = process.env.ZERO_BIN;

function runZero(args: string[]): { status: number; stdout: string; stderr: string } {
  const cmd = ZERO_BIN !== undefined && ZERO_BIN.length > 0 ? ZERO_BIN : process.execPath;
  const argv = ZERO_BIN !== undefined && ZERO_BIN.length > 0 ? args : [join(ROOT, "src/cli.ts"), ...args];
  const r = spawnSync(cmd, argv, { encoding: "utf8" });
  return { status: r.status ?? 1, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

function arm64Words(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = (words[i] as number) >>> 0;
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

function arm64NeonModImmWord(q: number, op: number, cmode: number, imm8: number, rd: number): number {
  return (
    ((q & 1) << 30) |
    ((op & 1) << 29) |
    (0x0f << 24) |
    (((imm8 >>> 5) & 7) << 16) |
    ((cmode & 0xf) << 12) |
    (1 << 10) |
    ((imm8 & 0x1f) << 5) |
    (rd & 31)
  ) >>> 0;
}

function arm64AdrpWord(rd: number, pageDelta: number): number {
  const imm21 = pageDelta & 0x1fffff;
  const immlo = imm21 & 3;
  const immhi = (imm21 >>> 2) & 0x7ffff;
  return (0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 31)) >>> 0;
}

function arm64AddImmWord(rd: number, rn: number, imm12: number): number {
  return (0x91000000 | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5) | (rd & 31)) >>> 0;
}

function f64BytesLe(v: number): number[] {
  const buf = new ArrayBuffer(8);
  new DataView(buf).setFloat64(0, v, true);
  return Array.from(new Uint8Array(buf));
}

function solveAllVcs(vcs: readonly { name: string; kind: "non_vacuity" | "proof"; smt2: string }[]): {
  allUnsat: boolean;
  firstSat: string | null;
} {
  const avail = resolveSolver("z3");
  assert.equal(avail.ok, true, "Z3 must be installed for prove tests");
  if (!avail.ok) return { allUnsat: false, firstSat: "no-solver" };
  for (let i = 0; i < vcs.length; i++) {
    const vc = vcs[i]!;
    const res = runSmt2(avail.solver, vc.smt2, 25_000);
    if (vc.kind === "non_vacuity") {
      assert.equal(res.status, "sat", `non_vacuity VC ${vc.name} must be sat, got ${res.status}: ${res.detail}`);
      continue;
    }
    if (res.status === "sat") return { allUnsat: false, firstSat: vc.name };
    assert.equal(res.status, "unsat", `VC ${vc.name} returned ${res.status}: ${res.detail}`);
  }
  return { allUnsat: true, firstSat: null };
}

test("x86-64 FMA3 single-round semantics (vfmadd/vfmsub/vfnmadd/vfnmsub), double-rounding refutation, and --fp-model refuse default", () => {
  // 1. Positive (full symbolic f32): vfmadd231ss xmm0, xmm1, xmm2; ret -> xmm0 = fma(xmm1, xmm2, xmm0)
  const vfmadd231ss = [0xc4, 0xe2, 0x71, 0xb9, 0xc2, 0xc3];
  const finiteThree = [
    { op: "fp_is_finite", x: { op: "param", name: "acc" } },
    { op: "fp_is_finite", x: { op: "param", name: "a" } },
    { op: "fp_is_finite", x: { op: "param", name: "b" } },
  ];
  const fmaSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "acc", kind: "float", sort: "f32" },
        { name: "a", kind: "float", sort: "f32" },
        { name: "b", kind: "float", sort: "f32" },
      ],
      returns: [{ name: "out", sort: "f32" }],
      requires: finiteThree,
      ensures: [
        {
          op: "fp_eq",
          a: { op: "result", name: "out" },
          b: { op: "fp_fma", rm: "RNE", a: { op: "param", name: "a" }, b: { op: "param", name: "b" }, c: { op: "param", name: "acc" } },
        },
      ],
    }),
    null,
  );
  assert.equal(fmaSpec.ok, true, fmaSpec.ok ? "" : fmaSpec.message);
  if (fmaSpec.ok) {
    const em = emitX64ProofVcs(vfmadd231ss, fmaSpec.spec, null, false, true);
    assert.equal(em.ok, true, em.ok ? "" : `${em.code}: ${em.message}`);
    if (em.ok) {
      const s = solveAllVcs(em.vcs);
      assert.equal(s.allUnsat, true, `vfmadd231ss should prove single-round FMA (sat: ${String(s.firstSat)})`);
    }
  }

  // 2. Negative: claiming vfmadd231ss equals double-rounded (a*b)+acc MUST be refuted!
  const unfusedSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "acc", kind: "float", sort: "f32" },
        { name: "a", kind: "float", sort: "f32" },
        { name: "b", kind: "float", sort: "f32" },
      ],
      returns: [{ name: "out", sort: "f32" }],
      requires: finiteThree,
      ensures: [
        {
          op: "fp_eq",
          a: { op: "result", name: "out" },
          b: {
            op: "fp_add",
            rm: "RNE",
            a: { op: "fp_mul", rm: "RNE", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
            b: { op: "param", name: "acc" },
          },
        },
      ],
    }),
    null,
  );
  assert.equal(unfusedSpec.ok, true, unfusedSpec.ok ? "" : unfusedSpec.message);
  if (unfusedSpec.ok) {
    const em = emitX64ProofVcs(vfmadd231ss, unfusedSpec.spec, null, false, true);
    assert.equal(em.ok, true);
    if (em.ok) {
      const s = solveAllVcs(em.vcs);
      assert.equal(s.allUnsat, false, "vfmadd231ss must NOT prove double-rounded mul+add");
    }
  }

  // 3. Positive: vfmsub231ss xmm0, xmm1, xmm2 -> fma(a, b, -acc)
  const vfmsub231ss = [0xc4, 0xe2, 0x71, 0xbb, 0xc2, 0xc3];
  const fmsubSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "acc", kind: "float", sort: "f32" },
        { name: "a", kind: "float", sort: "f32" },
        { name: "b", kind: "float", sort: "f32" },
      ],
      returns: [{ name: "out", sort: "f32" }],
      requires: finiteThree,
      ensures: [
        {
          op: "fp_eq",
          a: { op: "result", name: "out" },
          b: {
            op: "fp_fma",
            rm: "RNE",
            a: { op: "param", name: "a" },
            b: { op: "param", name: "b" },
            c: { op: "fp_neg", x: { op: "param", name: "acc" } },
          },
        },
      ],
    }),
    null,
  );
  assert.equal(fmsubSpec.ok, true, fmsubSpec.ok ? "" : fmsubSpec.message);
  if (fmsubSpec.ok) {
    const em = emitX64ProofVcs(vfmsub231ss, fmsubSpec.spec, null, false, true);
    assert.equal(em.ok, true, em.ok ? "" : `${em.code}: ${em.message}`);
    if (em.ok) assert.equal(solveAllVcs(em.vcs).allUnsat, true);
  }

  // 4. Positive: vfnmadd231ss xmm0, xmm1, xmm2 -> fma(-a, b, acc) & f64 vfmadd231sd exact single-round check
  const vfnmadd231ss = [0xc4, 0xe2, 0x71, 0xbd, 0xc2, 0xc3];
  const fnmaddSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "acc", kind: "float", sort: "f32" },
        { name: "a", kind: "float", sort: "f32" },
        { name: "b", kind: "float", sort: "f32" },
      ],
      returns: [{ name: "out", sort: "f32" }],
      requires: finiteThree,
      ensures: [
        {
          op: "fp_eq",
          a: { op: "result", name: "out" },
          b: {
            op: "fp_fma",
            rm: "RNE",
            a: { op: "fp_neg", x: { op: "param", name: "a" } },
            b: { op: "param", name: "b" },
            c: { op: "param", name: "acc" },
          },
        },
      ],
    }),
    null,
  );
  assert.equal(fnmaddSpec.ok, true, fnmaddSpec.ok ? "" : fnmaddSpec.message);
  if (fnmaddSpec.ok) {
    const em = emitX64ProofVcs(vfnmadd231ss, fnmaddSpec.spec, null, false, true);
    assert.equal(em.ok, true, em.ok ? "" : `${em.code}: ${em.message}`);
    if (em.ok) assert.equal(solveAllVcs(em.vcs).allUnsat, true);
  }

  // f64 vfmadd231sd exact single-round cancellation witness: (1 + 2^-27)*(1 + 2^-27) + (-1 - 2^-26) == 2^-54
  // (double-rounding would round (1+2^-27)^2 to 1+2^-26 and cancel to 0.0!)
  const vfmadd231sd = [0xc4, 0xe2, 0xf1, 0xb9, 0xc2, 0xc3];
  const f64FmaWitnessSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "acc", kind: "float", sort: "f64" },
        { name: "a", kind: "float", sort: "f64" },
        { name: "b", kind: "float", sort: "f64" },
      ],
      returns: [{ name: "out", sort: "f64" }],
      requires: [
        { op: "fp_bit_eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f64", v: "0x3ff0000002000000" } },   // 1 + 2^-27
        { op: "fp_bit_eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "f64", v: "0x3ff0000002000000" } },   // 1 + 2^-27
        { op: "fp_bit_eq", a: { op: "param", name: "acc" }, b: { op: "lit", sort: "f64", v: "0xbff0000004000000" } }, // -(1 + 2^-26)
      ],
      ensures: [
        { op: "fp_bit_eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "f64", v: "0x3c90000000000000" } }, // 2^-54
      ],
    }),
    null,
  );
  assert.equal(f64FmaWitnessSpec.ok, true, f64FmaWitnessSpec.ok ? "" : f64FmaWitnessSpec.message);
  if (f64FmaWitnessSpec.ok) {
    const em = emitX64ProofVcs(vfmadd231sd, f64FmaWitnessSpec.spec, null, false, true);
    assert.equal(em.ok, true, em.ok ? "" : `${em.code}: ${em.message}`);
    if (em.ok) assert.equal(solveAllVcs(em.vcs).allUnsat, true, "f64 vfmadd231sd must preserve exact 2^-54 cancellation term");
  }

  // 5. Negative (SAFETY invariant): integer-signature routine containing FMA3 under default fpModel="refuse" MUST still fail closed!
  const intOnlySpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "out", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "x" } }],
    }),
    null,
  );
  assert.equal(intOnlySpec.ok, true, intOnlySpec.ok ? "" : intOnlySpec.message);
  if (intOnlySpec.ok) {
    // vfmadd231sd xmm0, xmm1, xmm2; mov rax, rdi; ret
    const code = [0xc4, 0xe2, 0xf1, 0xb9, 0xc2, 0x48, 0x89, 0xf8, 0xc3];
    const refused = emitX64ProofVcs(code, intOnlySpec.spec, null, false, true, [], null, null, "refuse");
    assert.equal(refused.ok, false, "integer-signature routine using FMA3 must fail closed under default --fp-model refuse");
    if (!refused.ok) assert.equal(refused.code, "prove-unmodeled-insn");
    // Explicitly opting into --fp-model ieee lowers the FMA3 and proves cleanly.
    const optedIn = emitX64ProofVcs(code, intOnlySpec.spec, null, false, true, [], null, null, "ieee");
    assert.equal(optedIn.ok, true, optedIn.ok ? "" : `${optedIn.code}: ${optedIn.message}`);
    if (optedIn.ok) assert.equal(solveAllVcs(optedIn.vcs).allUnsat, true);
  }
});

test("x86-64 AVX2 256-bit FP, EVEX AVX-512 masked FP, vround*, and packed/scalar cvt*", () => {
  // 1. AVX2 256-bit vbroadcastss ymm0, xmm0; vaddps ymm0, ymm0, ymm0; vextractf128 xmm0, ymm0, 1; vzeroupper; ret
  const avx2Code = [
    0xc4, 0xe2, 0x7d, 0x18, 0xc0, // vbroadcastss ymm0, xmm0
    0xc5, 0xfc, 0x58, 0xc0,       // vaddps ymm0, ymm0, ymm0
    0xc4, 0xe3, 0x7d, 0x19, 0xc0, 0x01, // vextractf128 xmm0, ymm0, 1
    0xc5, 0xf8, 0x77,             // vzeroupper
    0xc3,                         // ret
  ];
  const f32DoubleSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "float", sort: "f32" }],
      returns: [{ name: "out", sort: "f32" }],
      requires: [{ op: "fp_is_finite", x: { op: "param", name: "x" } }],
      ensures: [
        {
          op: "fp_eq",
          a: { op: "result", name: "out" },
          b: { op: "fp_add", rm: "RNE", a: { op: "param", name: "x" }, b: { op: "param", name: "x" } },
        },
      ],
    }),
    null,
  );
  assert.equal(f32DoubleSpec.ok, true, f32DoubleSpec.ok ? "" : f32DoubleSpec.message);
  if (f32DoubleSpec.ok) {
    const em = emitX64ProofVcs(avx2Code, f32DoubleSpec.spec, null, false, true);
    assert.equal(em.ok, true, em.ok ? "" : `${em.code}: ${em.message}`);
    if (em.ok) assert.equal(solveAllVcs(em.vcs).allUnsat, true, "AVX2 256-bit vaddps + vextractf128 must prove");
  }

  // 2. EVEX AVX-512 zero-masked vfmadd231ps zmm0{k1}{z}, zmm1, zmm2 with k1=1 (lane 0 active: 2*3+1=7, lane 1 zeroed)
  //    plus negative control (claiming lane 0 == 6.0 is refuted) and EVEX 512-bit vmulps{k1}{z} symbolic proof!
  const evexCode = [0xc5, 0xf8, 0x92, 0xcf, 0x62, 0xf2, 0x75, 0xc9, 0xb8, 0xc2, 0xc3];
  const evexSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "mask", kind: "int", sort: "u32" },
        { name: "acc", kind: "float", sort: "vec4f" },
        { name: "a", kind: "float", sort: "vec4f" },
        { name: "b", kind: "float", sort: "vec4f" },
      ],
      returns: [{ name: "out", sort: "vec4f" }],
      requires: [
        { op: "eq", a: { op: "param", name: "mask" }, b: { op: "lit", sort: "u32", v: "1" } },
        { op: "fp_bit_eq", a: { op: "vec4f_lane", x: { op: "param", name: "a" }, lane: 0 }, b: { op: "lit", sort: "f32", v: "0x40000000" } },   // 2.0f
        { op: "fp_bit_eq", a: { op: "vec4f_lane", x: { op: "param", name: "b" }, lane: 0 }, b: { op: "lit", sort: "f32", v: "0x40400000" } },   // 3.0f
        { op: "fp_bit_eq", a: { op: "vec4f_lane", x: { op: "param", name: "acc" }, lane: 0 }, b: { op: "lit", sort: "f32", v: "0x3f800000" } }, // 1.0f
      ],
      ensures: [
        {
          op: "fp_bit_eq",
          a: { op: "vec4f_lane", x: { op: "result", name: "out" }, lane: 0 },
          b: { op: "lit", sort: "f32", v: "0x40e00000" }, // 7.0f
        },
        {
          op: "fp_bit_eq",
          a: { op: "vec4f_lane", x: { op: "result", name: "out" }, lane: 1 },
          b: { op: "lit", sort: "f32", v: "0x00000000" },
        },
      ],
    }),
    null,
  );
  assert.equal(evexSpec.ok, true, evexSpec.ok ? "" : evexSpec.message);
  if (evexSpec.ok) {
    const em = emitX64ProofVcs(evexCode, evexSpec.spec, null, false, true);
    assert.equal(em.ok, true, em.ok ? "" : `${em.code}: ${em.message}`);
    if (em.ok) assert.equal(solveAllVcs(em.vcs).allUnsat, true, "EVEX zero-masked vfmadd231ps must prove lane 0 FMA and lane 1 zeroing");
  }
  // Full-symbolic EVEX 512-bit vmulps zmm0{k1}{z}, zmm0, zmm1 (62 f1 7c c9 59 c1)
  const evexMulCode = [0xc5, 0xf8, 0x92, 0xcf, 0x62, 0xf1, 0x7c, 0xc9, 0x59, 0xc1, 0xc3];
  const evexMulSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "mask", kind: "int", sort: "u32" },
        { name: "a", kind: "float", sort: "vec4f" },
        { name: "b", kind: "float", sort: "vec4f" },
      ],
      returns: [{ name: "out", sort: "vec4f" }],
      requires: [
        { op: "eq", a: { op: "param", name: "mask" }, b: { op: "lit", sort: "u32", v: "1" } },
        { op: "fp_is_finite", x: { op: "vec4f_lane", x: { op: "param", name: "a" }, lane: 0 } },
        { op: "fp_is_finite", x: { op: "vec4f_lane", x: { op: "param", name: "b" }, lane: 0 } },
      ],
      ensures: [
        {
          op: "fp_eq",
          a: { op: "vec4f_lane", x: { op: "result", name: "out" }, lane: 0 },
          b: {
            op: "fp_mul",
            rm: "RNE",
            a: { op: "vec4f_lane", x: { op: "param", name: "a" }, lane: 0 },
            b: { op: "vec4f_lane", x: { op: "param", name: "b" }, lane: 0 },
          },
        },
        {
          op: "fp_bit_eq",
          a: { op: "vec4f_lane", x: { op: "result", name: "out" }, lane: 1 },
          b: { op: "lit", sort: "f32", v: "0x00000000" },
        },
      ],
    }),
    null,
  );
  assert.equal(evexMulSpec.ok, true, evexMulSpec.ok ? "" : evexMulSpec.message);
  if (evexMulSpec.ok) {
    const em = emitX64ProofVcs(evexMulCode, evexMulSpec.spec, null, false, true);
    assert.equal(em.ok, true, em.ok ? "" : `${em.code}: ${em.message}`);
    if (em.ok) assert.equal(solveAllVcs(em.vcs).allUnsat, true, "EVEX zero-masked vmulps must prove symbolic lane 0 mul and lane 1 zeroing");
  }

  // 3. vroundsd imm8=1 (floor / RTN) over symbolic interval [-2.0 < x <= -1.0] -> -2.0 (while ceil would be -1.0!)
  const vroundFloor = [0xc4, 0xe3, 0x79, 0x0b, 0xc0, 0x01, 0xc3];
  const floorSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "float", sort: "f64" }],
      returns: [{ name: "out", sort: "f64" }],
      requires: [
        { op: "fp_ge", a: { op: "param", name: "x" }, b: { op: "lit", sort: "f64", v: "0xc000000000000000" } }, // >= -2.0
        { op: "fp_lt", a: { op: "param", name: "x" }, b: { op: "lit", sort: "f64", v: "0xbff0000000000000" } }, // < -1.0
      ],
      ensures: [
        { op: "fp_bit_eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "f64", v: "0xc000000000000000" } }, // == -2.0
      ],
    }),
    null,
  );
  const wrongCeilSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "float", sort: "f64" }],
      returns: [{ name: "out", sort: "f64" }],
      requires: [
        { op: "fp_gt", a: { op: "param", name: "x" }, b: { op: "lit", sort: "f64", v: "0xc000000000000000" } }, // > -2.0
        { op: "fp_lt", a: { op: "param", name: "x" }, b: { op: "lit", sort: "f64", v: "0xbff0000000000000" } }, // < -1.0
      ],
      ensures: [
        { op: "fp_bit_eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "f64", v: "0xbff0000000000000" } }, // == -1.0 (false for floor!)
      ],
    }),
    null,
  );
  assert.equal(floorSpec.ok, true, floorSpec.ok ? "" : floorSpec.message);
  assert.equal(wrongCeilSpec.ok, true, wrongCeilSpec.ok ? "" : wrongCeilSpec.message);
  if (floorSpec.ok && wrongCeilSpec.ok) {
    const emOk = emitX64ProofVcs(vroundFloor, floorSpec.spec, null, false, true);
    assert.equal(emOk.ok, true, emOk.ok ? "" : `${emOk.code}: ${emOk.message}`);
    if (emOk.ok) assert.equal(solveAllVcs(emOk.vcs).allUnsat, true, "vroundsd imm8=1 must prove floor(-2 <= x < -1) == -2");

    const emBad = emitX64ProofVcs(vroundFloor, wrongCeilSpec.spec, null, false, true);
    assert.equal(emBad.ok, true);
    if (emBad.ok) assert.equal(solveAllVcs(emBad.vcs).allUnsat, false, "vroundsd floor must NOT prove ceil");
  }

  // 4. Packed cvtdq2ps + cvttps2dq round-trip on small non-negative integers + NaN -> 0x80000000 indefinite check
  const packedCvtCode = [
    0xc5, 0xf9, 0x6e, 0xc7, // vmovd xmm0, edi
    0x0f, 0x5b, 0xc0,       // cvtdq2ps xmm0, xmm0
    0xf3, 0x0f, 0x5b, 0xc0, // cvttps2dq xmm0, xmm0
    0xc5, 0xf9, 0x7e, 0xc0, // vmovd eax, xmm0
    0xc3,                   // ret
  ];
  const packedCvtSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "out", sort: "u32" }],
      requires: [{ op: "ule", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: "1000000" } }],
      ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "x" } }],
    }),
    null,
  );
  assert.equal(packedCvtSpec.ok, true, packedCvtSpec.ok ? "" : packedCvtSpec.message);
  if (packedCvtSpec.ok) {
    const em = emitX64ProofVcs(packedCvtCode, packedCvtSpec.spec, null, false, true, [], null, null, "ieee");
    assert.equal(em.ok, true, em.ok ? "" : `${em.code}: ${em.message}`);
    if (em.ok) assert.equal(solveAllVcs(em.vcs).allUnsat, true, "packed cvtdq2ps + cvttps2dq exact round-trip must prove");
  }

  // Negative: cvttps2dq on NaN returns 0x80000000 (claiming 0 must be refuted!)
  const cvtNanCode = [0xf3, 0x0f, 0x5b, 0xc0, 0xc5, 0xf9, 0x7e, 0xc0, 0xc3];
  const cvtNanWrongSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "float", sort: "f32" }],
      returns: [{ name: "out", sort: "u32" }],
      requires: [{ op: "fp_is_nan", x: { op: "param", name: "x" } }],
      ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u32", v: "0" } }],
    }),
    null,
  );
  assert.equal(cvtNanWrongSpec.ok, true, cvtNanWrongSpec.ok ? "" : cvtNanWrongSpec.message);
  if (cvtNanWrongSpec.ok) {
    const em = emitX64ProofVcs(cvtNanCode, cvtNanWrongSpec.spec, null, false, true, [], null, null, "ieee");
    assert.equal(em.ok, true);
    if (em.ok) assert.equal(solveAllVcs(em.vcs).allUnsat, false, "cvttps2dq(NaN) == 0 must be refuted (Intel SDM indefinite 0x80000000)");
  }
});

test("AArch64 NEON cmode=15 (AdvSIMDExpandImm) and scalar fmov #imm: positive proofs and UNDEFINED Q=0 refusal", () => {
  // Unit-check exact Arm DDI 0487 VFPExpandImm bit patterns
  assert.equal(expandArm64FpImm32(0x70), 0x3f800000); // +1.0f
  assert.equal(expandArm64FpImm32(0x00), 0x40000000); // +2.0f
  assert.equal(expandArm64FpImm32(0xf0), 0xbf800000); // -1.0f
  assert.equal(expandArm64FpImm32(0xe0), 0xbf000000); // -0.5f
  assert.equal(expandArm64FpImm64Hi(0x70), 0x3ff00000); // +1.0
  assert.equal(expandArm64FpImm64Hi(0x78), 0x3ff80000); // +1.5
  assert.equal(expandArm64FpImm64Hi(0xe0), 0xbfe00000); // -0.5

  // 1. Positive: fmov v1.4s, #1.0 (cmode=15, op=0, Q=1, imm8=0x70); fadd v0.4s, v0.4s, v1.4s; ret
  const neonFmov4s = arm64Words([
    arm64NeonModImmWord(1, 0, 15, 0x70, 1), // fmov v1.4s, #1.0
    0x4e21d400,                             // fadd v0.4s, v0.4s, v1.4s
    0xd65f03c0,                             // ret
  ]);
  const addOneVecSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "float", sort: "vec4f" }],
      returns: [{ name: "out", sort: "vec4f" }],
      requires: [0, 1, 2, 3].map((lane) => ({
        op: "fp_is_finite",
        x: { op: "vec4f_lane", x: { op: "param", name: "x" }, lane },
      })),
      ensures: [0, 1, 2, 3].map((lane) => ({
        op: "fp_eq",
        a: { op: "vec4f_lane", x: { op: "result", name: "out" }, lane },
        b: {
          op: "fp_add",
          rm: "RNE",
          a: { op: "vec4f_lane", x: { op: "param", name: "x" }, lane },
          b: { op: "lit", sort: "f32", v: "0x3f800000" },
        },
      })),
    }),
    null,
  );
  assert.equal(addOneVecSpec.ok, true, addOneVecSpec.ok ? "" : addOneVecSpec.message);
  if (addOneVecSpec.ok) {
    const em = emitArm64ProofVcs(neonFmov4s, addOneVecSpec.spec, null, false, true);
    assert.equal(em.ok, true, em.ok ? "" : `${em.code}: ${em.message}`);
    if (em.ok) assert.equal(solveAllVcs(em.vcs).allUnsat, true, "NEON fmov v1.4s, #1.0 + fadd.4s must prove");
  }

  // 2. Positive: fmov v0.2d, #1.5 (cmode=15, op=1, Q=1, imm8=0x78); ret
  const neonFmov2d = arm64Words([
    arm64NeonModImmWord(1, 1, 15, 0x78, 0),
    0xd65f03c0,
  ]);
  const f64ConstSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [],
      returns: [{ name: "out", sort: "f64" }],
      requires: [],
      ensures: [
        { op: "fp_bit_eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "f64", v: "0x3ff8000000000000" } },
      ],
    }),
    null,
  );
  assert.equal(f64ConstSpec.ok, true, f64ConstSpec.ok ? "" : f64ConstSpec.message);
  if (f64ConstSpec.ok) {
    const em = emitArm64ProofVcs(neonFmov2d, f64ConstSpec.spec, null, false, true);
    assert.equal(em.ok, true, em.ok ? "" : `${em.code}: ${em.message}`);
    if (em.ok) assert.equal(solveAllVcs(em.vcs).allUnsat, true, "NEON fmov v0.2d, #1.5 must prove");
  }

  // 3. Positive: scalar fmov s0, #2.0 (0x1e201000); ret
  const scalarFmov = arm64Words([0x1e201000, 0xd65f03c0]);
  const f32TwoSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [],
      returns: [{ name: "out", sort: "f32" }],
      requires: [],
      ensures: [
        { op: "fp_bit_eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "f32", v: "0x40000000" } },
      ],
    }),
    null,
  );
  assert.equal(f32TwoSpec.ok, true, f32TwoSpec.ok ? "" : f32TwoSpec.message);
  if (f32TwoSpec.ok) {
    const em = emitArm64ProofVcs(scalarFmov, f32TwoSpec.spec, null, false, true);
    assert.equal(em.ok, true, em.ok ? "" : `${em.code}: ${em.message}`);
    if (em.ok) assert.equal(solveAllVcs(em.vcs).allUnsat, true, "scalar fmov s0, #2.0 must prove");
  }

  // 4. Negative: UNDEFINED encoding cmode=15, op=1, Q=0 MUST fail closed!
  const undefFmov = arm64Words([arm64NeonModImmWord(0, 1, 15, 0x70, 0), 0xd65f03c0]);
  if (f64ConstSpec.ok) {
    const em = emitArm64ProofVcs(undefFmov, f64ConstSpec.spec, null, false, true);
    assert.equal(em.ok, false, "cmode=15, op=1, Q=0 is UNDEFINED per Arm DDI 0487 and must fail closed");
  }

  // 5. Negative: wrong constant (1.5 != 2.0) must be refuted!
  const f64WrongSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [],
      returns: [{ name: "out", sort: "f64" }],
      requires: [],
      ensures: [
        { op: "fp_bit_eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "f64", v: "0x4000000000000000" } },
      ],
    }),
    null,
  );
  assert.equal(f64WrongSpec.ok, true, f64WrongSpec.ok ? "" : f64WrongSpec.message);
  if (f64WrongSpec.ok) {
    const em = emitArm64ProofVcs(neonFmov2d, f64WrongSpec.spec, null, false, true);
    assert.equal(em.ok, true);
    if (em.ok) assert.equal(solveAllVcs(em.vcs).allUnsat, false, "fmov #1.5 claiming #2.0 must be refuted");
  }
});

test("Standalone ARM64 adrp rodata and x86-64 RIP-relative rodata without jump tables (positive + negative)", () => {
  const roBytes = f64BytesLe(3.5); // 0x400c000000000000
  const codeVa = 0x1000;
  const roVa = 0x2000;
  const roCtx: JumpTableContext = { codeVa, roRegions: [{ va: roVa, bytes: roBytes }], isPie: false };

  const addConstSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "float", sort: "f64" }],
      returns: [{ name: "out", sort: "f64" }],
      requires: [{ op: "fp_is_finite", x: { op: "param", name: "x" } }],
      ensures: [
        {
          op: "fp_eq",
          a: { op: "result", name: "out" },
          b: { op: "fp_add", rm: "RNE", a: { op: "param", name: "x" }, b: { op: "lit", sort: "f64", v: "0x400c000000000000" } },
        },
      ],
    }),
    null,
  );
  assert.equal(addConstSpec.ok, true, addConstSpec.ok ? "" : addConstSpec.message);
  if (!addConstSpec.ok) return;

  // 1. Positive ARM64: adrp x1, #1; add x1, x1, #0; ldr d1, [x1]; fadd d0, d0, d1; ret
  const arm64RoCode = arm64Words([
    arm64AdrpWord(1, 1),      // adrp x1, #0x2000
    arm64AddImmWord(1, 1, 0), // add x1, x1, #0
    0xfd400021,               // ldr d1, [x1]
    0x1e612800,               // fadd d0, d0, d1
    0xd65f03c0,               // ret
  ]);
  const armEm = emitArm64ProofVcs(arm64RoCode, addConstSpec.spec, null, false, true, [], null, roCtx);
  assert.equal(armEm.ok, true, armEm.ok ? "" : `${armEm.code}: ${armEm.message}`);
  if (armEm.ok) assert.equal(solveAllVcs(armEm.vcs).allUnsat, true, "ARM64 standalone adrp rodata load must prove");

  // 2. Positive x86-64 parity: vaddsd xmm0, xmm0, [rip + 0x0ff8]; ret
  const x64RoCode = [0xc5, 0xfb, 0x58, 0x05, 0xf8, 0x0f, 0x00, 0x00, 0xc3];
  const x64Em = emitX64ProofVcs(x64RoCode, addConstSpec.spec, null, false, true, [], null, roCtx);
  assert.equal(x64Em.ok, true, x64Em.ok ? "" : `${x64Em.code}: ${x64Em.message}`);
  if (x64Em.ok) assert.equal(solveAllVcs(x64Em.vcs).allUnsat, true, "x86-64 standalone RIP-relative FP rodata load must prove");

  // 3. Negative: without rodata context, ARM64 adrp MUST still fail closed!
  const armNoCtx = emitArm64ProofVcs(arm64RoCode, addConstSpec.spec, null, false, true);
  assert.equal(armNoCtx.ok, false);
  if (!armNoCtx.ok) assert.equal(armNoCtx.code, "prove-unmodeled-insn");

  // 4. Negative: writing into standalone rodata via adrp MUST fail memory-safety VC!
  const armWriteRo = arm64Words([
    arm64AdrpWord(1, 1),
    arm64AddImmWord(1, 1, 0),
    0xf9000020, // str x0, [x1] -> illegal write to read-only rodata!
    0xd65f03c0,
  ]);
  const writeRoSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "out", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "x" } }],
    }),
    null,
  );
  assert.equal(writeRoSpec.ok, true);
  if (writeRoSpec.ok) {
    const emW = emitArm64ProofVcs(armWriteRo, writeRoSpec.spec, null, false, true, [], null, roCtx);
    assert.equal(emW.ok, true);
    if (emW.ok) assert.equal(solveAllVcs(emW.vcs).allUnsat, false, "writing to standalone rodata must be refuted");
  }

  // 5. Negative: OOB read past 8-byte rodata (`ldr d1, [x1, #8]`) MUST fail memory-safety VC!
  const armOobRo = arm64Words([
    arm64AdrpWord(1, 1),
    arm64AddImmWord(1, 1, 0),
    0xfd400421, // ldr d1, [x1, #8] -> OOB past 8-byte rodata!
    0x1e612800,
    0xd65f03c0,
  ]);
  const emOob = emitArm64ProofVcs(armOobRo, addConstSpec.spec, null, false, true, [], null, roCtx);
  assert.equal(emOob.ok, true);
  if (emOob.ok) assert.equal(solveAllVcs(emOob.vcs).allUnsat, false, "OOB read past standalone rodata must be refuted");

  // 6. CLI end-to-end check: `zero prove --target linux-aarch64 --rodata-hex ... --rodata-va 0x2000 --code-va 0x1000`
  const tmp = mkdtempSync(join(tmpdir(), "zl-prove-rodata-"));
  try {
    const hexFile = join(tmp, "ro.hex");
    const specFile = join(tmp, "ro.spec.json");
    writeFileSync(hexFile, arm64RoCode.map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n");
    writeFileSync(
      specFile,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "float", sort: "f64" }],
        returns: [{ name: "out", sort: "f64" }],
        requires: [{ op: "fp_is_finite", x: { op: "param", name: "x" } }],
        ensures: [
          {
            op: "fp_eq",
            a: { op: "result", name: "out" },
            b: { op: "fp_add", rm: "RNE", a: { op: "param", name: "x" }, b: { op: "lit", sort: "f64", v: "0x400c000000000000" } },
          },
        ],
      }),
    );
    const roHex = roBytes.map((b) => b.toString(16).padStart(2, "0")).join(" ");
    const cliRes = runZero([
      "prove",
      "--target",
      "linux-aarch64",
      "--hex",
      hexFile,
      "--spec",
      specFile,
      "--smt-only",
      "--fp-model",
      "ieee",
      "--rodata-hex",
      roHex,
      "--rodata-va",
      "0x2000",
      "--code-va",
      "0x1000",
      "--no-cache",
      "--solver",
      "z3",
      "--json",
    ]);
    assert.equal(cliRes.status, 0, `CLI standalone rodata prove failed: ${cliRes.stdout}${cliRes.stderr}`);
    const parsed = JSON.parse(cliRes.stdout) as { ok: boolean; verdict: string; rodata_bytes: number; rodata_sha256: string };
    assert.equal(parsed.ok, true);
    assert.equal(parsed.verdict, "PROVED");
    assert.equal(parsed.rodata_bytes, 8);
    assert.ok(parsed.rodata_sha256.startsWith("sha256:"));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Float hint reg_bindings/ret_bindings (XMM/V) and stack_u32/f32/f64 (positive + negative)", () => {
  const twoF64Spec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f64" },
        { name: "b", kind: "float", sort: "f64" },
      ],
      returns: [{ name: "out", sort: "f64" }],
      requires: [
        { op: "fp_is_finite", x: { op: "param", name: "a" } },
        { op: "fp_is_finite", x: { op: "param", name: "b" } },
      ],
      ensures: [
        { op: "fp_eq", a: { op: "result", name: "out" }, b: { op: "fp_add", rm: "RNE", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } } },
      ],
    }),
    null,
  );
  assert.equal(twoF64Spec.ok, true, twoF64Spec.ok ? "" : twoF64Spec.message);
  if (!twoF64Spec.ok) return;

  // 1. Positive x64: a -> xmm2, b -> stack_f64:+8, out -> xmm1
  const x64Hints = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      reg_bindings: { a: "xmm2", b: "stack_f64:+8" },
      ret_bindings: { out: "xmm1" },
    }),
    twoF64Spec.spec,
  );
  assert.equal(x64Hints.ok, true, x64Hints.ok ? "" : `${x64Hints.code}: ${x64Hints.message}`);
  if (x64Hints.ok) {
    // vaddsd xmm1, xmm2, [rsp + 8]; ret
    const code = [0xc5, 0xeb, 0x58, 0x4c, 0x24, 0x08, 0xc3];
    const em = emitX64ProofVcs(code, twoF64Spec.spec, x64Hints.hints, false, true);
    assert.equal(em.ok, true, em.ok ? "" : `${em.code}: ${em.message}`);
    if (em.ok) assert.equal(solveAllVcs(em.vcs).allUnsat, true);
  }

  // 2. Positive ARM64: a -> d2, b -> stack_f64:+0, out -> d1
  const armHints = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-aarch64",
      reg_bindings: { a: "d2", b: "stack_f64:+0" },
      ret_bindings: { out: "d1" },
    }),
    twoF64Spec.spec,
  );
  assert.equal(armHints.ok, true, armHints.ok ? "" : `${armHints.code}: ${armHints.message}`);
  if (armHints.ok) {
    // ldr d3, [sp]; fadd d1, d2, d3; ret
    const code = arm64Words([0xfd4003e3, 0x1e632841, 0xd65f03c0]);
    const em = emitArm64ProofVcs(code, twoF64Spec.spec, armHints.hints, false, true);
    assert.equal(em.ok, true, em.ok ? "" : `${em.code}: ${em.message}`);
    if (em.ok) assert.equal(solveAllVcs(em.vcs).allUnsat, true);
  }

  // 3. Negative: sort mismatches (stack_f32 for f64, s0 for f64, xmm0_d0 for f64) MUST fail closed!
  const badSort1 = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      reg_bindings: { a: "xmm0_d0", b: "stack_f64:+8" },
    }),
    twoF64Spec.spec,
  );
  assert.equal(badSort1.ok, false);
  if (!badSort1.ok) assert.equal(badSort1.code, "hints-reg-sort-mismatch");

  const badSort2 = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-aarch64",
      reg_bindings: { a: "s0", b: "stack_f64:+0" },
    }),
    twoF64Spec.spec,
  );
  assert.equal(badSort2.ok, false);
  if (!badSort2.ok) assert.equal(badSort2.code, "hints-reg-sort-mismatch");

  const badStackSort = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      reg_bindings: { a: "xmm0", b: "stack_f32:+8" },
    }),
    twoF64Spec.spec,
  );
  assert.equal(badStackSort.ok, false);
  if (!badStackSort.ok) assert.equal(badStackSort.code, "hints-reg-sort-mismatch");

  // 4. Negative: overlapping stack spans (stack_u64:+8 and stack_u32:+12) MUST fail closed!
  const mixedSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "x", kind: "int", sort: "u64" },
        { name: "y", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "out", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "x" } }],
    }),
    null,
  );
  assert.equal(mixedSpec.ok, true);
  if (mixedSpec.ok) {
    const overlapX64 = parseProofHints(
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { x: "stack_u64:+8", y: "stack_u32:+12" },
      }),
      mixedSpec.spec,
    );
    assert.equal(overlapX64.ok, false);
    if (!overlapX64.ok) assert.equal(overlapX64.code, "hints-duplicate-reg");

    const overlapArm = parseProofHints(
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-aarch64",
        reg_bindings: { x: "stack_u64:+0", y: "stack_u32:+4" },
      }),
      mixedSpec.spec,
    );
    assert.equal(overlapArm.ok, false);
    if (!overlapArm.ok) assert.equal(overlapArm.code, "hints-duplicate-reg");

    // Misaligned stack_u32:+2 fails closed!
    const misalign = parseProofHints(
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { x: "rdi", y: "stack_u32:+2" },
      }),
      mixedSpec.spec,
    );
    assert.equal(misalign.ok, false);
    if (!misalign.ok) assert.equal(misalign.code, "hints-invalid-reg");
  }
});

test("SysV AMD64 and AAPCS64 positional stack-arg fallback (positive + safety negatives)", () => {
  // 1. Positive x64 & ARM64: 9 float args (xmm0..xmm7/d0..d7 + 9th f64 on stack) with NO hints
  const nineFloatSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "f0", kind: "float", sort: "f64" },
        { name: "f1", kind: "float", sort: "f64" },
        { name: "f2", kind: "float", sort: "f64" },
        { name: "f3", kind: "float", sort: "f64" },
        { name: "f4", kind: "float", sort: "f64" },
        { name: "f5", kind: "float", sort: "f64" },
        { name: "f6", kind: "float", sort: "f64" },
        { name: "f7", kind: "float", sort: "f64" },
        { name: "f8", kind: "float", sort: "f64" },
      ],
      returns: [{ name: "out", sort: "f64" }],
      requires: [
        { op: "fp_is_finite", x: { op: "param", name: "f0" } },
        { op: "fp_is_finite", x: { op: "param", name: "f8" } },
      ],
      ensures: [
        { op: "fp_eq", a: { op: "result", name: "out" }, b: { op: "fp_add", rm: "RNE", a: { op: "param", name: "f0" }, b: { op: "param", name: "f8" } } },
      ],
    }),
    null,
  );
  assert.equal(nineFloatSpec.ok, true, nineFloatSpec.ok ? "" : nineFloatSpec.message);
  if (nineFloatSpec.ok) {
    // x64: vaddsd xmm0, xmm0, [rsp + 8]; ret
    const x64Nine = [0xc5, 0xfb, 0x58, 0x44, 0x24, 0x08, 0xc3];
    const emX = emitX64ProofVcs(x64Nine, nineFloatSpec.spec, null, false, true);
    assert.equal(emX.ok, true, emX.ok ? "" : `${emX.code}: ${emX.message}`);
    if (emX.ok) assert.equal(solveAllVcs(emX.vcs).allUnsat, true, "x64 9th float arg at [rsp+8] must prove");

    // Negative x64: reading return address [rsp + 0] instead of [rsp + 8] MUST fail memory safety!
    const x64ReadRetAddr = [0xc5, 0xfb, 0x58, 0x04, 0x24, 0xc3]; // vaddsd xmm0, xmm0, [rsp]
    const emRet = emitX64ProofVcs(x64ReadRetAddr, nineFloatSpec.spec, null, false, true);
    assert.equal(emRet.ok, true);
    if (emRet.ok) assert.equal(solveAllVcs(emRet.vcs).allUnsat, false, "reading [rsp+0] return address must fail safety");

    // ARM64: ldr d8, [sp]; fadd d0, d0, d8; ret (9th float arg at [sp+0] per AAPCS64 §6.8.2)
    const armNine = arm64Words([0xfd4003e8, 0x1e682800, 0xd65f03c0]);
    const emA = emitArm64ProofVcs(armNine, nineFloatSpec.spec, null, false, true);
    assert.equal(emA.ok, true, emA.ok ? "" : `${emA.code}: ${emA.message}`);
    if (emA.ok) assert.equal(solveAllVcs(emA.vcs).allUnsat, true, "ARM64 9th float arg at [sp+0] must prove");
  }

  // 2. Positive ARM64: 10 integer args (x0..x7 + 9th u64 at [sp+0] + 10th u32 at [sp+8]) with NO hints
  const tenIntSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "p0", kind: "int", sort: "u64" },
        { name: "p1", kind: "int", sort: "u64" },
        { name: "p2", kind: "int", sort: "u64" },
        { name: "p3", kind: "int", sort: "u64" },
        { name: "p4", kind: "int", sort: "u64" },
        { name: "p5", kind: "int", sort: "u64" },
        { name: "p6", kind: "int", sort: "u64" },
        { name: "p7", kind: "int", sort: "u64" },
        { name: "p8", kind: "int", sort: "u64" },
        { name: "p9", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "out", sort: "u64" }],
      requires: [],
      ensures: [
        {
          op: "eq",
          a: { op: "result", name: "out" },
          b: { op: "add", a: { op: "param", name: "p8" }, b: { op: "zext", target: "u64", x: { op: "param", name: "p9" } } },
        },
      ],
    }),
    null,
  );
  assert.equal(tenIntSpec.ok, true, tenIntSpec.ok ? "" : tenIntSpec.message);
  if (tenIntSpec.ok) {
    // ldr x8, [sp]; ldr w9, [sp, #8]; add x0, x8, x9; ret
    const arm10 = arm64Words([0xf94003e8, 0xb9400be9, 0x8b090100, 0xd65f03c0]);
    const em = emitArm64ProofVcs(arm10, tenIntSpec.spec, null, false, true);
    assert.equal(em.ok, true, em.ok ? "" : `${em.code}: ${em.message}`);
    if (em.ok) assert.equal(solveAllVcs(em.vcs).allUnsat, true, "ARM64 9th u64 + 10th u32 stack args must prove");

    // Negative ARM64: overwriting caller stack arg slot [sp+0] MUST fail write-bounds!
    const armOverwrite = arm64Words([0xf94003e8, 0xb9400be9, 0x8b090100, 0xf90003e0, 0xd65f03c0]);
    const emW = emitArm64ProofVcs(armOverwrite, tenIntSpec.spec, null, false, true);
    assert.equal(emW.ok, true);
    if (emW.ok) assert.equal(solveAllVcs(emW.vcs).allUnsat, false, "overwriting caller stack arg [sp+0] must fail safety");
  }

  // 3. Negative x64: overwriting caller stack arg slot [rsp+8] MUST fail write-bounds!
  const sevenU64Spec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "p0", kind: "int", sort: "u64" },
        { name: "p1", kind: "int", sort: "u64" },
        { name: "p2", kind: "int", sort: "u64" },
        { name: "p3", kind: "int", sort: "u64" },
        { name: "p4", kind: "int", sort: "u64" },
        { name: "p5", kind: "int", sort: "u64" },
        { name: "p6", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "out", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "p6" } }],
    }),
    null,
  );
  assert.equal(sevenU64Spec.ok, true);
  if (sevenU64Spec.ok) {
    // mov rax, [rsp+8]; mov [rsp+8], rdi; ret
    const x64Overwrite = [0x48, 0x8b, 0x44, 0x24, 0x08, 0x48, 0x89, 0x7c, 0x24, 0x08, 0xc3];
    const emW = emitX64ProofVcs(x64Overwrite, sevenU64Spec.spec, null, false, true);
    assert.equal(emW.ok, true);
    if (emW.ok) assert.equal(solveAllVcs(emW.vcs).allUnsat, false, "overwriting caller stack arg [rsp+8] must fail safety");
  }
});

test("Security regression: writable pointer may alias caller stack-arg slot (store-then-reload refutes on x86-64 and AArch64)", () => {
  // x86-64: (buf: write ptr len 8, p1..p5: u64, arg6: u64 at [rsp+8]) -> out == arg6
  const x64AliasSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "buf", kind: "ptr", access: "write", fixed_span: 8 },
        { name: "p1", kind: "int", sort: "u64" },
        { name: "p2", kind: "int", sort: "u64" },
        { name: "p3", kind: "int", sort: "u64" },
        { name: "p4", kind: "int", sort: "u64" },
        { name: "p5", kind: "int", sort: "u64" },
        { name: "arg6", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "out", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "arg6" } }],
    }),
    null,
  );
  assert.equal(x64AliasSpec.ok, true, x64AliasSpec.ok ? "" : x64AliasSpec.message);
  if (x64AliasSpec.ok) {
    // Unsound store-then-reload: mov [rdi], sil; mov rax, [rsp+8]; ret
    // When buf == rsp + 8 and low byte of p1 != low byte of arg6, reloading [rsp+8] differs from arg6 -> MUST refute!
    const x64StoreThenReload = [0x40, 0x88, 0x37, 0x48, 0x8b, 0x44, 0x24, 0x08, 0xc3];
    const emBad = emitX64ProofVcs(x64StoreThenReload, x64AliasSpec.spec, null, false, true);
    assert.equal(emBad.ok, true, emBad.ok ? "" : `${emBad.code}: ${emBad.message}`);
    if (emBad.ok) {
      assert.equal(
        solveAllVcs(emBad.vcs).allUnsat,
        false,
        "x86-64 store through writable ptr then reload [rsp+8] must be refuted when ptr may alias stack arg",
      );
    }

    // Sound load-then-store: mov rax, [rsp+8]; mov [rdi], sil; ret -> MUST prove even under aliasing!
    const x64LoadThenStore = [0x48, 0x8b, 0x44, 0x24, 0x08, 0x40, 0x88, 0x37, 0xc3];
    const emGood = emitX64ProofVcs(x64LoadThenStore, x64AliasSpec.spec, null, false, true);
    assert.equal(emGood.ok, true, emGood.ok ? "" : `${emGood.code}: ${emGood.message}`);
    if (emGood.ok) {
      assert.equal(
        solveAllVcs(emGood.vcs).allUnsat,
        true,
        "x86-64 load [rsp+8] before store through writable ptr must still prove",
      );
    }
  }

  // AArch64: (buf: write ptr len 8, p1..p7: u64, arg8: u64 at [sp+0]) -> out == arg8
  const arm64AliasSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "buf", kind: "ptr", access: "write", fixed_span: 8 },
        { name: "p1", kind: "int", sort: "u64" },
        { name: "p2", kind: "int", sort: "u64" },
        { name: "p3", kind: "int", sort: "u64" },
        { name: "p4", kind: "int", sort: "u64" },
        { name: "p5", kind: "int", sort: "u64" },
        { name: "p6", kind: "int", sort: "u64" },
        { name: "p7", kind: "int", sort: "u64" },
        { name: "arg8", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "out", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "arg8" } }],
    }),
    null,
  );
  assert.equal(arm64AliasSpec.ok, true, arm64AliasSpec.ok ? "" : arm64AliasSpec.message);
  if (arm64AliasSpec.ok) {
    // Unsound store-then-reload: strb w1, [x0]; ldr x0, [sp]; ret
    // When buf == sp and low byte of p1 != low byte of arg8, reloading [sp] differs from arg8 -> MUST refute!
    const arm64StoreThenReload = arm64Words([0x39000001, 0xf94003e0, 0xd65f03c0]);
    const emBad = emitArm64ProofVcs(arm64StoreThenReload, arm64AliasSpec.spec, null, false, true);
    assert.equal(emBad.ok, true, emBad.ok ? "" : `${emBad.code}: ${emBad.message}`);
    if (emBad.ok) {
      assert.equal(
        solveAllVcs(emBad.vcs).allUnsat,
        false,
        "AArch64 store through writable ptr then reload [sp] must be refuted when ptr may alias stack arg",
      );
    }

    // Sound load-then-store: ldr x8, [sp]; strb w1, [x0]; mov x0, x8; ret -> MUST prove even under aliasing!
    const arm64LoadThenStore = arm64Words([0xf94003e8, 0x39000001, 0xaa0803e0, 0xd65f03c0]);
    const emGood = emitArm64ProofVcs(arm64LoadThenStore, arm64AliasSpec.spec, null, false, true);
    assert.equal(emGood.ok, true, emGood.ok ? "" : `${emGood.code}: ${emGood.message}`);
    if (emGood.ok) {
      assert.equal(
        solveAllVcs(emGood.vcs).allUnsat,
        true,
        "AArch64 load [sp] before store through writable ptr must still prove",
      );
    }

    // With explicit positive callerStackWindow (--caller-stack-bytes 16): store-then-reload MUST still refute!
    const armCallerWin = { forbiddenPrefixBytes: 0, windowBytes: 16, writable: false };
    const emBadWin = emitArm64ProofVcs(arm64StoreThenReload, arm64AliasSpec.spec, null, false, true, [], armCallerWin);
    assert.equal(emBadWin.ok, true, emBadWin.ok ? "" : `${emBadWin.code}: ${emBadWin.message}`);
    if (emBadWin.ok) {
      assert.equal(
        solveAllVcs(emBadWin.vcs).allUnsat,
        false,
        "AArch64 store-then-reload with callerStackWindow (windowBytes=16) must refute when ptr may alias caller window",
      );
    }
    const emGoodWin = emitArm64ProofVcs(arm64LoadThenStore, arm64AliasSpec.spec, null, false, true, [], armCallerWin);
    assert.equal(emGoodWin.ok, true, emGoodWin.ok ? "" : `${emGoodWin.code}: ${emGoodWin.message}`);
    if (emGoodWin.ok) {
      assert.equal(solveAllVcs(emGoodWin.vcs).allUnsat, true, "AArch64 load-then-store with callerStackWindow must prove");
    }
  }

  // Also test x86-64 with explicit positive callerStackWindow (--caller-stack-bytes 16) + CLI end-to-end
  if (x64AliasSpec.ok) {
    const x64StoreThenReload = [0x40, 0x88, 0x37, 0x48, 0x8b, 0x44, 0x24, 0x08, 0xc3];
    const x64LoadThenStore = [0x48, 0x8b, 0x44, 0x24, 0x08, 0x40, 0x88, 0x37, 0xc3];
    const x64CallerWin = { forbiddenPrefixBytes: 8, windowBytes: 16, writable: false };
    const emBadWin = emitX64ProofVcs(x64StoreThenReload, x64AliasSpec.spec, null, false, true, [], x64CallerWin);
    assert.equal(emBadWin.ok, true, emBadWin.ok ? "" : `${emBadWin.code}: ${emBadWin.message}`);
    if (emBadWin.ok) {
      assert.equal(
        solveAllVcs(emBadWin.vcs).allUnsat,
        false,
        "x86-64 store-then-reload with callerStackWindow (windowBytes=16) must refute when ptr may alias caller window",
      );
    }
    const emGoodWin = emitX64ProofVcs(x64LoadThenStore, x64AliasSpec.spec, null, false, true, [], x64CallerWin);
    assert.equal(emGoodWin.ok, true, emGoodWin.ok ? "" : `${emGoodWin.code}: ${emGoodWin.message}`);
    if (emGoodWin.ok) {
      assert.equal(solveAllVcs(emGoodWin.vcs).allUnsat, true, "x86-64 load-then-store with callerStackWindow must prove");
    }

    // CLI `--caller-stack-bytes 16 --smt-only` end-to-end refutation check on x86-64 and AArch64
    const tmp = mkdtempSync(join(tmpdir(), "zl-prove-csw-alias-"));
    try {
      const hexFile = join(tmp, "alias.hex");
      const specFile = join(tmp, "alias.spec.json");
      const hintsFile = join(tmp, "alias.hints.json");
      writeFileSync(hexFile, x64StoreThenReload.map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n");
      writeFileSync(
        specFile,
        JSON.stringify({
          schema: "zerolang-spec-v1",
          params: [
            { name: "buf", kind: "ptr", access: "write", fixed_span: 8 },
            { name: "p1", kind: "int", sort: "u64" },
            { name: "arg6", kind: "int", sort: "u64" },
          ],
          returns: [{ name: "out", sort: "u64" }],
          requires: [],
          ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "arg6" } }],
        }),
      );
      writeFileSync(
        hintsFile,
        JSON.stringify({
          schema: "zerolang-proof-hints-v1",
          target: "linux-x86_64",
          reg_bindings: { buf: "rdi", p1: "rsi", arg6: "stack_u64:+8" },
          ret_bindings: { out: "rax" },
        }),
      );
      const cliRes = runZero([
        "prove",
        "--target",
        "linux-x86_64",
        "--hex",
        hexFile,
        "--spec",
        specFile,
        "--hints",
        hintsFile,
        "--abi",
        "sysv",
        "--caller-stack-bytes",
        "16",
        "--smt-only",
        "--no-cache",
        "--solver",
        "z3",
        "--json",
      ]);
      assert.equal(cliRes.status, 1, `CLI x64 store-then-reload with --caller-stack-bytes 16 must refute: ${cliRes.stdout}${cliRes.stderr}`);
      const parsed = JSON.parse(cliRes.stdout) as { ok: boolean; verdict: string };
      assert.equal(parsed.ok, false);
      assert.equal(parsed.verdict, "REFUTED");

      // AArch64 CLI `--abi aapcs64 --caller-stack-bytes 16 --smt-only` end-to-end refutation check
      const armHexFile = join(tmp, "alias-arm.hex");
      const armHintsFile = join(tmp, "alias-arm.hints.json");
      const armStoreThenReload = arm64Words([0x39000001, 0xf94003e0, 0xd65f03c0]);
      writeFileSync(armHexFile, armStoreThenReload.map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n");
      writeFileSync(
        armHintsFile,
        JSON.stringify({
          schema: "zerolang-proof-hints-v1",
          target: "linux-aarch64",
          reg_bindings: { buf: "x0", p1: "x1", arg6: "stack_u64:+0" },
          ret_bindings: { out: "x0" },
        }),
      );
      const cliArmRes = runZero([
        "prove",
        "--target",
        "linux-aarch64",
        "--hex",
        armHexFile,
        "--spec",
        specFile,
        "--hints",
        armHintsFile,
        "--abi",
        "aapcs64",
        "--caller-stack-bytes",
        "16",
        "--smt-only",
        "--no-cache",
        "--solver",
        "z3",
        "--json",
      ]);
      assert.equal(cliArmRes.status, 1, `CLI arm64 store-then-reload with --caller-stack-bytes 16 must refute: ${cliArmRes.stdout}${cliArmRes.stderr}`);
      const parsedArm = JSON.parse(cliArmRes.stdout) as { ok: boolean; verdict: string };
      assert.equal(parsedArm.ok, false);
      assert.equal(parsedArm.verdict, "REFUTED");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test("Security regression: readonly pointer may alias Go ABI writable caller window (store-to-window then readonly load refutes on x86-64 and AArch64)", () => {
  const roAliasSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "buf", kind: "ptr", access: "read", fixed_span: 8 },
        { name: "val", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "out", sort: "u8" }],
      requires: [],
      ensures: [
        {
          op: "eq",
          a: { op: "result", name: "out" },
          b: { op: "load_u8", mem: "pre", ptr: "buf", off: { op: "lit", sort: "u64", v: "0" } },
        },
      ],
    }),
    null,
  );
  assert.equal(roAliasSpec.ok, true, roAliasSpec.ok ? "" : roAliasSpec.message);
  if (!roAliasSpec.ok) return;

  const goWritableWin = { forbiddenPrefixBytes: 8, windowBytes: 24, writable: true };

  // x86-64: store into Go ABI caller window `[rsp+8]` then load readonly `[rdi]` -> MUST refute!
  // mov [rsp+8], sil (40 88 74 24 08); movzx eax, byte ptr [rdi] (0f b6 07); ret (c3)
  const x64StoreWinThenLoadRo = [0x40, 0x88, 0x74, 0x24, 0x08, 0x0f, 0xb6, 0x07, 0xc3];
  const x64Bad = emitX64ProofVcs(x64StoreWinThenLoadRo, roAliasSpec.spec, null, false, true, [], goWritableWin);
  assert.equal(x64Bad.ok, true, x64Bad.ok ? "" : `${x64Bad.code}: ${x64Bad.message}`);
  if (x64Bad.ok) {
    assert.equal(
      solveAllVcs(x64Bad.vcs).allUnsat,
      false,
      "x86-64 store to Go ABI caller window then readonly ptr load must refute when ptr may alias caller window",
    );
  }
  // Sound order: load readonly `[rdi]` BEFORE storing into `[rsp+8]` -> MUST prove!
  const x64LoadRoThenStoreWin = [0x0f, 0xb6, 0x07, 0x40, 0x88, 0x74, 0x24, 0x08, 0xc3];
  const x64Good = emitX64ProofVcs(x64LoadRoThenStoreWin, roAliasSpec.spec, null, false, true, [], goWritableWin);
  assert.equal(x64Good.ok, true, x64Good.ok ? "" : `${x64Good.code}: ${x64Good.message}`);
  if (x64Good.ok) {
    assert.equal(solveAllVcs(x64Good.vcs).allUnsat, true, "x86-64 readonly load before store to Go ABI window must prove");
  }

  // AArch64: store into Go ABI caller window `[sp, #8]` then load readonly `[x0]` -> MUST refute!
  // strb w1, [sp, #8] (0x390023e1); ldrb w0, [x0] (0x39400000); ret (0xd65f03c0)
  const armStoreWinThenLoadRo = arm64Words([0x390023e1, 0x39400000, 0xd65f03c0]);
  const armBad = emitArm64ProofVcs(armStoreWinThenLoadRo, roAliasSpec.spec, null, false, true, [], goWritableWin);
  assert.equal(armBad.ok, true, armBad.ok ? "" : `${armBad.code}: ${armBad.message}`);
  if (armBad.ok) {
    assert.equal(
      solveAllVcs(armBad.vcs).allUnsat,
      false,
      "AArch64 store to Go ABI caller window then readonly ptr load must refute when ptr may alias caller window",
    );
  }
  // Sound order: load readonly `[x0]` BEFORE storing into `[sp, #8]` -> MUST prove!
  const armLoadRoThenStoreWin = arm64Words([0x39400002, 0x390023e1, 0x2a0203e0, 0xd65f03c0]);
  const armGood = emitArm64ProofVcs(armLoadRoThenStoreWin, roAliasSpec.spec, null, false, true, [], goWritableWin);
  assert.equal(armGood.ok, true, armGood.ok ? "" : `${armGood.code}: ${armGood.message}`);
  if (armGood.ok) {
    assert.equal(solveAllVcs(armGood.vcs).allUnsat, true, "AArch64 readonly load before store to Go ABI window must prove");
  }
});

test("Review regression: x86-64 RIP-relative FP load from >64-byte rodata region proves via roTableLemmas", () => {
  // 128-byte (> RO_TABLE_BYTE_PIN_THRESHOLD = 64) rodata region at VA 0x2000;
  // place IEEE f64 2.5 (0x4004000000000000) at offset 80 (VA 0x2050).
  // Code at VA 0x1000: vaddsd xmm0, xmm0, qword ptr [rip + 0x1048] (8 bytes: c5 fb 58 05 48 10 00 00); ret (c3).
  // RIP after vaddsd = 0x1008; 0x1008 + 0x1048 = 0x2050.
  const roBytes = new Array<number>(128).fill(0);
  const f64TwoPointFive = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x40];
  for (let i = 0; i < 8; i++) roBytes[80 + i] = f64TwoPointFive[i] as number;
  const code = [0xc5, 0xfb, 0x58, 0x05, 0x48, 0x10, 0x00, 0x00, 0xc3];
  const jtCtx = { codeVa: 0x1000, roRegions: [{ va: 0x2000, bytes: roBytes }], isPie: false };

  const makeSpec = (bitsHex: string) =>
    parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "a", kind: "float", sort: "f64" }],
        returns: [{ name: "out", sort: "f64" }],
        requires: [{ op: "fp_is_finite", x: { op: "param", name: "a" } }],
        ensures: [
          {
            op: "fp_eq",
            a: { op: "result", name: "out" },
            b: {
              op: "fp_add",
              rm: "RNE",
              a: { op: "param", name: "a" },
              b: { op: "fp_from_bv", to: "f64", x: { op: "lit", sort: "u64", v: bitsHex } },
            },
          },
        ],
      }),
      null,
    );

  const goodSpec = makeSpec("4612811918334230528"); // 0x4004000000000000 = f64 2.5
  assert.equal(goodSpec.ok, true, goodSpec.ok ? "" : goodSpec.message);
  if (!goodSpec.ok) return;
  const emGood = emitX64ProofVcs(code, goodSpec.spec, null, false, true, [], null, jtCtx);
  assert.equal(emGood.ok, true, emGood.ok ? "" : `${emGood.code}: ${emGood.message}`);
  if (emGood.ok) {
    assert.equal(solveAllVcs(emGood.vcs).allUnsat, true, "RIP-relative vaddsd from >64B rodata region must prove");
  }

  const badSpec = makeSpec("4615063718147915776"); // 0x400c000000000000 = f64 3.5 != 2.5
  assert.equal(badSpec.ok, true, badSpec.ok ? "" : badSpec.message);
  if (!badSpec.ok) return;
  const emBad = emitX64ProofVcs(code, badSpec.spec, null, false, true, [], null, jtCtx);
  assert.equal(emBad.ok, true, emBad.ok ? "" : `${emBad.code}: ${emBad.message}`);
  if (emBad.ok) {
    assert.equal(solveAllVcs(emBad.vcs).allUnsat, false, "wrong constant in >64B rodata region must refute");
  }
});

test("Security regression: standalone rodata overlapping routine code (or conflicting regions) fails closed", () => {
  const spec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [],
      returns: [{ name: "out", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: "42" } }],
    }),
    null,
  );
  assert.equal(spec.ok, true, spec.ok ? "" : spec.message);
  if (!spec.ok) return;

  // x86-64: mov rax, [rip - 7] (reads its own first 8 code bytes at VA 0x1000); ret
  const x64SelfRead = [0x48, 0x8b, 0x05, 0xf9, 0xff, 0xff, 0xff, 0xc3];
  const fakeRo = [0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]; // 42 != instruction bytes

  // 1. Direct x86-64 SMT emitter refuses rodata overlapping [codeVa, codeVa + code.length)
  const emX64Overlap = emitX64ProofVcs(
    x64SelfRead,
    spec.spec,
    null,
    false,
    true,
    [],
    null,
    { codeVa: 0x1000, roRegions: [{ va: 0x1000, bytes: fakeRo }], isPie: false },
  );
  assert.equal(emX64Overlap.ok, false);
  if (!emX64Overlap.ok) assert.equal(emX64Overlap.code, "prove-rodata-code-overlap");

  // 2. Direct AArch64 SMT emitter refuses rodata overlapping [codeVa, codeVa + code.length)
  // adr x0, #0; ldr x0, [x0]; ret
  const armSelfRead = arm64Words([0x10000000, 0xf9400000, 0xd65f03c0]);
  const emArmOverlap = emitArm64ProofVcs(
    armSelfRead,
    spec.spec,
    null,
    false,
    true,
    [],
    null,
    { codeVa: 0x1000, roRegions: [{ va: 0x1004, bytes: fakeRo }], isPie: false },
  );
  assert.equal(emArmOverlap.ok, false);
  if (!emArmOverlap.ok) assert.equal(emArmOverlap.code, "prove-rodata-code-overlap");

  // 3. Direct emitter refuses two overlapping roRegions with conflicting byte values
  const emConflict = emitX64ProofVcs(
    x64SelfRead,
    spec.spec,
    null,
    false,
    true,
    [],
    null,
    {
      codeVa: 0x1000,
      roRegions: [
        { va: 0x2000, bytes: [0x01, 0x02] },
        { va: 0x2001, bytes: [0x99, 0x03] },
      ],
      isPie: false,
    },
  );
  assert.equal(emConflict.ok, false);
  if (!emConflict.ok) assert.equal(emConflict.code, "prove-rodata-conflict");

  // 4. CLI refuses standalone --rodata-hex overlapping --code-va
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-ro-overlap-"));
  try {
    const hexFile = join(tmp, "self.hex");
    const specFile = join(tmp, "spec.json");
    writeFileSync(hexFile, x64SelfRead.map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n");
    writeFileSync(
      specFile,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [],
        returns: [{ name: "out", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: "42" } }],
      }),
    );
    const cliRes = runZero([
      "prove",
      "--target",
      "linux-x86_64",
      "--hex",
      hexFile,
      "--spec",
      specFile,
      "--smt-only",
      "--rodata-hex",
      "2a 00 00 00 00 00 00 00",
      "--rodata-va",
      "0x1000",
      "--code-va",
      "0x1000",
      "--no-cache",
      "--solver",
      "z3",
      "--json",
    ]);
    assert.notEqual(cliRes.status, 0, "CLI must refuse overlapping standalone rodata");
    const parsed = JSON.parse(cliRes.stdout) as { ok: boolean; code: string };
    assert.equal(parsed.ok, false);
    assert.equal(parsed.code, "prove-rodata-code-overlap");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Security regression: verify-receipt binds standalone rodata range + hash and rejects omission or tampering", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-ro-receipt-"));
  try {
    // x86-64: movzx eax, byte ptr [rip + 0x0ff9] (0f b6 05 f9 0f 00 00); ret (c3).
    // At code_va = 0x1000: RIP after movzx = 0x1007; 0x1007 + 0x0ff9 = 0x2000 (8-byte rodata holding 42).
    const codeHex = "0f b6 05 f9 0f 00 00 c3";
    const roHex = "2a 00 00 00 00 00 00 00";
    const roHexMutated = "2b 00 00 00 00 00 00 00";
    const hexFile = join(tmp, "const.hex");
    const specFile = join(tmp, "spec.json");
    const receiptFile = join(tmp, "receipt.json");
    const tamperedReceiptFile = join(tmp, "receipt-tampered.json");
    writeFileSync(hexFile, codeHex + "\n");
    writeFileSync(
      specFile,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [],
        returns: [{ name: "out", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: "42" } }],
      }),
    );

    // Mint a real HMAC-sealed receipt (NOT --smt-only) with standalone rodata
    const proveRes = runZero([
      "prove",
      "--target",
      "linux-x86_64",
      "--hex",
      hexFile,
      "--spec",
      specFile,
      "--rodata-hex",
      roHex,
      "--rodata-va",
      "0x2000",
      "--code-va",
      "0x1000",
      "--no-cache",
      "--solver",
      "z3",
      "--json",
    ]);
    assert.equal(proveRes.status, 0, `prove failed: ${proveRes.stdout}${proveRes.stderr}`);
    const receipt = JSON.parse(proveRes.stdout) as {
      ok: boolean;
      verdict: string;
      code_sha256: string;
      code_va: number | null;
      rodata_va: number | null;
      rodata_bytes: number | null;
      rodata_sha256: string | null;
      seal: string | null;
    };
    assert.equal(receipt.ok, true);
    assert.equal(receipt.verdict, "PROVED");
    assert.equal(receipt.code_va, 0x1000);
    assert.equal(receipt.rodata_va, 0x2000);
    assert.equal(receipt.rodata_bytes, 8);
    assert.ok(receipt.rodata_sha256 !== null && receipt.rodata_sha256.startsWith("sha256:"));
    assert.ok(receipt.seal !== null && receipt.seal.startsWith("hmac-sha256:"));
    writeFileSync(receiptFile, proveRes.stdout);

    // (a) Exact standalone rodata flags verify cleanly
    const okRes = runZero([
      "verify-receipt",
      "--receipt",
      receiptFile,
      "--hex",
      hexFile,
      "--spec",
      specFile,
      "--rodata-hex",
      roHex,
      "--rodata-va",
      "0x2000",
      "--code-va",
      "0x1000",
    ]);
    assert.equal(okRes.status, 0, `verify-receipt should succeed: ${okRes.stdout}${okRes.stderr}`);
    assert.equal((JSON.parse(okRes.stdout) as { ok: boolean }).ok, true);

    // (b) Omitting standalone rodata flags MUST fail closed
    const missingRes = runZero([
      "verify-receipt",
      "--receipt",
      receiptFile,
      "--hex",
      hexFile,
      "--spec",
      specFile,
    ]);
    assert.notEqual(missingRes.status, 0, "verify-receipt must reject missing standalone rodata");
    const missingJson = JSON.parse(missingRes.stdout) as { ok: boolean; code: string };
    assert.equal(missingJson.ok, false);
    assert.equal(missingJson.code, "verify-receipt-missing-rodata");

    // (c) Mutating 1 byte of --rodata-hex MUST fail closed
    const mutBytesRes = runZero([
      "verify-receipt",
      "--receipt",
      receiptFile,
      "--hex",
      hexFile,
      "--spec",
      specFile,
      "--rodata-hex",
      roHexMutated,
      "--rodata-va",
      "0x2000",
      "--code-va",
      "0x1000",
    ]);
    assert.notEqual(mutBytesRes.status, 0, "verify-receipt must reject mutated rodata bytes");
    assert.equal((JSON.parse(mutBytesRes.stdout) as { code: string }).code, "verify-receipt-rodata-mismatch");

    // (d) Mutating --rodata-va MUST fail closed
    const mutVaRes = runZero([
      "verify-receipt",
      "--receipt",
      receiptFile,
      "--hex",
      hexFile,
      "--spec",
      specFile,
      "--rodata-hex",
      roHex,
      "--rodata-va",
      "0x2008",
      "--code-va",
      "0x1000",
    ]);
    assert.notEqual(mutVaRes.status, 0, "verify-receipt must reject mutated rodata_va");
    assert.equal((JSON.parse(mutVaRes.stdout) as { code: string }).code, "verify-receipt-rodata-mismatch");

    // (e) Mutating --code-va MUST fail closed
    const mutCodeVaRes = runZero([
      "verify-receipt",
      "--receipt",
      receiptFile,
      "--hex",
      hexFile,
      "--spec",
      specFile,
      "--rodata-hex",
      roHex,
      "--rodata-va",
      "0x2000",
      "--code-va",
      "0x1008",
    ]);
    assert.notEqual(mutCodeVaRes.status, 0, "verify-receipt must reject mutated code_va");
    assert.equal((JSON.parse(mutCodeVaRes.stdout) as { code: string }).code, "verify-receipt-rodata-mismatch");

    // (f) Tampering rodata_va inside the receipt JSON MUST fail HMAC seal verification
    const tamperedObj = JSON.parse(proveRes.stdout) as Record<string, unknown>;
    tamperedObj["rodata_va"] = 0x3000;
    writeFileSync(tamperedReceiptFile, JSON.stringify(tamperedObj));
    const tamperSealRes = runZero([
      "verify-receipt",
      "--receipt",
      tamperedReceiptFile,
      "--hex",
      hexFile,
      "--spec",
      specFile,
      "--rodata-hex",
      roHex,
      "--rodata-va",
      "0x3000",
      "--code-va",
      "0x1000",
    ]);
    assert.notEqual(tamperSealRes.status, 0, "tampered rodata_va in receipt must break HMAC seal");
    assert.equal((JSON.parse(tamperSealRes.stdout) as { code: string }).code, "verify-receipt-bad-seal");

    // (g) Assurance policy adapter (`--policy local-replay --require-functional`) accepts valid standalone-rodata receipt
    const policyRes = runZero([
      "verify-receipt",
      "--receipt",
      receiptFile,
      "--hex",
      hexFile,
      "--spec",
      specFile,
      "--rodata-hex",
      roHex,
      "--rodata-va",
      "0x2000",
      "--code-va",
      "0x1000",
      "--policy",
      "local-replay",
      "--require-functional",
    ]);
    assert.equal(policyRes.status, 0, `policy verification should pass on standalone-rodata receipt: ${policyRes.stdout}${policyRes.stderr}`);
    const policyJson = JSON.parse(policyRes.stdout) as { ok: boolean; policy_decision?: { ok: boolean } };
    assert.equal(policyJson.ok, true);
    assert.equal(policyJson.policy_decision?.ok, true);

    // (h) Contract declaring NO rodata + standalone rodata MUST still require standalone rodata (no contract-hash exemption),
    //     and a receipt with contract_sha256 (contract declaring no rodata) + rodata_sha256 + null rodata_va MUST fail closed!
    const contractFile = join(tmp, "contract-no-rodata.json");
    writeFileSync(
      contractFile,
      JSON.stringify({
        schema: "zerolang-contract-v1",
        id: "test/const_no_rodata",
        version: "0.0.0",
        target: "linux-x86_64",
        isa_profile: "zerolang-func-v2",
        verification_mode: "self_verified",
        code_sha256: receipt.code_sha256,
        code_bytes: 8,
        rodata: null,
        allowed_entry_offsets: [0],
        abi: {
          params: [],
          returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
          clobbers: ["rax"],
          preserves: ["rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "flags"],
          stack_bytes: 0,
          stack_align: 8,
        },
        memory: {
          side_effect_class: "pure",
          disjoint_pairs: [],
          writes_only_declared_params: true,
        },
        termination: { kind: "straight_line" },
      }),
    );
    const contractSpecFile = join(tmp, "spec-contract.json");
    writeFileSync(
      contractSpecFile,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: "42" } }],
      }),
    );
    const proveWithContractRes = runZero([
      "prove",
      "--target",
      "linux-x86_64",
      "--hex",
      hexFile,
      "--spec",
      contractSpecFile,
      "--contract",
      contractFile,
      "--rodata-hex",
      roHex,
      "--rodata-va",
      "0x2000",
      "--code-va",
      "0x1000",
      "--no-cache",
      "--solver",
      "z3",
      "--json",
    ]);
    assert.equal(proveWithContractRes.status, 0, `prove with contract+rodata failed: ${proveWithContractRes.stdout}${proveWithContractRes.stderr}`);
    const contractReceiptFile = join(tmp, "receipt-contract.json");
    writeFileSync(contractReceiptFile, proveWithContractRes.stdout);

    // Omitting --rodata-hex MUST still fail closed even when --contract is supplied!
    const contractMissingRoRes = runZero([
      "verify-receipt",
      "--receipt",
      contractReceiptFile,
      "--hex",
      hexFile,
      "--spec",
      contractSpecFile,
      "--contract",
      contractFile,
    ]);
    assert.notEqual(contractMissingRoRes.status, 0, "contract_sha256 must NOT exempt standalone rodata verification");
    assert.equal((JSON.parse(contractMissingRoRes.stdout) as { code: string }).code, "verify-receipt-missing-rodata");

    // Supplying matching --contract AND standalone rodata flags passes
    const contractOkRes = runZero([
      "verify-receipt",
      "--receipt",
      contractReceiptFile,
      "--hex",
      hexFile,
      "--spec",
      contractSpecFile,
      "--contract",
      contractFile,
      "--rodata-hex",
      roHex,
      "--rodata-va",
      "0x2000",
      "--code-va",
      "0x1000",
    ]);
    assert.equal(contractOkRes.status, 0, `verify-receipt with contract+rodata should pass: ${contractOkRes.stdout}${contractOkRes.stderr}`);

    // (i) Forged/re-sealed receipt with contract_sha256 (declaring NO rodata) + rodata_sha256 + null code_va/rodata_va MUST fail closed!
    const evalKey = readEvaluatorKey();
    assert.ok(evalKey !== null && evalKey.length > 0, "evaluator key should exist after prove");
    const cRec = JSON.parse(proveWithContractRes.stdout) as Record<string, unknown>;
    const noLayoutRec: Record<string, unknown> = { ...cRec, code_va: null, rodata_va: null };
    const noLayoutSealPayload: ProofSealPayload = {
      schema: cRec["schema"] as string,
      lowering: cRec["lowering"] as string,
      ir_schema: (cRec["ir_schema"] as string | null) ?? null,
      ok: cRec["ok"] as boolean,
      verdict: cRec["verdict"] as string,
      target: cRec["target"] as string,
      proof_mode: cRec["proof_mode"] as string,
      profile: cRec["profile"] as string,
      abi: (cRec["abi"] as string | null) ?? null,
      resolved_bindings: (cRec["resolved_bindings"] as ProofSealPayload["resolved_bindings"]) ?? null,
      fp_env: (cRec["fp_env"] as ProofSealPayload["fp_env"]) ?? null,
      caller_stack_window: (cRec["caller_stack_window"] as ProofSealPayload["caller_stack_window"]) ?? null,
      code_sha256: cRec["code_sha256"] as string,
      code_va: null,
      rodata_va: null,
      rodata_bytes: cRec["rodata_bytes"] as number | null,
      rodata_sha256: cRec["rodata_sha256"] as string | null,
      contract_sha256: cRec["contract_sha256"] as string | null,
      spec_sha256: cRec["spec_sha256"] as string,
      hints_sha256: (cRec["hints_sha256"] as string | null) ?? null,
      bindings_sha256: (cRec["bindings_sha256"] as string | null) ?? null,
      vc_set_sha256: cRec["vc_set_sha256"] as string,
      solved_query_set_sha256: (cRec["solved_query_set_sha256"] as string | null) ?? null,
      solver: cRec["solver"] as string,
      solver_version: (cRec["solver_version"] as string | null) ?? null,
      solver_mode: cRec["solver_mode"] as string,
      solver_binary_sha256: (cRec["solver_binary_sha256"] as string | null) ?? null,
      solver_trusted: cRec["solver_trusted"] as boolean,
      rlimit: (cRec["rlimit"] as number | null) ?? null,
      side_channel: cRec["side_channel"] as ProofSealPayload["side_channel"],
      subject: cRec["subject"] as ProofSealPayload["subject"],
      path_coverage: cRec["path_coverage"] as ProofSealPayload["path_coverage"],
      assumption_ledger: cRec["assumption_ledger"] as ProofSealPayload["assumption_ledger"],
      solver_provenance: cRec["solver_provenance"] as ProofSealPayload["solver_provenance"],
    };
    noLayoutRec["seal"] = computeProofReceiptSeal(noLayoutSealPayload, evalKey);
    const noLayoutFile = join(tmp, "receipt-no-layout.json");
    writeFileSync(noLayoutFile, JSON.stringify(noLayoutRec));
    const noLayoutRes = runZero([
      "verify-receipt",
      "--receipt",
      noLayoutFile,
      "--hex",
      hexFile,
      "--spec",
      contractSpecFile,
      "--contract",
      contractFile,
    ]);
    assert.notEqual(noLayoutRes.status, 0, "receipt with rodata_sha256 and null rodata_va must fail when contract declares no rodata");
    assert.equal((JSON.parse(noLayoutRes.stdout) as { code: string }).code, "verify-receipt-rodata-mismatch");

    // (j) Legacy pre-fix seal (domain `zerolang-proof-receipt-v2\n` without rodata layout binding) MUST fail closed with bad-seal!
    const legacyRec: Record<string, unknown> = { ...cRec, code_va: null, rodata_va: null };
    const legacyDomainSeal = "hmac-sha256:" + createHmac("sha256", evalKey).update("zerolang-proof-receipt-v2\n").update(JSON.stringify(noLayoutSealPayload), "utf8").digest("hex");
    legacyRec["seal"] = legacyDomainSeal;
    const legacyFile = join(tmp, "receipt-legacy-seal.json");
    writeFileSync(legacyFile, JSON.stringify(legacyRec));
    const legacyRes = runZero([
      "verify-receipt",
      "--receipt",
      legacyFile,
      "--hex",
      hexFile,
      "--spec",
      contractSpecFile,
      "--contract",
      contractFile,
    ]);
    assert.notEqual(legacyRes.status, 0, "legacy rodata receipt sealed under pre-fix domain must fail closed");
    assert.equal((JSON.parse(legacyRes.stdout) as { code: string }).code, "verify-receipt-bad-seal");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
