/**
 * Deterministic AArch64 (A64) 32-bit word generator for third-decoder differential fuzzing.
 *
 * Produces fixed 4-byte little-endian words spanning every major A64 `op0` encoding space
 * (reserved/UDF, DP-imm, branches/system/barriers/PAC/BTI/MRS, loads/stores/pairs/exclusives/
 * LSE/SIMD-ld1, DP-reg/carry/bitops/mul/div, and scalar FP/NEON), plus uniform random words.
 */

export type Arm64Rng = () => number;

export function makeArm64Rng(seed: number): Arm64Rng {
  let state = seed >>> 0;
  if (state === 0) state = 0x9e3779b9;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0);
  };
}

export function wordToLeBytes(word: number): number[] {
  const w = word >>> 0;
  return [w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff];
}

function pick<T>(rng: Arm64Rng, arr: readonly T[]): T {
  return arr[rng() % arr.length] as T;
}

function reg5(rng: Arm64Rng): number {
  const r = rng() % 36;
  if (r < 32) return r;
  if (r === 32) return 31; // bias toward sp / xzr
  if (r === 33) return 30; // x30 / lr
  if (r === 34) return 18; // forbidden x18
  return 0;
}

/** Uniform random 32-bit A64 word. */
export function randomArm64Case(rng: Arm64Rng): number[] {
  return wordToLeBytes(rng());
}

/** Structured 32-bit A64 word biased toward all decoded and boundary A64 groups. */
export function structuredArm64Case(rng: Arm64Rng): number[] {
  const group = rng() % 12;
  const sf = rng() & 1;
  const rd = reg5(rng);
  const rn = reg5(rng);
  const rm = reg5(rng);
  const ra = reg5(rng);
  let word = 0;

  if (group === 0) {
    // DP-imm: ADR/ADRP, ADD/SUB imm, LOGICAL imm, MOVZ/MOVN/MOVK, BITFIELD, EXTR
    const sub = rng() % 6;
    if (sub === 0) {
      // ADR/ADRP
      const op = rng() & 1;
      const immlo = rng() & 3;
      const immhi = rng() & 0x7ffff;
      word = ((op << 31) | (immlo << 29) | (0x10 << 24) | (immhi << 5) | rd) >>> 0;
    } else if (sub === 1) {
      // ADD/ADDS/SUB/SUBS imm
      const opS = rng() & 3;
      const sh = rng() & 1;
      const imm12 = rng() & 0xfff;
      word = ((sf << 31) | (opS << 29) | (0x22 << 23) | (sh << 22) | (imm12 << 10) | (rn << 5) | rd) >>> 0;
    } else if (sub === 2) {
      // Logical imm
      const opc = rng() & 3;
      const nBit = sf ? (rng() & 1) : 0;
      const immr = rng() & 0x3f;
      const imms = rng() & 0x3f;
      word = ((sf << 31) | (opc << 29) | (0x24 << 23) | (nBit << 22) | (immr << 16) | (imms << 10) | (rn << 5) | rd) >>> 0;
    } else if (sub === 3) {
      // Move wide
      const opc = pick(rng, [0, 2, 3, 1]);
      const hw = rng() & 3;
      const imm16 = rng() & 0xffff;
      word = ((sf << 31) | (opc << 29) | (0x25 << 23) | (hw << 21) | (imm16 << 5) | rd) >>> 0;
    } else if (sub === 4) {
      // Bitfield
      const opc = rng() & 3;
      const nBit = sf;
      const immr = rng() & 0x3f;
      const imms = rng() & 0x3f;
      word = ((sf << 31) | (opc << 29) | (0x26 << 23) | (nBit << 22) | (immr << 16) | (imms << 10) | (rn << 5) | rd) >>> 0;
    } else {
      // EXTR
      const nBit = sf;
      const imms = rng() & 0x3f;
      word = ((sf << 31) | (0x27 << 23) | (nBit << 22) | (rm << 16) | (imms << 10) | (rn << 5) | rd) >>> 0;
    }
  } else if (group === 1) {
    // Branches, system, barriers, PAC/BTI, MRS
    const sub = rng() % 7;
    if (sub === 0) {
      // B / BL
      const op = rng() & 1;
      const imm26 = rng() & 0x3ffffff;
      word = ((op << 31) | (0x05 << 26) | imm26) >>> 0;
    } else if (sub === 1) {
      // B.cond
      const imm19 = rng() & 0x7ffff;
      const cond = rng() & 0xf;
      word = ((0x54 << 24) | (imm19 << 5) | cond) >>> 0;
    } else if (sub === 2) {
      // CBZ/CBNZ
      const op = rng() & 1;
      const imm19 = rng() & 0x7ffff;
      word = ((sf << 31) | (0x34 << 24) | (op << 24) | (imm19 << 5) | rd) >>> 0;
    } else if (sub === 3) {
      // TBZ/TBNZ
      const b5 = rng() & 1;
      const op = rng() & 1;
      const b40 = rng() & 0x1f;
      const imm14 = rng() & 0x3fff;
      word = ((b5 << 31) | (0x36 << 24) | (op << 24) | (b40 << 19) | (imm14 << 5) | rd) >>> 0;
    } else if (sub === 4) {
      // RET / BR / BLR / RETAA / RETAB
      word = pick(rng, [
        0xd65f03c0 | (rn << 5),
        0xd61f0000 | (rn << 5),
        0xd63f0000 | (rn << 5),
        0xd65f0bff,
        0xd65f0fff,
      ]) >>> 0;
    } else if (sub === 5) {
      // NOP / YIELD / BTI / PAC / DMB / DSB / ISB / SVC / BRK
      word = pick(rng, [
        0xd503201f,
        0xd503203f,
        0xd503241f,
        0xd503245f,
        0xd503249f,
        0xd50324df,
        0xd503233f,
        0xd50323bf,
        0xd503237f,
        0xd50323ff,
        0xd50320ff,
        (0xd503305f | ((rng() & 0xf) << 8)) >>> 0,
        (0xd503309f | ((rng() & 0xf) << 8)) >>> 0,
        (0xd50330bf | ((rng() & 0xf) << 8)) >>> 0,
        (0xd50330df | ((rng() & 0xf) << 8)) >>> 0,
        0xd4000001,
        0xd4200000,
      ]) >>> 0;
    } else {
      // MRS Xt, tpidr_el0 / nzcv / cntvct_el0
      const sysreg = pick(rng, [0x5e82, 0x5a10, 0x5f02, 0x5f00]);
      word = ((0xd53 << 20) | (sysreg << 5) | rd) >>> 0;
    }
  } else if (group === 2 || group === 3) {
    // Load/Store unsigned-imm, unscaled, pre/post, reg-offset, pair, literal
    const sub = rng() % 5;
    const size = rng() & 3;
    const vBit = rng() & 1;
    const opc = rng() & 3;
    if (sub === 0) {
      const imm12 = rng() & 0xfff;
      word = ((size << 30) | (0x39 << 24) | (vBit << 26) | (opc << 22) | (imm12 << 10) | (rn << 5) | rd) >>> 0;
    } else if (sub === 1) {
      const imm9 = rng() & 0x1ff;
      const mode = rng() & 3;
      word = ((size << 30) | (0x38 << 24) | (vBit << 26) | (opc << 22) | (imm9 << 12) | (mode << 10) | (rn << 5) | rd) >>> 0;
    } else if (sub === 2) {
      const opt = pick(rng, [2, 3, 6, 7]);
      const s = rng() & 1;
      word = ((size << 30) | (0x38 << 24) | (vBit << 26) | (opc << 22) | (1 << 21) | (rm << 16) | (opt << 13) | (s << 12) | (2 << 10) | (rn << 5) | rd) >>> 0;
    } else if (sub === 3) {
      // LDP / STP / LDNP / STNP
      const pOpc = pick(rng, [0, 1, 2]);
      const mode = pick(rng, [0, 1, 2, 3]);
      const lBit = rng() & 1;
      const imm7 = rng() & 0x7f;
      word = ((pOpc << 30) | (0x28 << 24) | (vBit << 26) | (mode << 23) | (lBit << 22) | (imm7 << 15) | (ra << 10) | (rn << 5) | rd) >>> 0;
    } else {
      // LDR / PRFM literal
      const imm19 = rng() & 0x7ffff;
      word = ((size << 30) | (0x18 << 24) | (vBit << 26) | (imm19 << 5) | rd) >>> 0;
    }
  } else if (group === 4) {
    // Exclusives, LDAR/STLR, LSE CAS/CASP, LSE LDADD/SWP
    const sub = rng() % 3;
    const size = rng() & 3;
    if (sub === 0) {
      // Single exclusive / LDAR / STLR / CAS
      const o2 = rng() & 1;
      const lBit = rng() & 1;
      const o1 = rng() & 1;
      const o0 = rng() & 1;
      const rs = (lBit === 1 && !(o2 === 1 && o1 === 1)) ? 31 : rm;
      word = ((size << 30) | (0x08 << 24) | (o2 << 23) | (lBit << 22) | (o1 << 21) | (rs << 16) | (o0 << 15) | (31 << 10) | (rn << 5) | rd) >>> 0;
    } else if (sub === 1) {
      // Pair exclusive (LDXP/LDAXP/STXP/STLXP) / LSE CASP
      const lBit = rng() & 1;
      const o0 = rng() & 1;
      const isCasp = size < 2;
      const rs = isCasp ? (rm & ~1) : (lBit === 1 ? 31 : rm);
      const rt2Field = isCasp ? 31 : ra;
      const rtField = isCasp ? (rd & ~1) : rd;
      word = ((size << 30) | (0x08 << 24) | (lBit << 22) | (1 << 21) | (rs << 16) | (o0 << 15) | (rt2Field << 10) | (rn << 5) | rtField) >>> 0;
    } else {
      // LSE LDADD/LDCLR/.../SWP
      const aBit = rng() & 1;
      const rBit = rng() & 1;
      const o3 = rng() & 1;
      const opc = o3 === 1 ? 0 : (rng() & 7);
      word = ((size << 30) | (0x38 << 24) | (aBit << 23) | (rBit << 22) | (1 << 21) | (rm << 16) | (o3 << 15) | (opc << 12) | (rn << 5) | rd) >>> 0;
    }
  } else if (group === 5 || group === 6) {
    // DP-reg: logical, add/sub shifted & extended, adc/sbc, ccmp, csel, 1/2/3-source
    const sub = rng() % 7;
    if (sub === 0) {
      // Logical shifted
      const opc = rng() & 3;
      const shift = rng() & 3;
      const nBit = rng() & 1;
      const imm6 = sf ? (rng() & 0x3f) : (rng() & 0x1f);
      word = ((sf << 31) | (opc << 29) | (0x0a << 24) | (shift << 22) | (nBit << 21) | (rm << 16) | (imm6 << 10) | (rn << 5) | rd) >>> 0;
    } else if (sub === 1) {
      // Add/sub shifted
      const opS = rng() & 3;
      const shift = rng() % 3;
      const imm6 = sf ? (rng() & 0x3f) : (rng() & 0x1f);
      word = ((sf << 31) | (opS << 29) | (0x0b << 24) | (shift << 22) | (rm << 16) | (imm6 << 10) | (rn << 5) | rd) >>> 0;
    } else if (sub === 2) {
      // Add/sub with carry
      const opS = rng() & 3;
      word = ((sf << 31) | (opS << 29) | (0x1a << 24) | (rm << 16) | (rn << 5) | rd) >>> 0;
    } else if (sub === 3) {
      // CSEL / CSINC / CSINV / CSNEG
      const op = rng() & 1;
      const cond = rng() & 0xf;
      const op2 = rng() & 1;
      word = ((sf << 31) | (op << 30) | (0x1a << 24) | (1 << 23) | (rm << 16) | (cond << 12) | (op2 << 10) | (rn << 5) | rd) >>> 0;
    } else if (sub === 4) {
      // 2-source (udiv/sdiv/lsl/lsr/asr/ror/crc32*)
      const opc = pick(rng, [2, 3, 8, 9, 10, 11, 16, 17, 18, 19, 20, 21, 22, 23]);
      word = ((sf << 31) | (0x1a << 24) | (0x0c << 20) | (rm << 16) | (opc << 10) | (rn << 5) | rd) >>> 0;
    } else if (sub === 5) {
      // 1-source (rbit/rev16/rev32/rev/clz/cls)
      const opc = rng() % 6;
      word = ((sf << 31) | (1 << 30) | (0x1a << 24) | (0x0c << 20) | (opc << 10) | (rn << 5) | rd) >>> 0;
    } else {
      // 3-source (madd/msub/smaddl/umaddl/smulh/umulh)
      const op31 = pick(rng, [0, 1, 2, 5, 6]);
      const o0 = rng() & 1;
      const useSf = op31 === 0 ? sf : 1;
      word = ((useSf << 31) | (0x1b << 24) | (op31 << 21) | (rm << 16) | (o0 << 15) | (ra << 10) | (rn << 5) | rd) >>> 0;
    }
  } else {
    // Scalar FP, NEON, Cryptographic Extensions (op0 = x111), and SIMD structure loads/stores
    const sub = rng() % 14;
    const qBit = rng() & 1;
    const uBit = rng() & 1;
    const size = rng() & 3;
    if (sub === 0) {
      // SIMD three-same
      const opc = rng() & 0x1f;
      word = ((qBit << 30) | (uBit << 29) | (0x0e << 24) | (size << 22) | (1 << 21) | (rm << 16) | (opc << 11) | (1 << 10) | (rn << 5) | rd) >>> 0;
    } else if (sub === 1) {
      // Scalar FP 2-source (including FP16 ftype=3)
      const ftype = pick(rng, [0, 1, 3]);
      const opc = rng() % 9;
      word = ((0x1e << 24) | (ftype << 22) | (1 << 21) | (rm << 16) | (opc << 12) | (2 << 10) | (rn << 5) | rd) >>> 0;
    } else if (sub === 2) {
      // Scalar FP 1-source (including FP16 ftype=3, fcvt H<->S/D, bfcvt)
      const ftype = pick(rng, [0, 1, 3]);
      const opc = pick(rng, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 15]);
      word = ((0x1e << 24) | (ftype << 22) | (1 << 21) | (opc << 15) | (0x10 << 10) | (rn << 5) | rd) >>> 0;
    } else if (sub === 3) {
      // Scalar FP 3-source (fmadd/fmsub/fnmadd/fnmsub, including FP16 ftype=3)
      const ftype = pick(rng, [0, 1, 3]);
      const o1 = rng() & 1;
      const o0 = rng() & 1;
      word = ((0x1f << 24) | (ftype << 22) | (o1 << 21) | (rm << 16) | (o0 << 15) | (ra << 10) | (rn << 5) | rd) >>> 0;
    } else if (sub === 4) {
      // SIMD two-reg misc (abs, neg, cnt, rev, addlp, xtn, rbit, clz, frint*, fcvt*, bfcvtn, etc.)
      const opc = rng() & 0x1f;
      word = ((qBit << 30) | (uBit << 29) | (0x0e << 24) | (size << 22) | (1 << 21) | (opc << 12) | (2 << 10) | (rn << 5) | rd) >>> 0;
    } else if (sub === 5) {
      // SIMD shift by immediate (including rshrn, srshr, sqshl, sqshrn, etc.)
      const immh = pick(rng, [1, 2, 4, 8]);
      const immb = rng() & 7;
      const opc = pick(rng, [0, 2, 4, 6, 8, 10, 12, 14, 16, 17, 18, 19, 20]);
      word = ((qBit << 30) | (uBit << 29) | (0x0f << 24) | (immh << 19) | (immb << 16) | (opc << 11) | (1 << 10) | (rn << 5) | rd) >>> 0;
    } else if (sub === 6) {
      // Cryptographic AES, two-register SHA, and three-register SHA (plus invalid boundary opcodes)
      const kind = rng() % 3;
      if (kind === 0) {
        // AES (op 3..8, where 4..7 are valid)
        const op = 3 + (rng() % 6);
        word = (0x4e280800 | (op << 12) | (rn << 5) | rd) >>> 0;
      } else if (kind === 1) {
        // Two-register SHA (op 0..3, where 0..2 are valid)
        const op = rng() & 3;
        word = (0x5e280800 | (op << 12) | (rn << 5) | rd) >>> 0;
      } else {
        // Three-register SHA (op 0..7, where 0..6 are valid)
        const op = rng() & 7;
        word = (0x5e000000 | (rm << 16) | (op << 12) | (rn << 5) | rd) >>> 0;
      }
    } else if (sub === 7) {
      // SIMD three-different including baseline ops and FEAT_PMULL (`pmull`/`pmull2` size=3, opcode=14)
      const opc = rng() & 0xf;
      word = ((qBit << 30) | (uBit << 29) | (0x0e << 24) | (size << 22) | (1 << 21) | (rm << 16) | (opc << 12) | (rn << 5) | rd) >>> 0;
    } else if (sub === 8) {
      // SIMD vector by indexed element (fmla, mul, mla, smull, sdot/udot, bfdot/bfmlal, usdot/sudot, FP16)
      const lBit = rng() & 1;
      const opc = rng() & 0xf;
      const hBit = rng() & 1;
      word = ((qBit << 30) | (uBit << 29) | (0x0f << 24) | (size << 22) | (lBit << 21) | (rm << 16) | (opc << 12) | (hBit << 11) | (rn << 5) | rd) >>> 0;
    } else if (sub === 9) {
      // SIMD LD1..4 / ST1..4 multiple structures & LD1R..4R replicate
      const isRep = (rng() & 1) === 1;
      const isPost = (rng() & 1) === 1;
      if (isRep) {
        const rBit = rng() & 1;
        const opcBit = rng() & 1;
        const postRm = isPost ? pick(rng, [31, rm]) : 0;
        word = ((qBit << 30) | (0x0d << 24) | ((isPost ? 1 : 0) << 23) | (1 << 22) | (rBit << 21) | (postRm << 16) | (3 << 14) | (opcBit << 13) | (size << 10) | (rn << 5) | rd) >>> 0;
      } else {
        const isLoad = rng() & 1;
        const opc = pick(rng, [0, 2, 4, 6, 7, 8, 10, 1]);
        const postRm = isPost ? pick(rng, [31, rm]) : 0;
        word = ((qBit << 30) | (0x0c << 24) | ((isPost ? 1 : 0) << 23) | (isLoad << 22) | (postRm << 16) | (opc << 12) | (size << 10) | (rn << 5) | rd) >>> 0;
      }
    } else if (sub === 10) {
      // SIMD three-same FP16 & two-reg misc FP16
      const aBit = rng() & 1;
      if ((rng() & 1) === 0) {
        const opc = rng() & 7;
        word = ((qBit << 30) | (uBit << 29) | (0x0e << 24) | (aBit << 23) | (2 << 21) | (rm << 16) | (opc << 11) | (1 << 10) | (rn << 5) | rd) >>> 0;
      } else {
        const opc = rng() & 0x1f;
        word = ((qBit << 30) | (uBit << 29) | (0x0e << 24) | (aBit << 23) | (0x3c << 17) | (opc << 12) | (2 << 10) | (rn << 5) | rd) >>> 0;
      }
    } else if (sub === 11) {
      // BF16 & I8MM vector forms (`bfdot`/`bfmmla`/`bfmlalb`/`bfmlalt`/`smmla`/`ummla`/`usmmla`/`usdot`)
      const base = pick(rng, [0x0e809400, 0x2e809400, 0x4e809400, 0x6e809400, 0x4e80a400, 0x6e80a400, 0x4e80ac00, 0x0e809c00, 0x4e809c00, 0x2e40fc00, 0x6e40fc00, 0x6e40ec00, 0x2ec0fc00, 0x6ec0fc00]);
      word = (base | (rm << 16) | (rn << 5) | rd) >>> 0;
    } else if (sub === 12) {
      // Scalar FP-int conversion / fmov GPR<->FP (including FP16 ftype=3)
      const ftype = pick(rng, [0, 1, 3]);
      const rmode = rng() & 3;
      const opc = rng() & 7;
      word = ((sf << 31) | (0x1e << 24) | (ftype << 22) | (1 << 21) | (rmode << 19) | (opc << 16) | (rn << 5) | rd) >>> 0;
    } else {
      // Scalar pairwise FP, scalar FP16 2-misc, FP16 across-lanes, FP16 modimm
      const pickKind = rng() % 4;
      const aBit = rng() & 1;
      if (pickKind === 0) {
        const opc = pick(rng, [12, 13, 15]);
        word = ((1 << 30) | (uBit << 29) | (0x1e << 24) | (aBit << 23) | ((size & 1) << 22) | (0x18 << 17) | (opc << 12) | (2 << 10) | (rn << 5) | rd) >>> 0;
      } else if (pickKind === 1) {
        const opc = rng() & 0x1f;
        word = ((1 << 30) | (uBit << 29) | (0x1e << 24) | (aBit << 23) | (0x3c << 17) | (opc << 12) | (2 << 10) | (rn << 5) | rd) >>> 0;
      } else if (pickKind === 2) {
        const opc = pick(rng, [12, 15]);
        word = ((qBit << 30) | (uBit << 29) | (0x0e << 24) | (aBit << 23) | (0x18 << 17) | (opc << 12) | (2 << 10) | (rn << 5) | rd) >>> 0;
      } else {
        const abc = rng() & 7;
        word = ((qBit << 30) | (0x0f << 24) | (abc << 16) | (0x3f << 10) | (rn << 5) | rd) >>> 0;
      }
    }
  }

  return wordToLeBytes(word);
}

/** 9 structured cases per 1 uniform random case. */
export function mixedArm64Case(rng: Arm64Rng): number[] {
  return rng() % 10 === 0 ? randomArm64Case(rng) : structuredArm64Case(rng);
}
