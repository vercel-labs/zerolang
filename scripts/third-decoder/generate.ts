/**
 * Encodings for the third-decoder fuzz run.
 *
 * Two modes. `randomCase` takes bytes from a uniform generator, which is the honest
 * unknown. `structuredCase` builds byte strings that start with the prefixes, opcodes,
 * ModRM/SIB bytes, displacements and immediates a v1 leaf can contain, plus encodings
 * the profile refuses, so both the accepting and the refusing paths get exercised.
 *
 * These functions produce byte strings for a decoder to read. They never assemble an
 * instruction, and nothing they produce is a program: every byte here exists so a
 * decoder can be asked what it is.
 */
/** The longest x86-64 instruction, in bytes. */
export const MAX_INSN_BYTES = 15;

export type Rng = {
  next(): number;
  int(bound: number): number;
  pick<T>(items: readonly T[]): T;
  chance(probability: number): boolean;
};

/** xorshift32. Small, fast and reproducible from a seed. */
export function makeRng(seed: number): Rng {
  let state = (seed | 0) === 0 ? 0x9e3779b9 : seed | 0;
  const next = (): number => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return state >>> 0;
  };
  return {
    next,
    int(bound: number): number {
      return next() % bound;
    },
    pick<T>(items: readonly T[]): T {
      return items[next() % items.length] as T;
    },
    chance(probability: number): boolean {
      return (next() % 1000) / 1000 < probability;
    },
  };
}

const INTERESTING_32: readonly number[] = [
  0, 1, 2, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff, 0x10000,
  0x7fffffff, 0x80000000, 0xffffffff, -1, -2, -128, -32768, 0x12345678,
];

function immBytes(rng: Rng, width: number): number[] {
  const value = rng.chance(0.6) ? rng.pick(INTERESTING_32) : rng.next() | 0;
  const bytes: number[] = [];
  let rest = BigInt(Math.trunc(value));
  const mask = 0xffn;
  for (let i = 0; i < width; i++) {
    bytes.push(Number((rest >> BigInt(8 * i)) & mask));
  }
  return bytes;
}

function disp32(rng: Rng): number[] {
  return immBytes(rng, 4);
}

function rexByte(rng: Rng): number {
  const w = rng.chance(0.5) ? 8 : 0;
  const r = rng.chance(0.35) ? 4 : 0;
  const x = rng.chance(0.35) ? 2 : 0;
  const b = rng.chance(0.35) ? 1 : 0;
  return 0x40 | w | r | x | b;
}

function prefixBytes(rng: Rng): number[] {
  const roll = rng.int(10);
  if (roll < 4) {
    return [];
  }
  if (roll === 4) {
    return [0x66];
  }
  if (roll < 8) {
    return [rexByte(rng)];
  }
  if (roll === 8) {
    return rng.chance(0.5) ? [0x66, rexByte(rng)] : [rexByte(rng), 0x66];
  }
  const stray = rng.pick([0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x67, 0xf0, 0xf2, 0xf3, 0x66, 0x40]);
  return rng.chance(0.5) ? [stray] : [stray, rexByte(rng)];
}

/** A ModRM byte and whatever SIB byte and displacement its mod and r/m need. */
function modrmBytes(rng: Rng, regField: number): number[] {
  const mod = rng.int(4);
  const rm = rng.int(8);
  const bytes: number[] = [((mod << 6) | ((regField & 7) << 3) | rm) & 0xff];
  if (mod !== 3 && rm === 4) {
    const scale = rng.int(4);
    const index = rng.int(8);
    const base = rng.chance(0.2) ? 5 : rng.int(8);
    bytes.push(((scale << 6) | (index << 3) | base) & 0xff);
    if (mod === 0 && base === 5) {
      bytes.push(...disp32(rng));
      return bytes;
    }
  } else if (mod === 0 && rm === 5) {
    bytes.push(...disp32(rng));
    return bytes;
  }
  if (mod === 1) {
    bytes.push(rng.int(256));
  } else if (mod === 2) {
    bytes.push(...disp32(rng));
  }
  return bytes;
}

type Form = (rng: Rng) => number[];

const ALU_BASE: readonly number[] = [0x00, 0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38];

const FORMS: readonly Form[] = [
  // add, or, and, sub, xor, cmp: r/m, r and r, r/m
  (rng) => [rng.pick(ALU_BASE) + rng.int(4), ...modrmBytes(rng, rng.int(8))],
  // add, or, and, sub, xor, cmp: accumulator, immediate
  (rng) => {
    const form = rng.chance(0.5) ? 4 : 5;
    return [rng.pick(ALU_BASE) + form, ...immBytes(rng, form === 4 ? 1 : 4)];
  },
  // mov r/m, r and mov r, r/m
  (rng) => [0x88 + rng.int(4), ...modrmBytes(rng, rng.int(8))],
  // lea
  (rng) => [0x8d, ...modrmBytes(rng, rng.int(8))],
  // movsxd, with and without REX.W
  (rng) => {
    const prefix = rng.chance(0.7) ? [rexByte(rng) | 8] : [];
    return [...prefix, 0x63, ...modrmBytes(rng, rng.int(8))];
  },
  // imul r, r/m, immediate
  (rng) =>
    rng.chance(0.5)
      ? [0x69, ...modrmBytes(rng, rng.int(8)), ...immBytes(rng, 4)]
      : [0x6b, ...modrmBytes(rng, rng.int(8)), ...immBytes(rng, 1)],
  // jcc rel8
  (rng) => [0x70 + rng.int(16), ...immBytes(rng, 1)],
  // group 1 r/m, immediate
  (rng) => {
    const opcode = 0x80 + rng.int(4);
    const width = opcode === 0x80 || opcode === 0x82 || opcode === 0x83 ? 1 : 4;
    return [opcode, ...modrmBytes(rng, rng.int(8)), ...immBytes(rng, width)];
  },
  // test r/m, r
  (rng) => [0x84 + rng.int(2), ...modrmBytes(rng, rng.int(8))],
  // xchg r/m, r
  (rng) => [0x86 + rng.int(2), ...modrmBytes(rng, rng.int(8))],
  // nop and xchg-encoded nop
  (rng) => [0x90],
  // xchg with the accumulator through REX.B, and cdq, cqo and cwd
  (rng) => (rng.chance(0.5) ? [0x41, 0x90] : [0x99]),
  // push and pop through REX.B
  (rng) => [0x41, (rng.chance(0.5) ? 0x50 : 0x58) + rng.int(8)],
  // syscall
  (rng) => [0x0f, 0x05],
  // test accumulator, immediate
  (rng) => (rng.chance(0.5) ? [0xa8, ...immBytes(rng, 1)] : [0xa9, ...immBytes(rng, 4)]),
  // mov register, immediate
  (rng) => {
    if (rng.chance(0.5)) {
      return [0xb0 + rng.int(8), ...immBytes(rng, 1)];
    }
    const width = rng.chance(0.5) ? 8 : 4;
    return [0xb8 + rng.int(8), ...immBytes(rng, width)];
  },
  // push and pop
  (rng) => [rng.chance(0.5) ? 0x50 + rng.int(8) : 0x58 + rng.int(8)],
  // shifts and rotates by 1, by cl and by imm8
  (rng) => {
    const opcode = rng.pick([0xc0, 0xc1, 0xd0, 0xd1, 0xd2, 0xd3]);
    const bytes = [opcode, ...modrmBytes(rng, rng.int(8))];
    if (opcode === 0xc0 || opcode === 0xc1) {
      bytes.push(...immBytes(rng, 1));
    }
    return bytes;
  },
  // ret, ret imm16, retf
  (rng) => {
    const roll = rng.int(3);
    if (roll === 0) return [0xc3];
    if (roll === 1) return [0xc2, ...immBytes(rng, 2)];
    return [0xcb];
  },
  // mov r/m, immediate
  (rng) => {
    const opcode = rng.chance(0.5) ? 0xc6 : 0xc7;
    const width = opcode === 0xc6 ? 1 : 4;
    return [opcode, ...modrmBytes(rng, rng.chance(0.85) ? 0 : rng.int(8)), ...immBytes(rng, width)];
  },
  // jmp rel
  (rng) => (rng.chance(0.5) ? [0xe9, ...immBytes(rng, 4)] : [0xeb, ...immBytes(rng, 1)]),
  // group 3: test, not, neg, mul, imul, div, idiv
  (rng) => {
    const opcode = rng.chance(0.5) ? 0xf6 : 0xf7;
    const group = rng.int(8);
    const bytes = [opcode, ...modrmBytes(rng, group)];
    if (group === 0 || group === 1) {
      bytes.push(...immBytes(rng, opcode === 0xf6 ? 1 : 4));
    }
    return bytes;
  },
  // group 4 and group 5: inc, dec, call, jmp, push
  (rng) => [rng.chance(0.5) ? 0xfe : 0xff, ...modrmBytes(rng, rng.int(8))],
  // jcc rel32
  (rng) => [0x0f, 0x80 + rng.int(16), ...immBytes(rng, 4)],
  // setcc
  (rng) => [0x0f, 0x90 + rng.int(16), ...modrmBytes(rng, rng.int(8))],
  // cmovcc
  (rng) => [0x0f, 0x40 + rng.int(16), ...modrmBytes(rng, rng.int(8))],
  // movzx and movsx
  (rng) => [0x0f, rng.pick([0xb6, 0xb7, 0xbe, 0xbf]), ...modrmBytes(rng, rng.int(8))],
  // imul r, r/m
  (rng) => [0x0f, 0xaf, ...modrmBytes(rng, rng.int(8))],
  // SSE packed single-precision (ps) and comiss/ucomiss/movmskps
  (rng) => {
    const op2 = rng.pick([
      0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
      0x28, 0x29, 0x2e, 0x2f, 0x50, 0x51, 0x52, 0x53,
      0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5b, 0x5c,
      0x5d, 0x5e, 0x5f, 0xc2, 0xc6,
    ]);
    const bytes = [0x0f, op2, ...modrmBytes(rng, rng.int(8))];
    if (op2 === 0xc2 || op2 === 0xc6) {
      bytes.push(rng.int(256));
    }
    return bytes;
  },
  // SSE/SSE2 scalar single-precision (f3 0f) and movdqu/movq
  (rng) => {
    const op2 = rng.pick([
      0x10, 0x11, 0x2a, 0x2c, 0x2d, 0x51, 0x52, 0x53,
      0x58, 0x59, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x6f,
      0x7e, 0x7f, 0xc2,
    ]);
    const rex = rng.chance(0.45) ? [rexByte(rng)] : [];
    const bytes = [0xf3, ...rex, 0x0f, op2, ...modrmBytes(rng, rng.int(8))];
    if (op2 === 0xc2) {
      bytes.push(rng.int(256));
    }
    return bytes;
  },
  // SSE2 packed integer XMM, movd/movq, pshufd, cvtps2dq (66 0f)
  (rng) => {
    const op2 = rng.pick([
      0x5b, 0x67, 0x6b, 0x6e, 0x6f, 0x70, 0x7e, 0x7f,
      0xd6, 0xdb, 0xeb, 0xef, 0xfa, 0xfe,
    ]);
    const rex = rng.chance(0.45) ? [rexByte(rng)] : [];
    const bytes = [0x66, ...rex, 0x0f, op2, ...modrmBytes(rng, rng.int(8))];
    if (op2 === 0x70) {
      bytes.push(rng.int(256));
    }
    return bytes;
  },
  // two-byte opcodes the profile refuses, and a few it may not know
  (rng) => [0x0f, rng.pick([0x05, 0x0b, 0x0d, 0x18, 0x1f, 0x24, 0x31, 0x34, 0xc7, 0xff, 0xb9]), ...modrmBytes(rng, rng.int(8))],
  // VEX and EVEX leading bytes, including the C4/C5 bytes that are les and lds elsewhere
  (rng) => {
    const lead = rng.pick([0xc4, 0xc5, 0x62]);
    const bytes = [lead];
    const count = 1 + rng.int(6);
    for (let i = 0; i < count; i++) {
      bytes.push(rng.int(256));
    }
    return bytes;
  },
  // Batch two: bit scan, bit test, byte swap, the flag instructions, cpuid and xgetbv
  (rng) => {
    const roll = rng.int(6);
    if (roll === 0) return [0x0f, rng.pick([0xbc, 0xbd]), ...modrmBytes(rng, rng.int(8))];
    if (roll === 1) return [0x0f, rng.pick([0xa3, 0xab, 0xb3, 0xbb]), ...modrmBytes(rng, rng.int(8))];
    if (roll === 2) return [0x0f, 0xba, ...modrmBytes(rng, 4 + rng.int(4)), rng.int(256)];
    if (roll === 3) return [0x0f, 0xc8 + rng.int(8)];
    if (roll === 4) return [rng.pick([0xf8, 0xf9, 0xfc, 0xfd])];
    return rng.chance(0.5) ? [0x0f, 0xa2] : [0x0f, 0x01, 0xd0];
  },
  // The exchange and compare-and-exchange forms, with and without a lock prefix
  (rng) => {
    const locked = rng.chance(0.6);
    if (rng.chance(0.25)) {
      const rex = rng.chance(0.85) ? [0x48 | (rng.int(8) & 0x07)] : rng.chance(0.5) ? [rexByte(rng)] : [];
      const reg = rng.chance(0.75) ? 1 : rng.int(8);
      return [...(locked ? [0xf0] : []), ...rex, 0x0f, 0xc7, ...modrmBytes(rng, reg)];
    }
    const rex = rng.chance(0.3) ? [rexByte(rng)] : [];
    const opcode = rng.pick([0xb0, 0xb1, 0xc0, 0xc1]);
    return [...(locked ? [0xf0] : []), ...rex, 0x0f, opcode, ...modrmBytes(rng, rng.int(8))];
  },
  // Lock-prefixed arithmetic, increment, negate, and bit-test forms
  (rng) => {
    const rex = rng.chance(0.3) ? [rexByte(rng)] : [];
    const roll = rng.int(4);
    if (roll === 0) return [...rex, 0x80 + rng.int(4), ...modrmBytes(rng, rng.int(8)), rng.int(256)];
    if (roll === 1) return [...rex, 0xfe + rng.int(2), ...modrmBytes(rng, rng.int(8))];
    if (roll === 2) return [...rex, 0xf6 + rng.int(2), ...modrmBytes(rng, 2 + rng.int(2))];
    return [...rex, rng.pick(ALU_BASE) + rng.int(4), ...modrmBytes(rng, rng.int(8))];
  },
  // Rotate by one, by cl, and by imm8
  (rng) => {
    const opcode = rng.pick([0xc0, 0xc1, 0xd0, 0xd1, 0xd2, 0xd3]);
    const bytes = [opcode, ...modrmBytes(rng, rng.int(2))];
    if (opcode === 0xc0 || opcode === 0xc1) {
      bytes.push(rng.int(256));
    }
    return bytes;
  },
  // The rep, repe, repne string forms and pause
  (rng) => {
    const prefix = rng.chance(0.7) ? 0xf3 : 0xf2;
    const rex = rng.chance(0.3) ? [rexByte(rng)] : [];
    const opcode = rng.pick([0xa4, 0xa5, 0xa6, 0xa7, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0x90]);
    return [prefix, ...rex, opcode];
  },
  // SSE2 byte scan: pcmpeqb, pmovmskb, pshufb, psrlw, psrldq, psadbw, paddq
  (rng) => {
    const rex = rng.chance(0.3) ? [rexByte(rng)] : [];
    const roll = rng.int(6);
    if (roll === 0) return [0x66, ...rex, 0x0f, 0x38, 0x00, ...modrmBytes(rng, rng.int(8))];
    if (roll === 1) return [0x66, ...rex, 0x0f, 0x71, ...modrmBytes(rng, 2), rng.int(256)];
    if (roll === 2) return [0x66, ...rex, 0x0f, 0x73, ...modrmBytes(rng, 3), rng.int(256)];
    const op2 = rng.pick([0x74, 0xd7, 0xd4, 0xf6]);
    return [0x66, ...rex, 0x0f, op2, ...modrmBytes(rng, rng.int(8))];
  },
  // VEX2: the forms whose map is 0F
  (rng) => {
    const p1 = rng.pick([0xf1, 0xf5, 0xf9, 0xfd, 0xf8, 0xfa, 0xfe, 0x71, 0x75, 0x7d, 0x69]);
    const opcode = rng.pick([0xdb, 0xeb, 0xef, 0x74, 0x64, 0xfc, 0xd4, 0xf8, 0xda, 0xf6, 0xd7, 0x6e, 0x7e, 0x6f, 0x7f, 0x71, 0x73, 0x77]);
    const bytes = [0xc5, p1, opcode, ...modrmBytes(rng, rng.int(8))];
    if (opcode === 0x71 || opcode === 0x73) {
      bytes.push(rng.int(256));
    }
    return bytes;
  },
  // VEX3: the forms whose map is 0F38 or 0F3A, plus the mask register forms
  (rng) => {
    const p0 = rng.pick([0xe2, 0xe3, 0xe1, 0x62, 0x63, 0x61]);
    const p1 = rng.pick([0x71, 0x75, 0x79, 0x7d, 0xf9, 0xfd, 0x78, 0x7c, 0x68, 0xf8, 0x60, 0x65]);
    const opcode = rng.pick([0x00, 0x78, 0x5a, 0x39, 0xf5, 0xf7, 0x90, 0x92, 0x93, 0x98, 0xdb, 0xdc, 0xdd, 0xde, 0xdf, 0x44]);
    const bytes = [0xc4, p0, p1, opcode, ...modrmBytes(rng, rng.int(8))];
    if (opcode === 0x39 || opcode === 0xdf || opcode === 0x44) {
      bytes.push(rng.int(256));
    }
    return bytes;
  },
  // Hardware crypto: AES-NI (66 0F 38 DB..DF, 66 0F 3A DF), PCLMULQDQ (66 0F 3A 44), and SHA-NI (0F 38 C8..CD, 0F 3A CC)
  (rng) => {
    const rex = rng.chance(0.4) ? [rexByte(rng)] : [];
    const roll = rng.int(4);
    if (roll === 0) {
      const op3 = rng.pick([0xdb, 0xdc, 0xdd, 0xde, 0xdf]);
      return [0x66, ...rex, 0x0f, 0x38, op3, ...modrmBytes(rng, rng.int(8))];
    }
    if (roll === 1) {
      const op3 = rng.pick([0x44, 0xdf]);
      return [0x66, ...rex, 0x0f, 0x3a, op3, ...modrmBytes(rng, rng.int(8)), rng.int(256)];
    }
    if (roll === 2) {
      const op3 = rng.pick([0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd]);
      return [...rex, 0x0f, 0x38, op3, ...modrmBytes(rng, rng.int(8))];
    }
    return [...rex, 0x0f, 0x3a, 0xcc, ...modrmBytes(rng, rng.int(8)), rng.int(256)];
  },
  // EVEX: the AVX-512 forms, with an unmasked, unrounded prefix
  (rng) => {
    const p0 = rng.pick([0xf1, 0xf2, 0xf3, 0xf5, 0xf6, 0xf7, 0x75, 0x76, 0x77, 0x31, 0x35, 0x71]);
    const p1 = rng.pick([0x75, 0x7d, 0x7f, 0xfe, 0xfd, 0xfb, 0x6c, 0x74, 0x5f, 0x78]);
    const p2 = rng.pick([0x08, 0x28, 0x48, 0x68, 0x0a, 0x4a]);
    const opcode = rng.pick([0xdb, 0xeb, 0xef, 0x5a, 0x6f, 0x7f, 0x3f, 0x29, 0x54, 0x57]);
    const bytes = [0x62, p0, p1, p2, opcode, ...modrmBytes(rng, rng.int(8))];
    if (opcode === 0x3f) {
      bytes.push(rng.int(256));
    }
    return bytes;
  },
  // single-byte opcodes outside the profile, including forms that are invalid in 64-bit mode
  (rng) => [
    rng.pick([
      0x06, 0x07, 0x0e, 0x16, 0x17, 0x1e, 0x1f, 0x27, 0x2f, 0x37, 0x3f,
      0x60, 0x61, 0x6a, 0x68, 0x9a, 0x9c, 0x9d, 0xa0, 0xa1, 0xa2, 0xa3,
      0xcc, 0xcd, 0xce, 0xcf, 0xd6, 0xd7, 0xd8, 0xd9, 0xf1, 0xf4, 0xf5,
    ]),
  ],
];

/** A byte string that looks like one instruction plus a possible tail. */
export function structuredCase(rng: Rng): number[] {
  const bytes: number[] = [];
  for (const byte of prefixBytes(rng)) {
    bytes.push(byte);
  }
  const form = rng.pick(FORMS);
  for (const byte of form(rng)) {
    bytes.push(byte);
  }
  const tail = rng.int(3);
  for (let i = 0; i < tail; i++) {
    bytes.push(rng.int(256));
  }
  return bytes.slice(0, MAX_INSN_BYTES);
}

/** Uniform bytes: the encoding no table prepared us for. */
export function randomCase(rng: Rng): number[] {
  const length = 1 + rng.int(MAX_INSN_BYTES);
  const bytes: number[] = [];
  for (let i = 0; i < length; i++) {
    bytes.push(rng.int(256));
  }
  return bytes;
}

/** Nine structured cases for every random one. */
export function mixedCase(rng: Rng): number[] {
  return rng.chance(0.1) ? randomCase(rng) : structuredCase(rng);
}
