/**
 * The catalog verifier's AArch64 arithmetic over value bounds, checked against hardware.
 *
 * The first part pins the model's own answers: the same-source rules (which must not read
 * `eon`/`orn` as zero) and what each operand modifier does to a bound. The second part is a
 * differential check against a real AArch64 emulator. Every instruction below is a
 * hand-written word that decodes to the text beside it, and it is executed on random
 * operands: the value the hardware computes must fall inside the bound the model certified,
 * for the operands themselves and for an interval drawn around them. A model that answers
 * "no bound" passes trivially, which is why the check also counts the cases where it did
 * certify one, so a model that learned to refuse everything cannot pass it.
 *
 * The emulator half runs a leaf exactly as the arm64 emulator suite does, and it skips, with
 * the reason, on a host with no Unicorn or no unprivileged user namespace.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import type { Arm64OperandModifier, DecodedInsn } from "../src/arch/insn.ts";
import { archById, type ArchDescriptor } from "../src/arch/descriptor.ts";
import { decodeForArch } from "../src/arch/dispatch.ts";
import { arm64AluBound, arm64ModifierBound, type Arm64IntBound } from "../src/catalog/alu.ts";
import { decodeArm64WithOracle } from "../src/verify/oracle-arm64.ts";
import {
  detectSandbox,
  probeEmulators,
  runArm64Leaf,
  sandboxRefusal,
  type LeafRun,
} from "./emu/arm64.ts";

const PROBE = probeEmulators();
const SANDBOX_KIND = detectSandbox();
const SANDBOX = {
  kind: SANDBOX_KIND,
  file: SANDBOX_KIND === "unshare" ? "unshare" : "",
  prefix: SANDBOX_KIND === "unshare" ? ["-Urn", "--"] : [],
};
const EMU_SKIP: string =
  sandboxRefusal(SANDBOX) ??
  (PROBE.unicorn.available ? "" : "the differential check needs unicorn (" + PROBE.unicorn.detail + ")");
const EMU_OPTIONS: { skip?: string } = EMU_SKIP === "" ? {} : { skip: EMU_SKIP };

/** One tracked value, written the way the model reads it. */
function bound(lo: number, hi: number, align: number = 1): Arm64IntBound {
  return { lo, hi, align };
}

/* ---- 1. The model's own answers ---- */

test("a same-source result is zero only for the operations that really clear the register", () => {
  const value = bound(1, 9);
  // EON is the exclusive-or with the complement of the second source, so ONE register on
  // both sides leaves every bit set. A 64-bit result is wider than the tracked range and a
  // 32-bit one is exactly representable; neither is zero.
  assert.equal(arm64AluBound("eon", value, value, 64, true), null);
  assert.deepEqual(arm64AluBound("eon", value, value, 32, true), bound(0xffffffff, 0xffffffff));
  assert.equal(arm64AluBound("orn", value, value, 64, true), null);
  assert.deepEqual(arm64AluBound("orn", value, value, 32, true), bound(0xffffffff, 0xffffffff));

  // These do clear the register, and the aligned zero is what makes a following wide load
  // provable, so the align survives.
  assert.deepEqual(arm64AluBound("sub", value, value, 64, true), bound(0, 0, 64));
  assert.deepEqual(arm64AluBound("subs", value, value, 32, true), bound(0, 0, 64));
  assert.deepEqual(arm64AluBound("eor", value, value, 64, true), bound(0, 0, 64));
  assert.deepEqual(arm64AluBound("bic", value, value, 64, true), bound(0, 0, 64));

  // AND and ORR with themselves pass the value through.
  assert.deepEqual(arm64AluBound("and", value, value, 64, true), value);
  assert.deepEqual(arm64AluBound("orr", value, value, 64, true), value);

  // Two different registers that happen to have the same bound prove none of this.
  assert.equal(arm64AluBound("eor", value, value, 64, false), null);
  assert.equal(arm64AluBound("sub", value, value, 64, false), null);
  assert.equal(arm64AluBound("eon", value, value, 32, false), null);

  // The two operands the model can hold as single values combine exactly.
  assert.deepEqual(arm64AluBound("add", bound(3, 3), bound(4, 4), 64, false), bound(7, 7, 1));
  assert.deepEqual(arm64AluBound("sub", bound(9, 9), bound(4, 4), 64, false), bound(5, 5));
  assert.equal(arm64AluBound("sub", bound(1, 1), bound(4, 4), 64, false), null);
});

test("each operand modifier maps a bound to the value the instruction reads", () => {
  const range = bound(2, 12, 2);
  assert.deepEqual(arm64ModifierBound(range, { kind: "shift", shift: "lsl", amount: 3 }, 64), bound(16, 96, 16));
  assert.deepEqual(arm64ModifierBound(range, { kind: "shift", shift: "lsr", amount: 2 }, 64), bound(0, 3));
  assert.deepEqual(arm64ModifierBound(range, { kind: "shift", shift: "asr", amount: 2 }, 64), bound(0, 3));

  // A 32-bit ASR fills from bit 31, so over a bound that may have it set it is not a shift
  // of the unsigned value, and a rotate is only exact for a single value.
  assert.equal(arm64ModifierBound(bound(0, 0xffffffff), { kind: "shift", shift: "asr", amount: 1 }, 32), null);
  assert.equal(arm64ModifierBound(bound(1, 2), { kind: "shift", shift: "ror", amount: 4 }, 64), null);
  assert.deepEqual(arm64ModifierBound(bound(1, 1), { kind: "shift", shift: "ror", amount: 0 }, 64), bound(1, 1));

  // Masking clears bits: a bound inside the field is unchanged, anything else is only
  // known to land inside the field. Extends carry their own left shift.
  assert.deepEqual(arm64ModifierBound(bound(0x10, 0x20), { kind: "extend", extend: "uxtb", amount: 0 }, 64), bound(0x10, 0x20));
  assert.deepEqual(arm64ModifierBound(bound(0x100, 0x1234), { kind: "extend", extend: "uxtb", amount: 0 }, 64), bound(0, 255));
  assert.deepEqual(arm64ModifierBound(bound(1, 2), { kind: "extend", extend: "uxth", amount: 2 }, 64), bound(4, 8, 4));

  // A signed extension is the identity only while the bound's top bit is clear.
  assert.deepEqual(arm64ModifierBound(bound(1, 0x7f), { kind: "extend", extend: "sxtb", amount: 0 }, 64), bound(1, 0x7f));
  assert.equal(arm64ModifierBound(bound(0, 0xff), { kind: "extend", extend: "sxtb", amount: 0 }, 64), null);
  assert.equal(arm64ModifierBound(bound(0, 0xffffffff), { kind: "extend", extend: "sxtw", amount: 0 }, 64), null);
  // In a 32-bit operation SXTW truncates back to the same 32 bits, so it changes nothing.
  assert.deepEqual(arm64ModifierBound(bound(0, 0xffffffff), { kind: "extend", extend: "sxtw", amount: 0 }, 32), bound(0, 0xffffffff));
  // A whole bound in the sign-bit half sign extends into the top of the 32-bit range.
  assert.deepEqual(arm64ModifierBound(bound(0x80, 0xff), { kind: "extend", extend: "sxtb", amount: 0 }, 32), bound(0xffffff80, 0xffffffff));
  // The 64-bit extends read the whole register.
  assert.deepEqual(arm64ModifierBound(range, { kind: "extend", extend: "uxtx", amount: 0 }, 64), range);
});

/* ---- 2. The differential check against an AArch64 emulator ---- */

/**
 * One hand-written instruction: the word, how it disassembles, and the model inputs it must
 * agree with. `x9` is the destination, `x2` the first source, and `x3` or `x2` the second.
 */
type AluCase = {
  text: string;
  word: number;
  op: string;
  width: number;
  modifier: Arm64OperandModifier | null;
  sameRegister: boolean;
};

type AluCaseRow = readonly [string, number, string, number, Arm64OperandModifier | null, boolean];

/** The instruction, its hand-written word, and the model inputs it is checked with. */
const ROWS: readonly AluCaseRow[] = [
  ["add x9, x2, x3, lsl #1", 0x8b030449, "add", 64, { kind: "shift", shift: "lsl", amount: 1 }, false],
  ["add x9, x2, x3, lsl #3", 0x8b030c49, "add", 64, { kind: "shift", shift: "lsl", amount: 3 }, false],
  ["add x9, x2, x3, lsr #5", 0x8b431449, "add", 64, { kind: "shift", shift: "lsr", amount: 5 }, false],
  ["add x9, x2, x3, asr #3", 0x8b830c49, "add", 64, { kind: "shift", shift: "asr", amount: 3 }, false],
  ["add x9, x2, x3", 0x8b030049, "add", 64, null, false],
  ["sub x9, x2, x3, lsl #1", 0xcb030449, "sub", 64, { kind: "shift", shift: "lsl", amount: 1 }, false],
  ["sub x9, x2, x3, lsl #3", 0xcb030c49, "sub", 64, { kind: "shift", shift: "lsl", amount: 3 }, false],
  ["sub x9, x2, x3, lsr #5", 0xcb431449, "sub", 64, { kind: "shift", shift: "lsr", amount: 5 }, false],
  ["sub x9, x2, x3, asr #3", 0xcb830c49, "sub", 64, { kind: "shift", shift: "asr", amount: 3 }, false],
  ["sub x9, x2, x3", 0xcb030049, "sub", 64, null, false],
  ["add x9, x2, w3, uxtb", 0x8b230049, "add", 64, { kind: "extend", extend: "uxtb", amount: 0 }, false],
  ["add x9, x2, w3, uxth", 0x8b232049, "add", 64, { kind: "extend", extend: "uxth", amount: 0 }, false],
  ["add x9, x2, w3, uxtw", 0x8b234049, "add", 64, { kind: "extend", extend: "uxtw", amount: 0 }, false],
  ["add x9, x2, x3, uxtx #2", 0x8b236849, "add", 64, { kind: "extend", extend: "uxtx", amount: 2 }, false],
  ["add x9, x2, w3, sxtb", 0x8b238049, "add", 64, { kind: "extend", extend: "sxtb", amount: 0 }, false],
  ["add x9, x2, w3, sxth", 0x8b23a049, "add", 64, { kind: "extend", extend: "sxth", amount: 0 }, false],
  ["add x9, x2, w3, sxtw", 0x8b23c049, "add", 64, { kind: "extend", extend: "sxtw", amount: 0 }, false],
  ["add x9, x2, x3, sxtx #1", 0x8b23e449, "add", 64, { kind: "extend", extend: "sxtx", amount: 1 }, false],
  ["add x9, x2, w3, uxtb #2", 0x8b230849, "add", 64, { kind: "extend", extend: "uxtb", amount: 2 }, false],
  ["add x9, x2, w3, sxth #3", 0x8b23ac49, "add", 64, { kind: "extend", extend: "sxth", amount: 3 }, false],
  ["add x9, x2, w3, sxtw #2", 0x8b23c849, "add", 64, { kind: "extend", extend: "sxtw", amount: 2 }, false],
  ["sub x9, x2, w3, uxtb", 0xcb230049, "sub", 64, { kind: "extend", extend: "uxtb", amount: 0 }, false],
  ["sub x9, x2, w3, uxth", 0xcb232049, "sub", 64, { kind: "extend", extend: "uxth", amount: 0 }, false],
  ["sub x9, x2, w3, uxtw", 0xcb234049, "sub", 64, { kind: "extend", extend: "uxtw", amount: 0 }, false],
  ["sub x9, x2, x3, uxtx #2", 0xcb236849, "sub", 64, { kind: "extend", extend: "uxtx", amount: 2 }, false],
  ["sub x9, x2, w3, sxtb", 0xcb238049, "sub", 64, { kind: "extend", extend: "sxtb", amount: 0 }, false],
  ["sub x9, x2, w3, sxth", 0xcb23a049, "sub", 64, { kind: "extend", extend: "sxth", amount: 0 }, false],
  ["sub x9, x2, w3, sxtw", 0xcb23c049, "sub", 64, { kind: "extend", extend: "sxtw", amount: 0 }, false],
  ["sub x9, x2, x3, sxtx #1", 0xcb23e449, "sub", 64, { kind: "extend", extend: "sxtx", amount: 1 }, false],
  ["sub x9, x2, w3, uxtb #2", 0xcb230849, "sub", 64, { kind: "extend", extend: "uxtb", amount: 2 }, false],
  ["sub x9, x2, w3, sxth #3", 0xcb23ac49, "sub", 64, { kind: "extend", extend: "sxth", amount: 3 }, false],
  ["sub x9, x2, w3, sxtw #2", 0xcb23c849, "sub", 64, { kind: "extend", extend: "sxtw", amount: 2 }, false],
  ["add w9, w2, w3, lsl #1", 0x0b030449, "add", 32, { kind: "shift", shift: "lsl", amount: 1 }, false],
  ["add w9, w2, w3, lsr #2", 0x0b430849, "add", 32, { kind: "shift", shift: "lsr", amount: 2 }, false],
  ["add w9, w2, w3, asr #1", 0x0b830449, "add", 32, { kind: "shift", shift: "asr", amount: 1 }, false],
  ["add w9, w2, w3, lsl #3", 0x0b030c49, "add", 32, { kind: "shift", shift: "lsl", amount: 3 }, false],
  ["add w9, w2, w3, uxtb", 0x0b230049, "add", 32, { kind: "extend", extend: "uxtb", amount: 0 }, false],
  ["add w9, w2, w3, uxth", 0x0b232049, "add", 32, { kind: "extend", extend: "uxth", amount: 0 }, false],
  ["add w9, w2, w3, sxtb", 0x0b238049, "add", 32, { kind: "extend", extend: "sxtb", amount: 0 }, false],
  ["add w9, w2, w3, sxtw", 0x0b23c049, "add", 32, { kind: "extend", extend: "sxtw", amount: 0 }, false],
  ["and x9, x2, x3, lsl #3", 0x8a030c49, "and", 64, { kind: "shift", shift: "lsl", amount: 3 }, false],
  ["and x9, x2, x3, lsr #2", 0x8a430849, "and", 64, { kind: "shift", shift: "lsr", amount: 2 }, false],
  ["and x9, x2, x3, asr #1", 0x8a830449, "and", 64, { kind: "shift", shift: "asr", amount: 1 }, false],
  ["and x9, x2, x3, ror #7", 0x8ac31c49, "and", 64, { kind: "shift", shift: "ror", amount: 7 }, false],
  ["orr x9, x2, x3, lsl #3", 0xaa030c49, "orr", 64, { kind: "shift", shift: "lsl", amount: 3 }, false],
  ["orr x9, x2, x3, lsr #2", 0xaa430849, "orr", 64, { kind: "shift", shift: "lsr", amount: 2 }, false],
  ["orr x9, x2, x3, asr #1", 0xaa830449, "orr", 64, { kind: "shift", shift: "asr", amount: 1 }, false],
  ["orr x9, x2, x3, ror #7", 0xaac31c49, "orr", 64, { kind: "shift", shift: "ror", amount: 7 }, false],
  ["eor x9, x2, x3, lsl #3", 0xca030c49, "eor", 64, { kind: "shift", shift: "lsl", amount: 3 }, false],
  ["eor x9, x2, x3, lsr #2", 0xca430849, "eor", 64, { kind: "shift", shift: "lsr", amount: 2 }, false],
  ["eor x9, x2, x3, asr #1", 0xca830449, "eor", 64, { kind: "shift", shift: "asr", amount: 1 }, false],
  ["eor x9, x2, x3, ror #7", 0xcac31c49, "eor", 64, { kind: "shift", shift: "ror", amount: 7 }, false],
  ["eon x9, x2, x3, lsl #3", 0xca230c49, "eon", 64, { kind: "shift", shift: "lsl", amount: 3 }, false],
  ["eon x9, x2, x3, lsr #2", 0xca630849, "eon", 64, { kind: "shift", shift: "lsr", amount: 2 }, false],
  ["eon x9, x2, x3, asr #1", 0xcaa30449, "eon", 64, { kind: "shift", shift: "asr", amount: 1 }, false],
  ["eon x9, x2, x3, ror #7", 0xcae31c49, "eon", 64, { kind: "shift", shift: "ror", amount: 7 }, false],
  ["bic x9, x2, x3, lsl #3", 0x8a230c49, "bic", 64, { kind: "shift", shift: "lsl", amount: 3 }, false],
  ["bic x9, x2, x3, lsr #2", 0x8a630849, "bic", 64, { kind: "shift", shift: "lsr", amount: 2 }, false],
  ["bic x9, x2, x3, asr #1", 0x8aa30449, "bic", 64, { kind: "shift", shift: "asr", amount: 1 }, false],
  ["bic x9, x2, x3, ror #7", 0x8ae31c49, "bic", 64, { kind: "shift", shift: "ror", amount: 7 }, false],
  ["orn x9, x2, x3, lsl #3", 0xaa230c49, "orn", 64, { kind: "shift", shift: "lsl", amount: 3 }, false],
  ["orn x9, x2, x3, lsr #2", 0xaa630849, "orn", 64, { kind: "shift", shift: "lsr", amount: 2 }, false],
  ["orn x9, x2, x3, asr #1", 0xaaa30449, "orn", 64, { kind: "shift", shift: "asr", amount: 1 }, false],
  ["orn x9, x2, x3, ror #7", 0xaae31c49, "orn", 64, { kind: "shift", shift: "ror", amount: 7 }, false],
  ["and w9, w2, w3, ror #5", 0x0ac31449, "and", 32, { kind: "shift", shift: "ror", amount: 5 }, false],
  ["and w9, w2, w3, lsr #1", 0x0a430449, "and", 32, { kind: "shift", shift: "lsr", amount: 1 }, false],
  ["eor w9, w2, w3, ror #5", 0x4ac31449, "eor", 32, { kind: "shift", shift: "ror", amount: 5 }, false],
  ["eor w9, w2, w3, lsr #1", 0x4a430449, "eor", 32, { kind: "shift", shift: "lsr", amount: 1 }, false],
  ["eon w9, w2, w3, ror #5", 0x4ae31449, "eon", 32, { kind: "shift", shift: "ror", amount: 5 }, false],
  ["eon w9, w2, w3, lsr #1", 0x4a630449, "eon", 32, { kind: "shift", shift: "lsr", amount: 1 }, false],
  ["add x9, x2, x2", 0x8b020049, "add", 64, null, true],
  ["sub x9, x2, x2", 0xcb020049, "sub", 64, null, true],
  ["sub w9, w2, w2", 0x4b020049, "sub", 32, null, true],
  ["and x9, x2, x2", 0x8a020049, "and", 64, null, true],
  ["and w9, w2, w2", 0x0a020049, "and", 32, null, true],
  ["orr x9, x2, x2", 0xaa020049, "orr", 64, null, true],
  ["orr w9, w2, w2", 0x2a020049, "orr", 32, null, true],
  ["eor x9, x2, x2", 0xca020049, "eor", 64, null, true],
  ["eor w9, w2, w2", 0x4a020049, "eor", 32, null, true],
  ["eon x9, x2, x2", 0xca220049, "eon", 64, null, true],
  ["eon w9, w2, w2", 0x4a220049, "eon", 32, null, true],
  ["bic x9, x2, x2", 0x8a220049, "bic", 64, null, true],
  ["bic w9, w2, w2", 0x0a220049, "bic", 32, null, true],
  ["orn x9, x2, x2", 0xaa220049, "orn", 64, null, true],
  ["orn w9, w2, w2", 0x2a220049, "orn", 32, null, true],
];

const CASES: readonly AluCase[] = ROWS.map(([text, word, op, width, modifier, sameRegister]) => ({
  text,
  word,
  op,
  width,
  modifier,
  sameRegister,
}));

/** The same leaf layout the arm64 emulator suite runs, with four operand pairs per run. */
const LOAD_A: readonly number[] = [0xf9400002, 0xf9400802, 0xf9401002, 0xf9401802];
const LOAD_B: readonly number[] = [0xf9400403, 0xf9400c03, 0xf9401403, 0xf9401c03];
const STORE: readonly number[] = [
  0xf9002009, 0xf9002409, 0xf9002809, 0xf9002c09,
  0xf9003009, 0xf9003409, 0xf9003809, 0xf9003c09,
  0xf9004009, 0xf9004409, 0xf9004809, 0xf9004c09,
  0xf9005009, 0xf9005409, 0xf9005809, 0xf9005c09,
];
const RET = 0xd65f03c0;

/** Laid out for one run: four operand pairs at [0,64) and sixteen results at [64,192). */
const PAIRS = 4;
const RESULTS = PAIRS * 4;
const BUFFER_BYTES = 64 + RESULTS * 8;

function wordsToBytes(words: readonly number[]): Uint8Array {
  const bytes = new Uint8Array(words.length * 4);
  for (let i = 0; i < words.length; i++) {
    const word = words[i] as number;
    bytes[i * 4] = word & 0xff;
    bytes[(i * 4) + 1] = (word >>> 8) & 0xff;
    bytes[(i * 4) + 2] = (word >>> 16) & 0xff;
    bytes[(i * 4) + 3] = (word >>> 24) & 0xff;
  }
  return bytes;
}

/**
 * One leaf that runs up to four instructions on every operand pair and stores each result.
 * Each slot first reloads the pair into `x2`/`x3`, so one instruction that writes a source
 * cannot change what the next one reads, and the store keeps what the instruction computed.
 */
function leafWords(cases: readonly AluCase[]): number[] {
  const words: number[] = [];
  for (let pair = 0; pair < PAIRS; pair++) {
    for (let slot = 0; slot < cases.length; slot++) {
      words.push(
        LOAD_A[pair] as number,
        LOAD_B[pair] as number,
        (cases[slot] as AluCase).word,
        STORE[(pair * 4) + slot] as number,
      );
    }
  }
  words.push(RET);
  return words;
}

function runCases(cases: readonly AluCase[], operands: readonly (readonly [bigint, bigint])[]): LeafRun {
  const input = new Uint8Array(BUFFER_BYTES);
  const view = new DataView(input.buffer);
  for (let pair = 0; pair < PAIRS; pair++) {
    const operandsForPair = operands[pair] as readonly [bigint, bigint];
    view.setBigUint64(pair * 16, operandsForPair[0], true);
    view.setBigUint64((pair * 16) + 8, operandsForPair[1], true);
  }
  return runArm64Leaf({
    code: wordsToBytes(leafWords(cases)),
    input,
    maxSteps: 200,
    timeoutMs: 20_000,
  });
}

/** The value each instruction left in `x9` for each operand pair. */
function results(run: LeafRun): bigint[] {
  assert.equal(run.outcome, "returned", run.error + " " + run.detail);
  assert.equal(run.sandbox, SANDBOX_KIND, "the run must use the sandbox it reports");
  const memory = Buffer.from(run.memory, "hex");
  const out: bigint[] = [];
  for (let i = 0; i < RESULTS; i++) {
    out.push(memory.readBigUInt64LE(64 + (i * 8)));
  }
  return out;
}

/** A deterministic pseudo-random value below 2^32, so a rerun sees the same operands. */
function pseudoRandom(seed: number): number {
  let x = (seed * 2654435761 + 1) >>> 0;
  x ^= x >>> 13;
  x = (x * 1103515245 + 12345) >>> 0;
  x ^= x >>> 16;
  return x >>> 0;
}

/** Four operand pairs: three drawn from the edges of the tracked range, one random. */
function operandPairs(seed: number): (readonly [bigint, bigint])[] {
  const edge = [0n, 1n, 7n, 0xffn, 0x100n, 0x7fffn, 0x12345678n, 0x7fffffffn, 0x80000000n, 0xffffffffn];
  const pairs: (readonly [bigint, bigint])[] = [];
  for (let i = 0; i < PAIRS - 1; i++) {
    const a = edge[(seed + (i * 3)) % edge.length] as bigint;
    const b = edge[(seed + (i * 7) + 1) % edge.length] as bigint;
    pairs.push([a, b]);
  }
  pairs.push([BigInt(pseudoRandom(seed + 11)), BigInt(pseudoRandom(seed + 29))]);
  return pairs;
}

/** The bound the catalog verifier records for one instruction and one pair of values. */
function modelBound(item: AluCase, leftValue: bigint, rightValue: bigint): Arm64IntBound | null {
  const left = bound(Number(leftValue), Number(leftValue));
  const right =
    item.modifier === null
      ? bound(Number(rightValue), Number(rightValue))
      : arm64ModifierBound(bound(Number(rightValue), Number(rightValue)), item.modifier, item.width);
  if (right === null) return null;
  return arm64AluBound(item.op, left, right, item.width, item.sameRegister);
}

function contains(result: bigint, keep: Arm64IntBound): boolean {
  return result >= BigInt(keep.lo) && result <= BigInt(keep.hi);
}

/**
 * The bound the verifier records for one instruction given the bounds of the two source
 * registers: the modifier on `Rm` first, then the operation.
 */
function aluInterval(item: AluCase, left: Arm64IntBound, right: Arm64IntBound): Arm64IntBound | null {
  const modified =
    item.modifier === null ? right : arm64ModifierBound(right, item.modifier, item.width);
  if (modified === null) return null;
  return arm64AluBound(item.op, left, modified, item.width, item.sameRegister);
}

test("every instruction word decodes to the operation the differential check asserts", () => {
  for (const item of CASES) {
    const bytes = wordsToBytes([item.word]);
    const decoded = decodeArm64WithOracle(Array.from(bytes));
    assert.equal(decoded.ok, true, item.text + " must decode");
    const oracle = (decoded as { ok: true; insns: { mnemonic: string; operands: string }[] }).insns;
    assert.equal(oracle.length, 1, item.text);
    const first = oracle[0] as { mnemonic: string; operands: string };
    assert.equal(first.mnemonic + " " + first.operands, item.text);
  }
});

test("the decoder names every operand modifier the model is given", () => {
  const arch = archById("linux-aarch64") as ArchDescriptor;
  for (const item of CASES) {
    const decoded = decodeForArch(arch, Array.from(wordsToBytes([item.word])));
    assert.equal(decoded.ok, true, item.text);
    const insn = (decoded as { ok: true; insns: DecodedInsn[] }).insns[0] as DecodedInsn;
    assert.equal(insn.opName, item.op, item.text);
    assert.equal(insn.opWidth, item.width, item.text);
    // The modifier is carried structurally: shift kind and amount, or extend kind and
    // amount, and null only for the identity encodings.
    assert.deepEqual(insn.src2Modifier ?? null, item.modifier, item.text);
    assert.equal(insn.operandModifier, item.modifier !== null, item.text);
    const sameRegister = insn.srcReg !== null && insn.srcReg === insn.srcReg2;
    assert.equal(sameRegister, item.sameRegister, item.text);
  }
});

test(
  "the differential scaffold loads the operands and stores the results where the check reads them",
  EMU_OPTIONS,
  () => {
    const plain: AluCase = { text: "add x9, x2, x3", word: 0x8b030049, op: "add", width: 64, modifier: null, sameRegister: false };
    const cases: AluCase[] = [plain, plain, plain, plain];
    const operands = operandPairs(5);
    const values = results(runCases(cases, operands));
    for (let pair = 0; pair < PAIRS; pair++) {
      const [a, b] = operands[pair] as readonly [bigint, bigint];
      for (let slot = 0; slot < 4; slot++) {
        assert.equal(values[(pair * 4) + slot], a + b, "pair " + String(pair) + " slot " + String(slot));
      }
    }
  },
);

test(
  "every emulated result falls inside the bound the model certified, for every operand modifier",
  EMU_OPTIONS,
  () => {
    // The model must actually certify something for every shift and extend it claims to
    // model, or the differential check would pass on a model that refuses everything.
    const certified = new Set<string>();
    const certify = (item: AluCase): void => {
      if (item.modifier === null) return;
      certified.add(item.modifier.kind === "shift" ? "shift " + item.modifier.shift : "extend " + item.modifier.extend);
    };
    for (let start = 0; start < CASES.length; start += 4) {
      const cases = CASES.slice(start, start + 4);
      const operands = operandPairs(start);
      const values = results(runCases(cases, operands));
      const resultsByPair = (slot: number): bigint[] => {
        const out: bigint[] = [];
        for (let pair = 0; pair < PAIRS; pair++) out.push(values[(pair * 4) + slot] as bigint);
        return out;
      };

      const leftValues = operands.map((pair) => pair[0]);
      const rightValues = operands.map((pair) => pair[1]);
      for (let slot = 0; slot < cases.length; slot++) {
        const item = cases[slot] as AluCase;
        const computed = resultsByPair(slot);
        const operandsOf = (pair: number): readonly [bigint, bigint] => {
          const left = operands[pair]?.[0] as bigint;
          // One register on both sides means the hardware reads the same value twice.
          const right = item.sameRegister ? left : (operands[pair]?.[1] as bigint);
          return [left, right];
        };

        // The bound of each pair of values, which must hold the value the hardware computed.
        for (let pair = 0; pair < PAIRS; pair++) {
          const [left, right] = operandsOf(pair);
          const exact = modelBound(item, left, right);
          if (exact === null) continue;
          certify(item);
          assert.ok(
            contains(computed[pair] as bigint, exact),
            item.text + ": hardware computed " + (computed[pair] as bigint).toString() + " outside [" +
              String(exact.lo) + ", " + String(exact.hi) + "]",
          );
        }

        // The interval the four pairs span is the bound the verifier would carry, and every
        // result has to stay inside it.
        const leftSpan = bound(
          Number(leftValues.reduce((x, y) => (y < x ? y : x))),
          Number(leftValues.reduce((x, y) => (y > x ? y : x))),
        );
        const rightSpan = item.sameRegister
          ? leftSpan
          : bound(
              Number(rightValues.reduce((x, y) => (y < x ? y : x))),
              Number(rightValues.reduce((x, y) => (y > x ? y : x))),
            );
        const span = aluInterval(item, leftSpan, rightSpan);
        if (span !== null) {
          certify(item);
          for (let pair = 0; pair < PAIRS; pair++) {
            assert.ok(
              contains(computed[pair] as bigint, span),
              item.text + ": hardware computed " + (computed[pair] as bigint).toString() + " outside the span [" +
                String(span.lo) + ", " + String(span.hi) + "]",
            );
          }
        }

        // A narrow interval drawn around each pair keeps a shift or extension inside the
        // tracked range, so the interval rules are checked where they answer, not only where
        // a wide bound makes them refuse.
        for (let pair = 0; pair < PAIRS; pair++) {
          const [left, right] = operandsOf(pair);
          const delta = pseudoRandom(start + (pair * 31) + slot) % 4096;
          const leftWide = bound(Math.max(0, Number(left) - delta), Math.min(0xffffffff, Number(left) + delta));
          const rightWide = item.sameRegister
            ? leftWide
            : bound(Math.max(0, Number(right) - delta), Math.min(0xffffffff, Number(right) + delta));
          const wide = aluInterval(item, leftWide, rightWide);
          if (wide === null) continue;
          certify(item);
          assert.ok(
            contains(computed[pair] as bigint, wide),
            item.text + ": hardware computed " + (computed[pair] as bigint).toString() + " outside the widened [" +
              String(leftWide.lo) + ", " + String(leftWide.hi) + "]/[" + String(rightWide.lo) + ", " +
              String(rightWide.hi) + "] result [" + String(wide.lo) + ", " + String(wide.hi) + "]",
          );
        }
      }
    }
    for (const kind of ["shift lsl", "shift lsr", "shift asr", "shift ror"]) {
      assert.ok(certified.has(kind), "no bound was certified for " + kind);
    }
    for (const kind of ["extend uxtb", "extend uxth", "extend uxtw", "extend uxtx", "extend sxtb", "extend sxth", "extend sxtw", "extend sxtx"]) {
      assert.ok(certified.has(kind), "no bound was certified for " + kind);
    }
  },
);
