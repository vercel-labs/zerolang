/**
 * Coverage-guided greybox fuzzing engine (`--guided`) and deterministic scratch-buffer
 * canary framing (`P4.1` / `A2-17`).
 *
 * Security & correctness invariants:
 * - Deterministic execution: seeded strictly via `createRng(seed)` so every finding
 *   replays deterministically from `(seed, iteration, inputHex)`.
 * - Scratch canaries (`buildCanaryFramedScratch` / `checkScratchCanaries`): surrounds a
 *   scratch buffer with distinct head and tail SHA-256-derived non-zero guard patterns
 *   (`>= 8` bytes each) and detects any 1-byte underflow or overflow even when no OS guard
 *   page fault occurred.
 * - Coverage feedback: any input hitting at least one previously unseen edge is added to
 *   the prioritized corpus (bounded by `maxCorpusSize`) and receives boosted mutation energy
 *   including corpus crossover splicing.
 * - Fail-closed findings: both guest crashes and scratch canary corruptions fail the fuzz
 *   campaign (`ok: false`), deduplicated by `(kind, signature)`.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { createHash } from "node:crypto";

import { createRng, mutate, nextBelow, type Rng } from "./inputs.ts";

export const DEFAULT_CANARY_BYTES = 16;
export const MIN_CANARY_BYTES = 8;
export const MAX_CANARY_BYTES = 64;
export const DEFAULT_MAX_CORPUS_SIZE = 512;

export type CanaryScratchFrame = {
  readonly buffer: Uint8Array;
  readonly canaryBytes: number;
  readonly payloadOffset: number;
  readonly payloadLength: number;
  readonly headExpected: Uint8Array;
  readonly tailExpected: Uint8Array;
};

export type CanaryViolation = {
  readonly side: "underflow" | "overflow" | "both";
  readonly byteOffset: number;
  readonly expectedByte: number;
  readonly actualByte: number;
};

export type GuidedExecutionOutcome = {
  readonly crashed: boolean;
  readonly crashSignature?: string;
  readonly coverageEdges: readonly string[];
  readonly canaryViolation?: CanaryViolation | null;
};

export type GuidedFuzzFinding = {
  readonly kind: "crash" | "canary_underflow" | "canary_overflow" | "canary_both";
  readonly signature: string;
  readonly iteration: number;
  readonly inputHex: string;
  readonly inputBytes: readonly number[];
  readonly canaryViolation?: CanaryViolation;
};

export type GuidedFuzzOptions = {
  readonly seed: number;
  readonly iterations: number;
  readonly maxInput: number;
  readonly initialSeeds?: readonly (readonly number[])[];
  readonly maxCorpusSize?: number;
  readonly canaryBytes?: number;
  readonly scratchPayloadBytes?: number;
  readonly stopOnFirstFinding?: boolean;
  readonly execute: (
    input: readonly number[],
    scratch: CanaryScratchFrame,
    iteration: number,
  ) => GuidedExecutionOutcome;
};

export type GuidedFuzzReport = {
  readonly ok: boolean;
  readonly code: "ok" | "invalid-options" | "findings-detected";
  readonly message?: string;
  readonly seed: number;
  readonly iterationsRun: number;
  readonly corpusSize: number;
  readonly uniqueEdges: number;
  readonly crashCount: number;
  readonly canaryViolationCount: number;
  readonly findings: readonly GuidedFuzzFinding[];
  readonly edgeGrowthMilestones: readonly { readonly iteration: number; readonly uniqueEdges: number }[];
};

function deriveCanaryPattern(seed: number, iteration: number, side: "head" | "tail", length: number): Uint8Array {
  const out = new Uint8Array(length);
  let block = 0;
  let written = 0;
  while (written < length) {
    const digest = createHash("sha256")
      .update(`zerolang-canary-v1:${String(seed)}:${String(iteration)}:${side}:${String(block)}`, "utf8")
      .digest();
    for (let i = 0; i < digest.length && written < length; i++) {
      const b = digest[i]!;
      out[written++] = b === 0 ? 0xa5 : b;
    }
    block += 1;
  }
  return out;
}

export function buildCanaryFramedScratch(
  payloadLength: number,
  seed: number,
  iteration: number,
  canaryBytes: number = DEFAULT_CANARY_BYTES,
): CanaryScratchFrame {
  if (!Number.isSafeInteger(payloadLength) || payloadLength < 0) {
    throw new RangeError(`invalid scratch payloadLength: ${String(payloadLength)}`);
  }
  if (!Number.isSafeInteger(canaryBytes) || canaryBytes < MIN_CANARY_BYTES || canaryBytes > MAX_CANARY_BYTES) {
    throw new RangeError(`canaryBytes must be in [${String(MIN_CANARY_BYTES)}, ${String(MAX_CANARY_BYTES)}]`);
  }
  const headExpected = deriveCanaryPattern(seed, iteration, "head", canaryBytes);
  const tailExpected = deriveCanaryPattern(seed, iteration, "tail", canaryBytes);
  const buffer = new Uint8Array(canaryBytes + payloadLength + canaryBytes);
  buffer.set(headExpected, 0);
  buffer.set(tailExpected, canaryBytes + payloadLength);
  return {
    buffer,
    canaryBytes,
    payloadOffset: canaryBytes,
    payloadLength,
    headExpected,
    tailExpected,
  };
}

export function checkScratchCanaries(frame: CanaryScratchFrame): CanaryViolation | null {
  let headMismatch: { offset: number; expected: number; actual: number } | null = null;
  for (let i = 0; i < frame.canaryBytes; i++) {
    const actual = frame.buffer[i]!;
    const expected = frame.headExpected[i]!;
    if (actual !== expected) {
      headMismatch = { offset: i, expected, actual };
      break;
    }
  }

  let tailMismatch: { offset: number; expected: number; actual: number } | null = null;
  const tailStart = frame.payloadOffset + frame.payloadLength;
  for (let i = 0; i < frame.canaryBytes; i++) {
    const actual = frame.buffer[tailStart + i]!;
    const expected = frame.tailExpected[i]!;
    if (actual !== expected) {
      tailMismatch = { offset: i, expected, actual };
      break;
    }
  }

  if (headMismatch === null && tailMismatch === null) return null;
  if (headMismatch !== null && tailMismatch !== null) {
    return {
      side: "both",
      byteOffset: headMismatch.offset,
      expectedByte: headMismatch.expected,
      actualByte: headMismatch.actual,
    };
  }
  if (headMismatch !== null) {
    return {
      side: "underflow",
      byteOffset: headMismatch.offset,
      expectedByte: headMismatch.expected,
      actualByte: headMismatch.actual,
    };
  }
  return {
    side: "overflow",
    byteOffset: tailMismatch!.offset,
    expectedByte: tailMismatch!.expected,
    actualByte: tailMismatch!.actual,
  };
}

function bytesToHex(bytes: readonly number[]): string {
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i++) {
    parts.push((bytes[i]! & 0xff).toString(16).padStart(2, "0"));
  }
  return parts.join("");
}

const INTERESTING_BYTES: readonly number[] = [0x00, 0x01, 0x02, 0x20, 0x41, 0x7f, 0x80, 0xfe, 0xff];

function spliceInputs(a: readonly number[], b: readonly number[], rng: Rng, maxInput: number): number[] {
  if (a.length === 0) return b.slice(0, maxInput);
  if (b.length === 0) return a.slice(0, maxInput);
  const splitA = nextBelow(rng, a.length + 1);
  const splitB = nextBelow(rng, b.length + 1);
  const combined = a.slice(0, splitA).concat(b.slice(splitB));
  return combined.length > maxInput ? combined.slice(0, maxInput) : combined;
}

function guidedMutate(
  corpus: readonly { readonly bytes: readonly number[]; energy: number }[],
  rng: Rng,
  maxInput: number,
): number[] {
  let totalWeight = 0;
  for (let i = 0; i < corpus.length; i++) totalWeight += corpus[i]!.energy;
  let pick = nextBelow(rng, Math.max(1, totalWeight));
  let chosenIdx = 0;
  for (let i = 0; i < corpus.length; i++) {
    pick -= corpus[i]!.energy;
    if (pick < 0) {
      chosenIdx = i;
      break;
    }
  }
  const chosen = corpus[chosenIdx]!;
  if (chosen.energy > 1) chosen.energy -= 1;

  const op = nextBelow(rng, 10);
  if (op < 7) {
    const out = chosen.bytes.slice();
    const sub = nextBelow(rng, 5);
    if ((sub === 0 || sub === 1) && out.length > 0) {
      const pos = nextBelow(rng, out.length);
      out[pos] =
        sub === 1 && nextBelow(rng, 4) === 0
          ? INTERESTING_BYTES[nextBelow(rng, INTERESTING_BYTES.length)]!
          : nextBelow(rng, 256);
      return out;
    }
    if (sub === 2 && out.length > 0) {
      const pos = nextBelow(rng, out.length);
      out[pos] = (out[pos]! ^ (1 << nextBelow(rng, 8))) & 0xff;
      return out;
    }
    if (sub === 3 && out.length < maxInput) {
      const pos = nextBelow(rng, out.length + 1);
      out.splice(pos, 0, nextBelow(rng, 256));
      return out;
    }
    if (sub === 4 && out.length > 0) {
      const pos = nextBelow(rng, out.length);
      const delta = nextBelow(rng, 16) + 1;
      out[pos] = (out[pos]! + (nextBelow(rng, 2) === 0 ? delta : 256 - delta)) & 0xff;
      return out;
    }
  }
  if (op < 9) {
    return mutate(chosen.bytes, rng, maxInput);
  }
  const other = corpus[nextBelow(rng, corpus.length)]!;
  return spliceInputs(chosen.bytes, other.bytes, rng, maxInput);
}

export function runGuidedFuzz(opts: GuidedFuzzOptions): GuidedFuzzReport {
  const canaryBytes = opts.canaryBytes ?? DEFAULT_CANARY_BYTES;
  const scratchPayloadBytes = opts.scratchPayloadBytes ?? 64;
  const maxCorpusSize = opts.maxCorpusSize ?? DEFAULT_MAX_CORPUS_SIZE;

  if (
    !Number.isSafeInteger(opts.seed) ||
    !Number.isSafeInteger(opts.iterations) ||
    opts.iterations <= 0 ||
    !Number.isSafeInteger(opts.maxInput) ||
    opts.maxInput < 0 ||
    !Number.isSafeInteger(maxCorpusSize) ||
    maxCorpusSize <= 0 ||
    !Number.isSafeInteger(canaryBytes) ||
    canaryBytes < MIN_CANARY_BYTES ||
    canaryBytes > MAX_CANARY_BYTES ||
    !Number.isSafeInteger(scratchPayloadBytes) ||
    scratchPayloadBytes < 0
  ) {
    return {
      ok: false,
      code: "invalid-options",
      message: "invalid guided fuzz options",
      seed: opts.seed,
      iterationsRun: 0,
      corpusSize: 0,
      uniqueEdges: 0,
      crashCount: 0,
      canaryViolationCount: 0,
      findings: [],
      edgeGrowthMilestones: [],
    };
  }

  const rng = createRng(opts.seed);
  const corpus: { readonly bytes: readonly number[]; energy: number }[] = [];
  const seedList = opts.initialSeeds !== undefined && opts.initialSeeds.length > 0 ? opts.initialSeeds : [[]];
  for (let i = 0; i < seedList.length && corpus.length < maxCorpusSize; i++) {
    corpus.push({ bytes: seedList[i]!.slice(0, opts.maxInput), energy: 4 });
  }

  // AFL-style deterministic single-byte sweep queue on newly discovered corpus entries:
  // sweeps bytes [0..255] across each byte offset of a short high-value entry before havoc.
  type SweepTask = { readonly base: readonly number[]; pos: number; val: number };
  const sweepQueue: SweepTask[] = [];
  const MAX_SWEEP_LEN = 16;
  const enqueueSweep = (bytes: readonly number[]): void => {
    if (bytes.length > 0 && bytes.length <= MAX_SWEEP_LEN && sweepQueue.length < 32) {
      sweepQueue.push({ base: bytes.slice(), pos: 0, val: 0 });
    }
  };

  const visitedEdges = new Set<string>();
  const seenFindings = new Set<string>();
  const findings: GuidedFuzzFinding[] = [];
  const milestones: { readonly iteration: number; readonly uniqueEdges: number }[] = [];
  let crashCount = 0;
  let canaryViolationCount = 0;
  let iterationsRun = 0;

  for (let iter = 0; iter < opts.iterations; iter++) {
    let input: number[];
    if (iter < seedList.length) {
      input = seedList[iter]!.slice(0, opts.maxInput);
    } else if (sweepQueue.length > 0) {
      const task = sweepQueue[sweepQueue.length - 1]!;
      input = task.base.slice();
      input[task.pos] = task.val;
      task.val += 1;
      if (task.val >= 256) {
        task.val = 0;
        task.pos += 1;
        if (task.pos >= task.base.length) {
          sweepQueue.pop();
        }
      }
    } else {
      input = guidedMutate(corpus, rng, opts.maxInput);
    }

    const scratch = buildCanaryFramedScratch(scratchPayloadBytes, opts.seed, iter, canaryBytes);
    const outcome = opts.execute(input, scratch, iter);
    iterationsRun += 1;

    const canaryViol = outcome.canaryViolation ?? checkScratchCanaries(scratch);

    let discoveredNewEdge = false;
    for (let e = 0; e < outcome.coverageEdges.length; e++) {
      const edge = outcome.coverageEdges[e]!;
      if (!visitedEdges.has(edge)) {
        visitedEdges.add(edge);
        discoveredNewEdge = true;
      }
    }
    if (discoveredNewEdge) {
      milestones.push({ iteration: iter, uniqueEdges: visitedEdges.size });
      if (corpus.length < maxCorpusSize) {
        corpus.push({ bytes: input.slice(), energy: 48 });
      } else if (corpus.length > 0) {
        // Evict the lowest-energy (oldest on tie) corpus entry so newly discovered edge-reaching
        // inputs are never discarded once the corpus hits maxCorpusSize (`#discussion_r5088688504`).
        let evictIdx = 0;
        let minEnergy = corpus[0]!.energy;
        for (let ci = 1; ci < corpus.length; ci++) {
          if (corpus[ci]!.energy < minEnergy) {
            minEnergy = corpus[ci]!.energy;
            evictIdx = ci;
          }
        }
        corpus[evictIdx] = { bytes: input.slice(), energy: 48 };
      }
      enqueueSweep(input);
    }

    if (outcome.crashed) {
      crashCount += 1;
      const sig = outcome.crashSignature ?? "crash:unknown";
      const key = `crash:${sig}`;
      if (!seenFindings.has(key)) {
        seenFindings.add(key);
        findings.push({
          kind: "crash",
          signature: sig,
          iteration: iter,
          inputHex: bytesToHex(input),
          inputBytes: input.slice(),
        });
      }
      if (opts.stopOnFirstFinding === true) break;
    }

    if (canaryViol !== null) {
      canaryViolationCount += 1;
      const kind: GuidedFuzzFinding["kind"] =
        canaryViol.side === "underflow"
          ? "canary_underflow"
          : canaryViol.side === "overflow"
            ? "canary_overflow"
            : "canary_both";
      const sig = `${kind}@${String(canaryViol.byteOffset)}`;
      if (!seenFindings.has(sig)) {
        seenFindings.add(sig);
        findings.push({
          kind,
          signature: sig,
          iteration: iter,
          inputHex: bytesToHex(input),
          inputBytes: input.slice(),
          canaryViolation: canaryViol,
        });
      }
      if (opts.stopOnFirstFinding === true) break;
    }
  }

  return {
    ok: findings.length === 0,
    code: findings.length === 0 ? "ok" : "findings-detected",
    seed: opts.seed,
    iterationsRun,
    corpusSize: corpus.length,
    uniqueEdges: visitedEdges.size,
    crashCount,
    canaryViolationCount,
    findings,
    edgeGrowthMilestones: milestones,
  };
}
