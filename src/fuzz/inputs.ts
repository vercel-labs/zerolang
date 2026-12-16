/**
 * Deterministic input generation for `zero fuzz`.
 *
 * The fuzzer varies one thing: the bytes the program reads on stdin. It never changes a
 * byte of the program, so every candidate it runs is the program its author wrote.
 *
 * A run is reproducible from its seed. The generator holds one 32-bit state, advances it
 * with xorshift32, and derives every choice from it in a fixed order, so the same seed, the
 * same seeds, and the same iteration count produce the same inputs on every host and under
 * both runtimes. There is no coverage feedback and no clock in the sequence: iteration `i`
 * depends on the seed and the seeds alone, which is what makes a crash report replayable.
 *
 * The bytes are drawn from a small alphabet chosen for text-handling programs: the
 * separators and delimiters a scanner branches on, NUL, high bytes, and bytes that make a
 * length field disagree with the content.
 */

/** The generator's state. One integer, advanced in place. */
export type Rng = { state: number };

/** A new generator. A seed of 0 is replaced, because xorshift32 has no zero state. */
export function createRng(seed: number): Rng {
  const whole: number = Number.isSafeInteger(seed) ? seed : 1;
  const low: number = whole % 4294967296;
  const state: number = (low < 0 ? low + 4294967296 : low) >>> 0;
  return { state: state === 0 ? 0x9e3779b9 : state };
}

/** The next 32-bit value, unsigned. */
export function nextUint(rng: Rng): number {
  let x: number = rng.state >>> 0;
  x = (x ^ (x << 13)) >>> 0;
  x = (x ^ (x >>> 17)) >>> 0;
  x = (x ^ (x << 5)) >>> 0;
  rng.state = x;
  return x;
}

/** A value in `[0, bound)`. `bound` is at least 1. */
export function nextBelow(rng: Rng, bound: number): number {
  return nextUint(rng) % (bound < 1 ? 1 : bound);
}

/**
 * The bytes a mutation picks from. The first sixteen are the ones scanners branch on, the
 * rest widen the shapes: a high byte, a truncated UTF-8 lead, a digit, and a letter.
 */
export const ALPHABET: readonly number[] = [
  0x00, 0x0a, 0x0d, 0x09, 0x20, 0x2a, 0x2e, 0x2d,
  0x5b, 0x5d, 0x5c, 0x28, 0x29, 0x7c, 0x24, 0x5e,
  0x61, 0x41, 0x30, 0x39, 0x62, 0x7a, 0x2f, 0x3a,
  0x7f, 0x80, 0xc3, 0xf0, 0xff, 0x01, 0xfe, 0x1f,
];

/** One byte from the alphabet. */
export function randomByte(rng: Rng): number {
  return ALPHABET[nextBelow(rng, ALPHABET.length)] as number;
}

/** A copy of `bytes` with one value written at `at`. */
function withByte(bytes: readonly number[], at: number, value: number): number[] {
  const out: number[] = bytes.slice();
  out[at] = value;
  return out;
}

/** `bytes` with `inserted` placed before index `at`. */
function withInsert(bytes: readonly number[], at: number, inserted: readonly number[]): number[] {
  const out: number[] = bytes.slice(0, at);
  for (const byte of inserted) out.push(byte);
  for (let i = at; i < bytes.length; i++) out.push(bytes[i] as number);
  return out;
}

/** `bytes` without `[at, at + count)`. */
function without(bytes: readonly number[], at: number, count: number): number[] {
  const out: number[] = bytes.slice(0, at);
  for (let i = at + count; i < bytes.length; i++) out.push(bytes[i] as number);
  return out;
}

function capped(bytes: readonly number[], maxInput: number): number[] {
  if (bytes.length <= maxInput) {
    return bytes.slice();
  }
  return bytes.slice(0, maxInput);
}

/** Whether two byte strings hold the same bytes. */
function sameBytes(left: readonly number[], right: readonly number[]): boolean {
  if (left.length !== right.length) return false;
  for (let i = 0; i < left.length; i++) {
    if ((left[i] as number) !== (right[i] as number)) return false;
  }
  return true;
}

/**
 * One mutation of `base`, never longer than `maxInput`. A mutation that cannot apply to the
 * base (a deletion in an empty input) falls back to an insertion, and one that comes back
 * as the base itself (an insertion at the end of a full input) falls back to a bit flip, so
 * every case the fuzzer runs differs from the input it was built from. A `maxInput` of 0
 * admits the empty input alone, so a mutation under that bound is empty as well.
 */
export function mutate(base: readonly number[], rng: Rng, maxInput: number): number[] {
  const bounded: number[] = capped(base, maxInput);
  const candidate: number[] = attemptMutate(bounded, rng, maxInput);
  if (sameBytes(candidate, bounded) === false) {
    return candidate;
  }
  if (maxInput < 1) {
    return [];
  }
  return flip(bounded, rng);
}

/** One byte of `base` with one bit of it inverted, or one byte when `base` is empty. */
function flip(base: readonly number[], rng: Rng): number[] {
  if (base.length === 0) {
    return [randomByte(rng)];
  }
  const at: number = nextBelow(rng, base.length);
  return withByte(base, at, (base[at] as number) ^ (1 << nextBelow(rng, 8)));
}

/** The mutation itself, before the check that it changed something. */
function attemptMutate(base: readonly number[], rng: Rng, maxInput: number): number[] {
  const choice: number = nextBelow(rng, 8);
  if (choice === 0) {
    if (base.length === 0) return capped([randomByte(rng)], maxInput);
    const at: number = nextBelow(rng, base.length);
    const bit: number = 1 << nextBelow(rng, 8);
    return withByte(base, at, (base[at] as number) ^ bit);
  }
  if (choice === 1) {
    if (base.length === 0) return capped([randomByte(rng)], maxInput);
    return withByte(base, nextBelow(rng, base.length), randomByte(rng));
  }
  if (choice === 2) {
    return capped(withInsert(base, nextBelow(rng, base.length + 1), [randomByte(rng)]), maxInput);
  }
  if (choice === 3) {
    if (base.length === 0) return capped([randomByte(rng)], maxInput);
    return without(base, nextBelow(rng, base.length), 1);
  }
  if (choice === 4) {
    /* Copy a block and paste it elsewhere: the shape that makes a length field and its
       content disagree. */
    if (base.length === 0) return capped([randomByte(rng)], maxInput);
    const start: number = nextBelow(rng, base.length);
    const stop: number = start + 1 + nextBelow(rng, base.length - start);
    const block: number[] = base.slice(start, stop);
    return capped(withInsert(base, nextBelow(rng, base.length + 1), block), maxInput);
  }
  if (choice === 5) {
    /* A run of one byte: a long line, a long separator, a long token. */
    const count: number = 1 + nextBelow(rng, 32);
    const byte: number = randomByte(rng);
    const run: number[] = [];
    for (let i = 0; i < count; i++) run.push(byte);
    return capped(withInsert(base, nextBelow(rng, base.length + 1), run), maxInput);
  }
  if (choice === 6) {
    if (base.length <= 1) return capped(withInsert(base, base.length, [randomByte(rng)]), maxInput);
    return base.slice(0, 1 + nextBelow(rng, base.length - 1));
  }
  /* A newline after an arbitrary prefix: the input ends mid-line, which a line scanner has
     to handle. */
  if (base.length === 0) return capped([0x0a], maxInput);
  return capped(withInsert(base, nextBelow(rng, base.length + 1), [0x0a]), maxInput);
}

/** One input built from nothing: a length and that many alphabet bytes. */
export function generate(rng: Rng, maxInput: number): number[] {
  const length: number = nextBelow(rng, maxInput < 64 ? maxInput + 1 : 65);
  const out: number[] = [];
  for (let i = 0; i < length; i++) out.push(randomByte(rng));
  return out;
}

/**
 * The input a case runs. Case 0 is the empty input and each seed follows in order, so the
 * corpus is always covered before the first mutation; every later case mutates one seed, or
 * a generated input when the caller named no seeds.
 *
 * `index` is 0-based. The sequence does not depend on what any earlier case did.
 */
export function caseInput(index: number, seeds: readonly (readonly number[])[], rng: Rng, maxInput: number): number[] {
  if (index === 0) {
    return [];
  }
  if (index <= seeds.length) {
    return capped(seeds[index - 1] as readonly number[], maxInput);
  }
  const rounds: number = 1 + nextBelow(rng, 4);
  let current: number[];
  if (seeds.length === 0) {
    current = generate(rng, maxInput);
  } else {
    current = capped(seeds[nextBelow(rng, seeds.length)] as readonly number[], maxInput);
  }
  for (let round = 0; round < rounds; round++) {
    current = mutate(current, rng, maxInput);
  }
  return current;
}

/** What a shrink spent, and the shortest input that still reaches the same fault. */
export type ShrinkResult = {
  input: number[];
  /** Cases run by the shrinker, charged to the report's case count. */
  runs: number;
};

/**
 * Delta-debugging on the bytes: drop a chunk, keep the drop when the same fault still
 * happens, halve the chunk when it does not. The result is the shortest input, in the
 * order the passes found, that reaches the fault the caller names. `budget` bounds the
 * cases the shrinker may run, so one crash cannot spend the whole fuzz budget.
 */
export function shrinkInput(
  input: readonly number[],
  stillReaches: (candidate: readonly number[]) => boolean,
  budget: number,
): ShrinkResult {
  let current: number[] = input.slice();
  let runs: number = 0;
  let chunk: number = current.length > 0 ? Math.floor(current.length / 2) : 0;
  while (chunk >= 1 && runs < budget) {
    let index: number = 0;
    let reduced: boolean = false;
    while (index < current.length && runs < budget) {
      const candidate: number[] = without(current, index, chunk);
      runs += 1;
      if (stillReaches(candidate) === true) {
        current = candidate;
        reduced = true;
      } else {
        index += chunk;
      }
    }
    if (reduced === false) {
      chunk = Math.floor(chunk / 2);
    }
  }
  return { input: current, runs };
}
