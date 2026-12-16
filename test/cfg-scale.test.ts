import { test } from "node:test";
import assert from "node:assert/strict";

import { buildCfg, dominates, dominators, type Cfg } from "../src/verify/cfg.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { decodeLeaf, type DecodedInsn } from "../src/verify/decode-x64.ts";

/** The leaf programs these tests read their shapes from. */
const PROGRAMS: { name: string; hex: string }[] = [
  { name: "straight line", hex: "48 89 c0 48 89 c1 c3" },
  { name: "diamond", hex: "48 85 f6 74 14 0f b6 07 85 c9 75 04 3c 00 eb 02 3c 00 75 05 0f b6 0c 07 c3 c3" },
  { name: "count-down loop", hex: "b9 08 00 00 00 48 ff c9 75 fb c3" },
  { name: "byte walk loop", hex: "31 c0 31 c9 48 ff c1 48 39 f1 77 0a 0f b6 44 0f ff 48 ff c1 eb f1 c3" },
  { name: "two back edges into one header", hex: "48 39 f1 73 0f 48 85 d2 75 05 48 ff c1 eb f1 48 ff ca eb ec c3" },
  { name: "nested loops", hex: "31 c0 b9 04 00 00 00 31 d2 48 ff c2 48 83 fa 04 72 f7 48 ff c1 48 83 f9 04 72 ec c3" },
  { name: "loop whose header follows its back edge", hex: "eb 05 48 ff c0 eb 00 48 39 f0 72 f6 c3" },
  { name: "two exits", hex: "48 85 f6 74 08 48 83 fe 08 74 03 31 c0 c3 c3" },
];

function bytesOf(hex: string): number[] {
  return hex
    .split(" ")
    .filter((part) => part.length > 0)
    .map((part) => Number.parseInt(part, 16));
}

function decode(hex: string): DecodedInsn[] {
  const decoded = decodeLeaf(bytesOf(hex));
  if (decoded.ok === false) {
    throw new Error("fixture does not decode: " + decoded.message);
  }
  return decoded.insns;
}

function buildHex(hex: string): Cfg {
  const bytes = bytesOf(hex);
  const insns = decode(hex);
  const indexOf = new Map<number, number>();
  for (let i = 0; i < insns.length; i += 1) {
    indexOf.set((insns[i] as DecodedInsn).offset, i);
  }
  const built = buildCfg(insns, indexOf, bytes.length);
  if (built.ok === false) {
    throw new Error("fixture is refused: " + built.violation.code + " " + built.violation.message);
  }
  return built.cfg;
}

function buildHexResult(hex: string): ReturnType<typeof buildCfg> {
  const bytes = bytesOf(hex);
  const insns = decode(hex);
  const indexOf = new Map<number, number>();
  for (let i = 0; i < insns.length; i += 1) {
    indexOf.set((insns[i] as DecodedInsn).offset, i);
  }
  return buildCfg(insns, indexOf, bytes.length);
}

/** The leaf programs a verifier has to stay fast on: nops up to 4 KiB and one ret. */
function straightLine(bytes: number): number[] {
  const out: number[] = [];
  while (out.length + 3 <= bytes - 1) {
    out.push(0x48, 0xff, 0xc0);
  }
  while (out.length < bytes - 1) {
    out.push(0x90);
  }
  out.push(0xc3);
  return out;
}

/**
 * The instruction-level dominator sets, computed the way the verifier used to: a fixed
 * point that starts every non-entry node at every node and intersects its predecessors.
 * Slow on purpose. It is the reference the block answer is checked against.
 */
function referenceDominators(succ: readonly number[][], pred: readonly number[][]): boolean[][] {
  const n = succ.length;
  const dom: boolean[][] = [];
  for (let i = 0; i < n; i += 1) {
    const row: boolean[] = [];
    for (let j = 0; j < n; j += 1) {
      row.push(i === 0 ? j === 0 : true);
    }
    dom.push(row);
  }
  let changed = true;
  while (changed) {
    changed = false;
    for (let i = 1; i < n; i += 1) {
      const next: boolean[] = [];
      for (let j = 0; j < n; j += 1) {
        next.push(true);
      }
      for (const p of pred[i] as number[]) {
        const row = dom[p] as boolean[];
        for (let j = 0; j < n; j += 1) {
          if (row[j] !== true) {
            next[j] = false;
          }
        }
      }
      next[i] = true;
      const row = dom[i] as boolean[];
      for (let j = 0; j < n; j += 1) {
        const value = next[j] === true;
        if (row[j] !== value) {
          row[j] = value;
          changed = true;
        }
      }
    }
  }
  return dom;
}

test("a 4096-byte straight-line leaf coalesces to one block and builds in linear time", () => {
  const bytes = straightLine(4096);
  const decoded = decodeLeaf(bytes);
  if (decoded.ok === false) {
    assert.fail(decoded.message);
  }
  const indexOf = new Map<number, number>();
  for (let i = 0; i < decoded.insns.length; i += 1) {
    indexOf.set((decoded.insns[i] as DecodedInsn).offset, i);
  }

  const times: number[] = [];
  let cfg: Cfg | null = null;
  for (let rep = 0; rep < 5; rep += 1) {
    const start = process.hrtime.bigint();
    const built = buildCfg(decoded.insns, indexOf, bytes.length);
    const done = process.hrtime.bigint();
    if (built.ok === false) {
      assert.fail(built.violation.message);
    }
    cfg = built.cfg;
    times.push(Number(done - start) / 1e6);
  }
  times.sort((a, b) => a - b);
  const median = times[2] as number;
  const shape = cfg as unknown as Cfg;

  assert.equal(shape.n, decoded.insns.length);
  assert.equal(shape.blocks.count, 1, "straight-line code is one basic block");
  assert.equal(shape.loops.length, 0);
  assert.equal(shape.rpo.length, shape.n);
  for (let i = 0; i < shape.n; i += 1) {
    assert.equal(shape.rpo[i], i, "the reverse postorder of straight-line code is its own order");
  }
  // The instruction-level fixed point took 481.7 ms median on this 4 KiB input.
  assert.ok(median < 250, "4096 B straight-line buildCfg took " + median.toFixed(1) + " ms, budget is 250 ms");
});

test("block dominance equals the instruction-level dominator fixed point", () => {
  for (const program of PROGRAMS) {
    const bytes = bytesOf(program.hex);
    const insns = decode(program.hex);
    const cfg = buildHex(program.hex);
    assert.equal(cfg.n, insns.length, program.name);
    const reference = referenceDominators(cfg.succ, cfg.pred);
    for (let of = 0; of < cfg.n; of += 1) {
      const set = dominators(cfg, of);
      for (let node = 0; node < cfg.n; node += 1) {
        const expected = (reference[of] as boolean[])[node] === true;
        assert.equal(
          dominates(cfg, node, of),
          expected,
          program.name + ": dominates(" + String(node) + ", " + String(of) + ") at byte " + String(bytes.length),
        );
        assert.equal(
          set.indexOf(node) >= 0,
          expected,
          program.name + ": dominators(" + String(of) + ") membership of " + String(node),
        );
      }
    }
    for (let node = 0; node < cfg.n; node += 1) {
      assert.equal(dominates(cfg, 0, node), true, program.name + ": the entry dominates every instruction");
      assert.equal(dominates(cfg, node, node), true, program.name + ": an instruction dominates itself");
    }
  }
});

test("the reverse postorder runs each block after everything that dominates it", () => {
  for (const program of PROGRAMS) {
    const cfg = buildHex(program.hex);
    const position: number[] = [];
    for (let i = 0; i < cfg.n; i += 1) {
      position.push(-1);
    }
    assert.equal(cfg.rpo.length, cfg.n, program.name + ": the order covers every instruction once");
    assert.equal(cfg.rpo[0], 0, program.name + ": the entry comes first");
    for (let k = 0; k < cfg.rpo.length; k += 1) {
      const index = cfg.rpo[k] as number;
      assert.equal(position[index], -1, program.name + ": instruction " + String(index) + " appears twice");
      position[index] = k;
    }
    for (let of = 0; of < cfg.n; of += 1) {
      for (let node = 0; node < cfg.n; node += 1) {
        if (node === of || !dominates(cfg, node, of)) {
          continue;
        }
        assert.ok(
          (position[node] as number) < (position[of] as number),
          program.name + ": a dominator runs after what it dominates",
        );
      }
    }
  }
});

test("two back edges into one header each get a natural loop", () => {
  const cfg = buildHex("48 39 f1 73 0f 48 85 d2 75 05 48 ff c1 eb f1 48 ff ca eb ec c3");

  assert.equal(cfg.loops.length, 2);
  const first = cfg.loops[0]!;
  const second = cfg.loops[1]!;
  assert.equal(first.header, second.header, "both loops share the header");
  assert.notEqual(first.back, second.back, "the loops keep their own back edges");
  assert.deepEqual(first.backs, [first.back, second.back]);
  assert.deepEqual(second.backs, [first.back, second.back]);
  assert.equal(first.body[0], first.header);
  assert.equal(second.body[0], second.header);
  for (const loop of [first, second]) {
    assert.ok(loop.body.indexOf(loop.back) >= 0, "a loop body holds its back edge");
    assert.ok(dominates(cfg, loop.header, loop.back), "the header dominates the back edge");
  }
});

test("a nested loop sits inside its outer loop", () => {
  const cfg = buildHex("31 c0 b9 04 00 00 00 31 d2 48 ff c2 48 83 fa 04 72 f7 48 ff c1 48 83 f9 04 72 ec c3");

  assert.equal(cfg.loops.length, 2);
  const inner = cfg.loops[0]!;
  const outer = cfg.loops[1]!;
  assert.ok(inner.body.length < outer.body.length, "the inner loop is certified first");
  for (const index of inner.body) {
    assert.ok(outer.body.indexOf(index) >= 0, "instruction " + String(index) + " is inside the outer loop");
  }
  assert.ok(dominates(cfg, outer.header, inner.header), "the outer header dominates the inner one");
});

test("a loop whose header follows its back edge is detected", () => {
  const cfg = buildHex("eb 05 48 ff c0 eb 00 48 39 f0 72 f6 c3");

  assert.equal(cfg.loops.length, 1);
  const loop = cfg.loops[0]!;
  assert.ok(loop.header > loop.back, "this loop's header is physically after its back edge");
  assert.equal(loop.body[0], loop.header);
});

test("an irreducible graph is refused", () => {
  const built = buildHexResult("48 85 f6 75 01 90 eb fd");

  assert.equal(built.ok, false, "an irreducible graph must be refused");
  if (built.ok === false) {
    assert.equal(built.violation.code, "non-monotone-back-edge");
    assert.match(built.violation.message, /irreducible/);
  }
});

test("a loop the verifier can certify still verifies as one loop", () => {
  const result = verifyLeaf(bytesOf("31 c0 31 c9 48 ff c1 48 39 f1 77 0a 0f b6 44 0f ff 48 ff c1 eb f1 c3"));

  assert.equal(result.code, "verified", result.message);
  assert.equal(result.facts?.loops, 1);
});

test("a header with two back edges cannot skip loop certification", () => {
  const result = verifyLeaf(bytesOf("48 39 f1 73 0f 48 85 d2 75 05 48 ff c1 eb f1 48 ff ca eb ec c3"));

  assert.equal(result.ok, false, "a two-back-edge loop that cannot be certified must be refused");
  assert.equal(result.code, "non-monotone-back-edge");
});

test("the verifier refuses an irreducible leaf", () => {
  const result = verifyLeaf(bytesOf("48 85 f6 75 01 90 eb fd"));

  assert.equal(result.ok, false);
  assert.equal(result.code, "non-monotone-back-edge");
  assert.match(result.message, /irreducible/);
});

test("the dominant instruction set of an empty graph is empty", () => {
  const built = buildCfg([], new Map<number, number>(), 0);

  assert.equal(built.ok, true);
  if (built.ok) {
    assert.equal(built.cfg.n, 0);
    assert.deepEqual(built.cfg.rpo, []);
    assert.deepEqual(dominators(built.cfg, 0), []);
    assert.equal(dominates(built.cfg, 0, 0), false);
  }
});
