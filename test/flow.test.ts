/**
 * The verifier's abstract state, read one instruction at a time: what `zero lsp` hover and
 * `zero observe` both show.
 *
 * A state exists only where the verifier reached a proof, so these tests pin the agreement
 * with `verifyLeaf` first, then the facts a state carries: the length bound, the proven
 * registers, the frame and its slots, and the last flag fact.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { leafFlow, flowLines, summarizeState } from "../src/verify/flow.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { SIMD_PROFILE } from "../src/verify/isa-profile.ts";

/** A leaf that verifies: a countdown loop that counts newlines. */
const COUNTED = [
  "31 c0", "48 85 f6", "74 13", "31 d2", "80 3c 17 0a",
  "75 03", "48 ff c0", "48 ff c2", "48 39 f2", "72 ef", "c3",
].join(" ");

/**
 * A frame of 24 bytes that spills a pointer into it. The v1 leaf profile has no local
 * frame, so the profile that allows one is the one this routine is read under.
 */
const FRAMED = "53 48 83 ec 10 48 89 3c 24 48 8b 04 24 48 85 f6 74 02 8a 08 48 83 c4 10 5b c3";

function bytesOf(hex: string): number[] {
  const out: number[] = [];
  for (const part of hex.trim().split(/\s+/)) {
    if (part !== "") {
      out.push(parseInt(part, 16));
    }
  }
  return out;
}

test("a state is reported exactly where the verifier proves the span", () => {
  const accepted = [COUNTED, FRAMED, "31 c0 c3", "48 83 ec 08 48 83 c4 08 c3"];
  for (const hex of accepted) {
    const verified = verifyLeaf(bytesOf(hex), SIMD_PROFILE);
    const flow = leafFlow(bytesOf(hex), SIMD_PROFILE);
    assert.equal(flow.ok, verified.ok, hex + ": " + verified.message);
  }

  const refused = ["", "0f 05", "eb 01 90 c3", "e8 00 00 00 00 c3"];
  for (const hex of refused) {
    const verified = verifyLeaf(bytesOf(hex), SIMD_PROFILE);
    const flow = leafFlow(bytesOf(hex), SIMD_PROFILE);
    assert.equal(verified.ok, false);
    assert.equal(flow.ok, false);
    if (flow.ok === false) {
      assert.equal(flow.code, verified.code);
    }
  }
});

test("a state names the length bound and the registers the verifier proved", () => {
  const flow = leafFlow(bytesOf(COUNTED));
  if (flow.ok === false) {
    throw new Error(flow.code + ": " + flow.message);
  }
  const first = flow.steps[0];
  assert.equal(first?.offset, 0);
  assert.equal(first?.op, "xor");
  assert.deepEqual(first?.state.length, { region: "buf", lo: 0, hi: 4096 });
  assert.deepEqual(first?.state.registers, [
    {
      name: "rsi",
      value: { kind: "int", lo: 0, hi: 4096, max_minus_len: 0 },
    },
    {
      name: "rdi",
      value: { kind: "ptr", region: "buf", off_lo: 0, off_hi: 0, nullable: false, max_off_minus_len: null },
    },
  ]);
  assert.deepEqual(first?.state.saved, ["rbx", "rbp", "r12", "r13", "r14", "r15"]);
  assert.deepEqual(first?.state.frame, { rsp_offset: 0, frame_bytes: 0, pushes: 0, slots: [] });
  assert.equal(first?.state.flags, null);

  /* The guard on the loop raises the lower bound of the length and of the counter. */
  const guarded = flow.steps[3];
  assert.equal(guarded?.op, "xor");
  assert.deepEqual(guarded?.state.length, { region: "buf", lo: 1, hi: 4096 });
  const counter = guarded?.state.registers.find((register) => register.name === "rsi");
  assert.deepEqual(counter?.value, { kind: "int", lo: 1, hi: 4096, max_minus_len: 0 });
});

test("a state carries the frame, its slots, and the last comparison", () => {
  const flow = leafFlow(bytesOf(FRAMED), SIMD_PROFILE);
  if (flow.ok === false) {
    throw new Error(flow.code + ": " + flow.message);
  }
  const spilled = flow.steps[3];
  assert.equal(spilled?.op, "mov");
  assert.equal(spilled?.offset, 9);
  assert.deepEqual(spilled?.state.frame, {
    rsp_offset: 24,
    frame_bytes: 24,
    pushes: 1,
    slots: [
      { depth: 8, value: "saved rbx" },
      { depth: 24, value: "spill ptr buf[0..0]" },
    ],
  });

  const compared = flow.steps[5];
  assert.equal(compared?.op, "jcc");
  assert.equal(compared?.offset, 16);
  assert.equal(compared?.state.flags, "test rsi,rsi");

  const lines = flowLines(spilled?.state ?? summarizeState(flow.steps[0]?.state as never));
  assert.deepEqual(lines, [
    "len buf 0..4096",
    "rsi 0..4096",
    "rdi ptr buf[0..0]",
    "callee-saved rbx rbp r12 r13 r14 r15 unchanged",
    "rsp entry-24, frame 24 bytes, 1 push",
    "slot 8: saved rbx",
    "slot 24: spill ptr buf[0..0]",
  ]);
});

test("the state lines lead with the length bound and name only regions the state holds", () => {
  const flow = leafFlow(bytesOf(COUNTED));
  if (flow.ok === false) {
    throw new Error(flow.code + ": " + flow.message);
  }
  const lines = flowLines(flow.steps[0]?.state as never);
  assert.equal(lines[0], "len buf 0..4096");
  assert.equal(lines.includes("rdi ptr buf[0..0]"), true);
  assert.equal(lines.some((line) => line.startsWith("region ")), false);
});
