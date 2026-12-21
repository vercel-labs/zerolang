/**
 * Differential non-interference soundness test for x86-64 side-channel taint transfer rules
 * against the CPU-verified concrete x86-64 IR evaluator (`evalX64Ir`, verified against real
 * x86-64 hardware across all 180 exact forms in `test/model-vs-cpu-x64.test.ts`).
 *
 * Invariant tested: whenever `verifySideChannelX64` accepts a routine returning a `public`
 * value (and erasing all non-return registers and flags), running the exact machine code
 * through `evalX64Ir` on pairs of inputs that agree on public inputs and differ on secret
 * inputs MUST produce bit-identical concrete outputs on every GPR and flag.
 *
 * Also executes the 87-byte `chacha20_qr` routine concretely through `evalX64Ir` on the
 * official RFC 8439 Section 2.1.1 test vector and checks exact output bytes + zeroed stack
 * spill slot + zeroed scratch registers.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { parseJson } from "../../src/catalog/json.ts";
import { validateContract } from "../../src/catalog/schema.ts";
import { parseAndValidateSpec, verifySideChannelX64 } from "../../src/experimental/prove/index.ts";
import { decodeLeaf } from "../../src/verify/decode-x64.ts";
import { createConcreteState, evalX64Ir, type X64ConcreteState } from "../../src/verify/eval-x64-ir.ts";
import { verifyLeafWithStates } from "../../src/verify/index.ts";
import { u64FromLoHi } from "../../src/verify/ir-x64.ts";
import { FUNC_V2_PROFILE, gprIndex } from "../../src/verify/isa-profile.ts";
import { liftAndCheckX64 } from "../../src/verify/lift-x64.ts";
import { parseHexInput } from "../../src/verify/parse-hex.ts";
import { ROOT } from "../harness.ts";

const FIXTURES = join(ROOT, "test", "experimental", "fixtures", "prove");
const ALL_X64_GPRS = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];

function sha256OfBytes(bytes: readonly number[]): string {
  return "sha256:" + createHash("sha256").update(Buffer.from(bytes)).digest("hex");
}

function makeEntryState(regs: Record<string, [number, number]>, memInit?: Uint8Array): X64ConcreteState {
  const st = createConcreteState(4096, u64FromLoHi(0x10000, 0));
  st.regs[gprIndex("rsp")] = u64FromLoHi(0x10800, 0);
  if (memInit !== undefined) st.mem.set(memInit);
  for (const [k, [lo, hi]] of Object.entries(regs)) {
    const idx = gprIndex(k);
    if (idx >= 0) st.regs[idx] = u64FromLoHi(lo >>> 0, hi >>> 0);
  }
  return st;
}

function runStraightLineIr(bytes: readonly number[], init: X64ConcreteState): X64ConcreteState {
  const dec = decodeLeaf(bytes);
  assert.equal(dec.ok, true, dec.ok ? "" : dec.message);
  if (!dec.ok) throw new Error("decode failed");
  const lifted = liftAndCheckX64(dec.insns);
  assert.equal(lifted.ok, true, lifted.ok ? "" : lifted.mismatches.join("; "));
  if (!lifted.ok) throw new Error("lift failed");
  let cur = init;
  for (const li of lifted.lifted) {
    if (li.opName === "ret") break;
    const step = evalX64Ir(li, cur);
    assert.equal(step.ok, true, step.ok ? "" : step.message);
    if (!step.ok) throw new Error("eval failed");
    cur = step.state;
  }
  return cur;
}

function checkTaintAcceptsPublicReturn(bytes: readonly number[]): boolean {
  const clobbers = ["rax", "rcx", "rdx", "rdi", "rsi", "r8", "flags"];
  const preserves = ALL_X64_GPRS.filter((r) => !clobbers.includes(r));
  const contractText = JSON.stringify({
    schema: "zerolang-contract-v1",
    id: "test/diff_ni",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-func-v2",
    verification_mode: "self_verified",
    code_sha256: sha256OfBytes(bytes),
    code_bytes: bytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        { reg: "rdi", name: "pub", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
        { reg: "rsi", name: "sec", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      ],
      returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 4294967295 }],
      clobbers,
      preserves,
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line" },
  });
  const jp = parseJson(contractText);
  assert.equal(jp.ok, true);
  if (!jp.ok) throw new Error("json");
  const cv = validateContract(jp.value);
  assert.equal(cv.ok, true, cv.ok ? "" : JSON.stringify(cv.errors));
  if (!cv.ok) throw new Error("contract");
  const specText = JSON.stringify({
    schema: "zerolang-spec-v1",
    secrets: {
      params: [{ name: "sec", scope: "value" }],
      returns: [{ name: "out", classification: "public" }],
      erase: {},
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  });
  const sv = parseAndValidateSpec(specText, contractText);
  assert.equal(sv.ok, true, sv.ok ? "" : sv.message);
  if (!sv.ok) throw new Error("spec");
  const vr = verifyLeafWithStates(bytes, FUNC_V2_PROFILE, null, cv.value);
  assert.equal(vr.ok, true, vr.ok ? "" : `${vr.result.code}: ${vr.result.message}`);
  if (!vr.ok) throw new Error("verifyLeaf");
  const sc = verifySideChannelX64(vr.insns, vr.states, sv.spec, cv.value, null, FUNC_V2_PROFILE, "x86_64-doitm-v1");
  return sc.ok;
}

test("differential non-interference: every taint-accepted x86-64 snippet produces bit-identical public outputs and flags across secret pairs", () => {
  const cases: { name: string; hex: string; expectAccepted: boolean }[] = [
    { name: "self-clear xor + rol pub", hex: "89 f8 c1 c0 10 29 f6 c3", expectAccepted: true },
    { name: "self-clear sub", hex: "89 f8 29 f6 31 c9 c3", expectAccepted: true },
    { name: "secret rol leak to rax", hex: "89 f0 c1 c0 07 29 f6 c3", expectAccepted: false },
    { name: "partial mov cl, 0 leak", hex: "89 f1 b1 00 89 f8 29 f6 c3", expectAccepted: false },
    { name: "xor cl, ch non-clear", hex: "89 f1 30 e9 89 f8 29 f6 c3", expectAccepted: false },
    { name: "inc preserves secret cf", hex: "83 c6 01 be 00 00 00 00 ff c7 89 f8 c3", expectAccepted: false },
    { name: "shl 32 preserves secret flags", hex: "83 c6 01 be 00 00 00 00 b9 00 00 00 00 c1 e1 20 89 f8 c3", expectAccepted: false },
    { name: "public ror + stc + clear", hex: "89 f8 c1 c8 07 29 f6 f9 c3", expectAccepted: true },
  ];

  const secretPairs: [[number, number], [number, number]][] = [
    [[0x00000000, 0x00000000], [0xffffffff, 0x00000000]],
    [[0x12345678, 0x00000000], [0x87654321, 0x00000000]],
    [[0x00000102, 0x00000000], [0x00000201, 0x00000000]],
  ];

  for (const c of cases) {
    const ph = parseHexInput(c.hex);
    assert.equal(ph.ok, true, c.name);
    if (!ph.ok) continue;
    const accepted = checkTaintAcceptsPublicReturn(ph.bytes);
    assert.equal(accepted, c.expectAccepted, `${c.name}: taint acceptance mismatch`);

    if (accepted) {
      for (const [secA, secB] of secretPairs) {
        const sA = runStraightLineIr(ph.bytes, makeEntryState({ rdi: [0x00001337, 0], rsi: secA }));
        const sB = runStraightLineIr(ph.bytes, makeEntryState({ rdi: [0x00001337, 0], rsi: secB }));
        for (let g = 0; g < 16; g++) {
          assert.equal(sA.regs[g]!.lo, sB.regs[g]!.lo, `${c.name}: GPR ${g} lo differed across secrets`);
          assert.equal(sA.regs[g]!.hi, sB.regs[g]!.hi, `${c.name}: GPR ${g} hi differed across secrets`);
        }
        assert.deepEqual(sA.flags, sB.flags, `${c.name}: flags differed across secrets`);
      }
    }
  }
});

test("concrete IR execution of 87-byte chacha20_qr matches RFC 8439 Section 2.1.1 and zeroes stack + scratch regs", () => {
  const ph = parseHexInput(readFileSync(join(FIXTURES, "chacha20_qr.hex"), "utf8"));
  assert.equal(ph.ok, true);
  if (!ph.ok) return;

  // Map 4096 bytes at 0x10000: state at 0x10000 (offset 0), rsp = 0x10800 (spill at 0x107f0 = offset 0x7f0)
  const inHex = "1111111104030201436f8d9b67452301";
  const wantHex = "f4922aeacef81ccb2e478145bbc48158";
  const mem = new Uint8Array(4096);
  for (let i = 0; i < 16; i++) {
    mem[i] = parseInt(inHex.slice(i * 2, i * 2 + 2), 16);
  }
  // Seed stack spill slot [0x7f0..0x7f3] with non-zero sentinel 0xaa to verify real wipe
  for (let i = 0; i < 4; i++) mem[0x7f0 + i] = 0xaa;

  const out = runStraightLineIr(ph.bytes, makeEntryState({ rdi: [0x10000, 0] }, mem));

  let gotHex = "";
  for (let i = 0; i < 16; i++) {
    gotHex += (out.mem[i] as number).toString(16).padStart(2, "0");
  }
  assert.equal(gotHex, wantHex);

  assert.equal(out.regs[gprIndex("rax")]!.lo, 0);
  assert.equal(out.regs[gprIndex("rcx")]!.lo, 0);
  assert.equal(out.regs[gprIndex("rdx")]!.lo, 0);
  assert.equal(out.regs[gprIndex("r8")]!.lo, 0);
  for (let i = 0; i < 4; i++) {
    assert.equal(out.mem[0x7f0 + i], 0, `stack spill byte ${i} not zeroed`);
  }
});
