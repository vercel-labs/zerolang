/**
 * Step 5 verifier soundness tests: two-tier AArch64 IR, lifter, decoder semantic-field
 * equality assertion, consumer tier enforcement, and end-to-end differential execution
 * against the legacy ARM64 emulator (`src/arm64/emu/cpu.ts`).
 */
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { test } from "node:test";

import { stepCpu } from "../src/arm64/emu/cpu.ts";
import { EmuMemory, PERM_R, PERM_W, PERM_X } from "../src/arm64/emu/memory.ts";
import { Arm64Cpu, STEP_OK } from "../src/arm64/emu/state.ts";
import { decodeArm64Leaf, type DecodedInsn } from "../src/verify/decode-arm64.ts";
import { arm64ProfileById } from "../src/verify/isa-arm64.ts";
import { verifyLeafIr } from "../src/verify/shadow-ir.ts";
import {
  createArm64ConcreteState,
  evalArm64Ir,
  evalArm64Program,
  writeArm64RegPlace,
} from "../src/verify/eval-arm64-ir.ts";
import {
  hasArm64Havoc,
  isExactArm64Tier,
  requireArm64TierForConsumer,
  type LiftedArm64Insn,
} from "../src/verify/ir-arm64.ts";
import { u64FromLoHi } from "../src/verify/ir-x64.ts";
import {
  assertArm64LifterMatchesDecoder,
  deriveArm64DecodedSemantics,
  liftAndCheckArm64,
  liftArm64Insn,
} from "../src/verify/lift-arm64.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

const ROOT = resolve(".");

function walkArm64Hex(dir: string, out: string[] = []): string[] {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) walkArm64Hex(p, out);
    else if (e.name.endsWith(".hex") && e.name !== "rodata.hex" && (p.includes("arm64") || p.includes("aarch64"))) out.push(p);
  }
  return out;
}

function decodeArm64Words(words: readonly number[]): DecodedInsn[] {
  const bytes: number[] = [];
  for (const w of words) {
    bytes.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  const dec = decodeArm64Leaf(bytes);
  assert.equal(dec.ok, true, dec.ok ? "" : `decodeArm64Leaf failed: ${dec.message}`);
  return dec.insns;
}

test("step5 corpus: all arm64 catalog and test .hex files lift and match decodeArm64Leaf semantic fields", () => {
  const files = [...walkArm64Hex(join(ROOT, "catalog")), ...walkArm64Hex(join(ROOT, "test"))].sort();
  assert.ok(files.length >= 12, `expected >= 12 arm64 .hex files, got ${String(files.length)}`);

  let total = 0;
  let exact = 0;
  let havoc = 0;
  for (const f of files) {
    const parsed = parseHexInput(readFileSync(f, "utf8"));
    assert.equal(parsed.ok, true, `${f}: parseHexInput failed`);
    const dec = decodeArm64Leaf(parsed.bytes);
    assert.equal(dec.ok, true, dec.ok ? "" : `${f}: decodeArm64Leaf failed: ${dec.message}`);
    const lifted = liftAndCheckArm64(dec.insns);
    assert.equal(
      lifted.ok,
      true,
      lifted.ok ? "" : `${f} @${String(lifted.offset)} (${lifted.opName}): ${lifted.mismatches.join("; ")}`,
    );
    for (const item of lifted.lifted) {
      total++;
      assert.equal(requireArm64TierForConsumer(item, "verifier").ok, true);
      if (isExactArm64Tier(item)) {
        exact++;
        assert.equal(hasArm64Havoc(item), false);
        assert.equal(requireArm64TierForConsumer(item, "eval").ok, true);
        assert.equal(requireArm64TierForConsumer(item, "prover").ok, true);
        assert.equal(requireArm64TierForConsumer(item, "emulator").ok, true);
      } else {
        havoc++;
        assert.equal(hasArm64Havoc(item), true);
        for (const consumer of ["eval", "prover", "emulator"] as const) {
          const check = requireArm64TierForConsumer(item, consumer);
          assert.equal(check.ok, false);
          assert.equal(check.code, "ir-havoc-refused");
        }
      }
    }
  }
  assert.ok(total >= 40);
  assert.ok(exact >= 30);
  assert.ok(havoc >= 10); // 11 sys-arm64 bundles contain `svc #0`
});

test("step5 havoc tier enforcement: NEON/FP, svc, atomics, barriers, sysreg, and PAC lift as havoc and fail closed in eval/prover/emulator", () => {
  const havocFixtures: { name: string; word: number }[] = [
    { name: "svc #0", word: 0xd4000001 },
    { name: "dmb ish", word: 0xd5033bbf },
    { name: "ldar x0, [x1]", word: 0xc8dffc20 },
    { name: "stlr x0, [x1]", word: 0xc89ffc20 },
    { name: "cas x0, x1, [x2]", word: 0xc8a07c41 },
    { name: "mrs x0, tpidr_el0", word: 0xd53bd040 },
    { name: "paciasp", word: 0xd503233f },
    { name: "retaa", word: 0xd65f0bff },
    { name: "fadd s0, s1, s2", word: 0x1e222820 },
    { name: "fadd v0.4s, v1.4s, v2.4s", word: 0x4e22d420 },
    { name: "fcmeq v0.4s, v1.4s, v2.4s", word: 0x4e22e420 },
  ];

  const st = createArm64ConcreteState();
  for (const fx of havocFixtures) {
    const insns = decodeArm64Words([fx.word]);
    const lifted = liftAndCheckArm64(insns);
    assert.equal(
      lifted.ok,
      true,
      lifted.ok ? "" : `${fx.name}: ${lifted.mismatches.join("; ")}`,
    );
    const item = lifted.lifted[0] as LiftedArm64Insn;
    assert.equal(item.tier, "havoc", `${fx.name} must lift as havoc`);
    assert.equal(requireArm64TierForConsumer(item, "verifier").ok, true);
    for (const consumer of ["eval", "prover", "emulator"] as const) {
      const check = requireArm64TierForConsumer(item, consumer);
      assert.equal(check.ok, false, `${consumer} must refuse ${fx.name}`);
      assert.equal(check.code, "ir-havoc-refused");
    }
    const ev = evalArm64Ir(item, st);
    assert.equal(ev.ok, false);
    assert.equal(ev.code, "ir-havoc-refused");
  }
});

test("step5 differential end-to-end: count-newlines.hex produces identical results in evalArm64Program and legacy Arm64Cpu", () => {
  const parsed = parseHexInput(readFileSync(join(ROOT, "test/fixtures/arm64/count-newlines.hex"), "utf8"));
  assert.equal(parsed.ok, true);
  const dec = decodeArm64Leaf(parsed.bytes);
  assert.equal(dec.ok, true);
  const lifted = liftAndCheckArm64(dec.insns);
  assert.equal(lifted.ok, true);

  const inputs = ["", "hello world", "a\nb\nc\n", "\n\n\n\n\n", "line1\nline2"];
  for (const text of inputs) {
    const data = Buffer.from(text, "ascii");

    // 1. Run via new IR evaluator (`evalArm64Program`)
    const irState = createArm64ConcreteState(4096, u64FromLoHi(0x20000, 0));
    irState.mem.set(data, 64);
    writeArm64RegPlace(irState, { reg: "x0", width: 64 }, u64FromLoHi(0x20040, 0));
    writeArm64RegPlace(irState, { reg: "x1", width: 64 }, u64FromLoHi(data.length, 0));
    writeArm64RegPlace(irState, { reg: "x30", width: 64 }, u64FromLoHi(0xdead0000, 0));
    const irRes = evalArm64Program(lifted.lifted, irState, 2000);
    assert.equal(irRes.ok, true, irRes.ok ? "" : irRes.message);
    assert.equal(irRes.state.halted, true);

    // 2. Run via legacy built-in ARM64 emulator (`Arm64Cpu` + `stepCpu`)
    const cpu = new Arm64Cpu();
    const mem = new EmuMemory(1024 * 1024);
    const codeVa = 0x10000;
    const dataVa = 0x20000;
    mem.mapPages(codeVa, 0x1000, PERM_R | PERM_X);
    mem.loadBytes(codeVa, new Uint8Array(parsed.bytes));
    mem.mapPages(dataVa, 0x1000, PERM_R | PERM_W);
    mem.loadBytes(dataVa + 64, data);
    cpu.setReg(0, dataVa + 64, 0, true, false);
    cpu.setReg(1, data.length, 0, true, false);
    cpu.setReg(30, 0xdead0000, 0, true, false);
    cpu.setReg(31, dataVa + 0xf00, 0, true, true);
    cpu.setPc(codeVa);
    let steps = 0;
    while (cpu.getPc() !== 0xdead0000 && steps < 2000) {
      const status = stepCpu(cpu, mem);
      assert.equal(status, STEP_OK);
      steps++;
    }
    assert.equal(cpu.getPc(), 0xdead0000);

    const expectedCount = text.split("\n").length - 1;
    assert.equal(irRes.state.regs[0]!.lo, expectedCount);
    assert.equal(cpu.xLo[0], expectedCount);
    assert.equal(irRes.state.regs[0]!.hi, cpu.xHi[0]);
  }
});

test("step5 negative: assertArm64LifterMatchesDecoder detects mismatched writesRegs, flagEffect, condition, and memAccess", () => {
  const insn = decodeArm64Words([0xab010000])[0] as DecodedInsn; // adds x0, x0, x1
  const good = liftArm64Insn(insn);
  assert.equal(assertArm64LifterMatchesDecoder(insn, good).ok, true);

  // Drop setFlags
  const noFlags: LiftedArm64Insn = { ...good, stmts: good.stmts.filter((s) => s.kind !== "setFlags") };
  const r1 = assertArm64LifterMatchesDecoder(insn, noFlags);
  assert.equal(r1.ok, false);
  assert.ok(r1.mismatches.some((m) => m.startsWith("flagEffect:")));

  // Corrupt written register
  const badReg: LiftedArm64Insn = {
    ...good,
    stmts: good.stmts.map((s) => (s.kind === "writeReg" ? { ...s, place: { reg: "x5", width: 64 } } : s)),
  };
  const r2 = assertArm64LifterMatchesDecoder(insn, badReg);
  assert.equal(r2.ok, false);
  assert.ok(r2.mismatches.some((m) => m.startsWith("writesRegs:")));

  // Corrupt b.eq condition
  const bInsn = decodeArm64Words([0x54000040])[0] as DecodedInsn; // b.eq +8
  const bGood = liftArm64Insn(bInsn);
  const bBad: LiftedArm64Insn = {
    ...bGood,
    stmts: [{ kind: "branchCond", cc: "ne", target: 8, fallthrough: 4 }],
  };
  const r3 = assertArm64LifterMatchesDecoder(bInsn, bBad);
  assert.equal(r3.ok, false);
  assert.ok(r3.mismatches.some((m) => m.startsWith("condition:")));

  const nopDerived = deriveArm64DecodedSemantics(liftArm64Insn(decodeArm64Words([0xd503201f])[0] as DecodedInsn));
  assert.deepEqual(nopDerived.readsRegs, []);
  assert.deepEqual(nopDerived.writesRegs, []);
  assert.deepEqual(nopDerived.memAccess, []);
  assert.equal(nopDerived.flagEffect, "none");
});

test("step5 review fixes: UXTW/SXTW wN memory indices, stackDelta derivation on SP frame ops, and xzr/wzr register-offset memory", () => {
  // 1. UXTW / SXTW `wN` memory indices preserve `w4` in `memAccess` and evaluate accurately!
  const idxWords: { name: string; word: number; x4Lo: number; x4Hi: number; expectedOff: number }[] = [
    // ldr x0, [x3, w4, uxtw #3]  (size=11 V=0 opc=01 Rm=4 opt=010 S=1 Rn=3 Rt=0 -> 0xf8645860)
    { name: "ldr x0, [x3, w4, uxtw #3]", word: 0xf8645860, x4Lo: 2, x4Hi: 0xffffffff, expectedOff: 32 },
    // ldr x0, [x3, w4, sxtw #3]  (opt=110 S=1 -> 0xf864d860; w4 = -1 -> offset -8 from x3=base+16 -> base+8!)
    { name: "ldr x0, [x3, w4, sxtw #3]", word: 0xf864d860, x4Lo: 0xffffffff, x4Hi: 0, expectedOff: 8 },
    // str w0, [x3, w4, uxtw #2]  (size=10 V=0 opc=00 Rm=4 opt=010 S=1 Rn=3 Rt=0 -> 0xb8245860)
    { name: "str w0, [x3, w4, uxtw #2]", word: 0xb8245860, x4Lo: 1, x4Hi: 0xdeadbeef, expectedOff: 20 },
  ];
  for (const fx of idxWords) {
    const insns = decodeArm64Words([fx.word]);
    const lifted = liftAndCheckArm64(insns);
    assert.equal(lifted.ok, true, lifted.ok ? "" : `${fx.name}: ${lifted.mismatches.join("; ")}`);
    assert.equal(insns[0]!.memAccess[0]!.index, "w4");

    const st = createArm64ConcreteState(4096, u64FromLoHi(0x20000, 0));
    const dv = new DataView(st.mem.buffer);
    dv.setUint32(8, 0x11112222, true); dv.setUint32(12, 0x33334444, true);
    dv.setUint32(32, 0x55556666, true); dv.setUint32(36, 0x77778888, true);
    writeArm64RegPlace(st, { reg: "x0", width: 64 }, u64FromLoHi(0xaabbccdd, 0));
    writeArm64RegPlace(st, { reg: "x3", width: 64 }, u64FromLoHi(0x20010, 0)); // base + 16
    writeArm64RegPlace(st, { reg: "x4", width: 64 }, u64FromLoHi(fx.x4Lo, fx.x4Hi));
    const ev = evalArm64Ir(lifted.lifted[0]!, st);
    assert.equal(ev.ok, true, ev.ok ? "" : `${fx.name}: ${ev.message}`);
    if (fx.name.startsWith("ldr") && fx.expectedOff === 32) {
      assert.deepEqual(ev.state.regs[0], u64FromLoHi(0x55556666, 0x77778888));
    } else if (fx.name.startsWith("ldr") && fx.expectedOff === 8) {
      assert.deepEqual(ev.state.regs[0], u64FromLoHi(0x11112222, 0x33334444));
    } else {
      assert.equal(new DataView(ev.state.mem.buffer).getUint32(20, true), 0xaabbccdd);
    }
  }

  // 2. Stack-frame allocation, restoration, and SP-writeback derive exact `stackDelta`!
  const stackWords: { name: string; word: number; expectedDelta: number; tier: "exact" | "havoc" }[] = [
    { name: "sub sp, sp, #32", word: 0xd10083ff, expectedDelta: -32, tier: "exact" },
    { name: "add sp, sp, #32", word: 0x910083ff, expectedDelta: 32, tier: "exact" },
    { name: "stp x29, x30, [sp, #-16]!", word: 0xa9bf7bfd, expectedDelta: -16, tier: "exact" },
    { name: "ldp x29, x30, [sp], #16", word: 0xa8c17bfd, expectedDelta: 16, tier: "exact" },
    { name: "str x0, [sp, #-16]!", word: 0xf81f0fe0, expectedDelta: -16, tier: "exact" },
    { name: "ldr x0, [sp], #16", word: 0xf84107e0, expectedDelta: 16, tier: "exact" },
    { name: "stp q0, q1, [sp, #-32]!", word: 0xadbf07e0, expectedDelta: -32, tier: "exact" },
  ];
  for (const fx of stackWords) {
    const insns = decodeArm64Words([fx.word]);
    const lifted = liftAndCheckArm64(insns);
    assert.equal(lifted.ok, true, lifted.ok ? "" : `${fx.name}: ${lifted.mismatches.join("; ")}`);
    assert.equal(lifted.lifted[0]!.tier, fx.tier);
    const derived = deriveArm64DecodedSemantics(lifted.lifted[0]!);
    assert.equal(derived.stackDelta, fx.expectedDelta, `${fx.name}: wrong derived stackDelta`);
  }

  // 3. Register-offset loads and stores with `xzr` / `wzr` index read/write `[base + 0]` without faulting!
  const zrWords: { name: string; word: number; isStore: boolean }[] = [
    { name: "ldr x0, [x3, xzr]", word: 0xf87f6860, isStore: false },
    { name: "str x0, [x3, xzr]", word: 0xf83f6860, isStore: true },
    { name: "ldr w0, [x3, wzr, uxtw #2]", word: 0xb87f5860, isStore: false },
  ];
  for (const fx of zrWords) {
    const insns = decodeArm64Words([fx.word]);
    const lifted = liftAndCheckArm64(insns);
    assert.equal(lifted.ok, true, lifted.ok ? "" : `${fx.name}: ${lifted.mismatches.join("; ")}`);

    const st = createArm64ConcreteState(4096, u64FromLoHi(0x20000, 0));
    const dv = new DataView(st.mem.buffer);
    dv.setUint32(16, 0x13579bdf, true); dv.setUint32(20, 0x2468ace0, true);
    writeArm64RegPlace(st, { reg: "x0", width: 64 }, u64FromLoHi(0xdeadbeef, 0xcafebabe));
    writeArm64RegPlace(st, { reg: "x3", width: 64 }, u64FromLoHi(0x20010, 0));
    const ev = evalArm64Ir(lifted.lifted[0]!, st);
    assert.equal(ev.ok, true, ev.ok ? "" : `${fx.name} must not fault: ${ev.message}`);
    if (fx.isStore) {
      const outDv = new DataView(ev.state.mem.buffer);
      assert.equal(outDv.getUint32(16, true), 0xdeadbeef);
      assert.equal(outDv.getUint32(20, true), 0xcafebabe);
    } else if (fx.name.startsWith("ldr w0")) {
      assert.deepEqual(ev.state.regs[0], u64FromLoHi(0x13579bdf, 0));
    } else {
      assert.deepEqual(ev.state.regs[0], u64FromLoHi(0x13579bdf, 0x2468ace0));
    }
  }
});

test("pr656 review fixes: scalar FP literal loads lift as havoc, nonzero-offset ldr_lit avoids double PC add, and ldursb/ldursh/ldursw sign-extend", () => {
  // 1. PRRT_kwDOSejWrM7Gvfg2: scalar FP literal loads (`ldr s0`, `ldr d0`, `ldr q0`) must lift as `havoc`
  //    (refused by evaluator/prover/emulator, accepted by verifier) while matching decoder semantics.
  const fpLitWords: { name: string; word: number }[] = [
    { name: "ldr s0, +8", word: 0x1c000040 },
    { name: "ldr d0, +8", word: 0x5c000040 },
    { name: "ldr q0, +8", word: 0x9c000040 },
  ];
  for (const fx of fpLitWords) {
    const insns = decodeArm64Words([fx.word]);
    const checked = liftAndCheckArm64(insns);
    assert.equal(checked.ok, true, checked.ok ? "" : `${fx.name}: ${checked.mismatches.join("; ")}`);
    const lifted = checked.lifted[0]!;
    assert.equal(lifted.tier, "havoc", `${fx.name} must lift as havoc`);
    assert.equal(requireArm64TierForConsumer(lifted, "verifier").ok, true);
    assert.equal(requireArm64TierForConsumer(lifted, "eval").ok, false);
    const st = createArm64ConcreteState(4096, u64FromLoHi(0, 0));
    const ev = evalArm64Ir(lifted, st);
    assert.equal(ev.ok, false, `${fx.name} must be refused by concrete evaluator`);
  }

  // 2. PRRT_kwDOSejWrM7Gvfg5: PC-relative literal loads at nonzero instruction offsets read `offset + simm19*4`
  //    (never `2*offset + simm19*4`) and preserve exact `memAccess.disp` for decoder cross-checking.
  //    offset 0: nop, offset 4: nop, offset 8: ldr x0, +8 (reads offset 16), offset 12: ldrsw x1, +12 (reads offset 24)
  const litProgram = decodeArm64Words([0xd503201f, 0xd503201f, 0x58000040, 0x98000061]);
  const litChecked = liftAndCheckArm64(litProgram);
  assert.equal(litChecked.ok, true, litChecked.ok ? "" : litChecked.mismatches.join("; "));
  assert.equal(litProgram[2]!.offset, 8);
  assert.equal(litProgram[2]!.memAccess[0]!.disp, 16);
  assert.equal(litProgram[3]!.offset, 12);
  assert.equal(litProgram[3]!.memAccess[0]!.disp, 24);

  const litSt = createArm64ConcreteState(4096, u64FromLoHi(0, 0));
  const litDv = new DataView(litSt.mem.buffer);
  litDv.setUint32(16, 0x11223344, true);
  litDv.setUint32(20, 0x55667788, true);
  litDv.setUint32(24, 0xfffffffe, true); // -2 signed 32-bit
  // Put sentinel junk at double-offset addresses (24/32/36) to prove no double-add
  litDv.setUint32(28, 0xbad0bad0, true);
  litDv.setUint32(36, 0xdeaddead, true);

  litSt.pc = 8;
  const evLit64 = evalArm64Ir(litChecked.lifted[2]!, litSt);
  assert.equal(evLit64.ok, true, evLit64.ok ? "" : evLit64.message);
  assert.deepEqual(evLit64.state.regs[0], u64FromLoHi(0x11223344, 0x55667788));

  const evLitSw = evalArm64Ir(litChecked.lifted[3]!, evLit64.state);
  assert.equal(evLitSw.ok, true, evLitSw.ok ? "" : evLitSw.message);
  assert.deepEqual(evLitSw.state.regs[1], u64FromLoHi(0xfffffffe, 0xffffffff));

  // 3. PRRT_kwDOSejWrM7Gvfg6: unscaled signed loads (`ldursb`, `ldursh`, `ldursw`) sign-extend negative values.
  const signedUnscaled: { name: string; word: number; expected: ReturnType<typeof u64FromLoHi> }[] = [
    { name: "ldursb x0, [x3]", word: 0x38800060, expected: u64FromLoHi(0xffffff80, 0xffffffff) },
    { name: "ldursb w0, [x3]", word: 0x38c00060, expected: u64FromLoHi(0xffffff80, 0) },
    { name: "ldursh x0, [x3]", word: 0x78800060, expected: u64FromLoHi(0xffff8080, 0xffffffff) },
    { name: "ldursh w0, [x3]", word: 0x78c00060, expected: u64FromLoHi(0xffff8080, 0) },
    { name: "ldursw x0, [x3]", word: 0xb8800060, expected: u64FromLoHi(0x80008080, 0xffffffff) },
  ];
  for (const fx of signedUnscaled) {
    const insns = decodeArm64Words([fx.word]);
    const checked = liftAndCheckArm64(insns);
    assert.equal(checked.ok, true, checked.ok ? "" : `${fx.name}: ${checked.mismatches.join("; ")}`);
    assert.equal(checked.lifted[0]!.tier, "exact");

    const st = createArm64ConcreteState(4096, u64FromLoHi(0x20000, 0));
    const dv = new DataView(st.mem.buffer);
    dv.setUint32(0, 0x80008080, true); // byte=0x80 (-128), half=0x8080 (-32640), word=0x80008080 (-2147450752)
    writeArm64RegPlace(st, { reg: "x3", width: 64 }, u64FromLoHi(0x20000, 0));
    const ev = evalArm64Ir(checked.lifted[0]!, st);
    assert.equal(ev.ok, true, ev.ok ? "" : `${fx.name}: ${ev.message}`);
    assert.deepEqual(ev.state.regs[0], fx.expected, `${fx.name} sign-extension mismatch`);
  }
});

test("pac-ret: authenticated returns restore the frame and PAC keeps x30's entry identity", () => {
  const words = (hex: string[]): number[] =>
    hex.flatMap((h) => {
      const w = Number.parseInt(h.replace(/[^0-9a-f]/gi, ""), 16);
      return [w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff];
    });
  const maybeProfile = arm64ProfileById("zerolang-leaf-arm64-v1");
  assert.notEqual(maybeProfile, null, "the AArch64 leaf profile must exist");
  const profile = maybeProfile as NonNullable<typeof maybeProfile>;

  // A balanced PAC prologue/epilogue: `paciasp; retaa` leaves sp alone and signs/authenticates x30.
  const balanced = words(["d503233f", "d65f0bff"]);
  const balancedRes = verifyLeafIr(balanced, profile);
  assert.equal(
    balancedRes.ok,
    true,
    `balanced paciasp/retaa must verify through the IR: ${balancedRes.code} ${balancedRes.message}`,
  );

  // `paciasp; autiasp; ret` (sign, authenticate, plain return) must also keep the saved x30
  // identity through both PAC instructions.
  const authenticating = words(["d503233f", "d50323bf", "d65f03c0"]);
  const authenticatingRes = verifyLeafIr(authenticating, profile);
  assert.equal(
    authenticatingRes.ok,
    true,
    `paciasp/autiasp/ret must verify through the IR: ${authenticatingRes.code} ${authenticatingRes.message}`,
  );

  // An authenticated return without restoring the frame is a stack imbalance, which only
  // surfaces if `retaa` reaches the return-discipline checks.
  const unbalanced = words(["d503233f", "d10043ff", "d65f0bff"]); // paciasp; sub sp, sp, #16; retaa
  const unbalancedRes = verifyLeafIr(unbalanced, profile);
  assert.equal(unbalancedRes.ok, false, "retaa without restoring sp must be refused");
  assert.equal(unbalancedRes.code, "stack-imbalance");
});
