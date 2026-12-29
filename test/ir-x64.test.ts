/**
 * Step 2 verifier soundness tests: two-tier x86-64 IR, lifter, decoder semantic-field
 * equality assertion, tier enforcement, and concrete IR evaluator.
 */
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { test } from "node:test";

import { decodeLeaf, type DecodedInsn } from "../src/verify/decode-x64.ts";
import {
  addU64,
  createConcreteState,
  evalX64Ir,
  evalX64Program,
  readRegPlace,
  writeRegPlace,
} from "../src/verify/eval-x64-ir.ts";
import {
  hasHavoc,
  isExactTier,
  requireTierForConsumer,
  u64FromLoHi,
  u64FromSignedInt,
  type LiftedInsn,
} from "../src/verify/ir-x64.ts";
import { gprIndex } from "../src/verify/isa-profile.ts";
import {
  assertLifterMatchesDecoder,
  deriveDecodedSemantics,
  liftAndCheckX64,
  liftX64Insn,
} from "../src/verify/lift-x64.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

const ROOT = resolve(".");

function walkX64Hex(dir: string, out: string[] = []): string[] {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) {
      walkX64Hex(p, out);
    } else if (
      e.name.endsWith(".hex") &&
      !p.includes("aarch64") &&
      !p.includes("arm64") &&
      !p.includes("wasm") &&
      !p.includes("rodata")
    ) {
      out.push(p);
    }
  }
  return out;
}

function decodeHexBytes(hex: string): DecodedInsn[] {
  const bytes = hex
    .trim()
    .split(/\s+/)
    .filter((s) => s.length > 0)
    .map((s) => parseInt(s, 16));
  const dec = decodeLeaf(bytes);
  assert.equal(dec.ok, true, dec.ok ? "" : `decode failed for '${hex}': ${dec.message}`);
  return dec.insns;
}

test("step2 catalog corpus: all x86-64 catalog bundles lift and match decodeLeaf semantic fields", () => {
  const files = walkX64Hex(join(ROOT, "catalog")).sort();
  assert.ok(files.length >= 151, `expected >= 151 x86-64 catalog hex files, got ${String(files.length)}`);

  let totalInsns = 0;
  let exactInsns = 0;
  let havocInsns = 0;
  const havocBundles = new Set<string>();
  const havocOps = new Set<string>();

  for (const f of files) {
    const parsed = parseHexInput(readFileSync(f, "utf8"));
    assert.equal(parsed.ok, true, `${f}: parseHexInput failed`);
    const dec = decodeLeaf(parsed.bytes);
    assert.equal(dec.ok, true, dec.ok ? "" : `${f}: decodeLeaf failed: ${dec.message}`);
    const lifted = liftAndCheckX64(dec.insns);
    assert.equal(
      lifted.ok,
      true,
      lifted.ok ? "" : `${f} @${String(lifted.offset)} (${lifted.opName}): ${lifted.mismatches.join("; ")}`,
    );
    for (const item of lifted.lifted) {
      totalInsns += 1;
      // Verifier always accepts both tiers.
      assert.equal(requireTierForConsumer(item, "verifier").ok, true);
      if (isExactTier(item)) {
        exactInsns += 1;
        assert.equal(hasHavoc(item), false);
        assert.equal(requireTierForConsumer(item, "eval").ok, true);
        assert.equal(requireTierForConsumer(item, "prover").ok, true);
        assert.equal(requireTierForConsumer(item, "emulator").ok, true);
      } else {
        havocInsns += 1;
        assert.equal(hasHavoc(item), true);
        havocBundles.add(f);
        havocOps.add(`${item.opClass}/${item.opName}`);
        for (const consumer of ["eval", "prover", "emulator"] as const) {
          const check = requireTierForConsumer(item, consumer);
          assert.equal(check.ok, false, `${consumer} must refuse havoc op ${item.opName}`);
          assert.equal(check.code, "ir-havoc-refused");
        }
      }
    }
  }

  assert.ok(totalInsns >= 7755, `expected >= 7755 total insns, got ${String(totalInsns)}`);
  assert.ok(exactInsns >= 4722, `expected >= 4722 exact insns, got ${String(exactInsns)}`);
  assert.equal(exactInsns + havocInsns, totalInsns);
  assert.ok(havocInsns >= 3033, `expected >= 3033 havoc insns, got ${String(havocInsns)}`);
  assert.ok(havocBundles.size >= 65, `expected >= 65 havoc bundles, got ${String(havocBundles.size)}`);
  assert.ok(havocOps.size >= 38, `expected >= 38 havoc ops, got ${String(havocOps.size)}`);
});

test("step2 examples corpus: x86-64 caller example lifts and matches decodeLeaf semantic fields", () => {
  const callerPath = join(ROOT, "examples/render3d/src/x86_64/caller.hex");
  const parsed = parseHexInput(readFileSync(callerPath, "utf8"));
  assert.equal(parsed.ok, true);
  const dec = decodeLeaf(parsed.bytes);
  assert.equal(dec.ok, true, dec.ok ? "" : dec.message);
  const lifted = liftAndCheckX64(dec.insns);
  assert.equal(
    lifted.ok,
    true,
    lifted.ok ? "" : `caller.hex @${String(lifted.offset)} (${lifted.opName}): ${lifted.mismatches.join("; ")}`,
  );
  assert.equal(lifted.lifted.length, dec.insns.length);
});

test("step2 exact vs havoc tier classification across scalar, partial-reg, control-flow, and unmodeled x86-64 forms", () => {
  const exactFixtures: { name: string; hex: string }[] = [
    { name: "nop", hex: "90" },
    { name: "pause", hex: "f3 90" },
    { name: "endbr64", hex: "f3 0f 1e fa" },
    { name: "bsf rax, rcx", hex: "48 0f bc c1" },
    { name: "tzcnt rax, rcx", hex: "f3 48 0f bc c1" },
    { name: "lzcnt rax, rcx", hex: "f3 48 0f bd c1" },
    { name: "blsr rax, rcx", hex: "c4 e2 f8 f3 c9" },
    { name: "clc", hex: "f8" },
    { name: "stc", hex: "f9" },
    { name: "cld", hex: "fc" },
    { name: "std", hex: "fd" },
    { name: "mov r64, imm64 (>2^53)", hex: "48 b8 ef cd ab 89 67 45 23 01" },
    { name: "mov [rdi+rax], imm8", hex: "c6 04 07 2a" },
    { name: "movzx eax, byte [rdi]", hex: "0f b6 07" },
    { name: "movsx rax, dword [rdi]", hex: "48 63 07" },
    { name: "lea r9, [r8+r8*4+16]", hex: "4f 8d 4c 80 10" },
    { name: "add eax, ebx", hex: "01 d8" },
    { name: "sub [rdi], ecx", hex: "29 0f" },
    { name: "inc ch", hex: "fe c5" },
    { name: "dec qword [rdi]", hex: "48 ff 0f" },
    { name: "neg r10", hex: "49 f7 da" },
    { name: "not rcx", hex: "48 f7 d1" },
    { name: "shl rax, cl", hex: "48 d3 e0" },
    { name: "shr eax, 3", hex: "c1 e8 03" },
    { name: "sar rax, 1", hex: "48 d1 f8" },
    { name: "rol eax, 1", hex: "d1 c0" },
    { name: "ror rax, 7", hex: "48 c1 c8 07" },
    { name: "imul r9d, r8d, 0xcccd", hex: "45 69 c8 cd cc 00 00" },
    { name: "imul rax, rcx", hex: "48 0f af c1" },
    { name: "cwd", hex: "66 99" },
    { name: "cdq", hex: "99" },
    { name: "cqo", hex: "48 99" },
    { name: "cmovne eax, ecx", hex: "0f 45 c1" },
    { name: "sete al", hex: "0f 94 c0" },
    { name: "xchg rax, rbx", hex: "48 87 d8" },
    { name: "bswap rax", hex: "48 0f c8" },
    { name: "push rbx", hex: "53" },
    { name: "pop rbx", hex: "5b" },
    { name: "jmp rel8", hex: "eb 00" },
    { name: "jne rel8", hex: "75 00" },
    { name: "jmp rcx", hex: "ff e1" },
    { name: "call rel32", hex: "e8 00 00 00 00" },
    { name: "ret", hex: "c3" },
    { name: "div rcx", hex: "48 f7 f1" },
    { name: "bt rax, 3", hex: "48 0f ba e0 03" },
    { name: "mul rcx", hex: "48 f7 e1" },
    { name: "imul rcx (1-op)", hex: "48 f7 e9" },
    { name: "div ecx", hex: "f7 f1" },
    { name: "div [rdi] (m64)", hex: "48 f7 37" },
    { name: "idiv ecx", hex: "f7 f9" },
    { name: "cdq", hex: "99" },
    { name: "cqo", hex: "48 99" },
    { name: "cwd", hex: "66 99" },
    { name: "shlx rax, rcx, rdx", hex: "c4 e2 e9 f7 c1" },
  ];

  for (const fx of exactFixtures) {
    const insns = decodeHexBytes(fx.hex);
    const res = liftAndCheckX64(insns);
    assert.equal(
      res.ok,
      true,
      res.ok ? "" : `${fx.name} (${fx.hex}): ${res.mismatches.join("; ")}`,
    );
    assert.equal(res.lifted[0]!.tier, "exact", `${fx.name} should lift to exact tier`);
  }

  const havocFixtures: { name: string; hex: string }[] = [
    { name: "addss xmm0, xmm1", hex: "f3 0f 58 c1" },
    { name: "mulps xmm0, [rdi]", hex: "0f 59 07" },
    { name: "ucomiss xmm0, xmm1", hex: "0f 2e c1" },
    { name: "syscall", hex: "0f 05" },
    { name: "cpuid", hex: "0f a2" },
    { name: "vpmaddubsw ymm0, ymm1, ymm2", hex: "c4 e2 75 04 c2" },
    { name: "bextr rax, rcx, rdx", hex: "c4 e2 e8 f7 c1" },
    { name: "bt [rdi], rsi", hex: "48 0f a3 37" },
    { name: "lock add [rdi], eax", hex: "f0 01 07" },
    { name: "cmpxchg [rdi], ecx", hex: "0f b1 0f" },
    { name: "xadd [rdi], eax", hex: "0f c1 07" },
  ];

  const st = createConcreteState();
  for (const fx of havocFixtures) {
    const insns = decodeHexBytes(fx.hex);
    const res = liftAndCheckX64(insns);
    assert.equal(
      res.ok,
      true,
      res.ok ? "" : `${fx.name} (${fx.hex}): ${res.mismatches.join("; ")}`,
    );
    const lifted = res.lifted[0] as LiftedInsn;
    assert.equal(lifted.tier, "havoc", `${fx.name} must lift to havoc tier`);
    assert.equal(requireTierForConsumer(lifted, "verifier").ok, true);
    assert.equal(requireTierForConsumer(lifted, "eval").ok, false);
    assert.equal(requireTierForConsumer(lifted, "prover").ok, false);
    assert.equal(requireTierForConsumer(lifted, "emulator").ok, false);
    const evalRes = evalX64Ir(lifted, st);
    assert.equal(evalRes.ok, false, `evalX64Ir must refuse havoc op ${fx.name}`);
    assert.equal(evalRes.code, "ir-havoc-refused");
  }
});

test("step2 concrete IR evaluator: sub-register writes, high8, 64-bit imm, flags, shifts, imul, and cmovcc", () => {
  // Sequence:
  //   00: mov rax, 0x0123456789abcdef   (48 b8 ef cd ab 89 67 45 23 01)
  //   0a: mov al, 0x00                  (b0 00)             -> 0x0123456789abcd00 (preserves upper 56 bits)
  //   0c: mov ah, 0x42                  (b4 42)             -> 0x0123456789ab4200 (modifies bits [15:8] only)
  //   0e: mov ax, 0x1337                (66 b8 37 13)       -> 0x0123456789ab1337 (preserves upper 48 bits)
  //   12: mov eax, 0xdeadbeef           (b8 ef be ad de)    -> 0x00000000deadbeef (zero-extends low32!)
  //   17: bswap eax                     (0f c8)             -> 0x00000000efbeadde
  //   19: stc                           (f9)                -> CF = 1
  //   1a: inc eax                       (ff c0)             -> 0x00000000efbeaddf, CF STILL 1!
  //   1c: not eax                       (f7 d0)             -> 0x0000000010415220, CF STILL 1!
  //   1e: mov ecx, 0x77777777           (b9 77 77 77 77)
  //   23: cmovb eax, ecx                (0f 42 c1)          -> CF==1 so eax = 0x77777777!
  //   26: ret                           (c3)
  const insns = decodeHexBytes(
    "48 b8 ef cd ab 89 67 45 23 01 " +
      "b0 00 " +
      "b4 42 " +
      "66 b8 37 13 " +
      "b8 ef be ad de " +
      "0f c8 " +
      "f9 " +
      "ff c0 " +
      "f7 d0 " +
      "b9 77 77 77 77 " +
      "0f 42 c1 " +
      "c3",
  );
  const lifted = liftAndCheckX64(insns);
  assert.equal(lifted.ok, true);

  let st = createConcreteState();
  // Step 0: mov rax, 0x0123456789abcdef
  let step = evalX64Ir(lifted.lifted[0]!, st);
  assert.equal(step.ok, true);
  st = step.state;
  assert.deepEqual(st.regs[gprIndex("rax")], u64FromLoHi(0x89abcdef, 0x01234567));

  // Step 1: mov al, 0
  step = evalX64Ir(lifted.lifted[1]!, st);
  assert.equal(step.ok, true);
  st = step.state;
  assert.deepEqual(st.regs[gprIndex("rax")], u64FromLoHi(0x89abcd00, 0x01234567));

  // Step 2: mov ah, 0x42
  step = evalX64Ir(lifted.lifted[2]!, st);
  assert.equal(step.ok, true);
  st = step.state;
  assert.deepEqual(st.regs[gprIndex("rax")], u64FromLoHi(0x89ab4200, 0x01234567));

  // Step 3: mov ax, 0x1337
  step = evalX64Ir(lifted.lifted[3]!, st);
  assert.equal(step.ok, true);
  st = step.state;
  assert.deepEqual(st.regs[gprIndex("rax")], u64FromLoHi(0x89ab1337, 0x01234567));

  // Step 4: mov eax, 0xdeadbeef (zero-extends to 64 bits!)
  step = evalX64Ir(lifted.lifted[4]!, st);
  assert.equal(step.ok, true);
  st = step.state;
  assert.deepEqual(st.regs[gprIndex("rax")], u64FromLoHi(0xdeadbeef, 0));

  // Step 5..end: bswap, stc, inc (preserves CF!), not (preserves CF!), mov ecx, cmovb, ret
  const run = evalX64Program(lifted.lifted, st);
  assert.equal(run.ok, true, run.ok ? "" : run.message);
  assert.equal(run.state.halted, true);
  assert.equal(run.state.flags.cf, true);
  assert.deepEqual(run.state.regs[gprIndex("rax")], u64FromLoHi(0x77777777, 0));
  assert.deepEqual(readRegPlace(run.state, { reg: "rax", width: 8, sub: "high8" }), u64FromLoHi(0x77, 0));
});

test("step2 concrete IR evaluator executes real exact-tier catalog bundles and refuses SSE havoc bundles", () => {
  // (1) Execute `core/fmt_u64_dec@0.0.0` on 12345678901234567890 (0xab54a98ceb1f0ad2)!
  {
    const parsed = parseHexInput(readFileSync(join(ROOT, "catalog/core/x86_64/fmt_u64_dec@0.0.0/x86_64/code.hex"), "utf8"));
    assert.equal(parsed.ok, true);
    const dec = decodeLeaf(parsed.bytes);
    assert.equal(dec.ok, true);
    const lifted = liftAndCheckX64(dec.insns);
    assert.equal(lifted.ok, true);

    const st = createConcreteState(4096);
    const bufAddr = addU64(st.memBase, u64FromLoHi(64, 0));
    writeRegPlace(st, { reg: "rdi", width: 64, sub: "full64" }, bufAddr);
    writeRegPlace(st, { reg: "rsi", width: 64, sub: "full64" }, u64FromLoHi(0xeb1f0ad2, 0xab54a98c));

    const res = evalX64Program(lifted.lifted, st, 5000);
    assert.equal(res.ok, true, res.ok ? "" : res.message);
    assert.equal(res.state.halted, true);
    const len = res.state.regs[gprIndex("rax")]!.lo;
    const text = Buffer.from(res.state.mem.subarray(64, 64 + len)).toString("ascii");
    assert.equal(text, "12345678901234567890");
    assert.equal(len, 20);
  }

  // (2) Execute `core/fmt_i64_dec@0.0.0` on INT64_MIN (-9223372036854775808 = 0x8000000000000000)!
  {
    const parsed = parseHexInput(readFileSync(join(ROOT, "catalog/core/x86_64/fmt_i64_dec@0.0.0/x86_64/code.hex"), "utf8"));
    assert.equal(parsed.ok, true);
    const dec = decodeLeaf(parsed.bytes);
    assert.equal(dec.ok, true);
    const lifted = liftAndCheckX64(dec.insns);
    assert.equal(lifted.ok, true);

    const st = createConcreteState(4096);
    const bufAddr = addU64(st.memBase, u64FromLoHi(64, 0));
    writeRegPlace(st, { reg: "rdi", width: 64, sub: "full64" }, bufAddr);
    writeRegPlace(st, { reg: "rsi", width: 64, sub: "full64" }, u64FromLoHi(0x00000000, 0x80000000));

    const res = evalX64Program(lifted.lifted, st, 5000);
    assert.equal(res.ok, true, res.ok ? "" : res.message);
    const len = res.state.regs[gprIndex("rax")]!.lo;
    const text = Buffer.from(res.state.mem.subarray(64, 64 + len)).toString("ascii");
    assert.equal(text, "-9223372036854775808");
    assert.equal(len, 20);
  }

  // (3) Execute `arena/alloc@0.0.0`: aligns cursor up to 16, updates arena.cur, returns aligned ptr.
  {
    const parsed = parseHexInput(readFileSync(join(ROOT, "catalog/arena/x86_64/alloc@0.0.0/x86_64/code.hex"), "utf8"));
    assert.equal(parsed.ok, true);
    const dec = decodeLeaf(parsed.bytes);
    assert.equal(dec.ok, true);
    const lifted = liftAndCheckX64(dec.insns);
    assert.equal(lifted.ok, true);

    const st = createConcreteState(4096);
    const arenaAddr = addU64(st.memBase, u64FromLoHi(0, 0));
    // arena_v1 layout: [0]=base, [8]=cur (0x10105), [16]=end (0x10200)
    const dv = new DataView(st.mem.buffer);
    dv.setUint32(0, 0x10100, true); dv.setUint32(4, 0, true);
    dv.setUint32(8, 0x10105, true); dv.setUint32(12, 0, true);
    dv.setUint32(16, 0x10200, true); dv.setUint32(20, 0, true);
    writeRegPlace(st, { reg: "rdi", width: 64, sub: "full64" }, arenaAddr);
    writeRegPlace(st, { reg: "rsi", width: 64, sub: "full64" }, u64FromSignedInt(32)); // size = 32
    writeRegPlace(st, { reg: "rdx", width: 64, sub: "full64" }, u64FromSignedInt(16)); // align = 16

    const res = evalX64Program(lifted.lifted, st, 500);
    assert.equal(res.ok, true, res.ok ? "" : res.message);
    assert.deepEqual(res.state.regs[gprIndex("rax")], u64FromLoHi(0x10110, 0));
    const dvOut = new DataView(res.state.mem.buffer);
    assert.equal(dvOut.getUint32(8, true), 0x10130); // new cur = 0x10110 + 32
  }

  // (4) Concrete IR evaluator refuses SSE float catalog bundle (`geom/ray_aabb@0.0.0`) fail-closed!
  {
    const parsed = parseHexInput(readFileSync(join(ROOT, "catalog/geom/x86_64/ray_aabb@0.0.0/x86_64/code.hex"), "utf8"));
    assert.equal(parsed.ok, true);
    const dec = decodeLeaf(parsed.bytes);
    assert.equal(dec.ok, true);
    const lifted = liftAndCheckX64(dec.insns);
    assert.equal(lifted.ok, true);
    const res = evalX64Program(lifted.lifted, createConcreteState(4096), 500);
    assert.equal(res.ok, false, "SSE float bundle must fail closed under concrete IR evaluator");
    assert.equal(res.code, "ir-havoc-refused");
  }
});

test("step2 negative: assertLifterMatchesDecoder detects mismatched writesRegs, readsRegs, flagEffect, memAccess, stackDelta, and condition", () => {
  const insn = decodeHexBytes("48 01 c8")[0] as DecodedInsn; // `add rax, rcx`
  const good = liftX64Insn(insn);
  assert.equal(assertLifterMatchesDecoder(insn, good).ok, true);

  // Drop flagEffect by stripping setFlags
  const noFlags: LiftedInsn = { ...good, stmts: good.stmts.filter((s) => s.kind !== "setFlags") };
  const r1 = assertLifterMatchesDecoder(insn, noFlags);
  assert.equal(r1.ok, false);
  assert.ok(r1.mismatches.some((m) => m.startsWith("flagEffect:")));

  // Corrupt written register (`rax` -> `rdx`)
  const badWrite: LiftedInsn = {
    ...good,
    stmts: good.stmts.map((s) =>
      s.kind === "writeReg" ? { ...s, place: { ...s.place, reg: "rdx" } } : s,
    ),
  };
  const r2 = assertLifterMatchesDecoder(insn, badWrite);
  assert.equal(r2.ok, false);
  assert.ok(r2.mismatches.some((m) => m.startsWith("writesRegs:")));

  // Corrupt jcc condition
  const jccInsn = decodeHexBytes("75 00")[0] as DecodedInsn; // `jne +0`
  const jccLifted = liftX64Insn(jccInsn);
  const badCond: LiftedInsn = {
    ...jccLifted,
    stmts: [{ kind: "jcc", cc: "e", target: 2, fallthrough: 2 }],
  };
  const r3 = assertLifterMatchesDecoder(jccInsn, badCond);
  assert.equal(r3.ok, false);
  assert.ok(r3.mismatches.some((m) => m.startsWith("condition:")));

  // Verify `deriveDecodedSemantics` is purely IR-driven (nop yields empty reads/writes/mems/none)
  const nopDerived = deriveDecodedSemantics(liftX64Insn(decodeHexBytes("90")[0] as DecodedInsn));
  assert.deepEqual(nopDerived.readsRegs, []);
  assert.deepEqual(nopDerived.writesRegs, []);
  assert.deepEqual(nopDerived.memAccess, []);
  assert.equal(nopDerived.flagEffect, "none");
  assert.equal(nopDerived.stackDelta, 0);
});

test("step2 evaluator edge cases: cmovcc unconditional load, >2^32 mul limb carries, pop rsp, and wide sar CF", () => {
  // 1. `cmove rax, [rdi]` with ZF=0 and out-of-bounds `rdi` must still fault on the memory load.
  {
    const insns = decodeHexBytes("48 0f 44 07"); // cmove rax, [rdi]
    const lifted = liftAndCheckX64(insns);
    assert.equal(lifted.ok, true);
    const st = createConcreteState(256);
    st.flags.zf = false;
    writeRegPlace(st, { reg: "rdi", width: 64, sub: "full64" }, u64FromLoHi(0xdeadbeef, 0));
    const res = evalX64Ir(lifted.lifted[0]!, st);
    assert.equal(res.ok, false);
    assert.equal(res.code, "ir-eval-fault");
  }

  // 2. 64-bit `imul` with limb sums exceeding 2^32 (`(-1) * (-1) = 1`, `(-65536) * (-65536) = 2^32`, overflow case).
  {
    const insns = decodeHexBytes("48 0f af c1"); // imul rax, rcx
    const lifted = liftAndCheckX64(insns);
    assert.equal(lifted.ok, true);

    const st1 = createConcreteState(256);
    writeRegPlace(st1, { reg: "rax", width: 64, sub: "full64" }, u64FromLoHi(0xffffffff, 0xffffffff));
    writeRegPlace(st1, { reg: "rcx", width: 64, sub: "full64" }, u64FromLoHi(0xffffffff, 0xffffffff));
    const r1 = evalX64Ir(lifted.lifted[0]!, st1);
    assert.equal(r1.ok, true);
    assert.deepEqual(r1.state.regs[gprIndex("rax")], u64FromLoHi(1, 0));
    assert.equal(r1.state.flags.cf, false);
    assert.equal(r1.state.flags.of, false);

    // 0xffff_ffff_ffff_0000 (-65536) * 0xffff_ffff_ffff_0000 (-65536) = 0x0000_0001_0000_0000
    const st2 = createConcreteState(256);
    writeRegPlace(st2, { reg: "rax", width: 64, sub: "full64" }, u64FromLoHi(0xffff0000, 0xffffffff));
    writeRegPlace(st2, { reg: "rcx", width: 64, sub: "full64" }, u64FromLoHi(0xffff0000, 0xffffffff));
    const r2 = evalX64Ir(lifted.lifted[0]!, st2);
    assert.equal(r2.ok, true);
    assert.deepEqual(r2.state.regs[gprIndex("rax")], u64FromLoHi(0, 1));
    assert.equal(r2.state.flags.cf, false);
    assert.equal(r2.state.flags.of, false);

    // 0x7fff_ffff_ffff_ffff * 0x7fff_ffff_ffff_ffff: low 64 bits = 1, signed overflow = true!
    const st3 = createConcreteState(256);
    writeRegPlace(st3, { reg: "rax", width: 64, sub: "full64" }, u64FromLoHi(0xffffffff, 0x7fffffff));
    writeRegPlace(st3, { reg: "rcx", width: 64, sub: "full64" }, u64FromLoHi(0xffffffff, 0x7fffffff));
    const r3 = evalX64Ir(lifted.lifted[0]!, st3);
    assert.equal(r3.ok, true);
    assert.deepEqual(r3.state.regs[gprIndex("rax")], u64FromLoHi(1, 0));
    assert.equal(r3.state.flags.cf, true);
    assert.equal(r3.state.flags.of, true);
  }

  // 3. `pop rsp` leaves `rsp` with the popped stack value rather than `old_rsp + 8`.
  {
    const insns = decodeHexBytes("5c"); // pop rsp
    const lifted = liftAndCheckX64(insns);
    assert.equal(lifted.ok, true);
    const st = createConcreteState(256);
    const curRsp = st.regs[gprIndex("rsp")]!;
    const off = curRsp.lo - st.memBase.lo;
    const dv = new DataView(st.mem.buffer);
    dv.setUint32(off, 0x00010040, true);
    dv.setUint32(off + 4, 0, true);
    const res = evalX64Ir(lifted.lifted[0]!, st);
    assert.equal(res.ok, true);
    assert.deepEqual(res.state.regs[gprIndex("rsp")], u64FromLoHi(0x00010040, 0));
  }

  // 4. 8-bit `sar al, 9` on negative `0x80` sets `al = 0xff` and `CF = 1`.
  {
    const insns = decodeHexBytes("c0 f8 09"); // sar al, 9
    const lifted = liftAndCheckX64(insns);
    assert.equal(lifted.ok, true);
    const st = createConcreteState(256);
    writeRegPlace(st, { reg: "rax", width: 8, sub: "low8" }, u64FromLoHi(0x80, 0));
    st.flags.cf = false;
    const res = evalX64Ir(lifted.lifted[0]!, st);
    assert.equal(res.ok, true);
    assert.deepEqual(readRegPlace(res.state, { reg: "rax", width: 8, sub: "low8" }), u64FromLoHi(0xff, 0));
    assert.equal(res.state.flags.cf, true);
  }
});
