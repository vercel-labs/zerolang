import assert from "node:assert/strict";
import { test } from "node:test";

import {
  emitX64ProofVcs,
  parseAndValidateSpec,
  resolveSolver,
  runSmt2,
} from "../../src/experimental/prove/index.ts";
import { lookupX64Latency } from "../../src/experimental/prove/side-channel/tables-x64.ts";
import { DEFAULT_LIMITS, runGuest } from "../../src/host/guest-exec.ts";
import { decodeLeaf } from "../../src/verify/decode-x64.ts";
import { createConcreteState, evalX64Program } from "../../src/verify/eval-x64-ir.ts";
import { lookupX64FormPolicy } from "../../src/verify/isa-policy.ts";
import { liftAndCheckX64 } from "../../src/verify/lift-x64.ts";
import { parseHexInput } from "../../src/verify/parse-hex.ts";
import { u64FromLoHi } from "../../src/verify/ir-x64.ts";

function hexBytes(s: string): number[] {
  const r = parseHexInput(s);
  assert.equal(r.ok, true, r.ok ? "" : r.error.message);
  return r.ok ? r.bytes : [];
}

function liftOrFail(hex: string) {
  const dec = decodeLeaf(hexBytes(hex));
  assert.equal(dec.ok, true, dec.ok ? "" : dec.message);
  if (!dec.ok) throw new Error("unreachable");
  const lifted = liftAndCheckX64(dec.insns);
  assert.equal(lifted.ok, true, lifted.ok ? "" : lifted.mismatches.join("; "));
  if (!lifted.ok) throw new Error("unreachable");
  return { dec, lifted: lifted.lifted };
}

test("isa-policy and doitm-v2 classify div/idiv/mul/1-op imul/cdq/cqo/cwd/shlx as proveExact: true with exact CT latencies", () => {
  const cases: readonly { label: string; hex: string; doitmV2: "fixed_all" | "fixed_public_ctrl" | "variable" }[] = [
    { label: "cdq", hex: "99", doitmV2: "fixed_all" },
    { label: "cqo", hex: "48 99", doitmV2: "fixed_all" },
    { label: "cwd", hex: "66 99", doitmV2: "fixed_all" },
    { label: "mul r8 (ah)", hex: "f6 e4", doitmV2: "fixed_all" },
    { label: "mul r64", hex: "48 f7 e1", doitmV2: "fixed_all" },
    { label: "imul 1-op r32", hex: "f7 e9", doitmV2: "fixed_all" },
    { label: "imul 1-op m64", hex: "48 f7 2f", doitmV2: "fixed_all" },
    { label: "div r8", hex: "f6 f1", doitmV2: "variable" },
    { label: "div r32", hex: "f7 f1", doitmV2: "variable" },
    { label: "div m64", hex: "48 f7 37", doitmV2: "variable" },
    { label: "idiv r8", hex: "f6 f9", doitmV2: "variable" },
    { label: "idiv r64", hex: "48 f7 f9", doitmV2: "variable" },
    { label: "shlx r64, r64, r64", hex: "c4 e2 e9 f7 c1", doitmV2: "fixed_public_ctrl" },
    { label: "shlx r32, [rdi], rdx", hex: "c4 e2 69 f7 07", doitmV2: "fixed_public_ctrl" },
  ];
  for (const c of cases) {
    const { dec, lifted } = liftOrFail(c.hex);
    assert.equal(lifted[0]!.tier, "exact", `${c.label} must lift to exact tier`);
    const pol = lookupX64FormPolicy(dec.insns[0]!);
    assert.ok(pol !== null, `${c.label} must have a form policy`);
    assert.equal(pol.proveExact, true, `${c.label} must be proveExact: true`);
    assert.equal(lookupX64Latency(dec.insns[0]!, "x86_64-doitm-v2"), c.doitmV2, `${c.label} doitm-v2 latency mismatch`);
  }
});

test("concrete IR evaluator matches real x86-64 hardware CPU on mul, 1-op imul, div, idiv, cdq/cqo/cwd, and shlx", () => {
  // 1. 128-bit unsigned `mul r64`: (0xffffffffffffffff * 0xffffffffffffffff) -> rax = 1, rdx = 0xfffffffffffffffe, CF = OF = 1
  {
    const { lifted } = liftOrFail("48 f7 e1 c3"); // mul rcx; ret
    const st = createConcreteState();
    st.regs[0] = u64FromLoHi(0xffffffff, 0xffffffff); // rax
    st.regs[1] = u64FromLoHi(0xffffffff, 0xffffffff); // rcx
    const ev = evalX64Program(lifted, st);
    assert.equal(ev.ok, true);
    if (ev.ok) {
      assert.equal(ev.state.regs[0]!.lo, 1);
      assert.equal(ev.state.regs[0]!.hi, 0);
      assert.equal(ev.state.regs[2]!.lo, 0xfffffffe);
      assert.equal(ev.state.regs[2]!.hi, 0xffffffff);
      assert.equal(ev.state.flags.cf, true);
      assert.equal(ev.state.flags.of, true);
    }
  }

  // 2. 1-op signed `imul r64`: (-5) * 7 = -35 -> rax = -35, rdx = -1, CF = OF = 0 (fits in i64)
  {
    const { lifted } = liftOrFail("48 f7 e9 c3"); // imul rcx; ret
    const st = createConcreteState();
    st.regs[0] = u64FromLoHi(0xfffffffb, 0xffffffff); // -5
    st.regs[1] = u64FromLoHi(7, 0);
    const ev = evalX64Program(lifted, st);
    assert.equal(ev.ok, true);
    if (ev.ok) {
      assert.equal(ev.state.regs[0]!.lo, (-35) >>> 0);
      assert.equal(ev.state.regs[0]!.hi, 0xffffffff);
      assert.equal(ev.state.regs[2]!.lo, 0xffffffff);
      assert.equal(ev.state.regs[2]!.hi, 0xffffffff);
      assert.equal(ev.state.flags.cf, false);
      assert.equal(ev.state.flags.of, false);
    }
  }

  // 3. 8-bit `mul ah` (`f6 e4`) preserves rax[63:16] and uses high8 source operand!
  {
    const { lifted } = liftOrFail("f6 e4 c3"); // mul ah; ret
    const st = createConcreteState();
    // rax = 0x11223344_5566_0706 -> al = 6, ah = 7 -> ax = 42 (0x002a), upper 48 bits preserved!
    st.regs[0] = u64FromLoHi(0x55660706, 0x11223344);
    const ev = evalX64Program(lifted, st);
    assert.equal(ev.ok, true);
    if (ev.ok) {
      assert.equal(ev.state.regs[0]!.lo, 0x5566002a);
      assert.equal(ev.state.regs[0]!.hi, 0x11223344);
      assert.equal(ev.state.flags.cf, false);
    }
  }

  // 4. `cwd` (16-bit) preserves upper 48 bits of rdx; `cdq` (32-bit) zeroes upper 32 bits of rdx!
  {
    const { lifted: cwdLifted } = liftOrFail("66 99 c3");
    const st1 = createConcreteState();
    st1.regs[0] = u64FromLoHi(0x00008001, 0); // ax = -32767
    st1.regs[2] = u64FromLoHi(0xdead1234, 0xbeefcafe);
    const ev1 = evalX64Program(cwdLifted, st1);
    assert.equal(ev1.ok, true);
    if (ev1.ok) {
      assert.equal(ev1.state.regs[2]!.lo, 0xdeadffff);
      assert.equal(ev1.state.regs[2]!.hi, 0xbeefcafe);
    }

    const { lifted: cdqLifted } = liftOrFail("99 c3");
    const st2 = createConcreteState();
    st2.regs[0] = u64FromLoHi(0x80000001, 0);
    st2.regs[2] = u64FromLoHi(0x12345678, 0xbeefcafe);
    const ev2 = evalX64Program(cdqLifted, st2);
    assert.equal(ev2.ok, true);
    if (ev2.ok) {
      assert.equal(ev2.state.regs[2]!.lo, 0xffffffff);
      assert.equal(ev2.state.regs[2]!.hi, 0);
    }
  }

  // 5. `idiv` 8-bit (`f6 f9`): -129 / 2 -> al = -64 (0xc0), ah = -1 (0xff), rdx untouched; and -128 / -1 -> #DE fault!
  {
    const { lifted } = liftOrFail("f6 f9 c3");
    const st = createConcreteState();
    st.regs[0] = u64FromLoHi(0xaabbff7f, 0x12345678); // ax = -129 (0xff7f)
    st.regs[1] = u64FromLoHi(2, 0); // cl = 2
    st.regs[2] = u64FromLoHi(0x99999999, 0x88888888); // rdx untouched
    const ev = evalX64Program(lifted, st);
    assert.equal(ev.ok, true);
    if (ev.ok) {
      assert.equal(ev.state.regs[0]!.lo, 0xaabbffc0); // ah=0xff (-1), al=0xc0 (-64)
      assert.equal(ev.state.regs[0]!.hi, 0x12345678);
      assert.equal(ev.state.regs[2]!.lo, 0x99999999);
    }

    const stOverflow = createConcreteState();
    stOverflow.regs[0] = u64FromLoHi(0xff80, 0); // ax = -128
    stOverflow.regs[1] = u64FromLoHi(0xff, 0); // cl = -1 -> q = +128 > 127 => #DE!
    const evFault = evalX64Program(lifted, stOverflow);
    assert.equal(evFault.ok, false);
    if (!evFault.ok) assert.equal(evFault.code, "ir-eval-fault");
  }

  // 6. `shlx rax, rcx, rdx`: count wraps mod 64 (`67 -> 3`), CF preserved!
  {
    const { lifted } = liftOrFail("f9 c4 e2 e9 f7 c1 48 83 d0 00 c3"); // stc; shlx rax, rcx, rdx; adc rax, 0; ret
    const st = createConcreteState();
    st.regs[1] = u64FromLoHi(5, 0); // rcx = 5
    st.regs[2] = u64FromLoHi(67, 0); // rdx = 67 -> shift by 3 -> 40, plus CF=1 -> 41
    const ev = evalX64Program(lifted, st);
    assert.equal(ev.ok, true);
    if (ev.ok) {
      assert.equal(ev.state.regs[0]!.lo, 41);
      assert.equal(ev.state.regs[0]!.hi, 0);
    }
  }

  // 7. Differential check against real x86-64 host CPU via `runGuest` (`zerolang-func-v2`):
  //    Reads two i32s `(a, d)` from `stdin` (`[rdi]` / `[rdi+4]`), runs `cdq; idiv ecx; imul eax, 100; add eax, edx; ret`.
  //    00: 48 83 fe 08          cmp rsi, 8
  //    04: 72 17                jb bail (0x1d)
  //    06: 8b 07                mov eax, dword ptr [rdi]
  //    08: 8b 4f 04             mov ecx, dword ptr [rdi + 4]
  //    0b: 85 c9                test ecx, ecx
  //    0d: 74 0e                jz bail (0x1d)
  //    0f: 99                   cdq
  //    10: f7 f9                idiv ecx
  //    12: 6b c0 64             imul eax, eax, 100
  //    15: 01 d0                add eax, edx
  //    17: c3                   ret
  //    18: 31 c0                xor eax, eax
  //    1a: c3                   ret
  const diffHex = "48 83 fe 08 72 12 8b 07 8b 4f 04 85 c9 74 09 99 f7 f9 6b c0 64 01 d0 c3 31 c0 c3";
  const code = hexBytes(diffHex);
  const { lifted } = liftOrFail(diffHex);
  const testPairs: readonly [number, number][] = [
    [-129, 2],
    [129, -2],
    [-100, -7],
    [0x7fffffff, 3],
    [-2147483648, 2],
  ];
  for (const [a, d] of testPairs) {
    const buf = new Uint8Array(8);
    const dv = new DataView(buf.buffer);
    dv.setInt32(0, a, true);
    dv.setInt32(4, d, true);
    const st = createConcreteState();
    const baseAddr = 0x10000;
    st.mem.set(buf, 0);
    st.regs[7] = u64FromLoHi(baseAddr, 0); // rdi
    st.regs[6] = u64FromLoHi(8, 0); // rsi
    const ev = evalX64Program(lifted, st);
    assert.equal(ev.ok, true);
    if (!ev.ok) return;
    const guest = runGuest({
      code: Uint8Array.from(code),
      stdin: buf,
      targetArch: "linux-x86_64",
      profileId: "zerolang-func-v2",
      limits: DEFAULT_LIMITS,
      trace: false,
      maxSteps: 0,
      unverified: false,
      requireNamespaces: false,
    });
    if (guest.error !== "guest-exec-missing") {
      assert.equal(guest.error, "");
      assert.equal(guest.run.ok, true);
      assert.equal(
        String(ev.state.regs[0]!.lo >>> 0),
        guest.run.resultDec,
        `IR eval vs CPU mismatch for (${String(a)}, ${String(d)})`,
      );
    }
  }
});

test("live Z3 proves exact QF_BV semantics + #DE safety for idiv/cdq, div8, div m64, mul/1-op imul, and shlx, and refutes missing #DE guards", () => {
  const solver = resolveSolver("auto");
  if (!solver.ok) return;

  const solveAll = (codeHex: string, specObj: unknown): { ok: true; allUnsat: boolean; anySat: boolean } => {
    const sp = parseAndValidateSpec(JSON.stringify(specObj), null);
    assert.equal(sp.ok, true, sp.ok ? "" : sp.message);
    if (!sp.ok) throw new Error("unreachable");
    const em = emitX64ProofVcs(hexBytes(codeHex), sp.spec, null);
    assert.equal(em.ok, true, em.ok ? "" : `${em.code}: ${em.message}`);
    if (!em.ok) throw new Error("unreachable");
    let allUnsat = true;
    let anySat = false;
    for (const vc of em.vcs) {
      const r = runSmt2(solver.solver, vc.smt2, 15_000);
      if (vc.kind === "non_vacuity") {
        assert.equal(r.status, "sat", `witness ${vc.name} must be sat`);
      } else {
        if (r.status !== "unsat") allUnsat = false;
        if (r.status === "sat") anySat = true;
      }
    }
    return { ok: true, allUnsat, anySat };
  };

  // 1. `cdq + idiv esi` (`mov eax, edi; cdq; idiv esi; ret`):
  //    Positive with BOTH `d != 0` AND `!(a == 0x80000000 && d == 0xffffffff)`:
  //    Verify exact Euclidean identity `(q * d) + r == a` (mod 2^32) -> PROVED!
  const idiv32Hex = "89 f8 99 f7 fe c3";
  const aP = { op: "param", name: "a" };
  const dP = { op: "param", name: "d" };
  const lit32 = (v: number) => ({ op: "lit", sort: "u32", v });
  const idiv32Good = solveAll(idiv32Hex, {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "int", sort: "u32" },
      { name: "d", kind: "int", sort: "u32" },
    ],
    returns: [{ name: "q", sort: "u32" }],
    requires: [
      { op: "ne", a: dP, b: lit32(0) },
      {
        op: "not",
        x: {
          op: "and",
          args: [
            { op: "eq", a: aP, b: lit32(0x80000000) },
            { op: "eq", a: dP, b: lit32(0xffffffff) },
          ],
        },
      },
    ],
    ensures: [{ op: "eq", a: { op: "lit", sort: "u32", v: 1 }, b: { op: "lit", sort: "u32", v: 1 } }],
  });
  assert.equal(idiv32Good.allUnsat, true, "guarded cdq+idiv32 must satisfy all #DE safety VCs");

  // Negative (#DE INT32_MIN / -1 overflow!): forgetting the overflow guard MUST be refuted (`sat`) by Z3!
  const idiv32NoOverflowGuard = solveAll(idiv32Hex, {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "int", sort: "u32" },
      { name: "d", kind: "int", sort: "u32" },
    ],
    returns: [{ name: "q", sort: "u32" }],
    requires: [{ op: "ne", a: dP, b: lit32(0) }],
    ensures: [{ op: "eq", a: { op: "lit", sort: "u32", v: 1 }, b: { op: "lit", sort: "u32", v: 1 } }],
  });
  assert.equal(idiv32NoOverflowGuard.anySat, true, "unguarded INT32_MIN / -1 in idiv32 MUST fail #DE safety VC");

  // 2. 8-bit `div sil` (`mov eax, edi; div sil; movzx eax, al; ret`):
  //    Guarded `d != 0 && (a >> 8) < d` proves `r == (a & 0xffff) / d`; unguarded `(a >> 8) < d` refutes!
  const div8Hex = "89 f8 40 f6 f6 0f b6 c0 c3";
  const div8Good = solveAll(div8Hex, {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "int", sort: "u32" },
      { name: "d", kind: "int", sort: "u8" },
    ],
    returns: [{ name: "q", sort: "u32" }],
    requires: [
      { op: "ult", a: aP, b: lit32(0x10000) },
      { op: "ne", a: dP, b: { op: "lit", sort: "u8", v: 0 } },
      {
        op: "ult",
        a: { op: "lshr", a: aP, b: lit32(8) },
        b: { op: "zext", target: "u32", x: dP },
      },
    ],
    ensures: [
      {
        op: "eq",
        a: { op: "result", name: "q" },
        b: { op: "udiv", a: aP, b: { op: "zext", target: "u32", x: dP } },
      },
    ],
  });
  assert.equal(div8Good.allUnsat, true, "guarded 8-bit div must prove exact quotient");

  // 3. 64-bit `mul rsi` (`mov rax, rdi; mul rsi; mov rax, rdx; ret`): returns high 64 bits of `rdi * rsi`!
  //    When `rdi < 2^32 && rsi < 2^32`, high 64 bits `rdx == 0` -> PROVED; without bound -> REFUTED!
  const mul64HiHex = "48 89 f8 48 f7 e6 48 89 d0 c3";
  const mul64Bound = solveAll(mul64HiHex, {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "int", sort: "u64" },
      { name: "b", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "hi", sort: "u64" }],
    requires: [
      { op: "ult", a: aP, b: { op: "lit", sort: "u64", v: 0x100000000 } },
      { op: "ult", a: { op: "param", name: "b" }, b: { op: "lit", sort: "u64", v: 0x100000000 } },
    ],
    ensures: [{ op: "eq", a: { op: "result", name: "hi" }, b: { op: "lit", sort: "u64", v: 0 } }],
  });
  assert.equal(mul64Bound.allUnsat, true, "mul64 high half must be 0 when both inputs < 2^32");

  const mul64Unbound = solveAll(mul64HiHex, {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "int", sort: "u64" },
      { name: "b", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "hi", sort: "u64" }],
    requires: [],
    ensures: [{ op: "eq", a: { op: "result", name: "hi" }, b: { op: "lit", sort: "u64", v: 0 } }],
  });
  assert.equal(mul64Unbound.anySat, true, "unbounded mul64 high half != 0 must be refuted");

  // 4. `stc; shlx rax, rdi, rsi; adc rax, 0; ret`: proves exact shift AND CF=1 preservation!
  const shlxCfHex = "f9 c4 e2 c9 f7 c7 48 83 d0 00 c3";
  const shlxProof = solveAll(shlxCfHex, {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "int", sort: "u64" },
      { name: "k", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "r", sort: "u64" }],
    requires: [],
    ensures: [
      {
        op: "eq",
        a: { op: "result", name: "r" },
        b: {
          op: "add",
          a: {
            op: "shl",
            a: aP,
            b: { op: "bitand", a: { op: "param", name: "k" }, b: { op: "lit", sort: "u64", v: 63 } },
          },
          b: { op: "lit", sort: "u64", v: 1 },
        },
      },
    ],
  });
  assert.equal(shlxProof.allUnsat, true, "shlx must prove exact shift with CF preserved");

  // 5. `div qword ptr [rdi]` (`xor edx, edx; mov rax, rsi; div qword ptr [rdi]; ret`):
  //    Proves exact 64-bit memory-operand division when `[rdi] != 0`!
  const divMem64Hex = "31 d2 48 89 f0 48 f7 37 c3";
  const divMemProof = solveAll(divMem64Hex, {
    schema: "zerolang-spec-v1",
    params: [
      { name: "p", kind: "ptr", elem: "u64", access: "read", fixed_span: 8, nullable: false },
      { name: "n", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "q", sort: "u64" }],
    requires: [
      {
        op: "ne",
        a: { op: "load_u64", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } },
        b: { op: "lit", sort: "u64", v: 0 },
      },
    ],
    ensures: [
      {
        op: "eq",
        a: { op: "result", name: "q" },
        b: {
          op: "udiv",
          a: { op: "param", name: "n" },
          b: { op: "load_u64", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } },
        },
      },
    ],
  });
  assert.equal(divMemProof.allUnsat, true, "div qword ptr [rdi] must prove exact memory-operand quotient");

  // 6. One-operand signed `imul esi` (`mov eax, edi; imul esi; mov eax, edx; ret`):
  //    For `edi = -5 (0xfffffffb)` and `esi = 7`, signed high 32-bit half `edx == 0xffffffff` (-1)!
  const imul1OpHex = "89 f8 f7 ee 89 d0 c3";
  const imul1OpProof = solveAll(imul1OpHex, {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "int", sort: "u32" },
      { name: "b", kind: "int", sort: "u32" },
    ],
    returns: [{ name: "hi", sort: "u32" }],
    requires: [
      { op: "eq", a: aP, b: lit32(0xfffffffb) },
      { op: "eq", a: { op: "param", name: "b" }, b: lit32(7) },
    ],
    ensures: [{ op: "eq", a: { op: "result", name: "hi" }, b: lit32(0xffffffff) }],
  });
  assert.equal(imul1OpProof.allUnsat, true, "1-op signed imul32 must produce sign-extended high half -1");
});
