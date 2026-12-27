import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { test } from "node:test";
import { X86_64_ARCH } from "../../src/arch/descriptor.ts";
import { parseJson } from "../../src/catalog/json.ts";
import { validateContract } from "../../src/catalog/schema.ts";
import {
  emitX64ProofVcs,
  parseAndValidateSpec,
  resolveSolver,
  runSmt2,
  verifySideChannelX64,
  type CtModelId,
} from "../../src/experimental/prove/index.ts";
type ProofSpec = Parameters<typeof emitX64ProofVcs>[1];
import { runGuest, DEFAULT_LIMITS } from "../../src/host/guest-exec.ts";
import { crossCheck } from "../../src/verify/cross-check.ts";
import { decodeLeaf } from "../../src/verify/decode-x64.ts";
import { createConcreteState, evalX64Program } from "../../src/verify/eval-x64-ir.ts";
import { u64FromLoHi } from "../../src/verify/ir-x64.ts";
import { maxRequiredCpuLevel } from "../../src/verify/isa-policy.ts";
import { gprIndex, SIMD_PROFILE, SSE4_PROFILE } from "../../src/verify/isa-profile.ts";
import { assertLifterMatchesDecoder, liftX64Insn } from "../../src/verify/lift-x64.ts";
import { verifyLeaf, verifyLeafWithStates } from "../../src/verify/index.ts";
import { parseHexInput } from "../../src/verify/parse-hex.ts";

function hexBytes(hex: string): number[] {
  const parsed = parseHexInput(hex);
  assert.equal(parsed.ok, true, `bad hex: ${hex}`);
  return parsed.bytes;
}

const HAS_SOLVER = resolveSolver("auto").ok;
const REQUIRE_Z3 = process.env["ZERO_REQUIRE_Z3"] === "1";

function proveAllVcs(code: readonly number[], spec: ProofSpec): { emittedCount: number; allUnsat: boolean; refuted: boolean } {
  const emitted = emitX64ProofVcs(code, spec, null, false, true);
  assert.equal(emitted.ok, true, emitted.ok ? "" : `${emitted.code}: ${emitted.message}`);
  const proofVcs = emitted.vcs.filter((v) => v.kind === "proof");
  assert.ok(proofVcs.length > 0, "expected at least one proof VC");
  const solver = resolveSolver("auto");
  if (!solver.ok) {
    if (REQUIRE_Z3) {
      assert.fail("ZERO_REQUIRE_Z3=1 but no SMT solver is available");
    }
    return { emittedCount: proofVcs.length, allUnsat: false, refuted: false };
  }
  let allUnsat = true;
  let refuted = false;
  for (const vc of proofVcs) {
    const res = runSmt2(solver.solver, vc.smt2, 30000);
    if (res.status === "sat") {
      allUnsat = false;
      refuted = true;
    } else if (res.status !== "unsat") {
      allUnsat = false;
    }
  }
  return { emittedCount: proofVcs.length, allUnsat, refuted };
}

test("SSE3/SSSE3/SSE4.1/SSE4.2/crc32 decode in lockstep between primary and oracle, lift cleanly, and gate on zerolang-sse4-v1", () => {
  const fixtures: readonly { name: string; hex: string; exact: boolean; align16Mem: boolean }[] = [
    { name: "lddqu xmm0, [rdi]", hex: "f2 0f f0 07 c3", exact: true, align16Mem: false },
    { name: "movddup xmm0, xmm1", hex: "f2 0f 12 c1 c3", exact: false, align16Mem: false },
    { name: "movsldup xmm0, xmm1", hex: "f3 0f 12 c1 c3", exact: false, align16Mem: false },
    { name: "movshdup xmm0, xmm1", hex: "f3 0f 16 c1 c3", exact: false, align16Mem: false },
    { name: "pshufb xmm0, xmm1", hex: "66 0f 38 00 c1 c3", exact: true, align16Mem: false },
    { name: "pshufb xmm0, [rdi]", hex: "66 0f 38 00 07 c3", exact: true, align16Mem: true },
    { name: "palignr xmm0, xmm1, 4", hex: "66 0f 3a 0f c1 04 c3", exact: true, align16Mem: false },
    { name: "pblendw xmm0, xmm1, 0xaa", hex: "66 0f 3a 0e c1 aa c3", exact: false, align16Mem: false },
    { name: "ptest xmm0, xmm1", hex: "66 0f 38 17 c1 c3", exact: true, align16Mem: false },
    { name: "pabsb xmm0, xmm1", hex: "66 0f 38 1c c1 c3", exact: false, align16Mem: false },
    { name: "pabsw xmm0, xmm1", hex: "66 0f 38 1d c1 c3", exact: false, align16Mem: false },
    { name: "pabsd xmm0, xmm1", hex: "66 0f 38 1e c1 c3", exact: false, align16Mem: false },
    { name: "phaddw xmm0, xmm1", hex: "66 0f 38 01 c1 c3", exact: false, align16Mem: false },
    { name: "phaddd xmm0, xmm1", hex: "66 0f 38 02 c1 c3", exact: false, align16Mem: false },
    { name: "pmaddubsw xmm0, xmm1", hex: "66 0f 38 04 c1 c3", exact: false, align16Mem: false },
    { name: "phsubw xmm0, xmm1", hex: "66 0f 38 05 c1 c3", exact: false, align16Mem: false },
    { name: "phsubd xmm0, xmm1", hex: "66 0f 38 06 c1 c3", exact: false, align16Mem: false },
    { name: "psignb xmm0, xmm1", hex: "66 0f 38 08 c1 c3", exact: false, align16Mem: false },
    { name: "psignw xmm0, xmm1", hex: "66 0f 38 09 c1 c3", exact: false, align16Mem: false },
    { name: "psignd xmm0, xmm1", hex: "66 0f 38 0a c1 c3", exact: false, align16Mem: false },
    { name: "pcmpeqq xmm0, xmm1", hex: "66 0f 38 29 c1 c3", exact: true, align16Mem: false },
    { name: "packusdw xmm0, xmm1", hex: "66 0f 38 2b c1 c3", exact: true, align16Mem: false },
    { name: "pmovsxbw xmm0, [rdi]", hex: "66 0f 38 20 07 c3", exact: false, align16Mem: false },
    { name: "pmovzxwd xmm0, [rdi]", hex: "66 0f 38 33 07 c3", exact: true, align16Mem: false },
    { name: "pcmpgtq xmm0, xmm1", hex: "66 0f 38 37 c1 c3", exact: true, align16Mem: false },
    { name: "pminsb xmm0, xmm1", hex: "66 0f 38 38 c1 c3", exact: true, align16Mem: false },
    { name: "pminsd xmm0, xmm1", hex: "66 0f 38 39 c1 c3", exact: true, align16Mem: false },
    { name: "pminuw xmm0, xmm1", hex: "66 0f 38 3a c1 c3", exact: true, align16Mem: false },
    { name: "pminud xmm0, xmm1", hex: "66 0f 38 3b c1 c3", exact: true, align16Mem: false },
    { name: "pmaxsb xmm0, xmm1", hex: "66 0f 38 3c c1 c3", exact: true, align16Mem: false },
    { name: "pmaxsd xmm0, xmm1", hex: "66 0f 38 3d c1 c3", exact: true, align16Mem: false },
    { name: "pmaxuw xmm0, xmm1", hex: "66 0f 38 3e c1 c3", exact: true, align16Mem: false },
    { name: "pmaxud xmm0, xmm1", hex: "66 0f 38 3f c1 c3", exact: true, align16Mem: false },
    { name: "pmulld xmm0, xmm1", hex: "66 0f 38 40 c1 c3", exact: true, align16Mem: false },
    { name: "crc32 eax, sil", hex: "f2 40 0f 38 f0 c6 c3", exact: true, align16Mem: false },
    { name: "crc32 eax, si", hex: "66 f2 0f 38 f1 c6 c3", exact: true, align16Mem: false },
    { name: "crc32 eax, esi", hex: "f2 0f 38 f1 c6 c3", exact: true, align16Mem: false },
    { name: "crc32 rax, rsi", hex: "f2 48 0f 38 f1 c6 c3", exact: true, align16Mem: false },
    { name: "crc32 rax, qword ptr [rdi]", hex: "f2 48 0f 38 f1 07 c3", exact: true, align16Mem: false },
  ];

  for (const fx of fixtures) {
    const bytes = hexBytes(fx.hex);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true, `${fx.name}: decode failed`);
    const xc = crossCheck(bytes, dec.insns);
    assert.equal(xc.ok, true, `${fx.name}: primary/oracle disagreement`);
    assert.equal(maxRequiredCpuLevel(dec.insns, X86_64_ARCH.id), "x86-64-v2", `${fx.name}: cpu level`);
    const insn = dec.insns[0]!;
    const lifted = liftX64Insn(insn);
    assert.equal(lifted.tier, fx.exact ? "exact" : "havoc", `${fx.name}: tier`);
    const match = assertLifterMatchesDecoder(insn, lifted);
    assert.equal(match.ok, true, `${fx.name}: lifter metadata mismatch`);
    if (fx.align16Mem) {
      assert.equal(insn.memAccess[0]?.requiredAlign, 16, `${fx.name}: must require 16-byte alignment`);
    } else if (insn.memAccess.length > 0) {
      assert.equal(insn.memAccess[0]?.requiredAlign, 1, `${fx.name}: unaligned load must have requiredAlign=1`);
    }
  }

  // Negative decoding cases: `lddqu xmm0, xmm1` (#UD) and `66 f2 0f 38 f0` (invalid 66 on crc32 r/m8)
  const badLddqu = decodeLeaf(hexBytes("f2 0f f0 c1 c3"));
  assert.equal(badLddqu.ok, false, "lddqu reg-reg must be rejected");
  const badCrc66 = decodeLeaf(hexBytes("66 f2 0f 38 f0 c6 c3"));
  assert.equal(badCrc66.ok, false, "66 prefix on crc32 r, r/m8 must be rejected");

  // Profile gating: zerolang-sse4-v1 admits SSE4.2 crc32 & pminsd; frozen zerolang-simd-v1 refuses them
  const sse4Leaf = hexBytes("31 c0 f2 0f 38 f1 c6 c3"); // xor eax, eax; crc32 eax, esi; ret
  const vSse4 = verifyLeaf(sse4Leaf, SSE4_PROFILE);
  assert.equal(vSse4.ok, true, vSse4.ok ? "" : `${vSse4.code}: ${vSse4.message}`);
  const vSimd = verifyLeaf(sse4Leaf, SIMD_PROFILE);
  assert.equal(vSimd.ok, false, "frozen zerolang-simd-v1 must refuse crc32");
  if (!vSimd.ok) {
    assert.equal(vSimd.requiredProfile, "zerolang-sse4-v1");
  }
});

test("live Z3 proves exact SSSE3 pshufb/palignr, SSE4.1 pminsd/pmulld/ptest, and SSE4.2 crc32 (and refutes wrong postconditions)", () => {
  const u64 = (v: number) => ({ op: "lit", sort: "u64", v });

  // 1. Exact SSSE3 `pshufb`: swap low 2 bytes of edi and zero bytes 2..3 via control mask 0x80800001
  const pshufbCode = hexBytes("66 0f 6e c7 b8 01 00 80 80 66 0f 6e c8 66 0f 38 00 c1 66 0f 7e c0 c3");
  const makePshufbSpec = (wrongXor: number): ProofSpec => {
    const x = { op: "param", name: "x" };
    const res = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          {
            op: "eq",
            a: { op: "result", name: "r" },
            b: {
              op: "bitxor",
              a: {
                op: "bitor",
                a: { op: "bitand", a: { op: "lshr", a: x, b: u64(8) }, b: u64(0xff) },
                b: { op: "shl", a: { op: "bitand", a: x, b: u64(0xff) }, b: u64(8) },
              },
              b: u64(wrongXor),
            },
          },
        ],
      }),
      null,
    );
    assert.equal(res.ok, true, res.ok ? "" : res.message);
    return res.spec;
  };
  const pshufbGood = proveAllVcs(pshufbCode, makePshufbSpec(0));
  const pshufbBad = proveAllVcs(pshufbCode, makePshufbSpec(1));
  assert.ok(pshufbGood.emittedCount > 0 && pshufbBad.emittedCount > 0);
  if (HAS_SOLVER || REQUIRE_Z3) {
    assert.equal(pshufbGood.allUnsat, true, "Z3 must prove exact pshufb byte-swap + MSB-zeroing");
    assert.equal(pshufbBad.refuted, true, "Z3 must refute wrong pshufb postcondition");
  }

  // 2. Exact SSE4.1 `pmulld`: lane-0 32-bit product zero-extended to rax
  const pmulldCode = hexBytes("66 0f 6e c7 66 0f 6e ce 66 0f 38 40 c1 66 0f 7e c0 c3");
  const pmulldSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "int", sort: "u64" },
        { name: "b", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [
        {
          op: "eq",
          a: { op: "result", name: "r" },
          b: {
            op: "bitand",
            a: { op: "mul", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
            b: u64(0xffffffff),
          },
        },
      ],
    }),
    null,
  );
  assert.equal(pmulldSpec.ok, true, pmulldSpec.ok ? "" : pmulldSpec.message);
  const pmulldRes = proveAllVcs(pmulldCode, pmulldSpec.spec);
  assert.ok(pmulldRes.emittedCount > 0);
  if (HAS_SOLVER || REQUIRE_Z3) {
    assert.equal(pmulldRes.allUnsat, true, "Z3 must prove exact SSE4.1 pmulld");
  }

  // 3. Exact SSE4.2 `crc32 eax, sil` on known test vector (0xffffffff, 0x31)
  const refCrc32cByte = (init: number, byte: number): number => {
    let c = init >>> 0;
    for (let i = 0; i < 8; i++) {
      const bit = (byte >>> i) & 1;
      const lsb = (c ^ bit) & 1;
      c = ((c >>> 1) ^ (lsb !== 0 ? 0x82f63b78 : 0)) >>> 0;
    }
    return c >>> 0;
  };
  const expectedCrc = refCrc32cByte(0xffffffff, 0x31);
  const crcCode = hexBytes("89 f8 f2 40 0f 38 f0 c6 c3");
  const makeCrcSpec = (exp: number): ProofSpec => {
    const res = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "acc", kind: "int", sort: "u64" },
          { name: "b", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "r", sort: "u64" }],
        requires: [
          { op: "eq", a: { op: "param", name: "acc" }, b: u64(0xffffffff) },
          { op: "eq", a: { op: "param", name: "b" }, b: u64(0x31) },
        ],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: u64(exp) }],
      }),
      null,
    );
    assert.equal(res.ok, true, res.ok ? "" : res.message);
    return res.spec;
  };
  const crcGood = proveAllVcs(crcCode, makeCrcSpec(expectedCrc));
  const crcBad = proveAllVcs(crcCode, makeCrcSpec((expectedCrc ^ 1) >>> 0));
  assert.ok(crcGood.emittedCount > 0 && crcBad.emittedCount > 0);
  if (HAS_SOLVER || REQUIRE_Z3) {
    assert.equal(crcGood.allUnsat, true, "Z3 must prove exact SSE4.2 crc32");
    assert.equal(crcBad.refuted, true, "Z3 must refute wrong crc32 postcondition");
  }
});

test("decodeLeaf honors maxInsns cap on oversized x86-64 symbols without decoding past the limit", () => {
  // 12,000 single-byte `nop` instructions + trailing invalid byte 0xff well beyond the 10,000-insn cap.
  const largeSymbol = new Array<number>(12_001).fill(0x90);
  largeSymbol[12_000] = 0xff;
  const capped = decodeLeaf(largeSymbol, 10_000);
  assert.equal(capped.ok, false, "decodeLeaf must refuse symbols exceeding maxInsns");
  if (!capped.ok) {
    assert.equal(capped.code, "instruction-budget-exceeded");
    assert.equal(capped.offset, 10_000, "decodeLeaf must stop immediately at instruction 10,000");
  }
  const exactFit = decodeLeaf(new Array<number>(16).fill(0x90), 16);
  assert.equal(exactFit.ok, true, "decodeLeaf must allow symbols at exact maxInsns");
  if (exactFit.ok) assert.equal(exactFit.insns.length, 16);
});

test("host x86-64 CPU differential check: evalX64Program agrees bit-for-bit with real hardware on crc32 (8/16/32/64), lddqu, palignr, and pshufb", () => {
  // Guarded leaf (`cmp rsi, 16; jb ret0`) verified under `zerolang-sse4-v1`.
  const code = hexBytes(
    "48 83 fe 10 72 36 " +
      "48 8b 07 f2 48 0f 38 f1 47 08 f2 0f 38 f1 07 66 f2 0f 38 f1 47 04 f2 0f 38 f0 47 07 " +
      "f2 0f f0 07 66 0f 6e c8 66 0f 3a 0f c1 03 66 0f 38 00 c1 66 0f 7e c2 31 d0 c3 31 c0 c3",
  );
  const vCheck = verifyLeaf(code, SSE4_PROFILE);
  assert.equal(vCheck.ok, true, vCheck.ok ? "" : `${vCheck.code}: ${vCheck.message}`);
  const dec = decodeLeaf(code);
  assert.equal(dec.ok, true);
  const lifted = dec.insns.map((i) => liftX64Insn(i));
  const testBufs: Uint8Array[] = [
    Uint8Array.from([0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x00, 0xff, 0x80, 0x7f, 0x55, 0xaa, 0x11]),
    Uint8Array.from([0xff, 0xff, 0xff, 0xff, 0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]),
  ];
  const hasNativeHelper =
    process.platform === "linux" &&
    process.arch === "x64" &&
    existsSync(resolve("dist/guest-exec"));
  let hwComparisons = 0;
  for (const buf of testBufs) {
    const st = createConcreteState();
    st.mem.set(buf, 0);
    st.regs[gprIndex("rdi")] = u64FromLoHi(0x10000, 0);
    st.regs[gprIndex("rsi")] = u64FromLoHi(buf.length, 0);
    const ev = evalX64Program(lifted, st, 200);
    assert.equal(ev.ok, true, ev.ok ? "" : `${ev.code}: ${ev.message}`);
    const rax = ev.state.regs[gprIndex("rax")]!;
    assert.equal(rax.hi, 0, "upper 32 bits must be zeroed");

    if (hasNativeHelper) {
      const guest = runGuest({
        code: Uint8Array.from(code),
        stdin: buf,
        limits: DEFAULT_LIMITS,
        trace: false,
        maxSteps: 0,
        unverified: false,
        requireNamespaces: false,
        profileId: "zerolang-sse4-v1",
        requireIsa: "x86-64-v2",
      });
      assert.equal(guest.verified, true, `runGuest must verify under zerolang-sse4-v1: ${guest.error} ${guest.detail}`);
      assert.notEqual(guest.run, null);
      assert.equal(guest.run!.outcome, "returned", `guest-exec failed: ${guest.error} ${guest.detail}`);
      assert.equal(String(rax.lo >>> 0), guest.run!.resultDec, "evalX64Program must match real x86-64 CPU bit-for-bit");
      hwComparisons += 1;
    }
  }
  if (hasNativeHelper) {
    assert.equal(hwComparisons, testBufs.length, "hardware differential comparisons must actually execute");
  }
});

test("side-channel CT: x86_64-doitm-v2 proves pshufb/palignr/pmulld on Secret, refuses Secret crc32, allows Public crc32, and keeps doitm-v1 frozen", () => {
  const runSse4Ct = (hex: string, secretParam: "a" | "b", model: CtModelId) => {
    const bytes = hexBytes(hex);
    const ver = verifyLeafWithStates(bytes, SSE4_PROFILE);
    assert.equal(ver.ok, true, ver.ok ? "" : `${ver.result.code}: ${ver.result.message}`);
    if (!ver.ok) throw new Error("unreachable");
    const xmms = Array.from({ length: 16 }, (_, i) => `xmm${i}`);
    const cJson = JSON.stringify({
      schema: "zerolang-contract-v2",
      id: "test/sse4_ct",
      version: "0.1.0",
      target: "linux-x86_64",
      isa_profile: "zerolang-sse4-v1",
      verification_mode: "self_verified",
      code_sha256: "sha256:" + "0".repeat(64),
      code_bytes: bytes.length,
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [
          { reg: "rdi", name: "a", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
          { reg: "rsi", name: "b", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
        ],
        returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_tracked" }],
        clobbers: ["rax", "rcx", "rdx", "rdi", "rsi", "flags", ...xmms],
        preserves: ["rbx", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
        stack_bytes: 0,
        stack_align: 8,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line" },
    });
    const parsedC = parseJson(cJson);
    assert.equal(parsedC.ok, true);
    if (!parsedC.ok) throw new Error("unreachable");
    const cVal = validateContract(parsedC.value);
    assert.equal(cVal.ok, true, cVal.ok ? "" : JSON.stringify(cVal.errors));
    if (!cVal.ok) throw new Error("unreachable");
    const sp = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        secrets: {
          params: [{ name: secretParam, scope: "value" }],
          returns: [{ name: "r", classification: "public" }],
          erase: {},
        },
        requires: [],
        ensures: [{ op: "lit", sort: "bool", v: true }],
      }),
      cJson,
    );
    assert.equal(sp.ok, true, sp.ok ? "" : sp.message);
    if (!sp.ok) throw new Error("unreachable");
    return verifySideChannelX64(ver.insns, ver.states, sp.spec, cVal.value, null, SSE4_PROFILE, model);
  };

  // 1. Secret `pshufb` + `palignr` + `pmulld` + clean wipe -> PROVED under `x86_64-doitm-v2`, REFUSED under frozen `x86_64-doitm-v1`
  const sse4CtHex =
    "66 0f 6e c7 66 0f 6e ce 66 0f 38 00 c1 66 0f 3a 0f c1 04 66 0f 38 40 c1 " +
    "66 0f ef c0 66 0f ef c9 31 ff 31 c0 c3";
  const v2Sse4 = runSse4Ct(sse4CtHex, "a", "x86_64-doitm-v2");
  assert.equal(v2Sse4.ok, true, v2Sse4.ok ? "" : `${v2Sse4.code}: ${v2Sse4.message}`);

  const v1Sse4 = runSse4Ct(sse4CtHex, "a", "x86_64-doitm-v1");
  assert.equal(v1Sse4.ok, false, "frozen x86_64-doitm-v1 must fail closed on new SSE4 ops");
  if (!v1Sse4.ok) assert.equal(v1Sse4.code, "ct-unclassified-insn");

  // 2. `crc32 eax, esi; xor esi, esi; xor edi, edi; xor eax, eax; ret`
  //    With `b` (esi) Secret -> REFUSED (`ct-secret-var-latency`) under `x86_64-doitm-v2`!
  //    With `a` (edi, unused by crc32) Secret and `b` Public -> PROVED under `x86_64-doitm-v2`!
  const crcCtHex = "31 c0 f2 0f 38 f1 c6 31 f6 31 ff 31 c0 c3";
  const secretCrc = runSse4Ct(crcCtHex, "b", "x86_64-doitm-v2");
  assert.equal(secretCrc.ok, false, "crc32 on Secret source MUST be refused under x86_64-doitm-v2");
  if (!secretCrc.ok) assert.equal(secretCrc.code, "ct-secret-var-latency");

  // Also test secret accumulator (`mov eax, edi; crc32 eax, esi; ...`) -> MUST refuse!
  const secretAccCrc = runSse4Ct("89 f8 f2 0f 38 f1 c6 31 f6 31 ff 31 c0 c3", "a", "x86_64-doitm-v2");
  assert.equal(secretAccCrc.ok, false, "crc32 on Secret accumulator MUST be refused under x86_64-doitm-v2");
  if (!secretAccCrc.ok) assert.equal(secretAccCrc.code, "ct-secret-var-latency");

  const publicCrc = runSse4Ct(crcCtHex, "a", "x86_64-doitm-v2");
  assert.equal(publicCrc.ok, true, publicCrc.ok ? "" : `${publicCrc.code}: ${publicCrc.message}`);

  // 3. `ptest` on Secret XMM propagates secret ZF taint into `jz` branch (`ct-secret-branch`)!
  const ptestLeakHex = "66 0f 6e c7 66 0f 38 17 c0 74 03 31 c0 c3 b8 01 00 00 00 c3";
  const ptestLeak = runSse4Ct(ptestLeakHex, "a", "x86_64-doitm-v2");
  assert.equal(ptestLeak.ok, false, "ptest on Secret XMM followed by jz MUST fail with ct-secret-branch");
  if (!ptestLeak.ok) assert.equal(ptestLeak.code, "ct-secret-branch");
});
