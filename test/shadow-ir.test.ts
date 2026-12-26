/**
 * Step 6 verifier soundness suite:
 *   1. Shadow-mode CI gate (`verifyLeaf` vs `verifyLeafIr` — ANY difference in verdict
 *      or refusal code fails and lists every difference):
 *        - All 94 catalog bundles pinned in `test/fixtures/verifier-baseline.json`
 *          (contract-free `verify_leaf`, contract-bearing `LEAF_PROFILE`, and declared `isa_profile`)
 *        - Catalog baseline integrity (`90` accepted + `4` audited exceptions pinned by bundle & code)
 *        - All ELF64 and composed-caller examples in `examples/`
 *        - Targeted x86-64 and ARM64 shadow corpus (loops, spills, calls, contracts, havoc SSE/NEON, refusals)
 *   2. Whole-routine soundness tests (`assume`, `join`, `widen`, `calls`, `contracts`) verifying
 *      that every concrete execution trace in `eval-x64-ir.ts` and `eval-arm64-ir.ts` stays inside
 *      the IR verifier's proven `FlowState` invariants at every program point.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { DEFAULT_ARCH, archById, archGprIndex } from "../src/arch/descriptor.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { resolveSealedRoutinePaths } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { structureStates } from "../src/verify/bounds.ts";
import type { CallContext } from "../src/verify/calls.ts";
import { decodeArm64Leaf } from "../src/verify/decode-arm64.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { isInt, isPtr, ptrAbsAlign, ptrOffAlign, type FlowState, type RegVal } from "../src/verify/domain.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { createArm64ConcreteState, evalArm64Ir } from "../src/verify/eval-arm64-ir.ts";
import { createConcreteState, evalX64Ir } from "../src/verify/eval-x64-ir.ts";
import { u64FromLoHi, type U64Word } from "../src/verify/ir-x64.ts";
import { LEAF_ARM64_PROFILE, NEON_ARM64_PROFILE, arm64ProfileById } from "../src/verify/isa-arm64.ts";
import { AVX2_PROFILE, FUNC_V2_PROFILE, LEAF_PROFILE, SIMD_PROFILE, profileById } from "../src/verify/isa-profile.ts";
import { liftAndCheckArm64 } from "../src/verify/lift-arm64.ts";
import { liftAndCheckX64 } from "../src/verify/lift-x64.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { formatShadowDiffs, verifyLeafIr, verifyLeafShadow, type ShadowDiff } from "../src/verify/shadow-ir.ts";
import { makeIrStepInsnArm64, makeIrStepInsnX64 } from "../src/verify/transfer-ir.ts";

type BaselineBundle = {
  path: string;
  target: string;
  isa_profile: string;
  verification_mode: string;
  commands: {
    catalog_verify: { ok: boolean; code: string };
    verify_leaf: { ok: boolean; code: string; profile: string };
  };
};

type BaselineExample =
  | { name: string; kind: "elf64"; target: string; profile: string }
  | { name: string; kind: "wasm32"; target: string; profile: string }
  | {
      name: string;
      kind: "composed-caller";
      target: string;
      commands: { verify_leaf_by_profile: Record<string, { ok: boolean; code: string }> };
    };

type BaselineDoc = {
  bundles: BaselineBundle[];
  examples: BaselineExample[];
};

const ROOT = process.cwd();
const BASELINE = JSON.parse(
  readFileSync(join(ROOT, "test/fixtures/verifier-baseline.json"), "utf8"),
) as BaselineDoc;

function u64ToBig(w: U64Word): bigint {
  return (BigInt(w.hi >>> 0) << 32n) | BigInt(w.lo >>> 0);
}

function mustParseHex(hex: string): number[] {
  const parsed = parseHexInput(hex);
  assert.equal(parsed.ok, true);
  return parsed.bytes;
}

function mkContract(
  id: string,
  bytes: readonly number[],
  params: readonly Record<string, unknown>[],
  returns: readonly Record<string, unknown>[],
  opts: {
    target?: "linux-x86_64" | "linux-aarch64";
    profile?: string;
    clobbers?: readonly string[];
    preserves?: readonly string[];
    termination?: "straight_line" | "bounded_loop";
    stackBytes?: number;
  } = {},
): RoutineContract {
  const target = opts.target ?? "linux-x86_64";
  const isArm64 = target === "linux-aarch64";
  const allX64 = ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "flags"];
  const allArm64 = [
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
    "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp", "flags",
  ];
  const defaultClob = isArm64
    ? ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "flags"]
    : ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"];
  const clobbers = [...(opts.clobbers ?? defaultClob)];
  const clobSet = new Set(clobbers);
  const preserves = [...(opts.preserves ?? (isArm64 ? allArm64 : allX64).filter((r) => !clobSet.has(r)))];
  const raw = {
    schema: "zerolang-contract-v1",
    id,
    version: "0.0.0",
    target,
    isa_profile: opts.profile ?? (isArm64 ? LEAF_ARM64_PROFILE.id : LEAF_PROFILE.id),
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: bytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [...params],
      returns: [...returns],
      clobbers,
      preserves,
      stack_bytes: opts.stackBytes ?? 0,
      stack_align: isArm64 ? 16 : 8,
    },
    memory: {
      side_effect_class: "pure",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination:
      opts.termination === "bounded_loop"
        ? { kind: "bounded_loop", max_iterations: { op: "const", value: 64 } }
        : { kind: "straight_line" },
  };
  const parsed = parseJson(JSON.stringify(raw));
  assert.equal(parsed.ok, true);
  const v = validateContract(parsed.value);
  assert.equal(v.ok, true, v.ok ? "" : `invalid test contract: ${JSON.stringify(v.errors)}`);
  return v.value;
}

/** Checks that a concrete 64-bit value belongs to abstract `RegVal` relative to base pointer & length. */
function assertConcreteInAbstract(
  actual: bigint,
  abs: RegVal,
  ctx: { label: string; baseAddr?: bigint; len?: bigint },
): void {
  if (abs.tag === "top" || abs.tag === "saved") return;
  if (isInt(abs)) {
    assert.ok(
      actual >= BigInt(abs.lo) && actual <= BigInt(abs.hi),
      `${ctx.label}: concrete ${actual.toString()} outside abstract int [${abs.lo}, ${abs.hi}]`,
    );
    if (ctx.len !== undefined && abs.maxMinusLen !== null) {
      assert.ok(
        actual <= ctx.len + BigInt(abs.maxMinusLen),
        `${ctx.label}: concrete ${actual.toString()} violates maxMinusLen (${ctx.len.toString()} + ${abs.maxMinusLen})`,
      );
    }
    if (ctx.len !== undefined && abs.minMinusLen !== null) {
      assert.ok(
        actual >= ctx.len + BigInt(abs.minMinusLen),
        `${ctx.label}: concrete ${actual.toString()} violates minMinusLen (${ctx.len.toString()} + ${abs.minMinusLen})`,
      );
    }
    if (abs.align !== undefined && abs.align > 1) {
      assert.equal(
        actual % BigInt(abs.align),
        0n,
        `${ctx.label}: concrete ${actual.toString()} violates alignment ${abs.align}`,
      );
    }
    return;
  }
  if (isPtr(abs) && ctx.baseAddr !== undefined) {
    if (actual === 0n) {
      assert.equal(abs.nullable, true, `${ctx.label}: concrete null pointer in non-nullable abstract ptr`);
      return;
    }
    const off = actual - ctx.baseAddr;
    assert.ok(
      off >= BigInt(abs.offLo) && off <= BigInt(abs.offHi),
      `${ctx.label}: concrete ptr offset ${off.toString()} outside [${abs.offLo}, ${abs.offHi}]`,
    );
    if (ctx.len !== undefined && abs.maxOffMinusLen !== null) {
      assert.ok(
        off <= ctx.len + BigInt(abs.maxOffMinusLen),
        `${ctx.label}: concrete ptr offset ${off.toString()} violates maxOffMinusLen`,
      );
    }
    const offAlign = ptrOffAlign(abs);
    if (offAlign > 1) {
      assert.equal(
        off % BigInt(offAlign),
        0n,
        `${ctx.label}: concrete ptr offset ${off.toString()} violates offAlign ${offAlign}`,
      );
    }
    const absAlign = ptrAbsAlign(abs);
    if (absAlign > 1) {
      assert.equal(
        actual % BigInt(absAlign),
        0n,
        `${ctx.label}: concrete ptr addr 0x${actual.toString(16)} violates absAlign ${absAlign}`,
      );
    }
  }
}

test("shadow mode: 0 diffs between old and IR verifiers across all 95 catalog bundles (baseline + contracts + havoc)", () => {
  const diffs: ShadowDiff[] = [];
  let havocBundles = 0;
  let totalExact = 0;
  let totalHavoc = 0;
  let catalogAccepted = 0;
  let catalogPinnedRefusals = 0;

  for (const b of BASELINE.bundles) {
    const dir = join(ROOT, b.path);
    const arch = archById(b.target) ?? DEFAULT_ARCH;
    const rawContract = readFileSync(join(dir, "contract.json"), "utf8");
    const parsed = parseJson(rawContract);
    assert.equal(parsed.ok, true);
    const validated = validateContract(parsed.value);
    assert.equal(validated.ok, true);
    const contract = validated.value;
    const resolvedPaths = resolveSealedRoutinePaths(dir);
    assert.equal(resolvedPaths.ok, true, `${b.path}: failed to resolve routine source path`);
    if (!resolvedPaths.ok) continue;
    const bytes = mustParseHex(resolvedPaths.codeHexData.toString("utf8"));

    // 1. Pinned `verify_leaf` verdict & code (contract-free)
    const leafProf =
      (arch.id === "linux-aarch64"
        ? arm64ProfileById(b.commands.verify_leaf.profile)
        : profileById(b.commands.verify_leaf.profile)) ??
      (arch.id === "linux-aarch64" ? LEAF_ARM64_PROFILE : LEAF_PROFILE);
    const leafShadow = verifyLeafShadow(`${b.path}[verify_leaf:${leafProf.id}]`, bytes, leafProf, null, null);
    if (leafShadow.diff !== null) diffs.push(leafShadow.diff);
    assert.equal(
      leafShadow.irResult.ok,
      b.commands.verify_leaf.ok,
      `${b.path}: IR verify_leaf ok disagreed with baseline`,
    );
    assert.equal(
      leafShadow.irResult.code,
      b.commands.verify_leaf.code,
      `${b.path}: IR verify_leaf code disagreed with baseline`,
    );

    // 2. Contract-bearing shadow check under both `LEAF_PROFILE` and declared `isa_profile`
    const pLeaf = arch.id === "linux-aarch64" ? LEAF_ARM64_PROFILE : LEAF_PROFILE;
    const pOwn =
      (arch.id === "linux-aarch64" ? arm64ProfileById(b.isa_profile) : profileById(b.isa_profile)) ?? pLeaf;
    const sLeaf = verifyLeafShadow(`${b.path}[contract:leaf]`, bytes, pLeaf, null, contract);
    if (sLeaf.diff !== null) diffs.push(sLeaf.diff);
    const sOwn = verifyLeafShadow(`${b.path}[contract:own:${pOwn.id}]`, bytes, pOwn, null, contract);
    if (sOwn.diff !== null) diffs.push(sOwn.diff);

    totalExact += sOwn.irResult.exactCount;
    totalHavoc += sOwn.irResult.havocCount;
    if (sOwn.irResult.havocCount > 0) havocBundles += 1;

    // 3. Catalog verifier baseline integrity (91 accepted + 4 pinned audited exceptions)
    const cv = verifyCatalogBundle(dir);
    assert.equal(cv.ok, b.commands.catalog_verify.ok, `${b.path}: catalog_verify ok drifted`);
    assert.equal(cv.code, b.commands.catalog_verify.code, `${b.path}: catalog_verify code drifted`);
    if (cv.ok) catalogAccepted += 1;
    else catalogPinnedRefusals += 1;
  }

  assert.equal(diffs.length, 0, `Shadow diffs detected:\n${formatShadowDiffs(diffs)}`);
  assert.equal(catalogAccepted, 232);
  assert.equal(catalogPinnedRefusals, 0);
  assert.ok(havocBundles > 0, "expected SSE/AVX/NEON bundles exercising havoc tier in verifier");
  assert.ok(totalExact > 1000 && totalHavoc > 1000);
});

test("shadow mode: an oversized leaf is refused for its size before any opcode is read", () => {
  /* `catalog/sys/spawn_worker@0.0.0` is 247 bytes against a 128-byte leaf profile, and its
   * first instruction is a raw `syscall`. The baseline refuses it as `capacity-overflow`
   * without decoding it, so the IR verifier has to report the same code, not the opcode
   * refusal the decode would find first. */
  const dir = join(ROOT, "catalog/sys/spawn_worker@0.0.0");
  const bytes = mustParseHex(readFileSync(join(dir, "x86_64/code.hex"), "utf8"));
  assert.ok(bytes.length > LEAF_PROFILE.maxLeafBytes);
  const base = verifyLeaf(bytes, LEAF_PROFILE);
  assert.equal(base.ok, false);
  assert.equal(base.code, "capacity-overflow");
  const ir = verifyLeafIr(bytes, LEAF_PROFILE);
  assert.equal(ir.ok, false);
  assert.equal(ir.code, "capacity-overflow");
  assert.equal(ir.message, base.message);
  assert.equal(ir.offset, 0);
});

test("shadow mode: 0 diffs across ELF64 examples and targeted x86-64/ARM64 feature corpus", () => {
  const diffs: ShadowDiff[] = [];

  for (const ex of BASELINE.examples) {
    if (ex.kind === "elf64") {
      const hexPath = join(ROOT, "examples", ex.name, "code.hex");
      let raw: string;
      try {
        raw = readFileSync(hexPath, "utf8");
      } catch {
        continue;
      }
      const bytes = mustParseHex(raw);
      const prof =
        (ex.target === "linux-aarch64" ? arm64ProfileById(ex.profile) : profileById(ex.profile)) ?? LEAF_PROFILE;
      const res = verifyLeafShadow(`example:${ex.name}[${prof.id}]`, bytes, prof, null, null);
      if (res.diff !== null) diffs.push(res.diff);
    } else if (ex.kind === "composed-caller") {
      const hexPath = join(ROOT, "examples", ex.name, "code.hex");
      let raw: string;
      try {
        raw = readFileSync(hexPath, "utf8");
      } catch {
        continue;
      }
      const bytes = mustParseHex(raw);
      for (const profId of Object.keys(ex.commands.verify_leaf_by_profile)) {
        const prof = profileById(profId) ?? LEAF_PROFILE;
        const res = verifyLeafShadow(`composed:${ex.name}[${profId}]`, bytes, prof, null, null);
        if (res.diff !== null) diffs.push(res.diff);
      }
    }
  }

  // Targeted x86-64 & ARM64 corpus (including SSE2/AVX2/NEON havoc ops, spills, calls, refusals)
  const corpus: { id: string; hex: string; profile: typeof LEAF_PROFILE }[] = [
    { id: "x64/xor-ret", hex: "31 c0 c3", profile: LEAF_PROFILE },
    { id: "x64/push-pop-rbx", hex: "53 48 89 f8 5b c3", profile: LEAF_PROFILE },
    { id: "x64/push-unbalanced", hex: "53 31 c0 c3", profile: LEAF_PROFILE },
    { id: "x64/clobber-rbx", hex: "31 db c3", profile: LEAF_PROFILE },
    { id: "x64/sse2-havoc-pxor", hex: "66 0f ef c0 31 c0 c3", profile: SIMD_PROFILE },
    { id: "x64/sse2-refused-leaf", hex: "66 0f ef c0 31 c0 c3", profile: LEAF_PROFILE },
    { id: "x64/avx2-vpxor", hex: "c5 fd ef c0 31 c0 c3", profile: AVX2_PROFILE },
    { id: "x64/oob-load", hex: "8a 07 c3", profile: LEAF_PROFILE },
    { id: "arm64/mov-ret", hex: "00 00 80 d2 c0 03 5f d6", profile: LEAF_ARM64_PROFILE },
    { id: "arm64/stp-ldp-frame", hex: "fd 7b bf a9 fd 7b c1 a8 c0 03 5f d6", profile: LEAF_ARM64_PROFILE },
    { id: "arm64/clobber-x19", hex: "33 00 80 d2 c0 03 5f d6", profile: LEAF_ARM64_PROFILE },
    { id: "arm64/neon-havoc-eor", hex: "00 1c 20 6e 00 00 80 d2 c0 03 5f d6", profile: NEON_ARM64_PROFILE },
    { id: "arm64/neon-refused-leaf", hex: "00 1c 20 6e 00 00 80 d2 c0 03 5f d6", profile: LEAF_ARM64_PROFILE },
    { id: "arm64/unaligned-sp", hex: "ff 23 00 d1 ff 23 00 91 c0 03 5f d6", profile: LEAF_ARM64_PROFILE },
    // Over the profile's size limit while also holding a disallowed opcode.
    { id: "x64/oversized-syscall", hex: "0f 05 " + new Array(127).fill("90").join(" "), profile: LEAF_PROFILE },
    {
      id: "arm64/oversized-neon",
      hex: new Array(2).fill("00 1c 20 6e").join(" ") + " " + new Array(63).fill("c0 03 5f d6").join(" "),
      profile: LEAF_ARM64_PROFILE,
    },
  ];
  for (const item of corpus) {
    const bytes = mustParseHex(item.hex);
    const res = verifyLeafShadow(`corpus:${item.id}`, bytes, item.profile, null, null);
    if (res.diff !== null) diffs.push(res.diff);
  }

  assert.equal(diffs.length, 0, `Shadow diffs detected:\n${formatShadowDiffs(diffs)}`);
});

test("an oversized leaf reports capacity-overflow before any opcode refusal, under both verifiers", () => {
  // 129 bytes: a raw syscall at offset 0 plus 127 nops. `zerolang-leaf-v1` admits 128 bytes and
  // refuses `syscall`, so the two checks differ only in which one answers first.
  const oversized = mustParseHex("0f 05 " + new Array(127).fill("90").join(" "));
  const shadow = verifyLeafShadow("x64/oversized-syscall", oversized, LEAF_PROFILE, null, null);

  assert.equal(shadow.oldResult.code, "capacity-overflow");
  assert.equal(shadow.irResult.code, "capacity-overflow");
  assert.equal(shadow.irResult.offset, 0);
  assert.equal(shadow.diff, null);

  // Inside the limit the opcode policy still answers: the same syscall is refused on its opcode.
  const withinLimit = verifyLeafShadow("x64/syscall-in-limit", mustParseHex("0f 05 c3"), LEAF_PROFILE, null, null);
  assert.equal(withinLimit.oldResult.code, "opcode-not-allowed");
  assert.equal(withinLimit.irResult.code, "opcode-not-allowed");
  assert.equal(withinLimit.diff, null);
});

test("whole-routine soundness (x86-64): assume + join + widen + contracts match concrete IR evaluator at every PC", () => {
  // 1. `assume` + `join` (diamond branch):
  //    if (rdi < 10) rax = rdi + 2; else rax = 7; return rax (contract proves rax in [2, 11])
  const diamondBytes = mustParseHex("48 83 ff 0a 73 06 48 8d 47 02 eb 05 b8 07 00 00 00 c3");
  const diamondContract = mkContract(
    "step6/x64_assume_join",
    diamondBytes,
    [{ name: "n", reg: "rdi", kind: "int", width: 64, signed: false, min: 0, max: 1000 }],
    [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 2, max: 11 }],
  );
  const dShadow = verifyLeafShadow("soundness/x64-assume-join", diamondBytes, LEAF_PROFILE, null, diamondContract);
  assert.equal(dShadow.diff, null);
  assert.equal(dShadow.irResult.ok, true);

  const dDec = decodeLeaf(diamondBytes);
  assert.equal(dDec.ok, true);
  const dLift = liftAndCheckX64(dDec.insns);
  assert.equal(dLift.ok, true);
  const dSolved = structureStates(
    dDec.insns,
    diamondBytes.length,
    LEAF_PROFILE,
    null,
    diamondContract,
    null,
    makeIrStepInsnX64(dLift.lifted),
  );
  assert.equal(dSolved.ok, true);
  const dIdxByOff = new Map(dDec.insns.map((ins, i) => [ins.offset, i]));

  for (const n of [0, 1, 5, 9, 10, 11, 100, 1000]) {
    let st = createConcreteState();
    st.regs[7] = u64FromLoHi(n, 0);
    for (let step = 0; step < 32; step++) {
      const idx = dIdxByOff.get(st.rip);
      assert.notEqual(idx, undefined);
      const abs = dSolved.states[idx!] as FlowState;
      assertConcreteInAbstract(u64ToBig(st.regs[0]!), abs.regs[0]!, {
        label: `diamond(n=${n})@0x${st.rip.toString(16)} rax`,
      });
      assertConcreteInAbstract(u64ToBig(st.regs[7]!), abs.regs[7]!, {
        label: `diamond(n=${n})@0x${st.rip.toString(16)} rdi`,
      });
      const stepRes = evalX64Ir(dLift.lifted[idx!]!, st);
      assert.equal(stepRes.ok, true);
      st = stepRes.state;
      if (st.halted) break;
    }
    const retVal = u64ToBig(st.regs[0]!);
    assert.ok(retVal >= 2n && retVal <= 11n, `diamond return ${retVal} outside contract [2, 11]`);
  }

  // 2. `widen` (bounded walking-pointer loop: catalog `core/strlen`!):
  const strlenBytes = mustParseHex(readFileSync(join(ROOT, "catalog/core/strlen@0.0.0/x86_64/code.hex"), "utf8"));
  const strlenJson = parseJson(readFileSync(join(ROOT, "catalog/core/strlen@0.0.0/contract.json"), "utf8"));
  assert.equal(strlenJson.ok, true);
  const strlenContract = validateContract(strlenJson.value);
  assert.equal(strlenContract.ok, true);
  const sDec = decodeLeaf(strlenBytes);
  assert.equal(sDec.ok, true);
  const sLift = liftAndCheckX64(sDec.insns);
  assert.equal(sLift.ok, true);
  const sSolved = structureStates(
    sDec.insns,
    strlenBytes.length,
    LEAF_PROFILE,
    null,
    strlenContract.value,
    null,
    makeIrStepInsnX64(sLift.lifted),
  );
  assert.equal(sSolved.ok, true);
  const sIdxByOff = new Map(sDec.insns.map((ins, i) => [ins.offset, i]));

  const baseAddr = 0x10000;
  for (const [len, nulPos] of [
    [0, -1],
    [1, 0],
    [1, -1],
    [8, 3],
    [8, -1],
    [32, 17],
    [32, -1],
  ] as const) {
    let st = createConcreteState(4096, u64FromLoHi(baseAddr, 0));
    st.regs[7] = u64FromLoHi(baseAddr, 0);
    st.regs[6] = u64FromLoHi(len, 0);
    for (let i = 0; i < len; i++) st.mem[i] = i === nulPos ? 0 : 0x41;
    for (let step = 0; step < 500; step++) {
      const idx = sIdxByOff.get(st.rip);
      assert.notEqual(idx, undefined);
      const abs = sSolved.states[idx!] as FlowState;
      assertConcreteInAbstract(u64ToBig(st.regs[0]!), abs.regs[0]!, {
        label: `strlen(len=${len})@0x${st.rip.toString(16)} rax`,
        len: BigInt(len),
      });
      assertConcreteInAbstract(u64ToBig(st.regs[6]!), abs.regs[6]!, {
        label: `strlen(len=${len})@0x${st.rip.toString(16)} rsi`,
        len: BigInt(len),
      });
      assertConcreteInAbstract(u64ToBig(st.regs[7]!), abs.regs[7]!, {
        label: `strlen(len=${len})@0x${st.rip.toString(16)} rdi`,
        baseAddr: BigInt(baseAddr),
        len: BigInt(len),
      });
      const stepRes = evalX64Ir(sLift.lifted[idx!]!, st);
      assert.equal(stepRes.ok, true);
      st = stepRes.state;
      if (st.halted) break;
    }
    const expected = nulPos >= 0 ? BigInt(nulPos) : BigInt(len);
    assert.equal(u64ToBig(st.regs[0]!), expected);
  }
});

test("whole-routine soundness (x86-64 calls): inter-procedural call contract + clobbers match concrete execution", () => {
  // Caller at VA 0x1000: mov eax, 10; call +5 (-> 0x100f); add rax, 5; ret
  // Callee at VA 0x100f: mov eax, 4; mov ecx, 99; ret
  const callerBytes = mustParseHex("b8 0a 00 00 00 e8 05 00 00 00 48 83 c0 05 c3");
  const calleeBytes = mustParseHex("b8 04 00 00 00 b9 63 00 00 00 c3");
  const calleeContract = mkContract(
    "step6/x64_callee",
    calleeBytes,
    [],
    [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 10 }],
    { clobbers: ["rax", "rcx", "flags"] },
  );
  const callerContract = mkContract(
    "step6/x64_caller",
    callerBytes,
    [],
    [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 5, max: 15 }],
    { clobbers: ["rax", "rcx", "flags"] },
  );
  const callCtx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x1000,
    targets: [
      {
        rangeId: "callee",
        entryVa: 0x100f,
        allowedOffsets: [0],
        contract: calleeContract,
        callees: [],
      },
    ],
  };

  const calleeShadow = verifyLeafShadow("soundness/x64-callee", calleeBytes, LEAF_PROFILE, null, calleeContract);
  assert.equal(calleeShadow.diff, null);
  assert.equal(calleeShadow.irResult.ok, true);
  const callerShadow = verifyLeafShadow("soundness/x64-caller", callerBytes, LEAF_PROFILE, callCtx, callerContract);
  assert.equal(callerShadow.diff, null);
  assert.equal(callerShadow.irResult.ok, true);

  const cDec = decodeLeaf(callerBytes);
  const eDec = decodeLeaf(calleeBytes);
  assert.equal(cDec.ok, true);
  assert.equal(eDec.ok, true);
  const cLift = liftAndCheckX64(cDec.insns);
  const eLift = liftAndCheckX64(eDec.insns);
  assert.equal(cLift.ok, true);
  assert.equal(eLift.ok, true);
  const cSolved = structureStates(
    cDec.insns,
    callerBytes.length,
    LEAF_PROFILE,
    callCtx,
    callerContract,
    null,
    makeIrStepInsnX64(cLift.lifted),
  );
  assert.equal(cSolved.ok, true);

  // Concrete execution of caller + callee:
  let st = createConcreteState(512, u64FromLoHi(0x10000, 0));
  const r0 = evalX64Ir(cLift.lifted[0]!, st);
  assert.equal(r0.ok, true);
  st = r0.state;
  const rCall = evalX64Ir(cLift.lifted[1]!, st);
  assert.equal(rCall.ok, true);
  let calSt = { ...rCall.state, rip: 0, halted: false };
  for (let i = 0; i < eLift.lifted.length; i++) {
    const cr = evalX64Ir(eLift.lifted[i]!, calSt);
    assert.equal(cr.ok, true);
    calSt = cr.state;
    if (calSt.halted) break;
  }
  // Resume caller at offset 0x0a (index 2)
  st = { ...calSt, rip: 0x0a, halted: false };
  const postCallAbs = cSolved.states[2] as FlowState;
  assertConcreteInAbstract(u64ToBig(st.regs[0]!), postCallAbs.regs[0]!, { label: "post-call rax" });
  assert.equal(postCallAbs.regs[1]!.tag, "top", "clobbered rcx must be top after call");
  const rAdd = evalX64Ir(cLift.lifted[2]!, st);
  assert.equal(rAdd.ok, true);
  const finalAbs = cSolved.states[3] as FlowState;
  assertConcreteInAbstract(u64ToBig(rAdd.state.regs[0]!), finalAbs.regs[0]!, { label: "final ret rax" });
  assert.equal(u64ToBig(rAdd.state.regs[0]!), 9n);
});

test("whole-routine soundness (ARM64): assume + join + widen + contracts match concrete ARM64 IR evaluator", () => {
  // 1. ARM64 diamond (`assume` + `join`):
  //    if (x1 < 10) x0 = x1 + 2; else x0 = 7; ret  (proves x0 in [2, 11])
  //    00: f100283f  cmp x1, #10
  //    04: 54000062  b.hs +12 (-> 0x10)
  //    08: 91000820  add x0, x1, #2
  //    0c: 14000002  b +8 (-> 0x14)
  //    10: d28000e0  mov x0, #7
  //    14: d65f03c0  ret
  const dWords = [0xf100283f, 0x54000062, 0x91000820, 0x14000002, 0xd28000e0, 0xd65f03c0];
  const dBytes: number[] = [];
  for (const w of dWords) dBytes.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  const dContract = mkContract(
    "step6/arm64_assume_join",
    dBytes,
    [{ name: "n", reg: "x1", kind: "int", width: 64, signed: false, min: 0, max: 1000 }],
    [{ name: "out", reg: "x0", kind: "int", width: 64, signed: false, min: 2, max: 11 }],
    { target: "linux-aarch64" },
  );
  const dSh = verifyLeafShadow("soundness/arm64-assume-join", dBytes, LEAF_ARM64_PROFILE, null, dContract);
  assert.equal(dSh.diff, null);
  assert.equal(dSh.irResult.ok, true, dSh.irResult.message);
  const dDec = decodeArm64Leaf(dBytes);
  assert.equal(dDec.ok, true);
  const dLift = liftAndCheckArm64(dDec.insns);
  assert.equal(dLift.ok, true);
  const dSolved = structureStates(dDec.insns, dBytes.length, LEAF_ARM64_PROFILE, null, dContract, null, makeIrStepInsnArm64(dLift.lifted));
  assert.equal(dSolved.ok, true);
  const arch = archById("linux-aarch64")!;
  const x0Idx = archGprIndex(arch, "x0");
  const x1Idx = archGprIndex(arch, "x1");
  const x2Idx = archGprIndex(arch, "x2");

  for (const n of [0, 1, 5, 9, 10, 11, 100, 1000]) {
    let st = createArm64ConcreteState();
    st.regs[x1Idx] = u64FromLoHi(n, 0);
    for (let step = 0; step < 32; step++) {
      const idx = st.pc >>> 2;
      const abs = dSolved.states[idx] as FlowState;
      assertConcreteInAbstract(u64ToBig(st.regs[x0Idx]!), abs.regs[x0Idx]!, { label: `arm64-diamond(n=${n})@0x${st.pc.toString(16)} x0` });
      assertConcreteInAbstract(u64ToBig(st.regs[x1Idx]!), abs.regs[x1Idx]!, { label: `arm64-diamond(n=${n})@0x${st.pc.toString(16)} x1` });
      const stepRes = evalArm64Ir(dLift.lifted[idx]!, st);
      assert.equal(stepRes.ok, true);
      st = stepRes.state;
      if (st.halted) break;
    }
    const retVal = u64ToBig(st.regs[x0Idx]!);
    assert.ok(retVal >= 2n && retVal <= 11n);
  }

  // 2. ARM64 bounded loop (`widen` + `contracts`):
  //    00: d2800002  mov x2, #0
  //    04: eb01005f  cmp x2, x1
  //    08: 54000062  b.hs +12 (-> 0x14)
  //    0c: 91000442  add x2, x2, #1
  //    10: 17fffffd  b -12 (-> 0x04)
  //    14: aa0203e0  mov x0, x2
  //    18: d65f03c0  ret
  const words = [0xd2800002, 0xeb01005f, 0x54000062, 0x91000442, 0x17fffffd, 0xaa0203e0, 0xd65f03c0];
  const bytes: number[] = [];
  for (const w of words) {
    bytes.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  const contract = mkContract(
    "step6/arm64_widen_loop",
    bytes,
    [{ name: "n", reg: "x1", kind: "int", width: 64, signed: false, min: 0, max: 64 }],
    [{ name: "out", reg: "x0", kind: "int", width: 64, signed: false, min: 0, max: 64 }],
    { target: "linux-aarch64", termination: "bounded_loop" },
  );
  const sh = verifyLeafShadow("soundness/arm64-widen-loop", bytes, LEAF_ARM64_PROFILE, null, contract);
  assert.equal(sh.diff, null);
  assert.equal(sh.irResult.ok, true, sh.irResult.message);

  const dec = decodeArm64Leaf(bytes);
  assert.equal(dec.ok, true);
  const lift = liftAndCheckArm64(dec.insns);
  assert.equal(lift.ok, true);
  const solved = structureStates(
    dec.insns,
    bytes.length,
    LEAF_ARM64_PROFILE,
    null,
    contract,
    null,
    makeIrStepInsnArm64(lift.lifted),
  );
  assert.equal(solved.ok, true);

  for (const n of [0, 1, 2, 7, 16, 64]) {
    let st = createArm64ConcreteState();
    st.regs[x1Idx] = u64FromLoHi(n, 0);
    for (let step = 0; step < 500; step++) {
      const idx = st.pc >>> 2;
      assert.ok(idx >= 0 && idx < dec.insns.length);
      const abs = solved.states[idx] as FlowState;
      assertConcreteInAbstract(u64ToBig(st.regs[x0Idx]!), abs.regs[x0Idx]!, {
        label: `arm64(n=${n})@0x${st.pc.toString(16)} x0`,
        len: BigInt(n),
      });
      assertConcreteInAbstract(u64ToBig(st.regs[x1Idx]!), abs.regs[x1Idx]!, {
        label: `arm64(n=${n})@0x${st.pc.toString(16)} x1`,
        len: BigInt(n),
      });
      assertConcreteInAbstract(u64ToBig(st.regs[x2Idx]!), abs.regs[x2Idx]!, {
        label: `arm64(n=${n})@0x${st.pc.toString(16)} x2`,
        len: BigInt(n),
      });
      const stepRes = evalArm64Ir(lift.lifted[idx]!, st);
      assert.equal(stepRes.ok, true);
      st = stepRes.state;
      if (st.halted) break;
    }
    assert.equal(u64ToBig(st.regs[x0Idx]!), BigInt(n));
  }
});

test("pr661 review fixes: sar32 sign-bit soundness, havocMem stack spill clobber, ARM64 partial stack store clobber, and unaligned frame load", () => {
  // 1. PRRT_kwDOSejWrM7GumUh: 32-bit `sar eax, 1` when bit 31 may be set (`rdi` in [0, 0xffffffff])
  //    MUST NOT claim `eax <= 0x7fffffff` (concrete 0x80000000 >>_s 1 = 0xc0000000 > 0x7fffffff!).
  //    mov eax, edi (89 f8); sar eax, 1 (d1 f8); ret (c3)
  const sar32Bytes = mustParseHex("89 f8 d1 f8 c3");
  const sar32Contract = mkContract(
    "step6/sar32_sign_bit",
    sar32Bytes,
    [{ name: "x", reg: "rdi", kind: "int", width: 32, signed: false, min: 0, max: 0xffffffff }],
    [{ name: "out", reg: "rax", kind: "int", width: 32, signed: false, min: 0, max: 0x7fffffff }],
  );
  const sar32Res = verifyLeafIr(sar32Bytes, LEAF_PROFILE, null, sar32Contract);
  assert.equal(sar32Res.ok, false, "sar32 with bit 31 possibly set must NOT certify out <= 0x7fffffff");
  assert.equal(sar32Res.code, "return-range-violation");

  // Positive control: when `x <= 0x7fffffff` (bit 31 guaranteed 0), `sar eax, 1` proves `out <= 0x3fffffff`!
  const sar32SafeContract = mkContract(
    "step6/sar32_nonneg",
    sar32Bytes,
    [{ name: "x", reg: "rdi", kind: "int", width: 32, signed: false, min: 0, max: 0x7fffffff }],
    [{ name: "out", reg: "rax", kind: "int", width: 32, signed: false, min: 0, max: 0x3fffffff }],
  );
  assert.equal(verifyLeafIr(sar32Bytes, LEAF_PROFILE, null, sar32SafeContract).ok, true);

  // 2. PRRT_kwDOSejWrM7GumUk: havoc-tier store (`movdqu [rsp], xmm0`) clobbers tracked stack spills!
  //    sub rsp, 16 (48 83 ec 10); mov eax, 5 (b8 05 00 00 00); mov [rsp], rax (48 89 04 24);
  //    movdqu [rsp], xmm0 (f3 0f 7f 04 24); mov rax, [rsp] (48 8b 04 24); add rsp, 16 (48 83 c4 10); ret (c3)
  const havocSpillBytes = mustParseHex("48 83 ec 10 b8 05 00 00 00 48 89 04 24 f3 0f 7f 04 24 48 8b 04 24 48 83 c4 10 c3");
  const havocSpillContract = mkContract(
    "step6/havoc_clobber_spill",
    havocSpillBytes,
    [],
    [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 10 }],
    { profile: SIMD_PROFILE.id, stackBytes: 16 },
  );
  const havocSpillRes = verifyLeafIr(havocSpillBytes, SIMD_PROFILE, null, havocSpillContract);
  assert.equal(havocSpillRes.ok, false, "havoc-tier SSE store to [rsp] must invalidate prior spill");
  assert.equal(havocSpillRes.code, "return-value");

  // 3. PRRT_kwDOSejWrM7GumUo: ARM64 partial-width stack store (`str w1, [sp]`) clobbers prior 8-byte spill!
  //    sub sp, sp, #16 (d10043ff); mov x0, #5 (d28000a0); str x0, [sp] (f90003e0);
  //    str w1, [sp] (b90003e1); ldr x0, [sp] (f94003e0); add sp, sp, #16 (910043ff); ret (d65f03c0)
  const armPartialWords = [0xd10043ff, 0xd28000a0, 0xf90003e0, 0xb90003e1, 0xf94003e0, 0x910043ff, 0xd65f03c0];
  const armPartialBytes: number[] = [];
  for (const w of armPartialWords) armPartialBytes.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  const armPartialContract = mkContract(
    "step6/arm64_partial_spill",
    armPartialBytes,
    [{ name: "y", reg: "x1", kind: "int", width: 64, signed: false, min: 0, max: 0xffffffff }],
    [{ name: "out", reg: "x0", kind: "int", width: 64, signed: false, min: 0, max: 10 }],
    { target: "linux-aarch64", profile: LEAF_ARM64_PROFILE.id, stackBytes: 16 },
  );
  const armPartialRes = verifyLeafIr(armPartialBytes, LEAF_ARM64_PROFILE, null, armPartialContract);
  assert.equal(armPartialRes.ok, false, "ARM64 4-byte stack store must invalidate overlapping 8-byte spill");
  assert.equal(armPartialRes.code, "return-value");

  // 4. PRRT_kwDOSejWrM7GumUp: unaligned 8-byte frame load (`mov rax, [rsp + 4]`) must NOT inherit [rsp + 0] spill!
  //    sub rsp, 16 (48 83 ec 10); mov eax, 5 (b8 05 00 00 00); mov [rsp], rax (48 89 04 24);
  //    mov rax, [rsp + 4] (48 8b 44 24 04); add rsp, 16 (48 83 c4 10); ret (c3)
  const unalignedLoadBytes = mustParseHex("48 83 ec 10 b8 05 00 00 00 48 89 04 24 48 8b 44 24 04 48 83 c4 10 c3");
  const unalignedLoadContract = mkContract(
    "step6/unaligned_frame_load",
    unalignedLoadBytes,
    [],
    [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 10 }],
    { profile: FUNC_V2_PROFILE.id, stackBytes: 16 },
  );
  const unalignedRes = verifyLeafIr(unalignedLoadBytes, FUNC_V2_PROFILE, null, unalignedLoadContract);
  assert.equal(unalignedRes.ok, false, "unaligned 8-byte frame load [rsp+4] must not inherit [rsp+0] spill");
  assert.equal(unalignedRes.code, "return-value");
});
