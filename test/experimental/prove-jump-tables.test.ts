import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { AARCH64_ARCH, X86_64_ARCH } from "../../src/arch/descriptor.ts";
import { runCli } from "../harness.ts";
import {
  buildJumpTableCacheBindings,
  computeProofCacheKey,
  emitArm64ProofVcs,
  emitX64ProofVcs,
  parseAndValidateSpec,
  resolveSolver,
  runSmt2,
  type ProofCacheKeyInputs,
} from "../../src/experimental/prove/index.ts";
import { decodeArm64Leaf } from "../../src/verify/decode-arm64.ts";
import { decodeLeaf } from "../../src/verify/decode-x64.ts";
import { discoverJumpTables, type JumpTableContext } from "../../src/verify/jump-tables.ts";

function le32(v: number): number[] {
  return [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
}

function arm64Words(ws: readonly number[]): number[] {
  const out: number[] = [];
  for (const w of ws) out.push(...le32(w >>> 0));
  return out;
}

function arm64AdrpWord(rd: number, pageDeltaPages: number): number {
  const immlo = pageDeltaPages & 3;
  const immhi = (pageDeltaPages >> 2) & 0x7ffff;
  return (0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 31)) >>> 0;
}

function arm64AddImmWord(rd: number, rn: number, imm12: number): number {
  return (0x91000000 | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5) | (rd & 31)) >>> 0;
}

function buildX64Switch(
  codeVa: number,
  tableVa: number,
  withEndbr64: boolean = false,
): { code: number[]; roBytes: number[]; ctx: JumpTableContext } {
  const ENDBR = withEndbr64 ? [0xf3, 0x0f, 0x1e, 0xfa] : [];
  const code: number[] = [...ENDBR];
  code.push(0x48, 0x83, 0xfe, 0x04); // cmp rsi, 4
  const jaeImmIdx = code.length + 1;
  code.push(0x73, 0x00); // jae default
  const leaOff = code.length;
  const leaDisp = tableVa - (codeVa + leaOff + 7);
  code.push(0x48, 0x8d, 0x0d, ...le32(leaDisp)); // lea rcx, [rip + disp]
  code.push(0x48, 0x63, 0x04, 0xb1); // movsxd rax, dword ptr [rcx + rsi*4]
  code.push(0x48, 0x01, 0xc8); // add rax, rcx
  code.push(0xff, 0xe0); // jmp rax
  const defaultOff = code.length;
  code[jaeImmIdx] = defaultOff - (jaeImmIdx + 1);
  code.push(0xb8, 0xff, 0x00, 0x00, 0x00, 0xc3); // mov eax, 255; ret
  const caseOffsets: number[] = [];
  for (let c = 0; c < 4; c++) {
    caseOffsets.push(code.length);
    code.push(...ENDBR);
    code.push(0xb8, (c + 1) * 10, 0x00, 0x00, 0x00, 0xc3);
  }
  const roBytes: number[] = [];
  for (const off of caseOffsets) roBytes.push(...le32(codeVa + off - tableVa));
  return { code, roBytes, ctx: { codeVa, roRegions: [{ va: tableVa, bytes: roBytes }], isPie: true } };
}

function buildArm64AdrpSwitch(
  codeVa: number,
  tableVa: number,
  casePadWord: number | null = null,
): { code: number[]; roBytes: number[]; ctx: JumpTableContext } {
  const adrpVa = codeVa + 0x08;
  const pcPage = Math.floor(adrpVa / 4096);
  const tblPage = Math.floor(tableVa / 4096);
  const pageDelta = tblPage - pcPage;
  const pageOff = tableVa - tblPage * 4096;
  const ws: number[] = [
    0xf100103f, // 00: cmp x1, #4
    0x540000c2, // 04: b.hs +24 (0x1c: default)
    arm64AdrpWord(3, pageDelta), // 08: adrp x3, #pageDelta
    arm64AddImmWord(3, 3, pageOff), // 0c: add x3, x3, #pageOff
    0xb8a17864, // 10: ldrsw x4, [x3, x1, lsl #2]
    0x8b040064, // 14: add x4, x3, x4
    0xd61f0080, // 18: br x4
    0xd2801fe0, // 1c: mov x0, #255
    0xd65f03c0, // 20: ret
  ];
  const caseOffsets: number[] = [];
  for (let c = 0; c < 4; c++) {
    caseOffsets.push(ws.length * 4);
    if (casePadWord !== null) ws.push(casePadWord);
    ws.push((0xd2800000 | ((((c + 1) * 10) & 0xffff) << 5)) >>> 0);
    ws.push(0xd65f03c0);
  }
  const roBytes: number[] = [];
  for (const off of caseOffsets) roBytes.push(...le32(codeVa + off - tableVa));
  return { code: arm64Words(ws), roBytes, ctx: { codeVa, roRegions: [{ va: tableVa, bytes: roBytes }], isPie: true } };
}

function makeSwitchSpecJson(case3Val: number): string {
  const lit = (v: number) => ({ op: "lit", sort: "u64", v });
  const idx = { op: "param", name: "idx" };
  const expected = {
    op: "ite",
    cond: { op: "eq", a: idx, b: lit(0) },
    then: lit(10),
    else: {
      op: "ite",
      cond: { op: "eq", a: idx, b: lit(1) },
      then: lit(20),
      else: {
        op: "ite",
        cond: { op: "eq", a: idx, b: lit(2) },
        then: lit(30),
        else: {
          op: "ite",
          cond: { op: "eq", a: idx, b: lit(3) },
          then: lit(case3Val),
          else: lit(255),
        },
      },
    },
  };
  // Positional ABI order: param 0 = rdi/x0, param 1 = rsi/x1 (`idx`); return 0 = rax/x0 (`r`).
  return JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [
      { name: "unused", kind: "int", sort: "u64" },
      { name: "idx", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "r", sort: "u64" }],
    requires: [],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: expected }],
  });
}

test("prove/cache.ts binds proof cache keys to jump-table SHA-256, VA, and target pad kinds", () => {
  const baseInputs: ProofCacheKeyInputs = {
    target: "linux-aarch64",
    profileId: "zerolang-leaf-arm64-v1",
    proofMode: "functional",
    ctModel: null,
    codeSha256: "a".repeat(64),
    sliceOffset: 0,
    sliceLength: 64,
    linkedImageSha256: null,
    wasmFuncIndex: null,
    specSha256: "b".repeat(64),
    hintsSha256: null,
    contractSha256: null,
    fragmentExits: [],
    callees: [],
    vcSetSha256: "c".repeat(64),
    lowering: "arm64-direct",
    irSchema: null,
    solverMode: "single",
    primarySolver: "z3",
    primarySolverVersion: "4.13.3",
    secondarySolver: null,
    secondarySolverVersion: null,
    crosscheckEnabled: false,
    timeoutMs: 30_000,
  };

  // Omitting `jumpTables` and passing `[]` stay byte-identical (no cache churn for non-JT proofs).
  const keyNoJt = computeProofCacheKey(baseInputs);
  const keyEmptyJt = computeProofCacheKey({ ...baseInputs, jumpTables: [] });
  assert.equal(keyNoJt, keyEmptyJt);

  // Build real bindings from an AArch64 `bti j` jump table.
  const swBtiJ = buildArm64AdrpSwitch(0x401000, 0x400400, 0xd503249f);
  const dec = decodeArm64Leaf(swBtiJ.code);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const idxMap = new Map(dec.insns.map((ins, i) => [ins.offset, i]));
  const disc = discoverJumpTables(dec.insns, idxMap, swBtiJ.code.length, swBtiJ.ctx, AARCH64_ARCH);
  assert.equal(disc.ok, true);
  if (!disc.ok) return;
  const bindings = buildJumpTableCacheBindings(swBtiJ.code, dec.insns, disc.tables, swBtiJ.ctx, "linux-aarch64");
  assert.equal(bindings.length, 1);
  assert.equal(bindings[0]!.tableVa, 0x400400);
  assert.equal(bindings[0]!.targets.length, 4);
  for (const tg of bindings[0]!.targets) assert.equal(tg.padKind, "bti_j");

  const keyWithJt = computeProofCacheKey({ ...baseInputs, jumpTables: bindings });
  assert.notEqual(keyWithJt, keyNoJt, "attaching jump-table bindings must change cache key");

  // Mutating tableSha256 (`.rodata` edit), tableVa (relocation), or padKind (`bti_j` -> `bti_jc` / `none`)
  // MUST each invalidate the cache key.
  const keyBadHash = computeProofCacheKey({
    ...baseInputs,
    jumpTables: [{ ...bindings[0]!, tableSha256: "f".repeat(64) }],
  });
  const keyBadVa = computeProofCacheKey({
    ...baseInputs,
    jumpTables: [{ ...bindings[0]!, tableVa: 0x400800 }],
  });
  const keyBadPad = computeProofCacheKey({
    ...baseInputs,
    jumpTables: [
      {
        ...bindings[0]!,
        targets: bindings[0]!.targets.map((tg, i) => (i === 0 ? { ...tg, padKind: "bti_jc" as const } : tg)),
      },
    ],
  });
  assert.equal(new Set([keyNoJt, keyWithJt, keyBadHash, keyBadVa, keyBadPad]).size, 5);

  // Confirm x86-64 `endbr64` pad-kind detection too.
  const x64Cet = buildX64Switch(0x401000, 0x400400, true);
  const xDec = decodeLeaf(x64Cet.code);
  assert.equal(xDec.ok, true);
  if (!xDec.ok) return;
  const xIdx = new Map(xDec.insns.map((ins, i) => [ins.offset, i]));
  const xDisc = discoverJumpTables(xDec.insns, xIdx, x64Cet.code.length, x64Cet.ctx, X86_64_ARCH);
  assert.equal(xDisc.ok, true);
  if (!xDisc.ok) return;
  const xBindings = buildJumpTableCacheBindings(x64Cet.code, xDec.insns, xDisc.tables, x64Cet.ctx, "linux-x86_64");
  assert.equal(xBindings.length, 1);
  for (const tg of xBindings[0]!.targets) assert.equal(tg.padKind, "endbr64");
});

test("smt-x64.ts proves x86-64 certified jump table end-to-end with Z3 (standard + smtOnly), refutes wrong spec, and fails closed without ctx", () => {
  const sw = buildX64Switch(0x401000, 0x400400, true);
  const goodSpecRes = parseAndValidateSpec(makeSwitchSpecJson(40), null);
  assert.equal(goodSpecRes.ok, true, goodSpecRes.ok ? "" : goodSpecRes.message);
  if (!goodSpecRes.ok) return;

  // Negative 1: without `jumpTableCtx`, `jmp rax` fails closed (`prove-unmodeled-insn`).
  const noCtx = emitX64ProofVcs(sw.code, goodSpecRes.spec, null);
  assert.equal(noCtx.ok, false);
  if (!noCtx.ok) assert.equal(noCtx.code, "prove-unmodeled-insn");

  // Positive: with `jumpTableCtx`, both standard and `--smt-only` emit `vc_jt_exhaust_*` + `vc_post_*`.
  const emitted = emitX64ProofVcs(sw.code, goodSpecRes.spec, null, false, true, [], null, sw.ctx);
  assert.equal(emitted.ok, true, emitted.ok ? "" : `${emitted.code}: ${emitted.message}`);
  if (!emitted.ok) return;
  assert.ok(emitted.vcs.some((v) => v.name.startsWith("vc_jt_exhaust_")), "must emit mandatory jump-table exhaustiveness VC");

  const solver = resolveSolver("auto");
  if (solver.ok) {
    for (const vc of emitted.vcs) {
      const r = runSmt2(solver.solver, vc.smt2, 15_000);
      if (vc.kind === "non_vacuity") {
        assert.equal(r.status, "sat", `x86-64 witness VC ${vc.name} must be sat, got ${r.status}`);
      } else {
        assert.equal(r.status, "unsat", `x86-64 proof VC ${vc.name} must be unsat, got ${r.status}: ${r.detail}`);
      }
    }

    // Negative 2: wrong functional spec (case 3 returns 41 instead of 40) MUST be refuted (`sat`)!
    const badSpecRes = parseAndValidateSpec(makeSwitchSpecJson(41), null);
    assert.equal(badSpecRes.ok, true);
    if (!badSpecRes.ok) return;
    const badEmitted = emitX64ProofVcs(sw.code, badSpecRes.spec, null, false, false, [], null, sw.ctx);
    assert.equal(badEmitted.ok, true);
    if (!badEmitted.ok) return;
    let refuted = false;
    for (const vc of badEmitted.vcs) {
      if (vc.kind !== "proof") continue;
      const r = runSmt2(solver.solver, vc.smt2, 15_000);
      if (r.status === "sat") refuted = true;
    }
    assert.equal(refuted, true, "Z3 must refute wrong x86-64 jump-table postcondition");

    // Negative 3: narrow 32-bit guard (`cmp esi, 4`: `83 fe 04`) with 64-bit index `rsi`
    // lets `rsi = 0x1_0000_0000` bypass the guard -> `vc_jt_exhaust_*` MUST be refuted (`sat`) by Z3!
    const narrowCode = sw.code.slice();
    // Replace `48 83 fe 04` (at offset 4 after `endbr64`) with `90 83 fe 04` (`nop; cmp esi, 4`)
    narrowCode[4] = 0x90;
    const narrowEmitted = emitX64ProofVcs(narrowCode, goodSpecRes.spec, null, false, false, [], null, sw.ctx);
    if (narrowEmitted.ok) {
      const jtVcs = narrowEmitted.vcs.filter((v) => v.name.startsWith("vc_jt_exhaust_"));
      assert.ok(jtVcs.length > 0);
      let exhaustRefuted = false;
      for (const vc of jtVcs) {
        if (runSmt2(solver.solver, vc.smt2, 15_000).status === "sat") exhaustRefuted = true;
      }
      assert.equal(exhaustRefuted, true, "vc_jt_exhaust must refute narrow 32-bit guard with 64-bit index");
    }
  }
});

test("smt-arm64.ts proves >4 GiB AArch64 adrp+add jump table end-to-end with Z3 (standard + smtOnly), refutes wrong spec, and fails closed without ctx", () => {
  // >4 GiB virtual addresses (`0x5555_5555_5000` -> `0x5555_5555_6400`) with `bti j` pads!
  const sw = buildArm64AdrpSwitch(0x555555555000, 0x555555556400, 0xd503249f);
  const goodSpecRes = parseAndValidateSpec(makeSwitchSpecJson(40), null);
  assert.equal(goodSpecRes.ok, true, goodSpecRes.ok ? "" : goodSpecRes.message);
  if (!goodSpecRes.ok) return;

  // Negative 1: without `jumpTableCtx`, `adrp`/`br` fail closed (`prove-unmodeled-insn`).
  const noCtx = emitArm64ProofVcs(sw.code, goodSpecRes.spec, null);
  assert.equal(noCtx.ok, false);
  if (!noCtx.ok) assert.equal(noCtx.code, "prove-unmodeled-insn");

  // Positive: with `jumpTableCtx`, both standard and `--smt-only` emit `vc_jt_exhaust_*` + `vc_mem_*` + `vc_post_*`.
  const emitted = emitArm64ProofVcs(sw.code, goodSpecRes.spec, null, false, true, [], null, sw.ctx);
  assert.equal(emitted.ok, true, emitted.ok ? "" : `${emitted.code}: ${emitted.message}`);
  if (!emitted.ok) return;
  assert.ok(emitted.vcs.some((v) => v.name.startsWith("vc_jt_exhaust_")), "must emit mandatory ARM64 jump-table exhaustiveness VC");

  const solver = resolveSolver("auto");
  if (solver.ok) {
    for (const vc of emitted.vcs) {
      const r = runSmt2(solver.solver, vc.smt2, 15_000);
      if (vc.kind === "non_vacuity") {
        assert.equal(r.status, "sat", `ARM64 witness VC ${vc.name} must be sat, got ${r.status}`);
      } else {
        assert.equal(r.status, "unsat", `ARM64 proof VC ${vc.name} must be unsat, got ${r.status}: ${r.detail}`);
      }
    }

    // Negative 2: wrong functional spec (case 3 returns 41 instead of 40) MUST be refuted (`sat`)!
    const badSpecRes = parseAndValidateSpec(makeSwitchSpecJson(41), null);
    assert.equal(badSpecRes.ok, true);
    if (!badSpecRes.ok) return;
    const badEmitted = emitArm64ProofVcs(sw.code, badSpecRes.spec, null, false, false, [], null, sw.ctx);
    assert.equal(badEmitted.ok, true);
    if (!badEmitted.ok) return;
    let refuted = false;
    for (const vc of badEmitted.vcs) {
      if (vc.kind !== "proof") continue;
      const r = runSmt2(solver.solver, vc.smt2, 15_000);
      if (r.status === "sat") refuted = true;
    }
    assert.equal(refuted, true, "Z3 must refute wrong AArch64 jump-table postcondition");
  }
});

test("empty writable span pointing inside a jump table is NOT dropped: wrong postcondition MUST be refuted by Z3 (x86-64 + AArch64)", () => {
  const solver = resolveSolver("auto");
  if (!solver.ok) return;

  // Portable spec: `out` is a writable pointer of length `len` (`len == 0` allowed).
  // `ensures`: `r == switch(idx)` for EVERY valid empty pointer `out`, including `out == tableVa + 4`.
  const lit = (v: number) => ({ op: "lit", sort: "u64", v });
  const idx = { op: "param", name: "idx" };
  const expected = {
    op: "ite",
    cond: { op: "eq", a: idx, b: lit(0) },
    then: lit(10),
    else: {
      op: "ite",
      cond: { op: "eq", a: idx, b: lit(1) },
      then: lit(20),
      else: {
        op: "ite",
        cond: { op: "eq", a: idx, b: lit(2) },
        then: lit(30),
        else: {
          op: "ite",
          cond: { op: "eq", a: idx, b: lit(3) },
          then: lit(40),
          else: lit(255),
        },
      },
    },
  };
  const emptySpanSpecJson = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [
      { name: "out", kind: "ptr", elem: "u8", access: "write", span_param: "len", nullable: false },
      { name: "idx", kind: "int", sort: "u64" },
      { name: "len", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "r", sort: "u64" }],
    requires: [{ op: "eq", a: { op: "param", name: "len" }, b: lit(0) }],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: expected }],
  });
  const specRes = parseAndValidateSpec(emptySpanSpecJson, null);
  assert.equal(specRes.ok, true, specRes.ok ? "" : specRes.message);
  if (!specRes.ok) return;

  // 1. x86-64: prefix `cmp rdi, 0x400404; jne +6; mov eax, 999; ret` before the certified switch.
  // If empty writable spans inside `[0x400400, 0x400410)` were dropped as disjoint, Z3 would
  // falsely PROVE this buggy routine! With the empty-span guard, Z3 MUST refute it (`sat`).
  const x64TableVa = 0x400400;
  const x64CodeVa = 0x401000;
  const x64BugPrefix = [
    0x48, 0x81, 0xff, ...le32(x64TableVa + 4), // cmp rdi, 0x400404 (7 B)
    0x75, 0x06, // jne +6 (2 B)
    0xb8, ...le32(999), // mov eax, 999 (5 B)
    0xc3, // ret (1 B)
  ]; // total 15 B
  const x64Tail = buildX64Switch(x64CodeVa + x64BugPrefix.length, x64TableVa, false);
  const x64BugCode = [...x64BugPrefix, ...x64Tail.code];
  const x64BugCtx: JumpTableContext = { codeVa: x64CodeVa, roRegions: x64Tail.ctx.roRegions, isPie: true };
  const x64Emitted = emitX64ProofVcs(x64BugCode, specRes.spec, null, false, false, [], null, x64BugCtx);
  assert.equal(x64Emitted.ok, true, x64Emitted.ok ? "" : x64Emitted.message);
  if (!x64Emitted.ok) return;
  let x64PostRefuted = false;
  for (const vc of x64Emitted.vcs) {
    if (vc.kind !== "proof") continue;
    if (runSmt2(solver.solver, vc.smt2, 15_000).status === "sat") x64PostRefuted = true;
  }
  assert.equal(x64PostRefuted, true, "x86-64 Z3 must refute buggy behavior on empty writable span inside jump table");

  // 2. AArch64: prefix `movz x9, #0x0404; movk x9, #0x0040, lsl #16; cmp x0, x9; b.ne +12; mov x0, #999; ret`
  // before the certified `adrp + add` switch.
  const armTableVa = 0x400400;
  const armCodeVa = 0x401000;
  const armBugPrefixWords = [
    0xd2808089, // movz x9, #0x0404
    0xf2a00809, // movk x9, #0x0040, lsl #16 -> x9 = 0x400404
    0xeb09001f, // cmp x0, x9
    0x54000061, // b.ne +12 (skip mov + ret)
    0xd2807ce0, // mov x0, #999
    0xd65f03c0, // ret
  ]; // 6 words = 24 B
  const armTail = buildArm64AdrpSwitch(armCodeVa + armBugPrefixWords.length * 4, armTableVa, null);
  const armBugCode = [...arm64Words(armBugPrefixWords), ...armTail.code];
  const armBugCtx: JumpTableContext = { codeVa: armCodeVa, roRegions: armTail.ctx.roRegions, isPie: true };
  const armEmitted = emitArm64ProofVcs(armBugCode, specRes.spec, null, false, false, [], null, armBugCtx);
  assert.equal(armEmitted.ok, true, armEmitted.ok ? "" : armEmitted.message);
  if (!armEmitted.ok) return;
  let armPostRefuted = false;
  for (const vc of armEmitted.vcs) {
    if (vc.kind !== "proof") continue;
    if (runSmt2(solver.solver, vc.smt2, 15_000).status === "sat") armPostRefuted = true;
  }
  assert.equal(armPostRefuted, true, "ARM64 Z3 must refute buggy behavior on empty writable span inside jump table");
});

function buildMinimalJumpTableElf(machine: 62 | 183, codeVa: number, code: readonly number[], roVa: number, ro: readonly number[]): Uint8Array {
  const w16 = (b: Uint8Array, off: number, v: number) => {
    b[off] = v & 0xff;
    b[off + 1] = (v >>> 8) & 0xff;
  };
  const w32 = (b: Uint8Array, off: number, v: number) => {
    b[off] = v & 0xff;
    b[off + 1] = (v >>> 8) & 0xff;
    b[off + 2] = (v >>> 16) & 0xff;
    b[off + 3] = (v >>> 24) & 0xff;
  };
  const w64 = (b: Uint8Array, off: number, v: number) => {
    w32(b, off, v >>> 0);
    w32(b, off + 4, Math.floor(v / 4294967296) >>> 0);
  };
  const strtab = Buffer.from("\0dispatch\0", "utf8");
  const symtab = new Uint8Array(48); // NULL + 1 STT_FUNC global symbol `dispatch`
  w32(symtab, 24, 1);
  symtab[28] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
  w16(symtab, 30, 1); // .text
  w64(symtab, 32, codeVa);
  w64(symtab, 40, code.length);

  const strtabOff = 0x3000;
  const symtabOff = 0x3020;
  const shoff = 0x3080;
  const buf = new Uint8Array(shoff + 4 * 64);
  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  w16(buf, 16, 3); // ET_DYN
  w16(buf, 18, machine);
  w32(buf, 20, 1);
  w64(buf, 24, codeVa);
  w64(buf, 32, 64); // e_phoff
  w64(buf, 40, shoff);
  w16(buf, 52, 64);
  w16(buf, 54, 56);
  w16(buf, 56, 2); // 2 PT_LOAD segments
  w16(buf, 58, 64);
  w16(buf, 60, 4); // NULL, .text, .strtab, .symtab
  w16(buf, 62, 0);

  // PHDR 0: RX code at file 0x1000 -> vaddr codeVa
  w32(buf, 64, 1);
  w32(buf, 68, 5); // PF_R | PF_X
  w64(buf, 72, 0x1000);
  w64(buf, 80, codeVa);
  w64(buf, 88, codeVa);
  w64(buf, 96, code.length);
  w64(buf, 104, code.length);
  w64(buf, 112, 0x1000);

  // PHDR 1: R rodata at file 0x2000 -> vaddr roVa
  w32(buf, 120, 1);
  w32(buf, 124, 4); // PF_R
  w64(buf, 128, 0x2000);
  w64(buf, 136, roVa);
  w64(buf, 144, roVa);
  w64(buf, 152, ro.length);
  w64(buf, 160, ro.length);
  w64(buf, 168, 0x1000);

  buf.set(code, 0x1000);
  buf.set(ro, 0x2000);
  buf.set(strtab, strtabOff);
  buf.set(symtab, symtabOff);

  const writeSh = (idx: number, type: number, flags: number, addr: number, off: number, size: number, link: number, entsize: number) => {
    const p = shoff + idx * 64;
    w32(buf, p + 4, type);
    w64(buf, p + 8, flags);
    w64(buf, p + 16, addr);
    w64(buf, p + 24, off);
    w64(buf, p + 32, size);
    w32(buf, p + 40, link);
    w64(buf, p + 56, entsize);
  };
  writeSh(1, 1, 6, codeVa, 0x1000, code.length, 0, 0);
  writeSh(2, 3, 0, 0, strtabOff, strtab.length, 0, 0);
  writeSh(3, 2, 0, 0, symtabOff, symtab.length, 2, 24);
  return buf;
}

test("CLI zero --experimental=prove prove --elf --symbol proves certified x86-64 and AArch64 ELF jump tables end-to-end", () => {
  const solver = resolveSolver("auto");
  if (!solver.ok) return;
  const dir = mkdtempSync(join(tmpdir(), "zl-jt-cli-"));
  try {
    const specPath = join(dir, "spec.json");
    writeFileSync(specPath, makeSwitchSpecJson(40));

    // 1. x86-64 ELF jump table via CLI
    const xSw = buildX64Switch(0x1000, 0x2000, false);
    const xElfPath = join(dir, "x64.elf");
    writeFileSync(xElfPath, buildMinimalJumpTableElf(62, 0x1000, xSw.code, 0x2000, xSw.roBytes));
    const xRes = runCli([
      "--experimental=prove",
      "prove",
      "--elf",
      xElfPath,
      "--symbol",
      "dispatch",
      "--spec",
      specPath,
      "--solver",
      "auto",
      "--no-cache",
    ]);
    assert.equal(xRes.status, 0, `x86-64 ELF jump-table CLI prove failed: ${xRes.stdout} ${xRes.stderr}`);
    const xJson = JSON.parse(xRes.stdout) as { ok?: boolean; verdict?: string };
    assert.equal(xJson.ok, true);
    assert.equal(xJson.verdict, "PROVED");

    // 2. AArch64 `adrp + add` ELF jump table via CLI
    const aSw = buildArm64AdrpSwitch(0x1000, 0x2000, null);
    const aElfPath = join(dir, "arm64.elf");
    writeFileSync(aElfPath, buildMinimalJumpTableElf(183, 0x1000, aSw.code, 0x2000, aSw.roBytes));
    const aRes = runCli([
      "--experimental=prove",
      "prove",
      "--elf",
      aElfPath,
      "--symbol",
      "dispatch",
      "--spec",
      specPath,
      "--solver",
      "auto",
      "--no-cache",
    ]);
    assert.equal(aRes.status, 0, `AArch64 ELF jump-table CLI prove failed: ${aRes.stdout} ${aRes.stderr}`);
    const aJson = JSON.parse(aRes.stdout) as { ok?: boolean; verdict?: string };
    assert.equal(aJson.ok, true);
    assert.equal(aJson.verdict, "PROVED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("ET_DYN (PIE) models a symbolic 4 KiB page-aligned load slide: link-time VA postconditions prove on ET_EXEC and are REFUTED on ET_DYN (x86-64 + AArch64)", () => {
  const solver = resolveSolver("auto");
  if (!solver.ok) return;

  const expectLinkVaSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0x2000 } }],
    }),
    null,
  );
  assert.equal(expectLinkVaSpec.ok, true);
  if (!expectLinkVaSpec.ok) return;

  // 1. x86-64: `lea rax, [rip + (0x2000 - 0x1007)]; ret` (returns runtime VA of 0x2000)
  const x64LeaCode = [0x48, 0x8d, 0x05, ...le32(0x2000 - 0x1007), 0xc3];
  const x64ExecCtx: JumpTableContext = { codeVa: 0x1000, roRegions: [{ va: 0x2000, bytes: [0, 0, 0, 0] }], isPie: false };
  const x64PieCtx: JumpTableContext = { codeVa: 0x1000, roRegions: [{ va: 0x2000, bytes: [0, 0, 0, 0] }], isPie: true };

  const xExecEmit = emitX64ProofVcs(x64LeaCode, expectLinkVaSpec.spec, null, false, false, [], null, x64ExecCtx);
  assert.equal(xExecEmit.ok, true, xExecEmit.ok ? "" : xExecEmit.message);
  if (!xExecEmit.ok) return;
  for (const vc of xExecEmit.vcs) {
    if (vc.kind !== "proof") continue;
    assert.equal(runSmt2(solver.solver, vc.smt2, 15_000).status, "unsat", "ET_EXEC link-time VA postcondition should prove");
  }

  const xPieEmit = emitX64ProofVcs(x64LeaCode, expectLinkVaSpec.spec, null, false, false, [], null, x64PieCtx);
  assert.equal(xPieEmit.ok, true, xPieEmit.ok ? "" : xPieEmit.message);
  if (!xPieEmit.ok) return;
  let xPieRefuted = false;
  for (const vc of xPieEmit.vcs) {
    if (vc.kind !== "proof") continue;
    if (runSmt2(solver.solver, vc.smt2, 15_000).status === "sat") xPieRefuted = true;
  }
  assert.equal(xPieRefuted, true, "ET_DYN (PIE) MUST refute link-time-constant VA postcondition on x86-64");

  // 2. AArch64: `adrp x0, #1; add x0, x0, #0; ret` (from 0x1000 -> page 0x2000)
  const armAdrpCode = arm64Words([arm64AdrpWord(0, 1), arm64AddImmWord(0, 0, 0), 0xd65f03c0]);
  const aExecEmit = emitArm64ProofVcs(armAdrpCode, expectLinkVaSpec.spec, null, false, false, [], null, x64ExecCtx);
  assert.equal(aExecEmit.ok, true, aExecEmit.ok ? "" : aExecEmit.message);
  if (!aExecEmit.ok) return;
  for (const vc of aExecEmit.vcs) {
    if (vc.kind !== "proof") continue;
    assert.equal(runSmt2(solver.solver, vc.smt2, 15_000).status, "unsat", "ARM64 ET_EXEC link-time VA postcondition should prove");
  }

  const aPieEmit = emitArm64ProofVcs(armAdrpCode, expectLinkVaSpec.spec, null, false, false, [], null, x64PieCtx);
  assert.equal(aPieEmit.ok, true, aPieEmit.ok ? "" : aPieEmit.message);
  if (!aPieEmit.ok) return;
  let aPieRefuted = false;
  for (const vc of aPieEmit.vcs) {
    if (vc.kind !== "proof") continue;
    if (runSmt2(solver.solver, vc.smt2, 15_000).status === "sat") aPieRefuted = true;
  }
  assert.equal(aPieRefuted, true, "ET_DYN (PIE) MUST refute link-time-constant VA postcondition on AArch64");

  // 3. Downward PIE rebase test: a nonzero-linked ET_DYN symbol at VA `0x401000` referencing
  // `.rodata` at `0x402000` can be loaded BELOW its link address (negative two's-complement slide,
  // e.g. `-0x400000` -> runtime `0x2000`), so a false lower-bound postcondition `r >= 0x402000`
  // MUST prove on ET_EXEC and be REFUTED (`sat`) on ET_DYN for both x86-64 and AArch64!
  const lowerBoundSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{ op: "uge", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0x402000 } }],
    }),
    null,
  );
  assert.equal(lowerBoundSpec.ok, true);
  if (!lowerBoundSpec.ok) return;
  const hiExecCtx: JumpTableContext = { codeVa: 0x401000, roRegions: [{ va: 0x402000, bytes: [0, 0, 0, 0] }], isPie: false };
  const hiPieCtx: JumpTableContext = { codeVa: 0x401000, roRegions: [{ va: 0x402000, bytes: [0, 0, 0, 0] }], isPie: true };

  // x86-64 downward rebase refutation:
  const xHiExec = emitX64ProofVcs(x64LeaCode, lowerBoundSpec.spec, null, false, false, [], null, hiExecCtx);
  assert.equal(xHiExec.ok, true);
  if (!xHiExec.ok) return;
  for (const vc of xHiExec.vcs) {
    if (vc.kind !== "proof") continue;
    assert.equal(runSmt2(solver.solver, vc.smt2, 15_000).status, "unsat", "x86-64 ET_EXEC lower-bound postcondition should prove");
  }
  const xHiPie = emitX64ProofVcs(x64LeaCode, lowerBoundSpec.spec, null, false, false, [], null, hiPieCtx);
  assert.equal(xHiPie.ok, true);
  if (!xHiPie.ok) return;
  let xDownRefuted = false;
  for (const vc of xHiPie.vcs) {
    if (vc.kind !== "proof") continue;
    if (runSmt2(solver.solver, vc.smt2, 15_000).status === "sat") xDownRefuted = true;
  }
  assert.equal(xDownRefuted, true, "x86-64 ET_DYN downward rebase MUST refute link-address lower bound");

  // AArch64 downward rebase refutation:
  const aHiExec = emitArm64ProofVcs(armAdrpCode, lowerBoundSpec.spec, null, false, false, [], null, hiExecCtx);
  assert.equal(aHiExec.ok, true);
  if (!aHiExec.ok) return;
  for (const vc of aHiExec.vcs) {
    if (vc.kind !== "proof") continue;
    assert.equal(runSmt2(solver.solver, vc.smt2, 15_000).status, "unsat", "ARM64 ET_EXEC lower-bound postcondition should prove");
  }
  const aHiPie = emitArm64ProofVcs(armAdrpCode, lowerBoundSpec.spec, null, false, false, [], null, hiPieCtx);
  assert.equal(aHiPie.ok, true);
  if (!aHiPie.ok) return;
  let aDownRefuted = false;
  for (const vc of aHiPie.vcs) {
    if (vc.kind !== "proof") continue;
    if (runSmt2(solver.solver, vc.smt2, 15_000).status === "sat") aDownRefuted = true;
  }
  assert.equal(aDownRefuted, true, "ARM64 ET_DYN downward rebase MUST refute link-address lower bound");
});

test("shared jump tables are pinned once and excessive sites or aggregate bytes fail closed with prove-term-budget (x86-64 + AArch64)", () => {
  const specRes = parseAndValidateSpec(makeSwitchSpecJson(40), null);
  assert.equal(specRes.ok, true);
  if (!specRes.ok) return;

  // 1. Two x86-64 dispatch sites sharing ONE 16-byte table: byte assertions must be pinned ONCE (16, not 32).
  const codeVa = 0x1000;
  const tableVa = 0x2000;
  // Site 1 (if rdi == 0) and Site 2 (else) both dispatch through `tableVa` to the same 4 case arms.
  const dualCode: number[] = [];
  dualCode.push(0x48, 0x83, 0xfe, 0x04); // 00: cmp rsi, 4
  const jaeDefIdx = dualCode.length + 1;
  dualCode.push(0x73, 0x00); // 04: jae default
  dualCode.push(0x48, 0x85, 0xff); // 06: test rdi, rdi
  const jnzSite2Idx = dualCode.length + 1;
  dualCode.push(0x75, 0x00); // 09: jnz site2
  // Site 1:
  const lea1Off = dualCode.length;
  dualCode.push(0x48, 0x8d, 0x0d, ...le32(tableVa - (codeVa + lea1Off + 7)));
  dualCode.push(0x48, 0x63, 0x04, 0xb1, 0x48, 0x01, 0xc8, 0xff, 0xe0);
  // Site 2 (same tableVa):
  const site2Off = dualCode.length;
  dualCode[jnzSite2Idx] = site2Off - (jnzSite2Idx + 1);
  dualCode.push(0x48, 0x83, 0xfe, 0x04); // re-guard for discoverJumpTables
  const jaeDef2Idx = dualCode.length + 1;
  dualCode.push(0x73, 0x00);
  const lea2Off = dualCode.length;
  dualCode.push(0x48, 0x8d, 0x0d, ...le32(tableVa - (codeVa + lea2Off + 7)));
  dualCode.push(0x48, 0x63, 0x04, 0xb1, 0x48, 0x01, 0xc8, 0xff, 0xe0);
  const defOff = dualCode.length;
  dualCode[jaeDefIdx] = defOff - (jaeDefIdx + 1);
  dualCode[jaeDef2Idx] = defOff - (jaeDef2Idx + 1);
  dualCode.push(0xb8, 0xff, 0x00, 0x00, 0x00, 0xc3);
  const caseOffs: number[] = [];
  for (let c = 0; c < 4; c++) {
    caseOffs.push(dualCode.length);
    dualCode.push(0xb8, (c + 1) * 10, 0x00, 0x00, 0x00, 0xc3);
  }
  const sharedRo: number[] = [];
  for (const off of caseOffs) sharedRo.push(...le32(codeVa + off - tableVa));
  const dualCtx: JumpTableContext = { codeVa, roRegions: [{ va: tableVa, bytes: sharedRo }], isPie: true };
  const dualEmit = emitX64ProofVcs(dualCode, specRes.spec, null, false, false, [], null, dualCtx);
  assert.equal(dualEmit.ok, true, dualEmit.ok ? "" : dualEmit.message);
  if (!dualEmit.ok) return;
  const firstProofVc = dualEmit.vcs.find((v) => v.kind === "proof" && !v.name.startsWith("vc_jt_exhaust_"));
  assert.ok(firstProofVc !== undefined);
  const pinnedMatches = firstProofVc.smt2.match(/\(assert \(= \(select s0_mem /g) ?? [];
  assert.equal(pinnedMatches.length, 16, `shared 16-byte jump table must be pinned once (16 asserts), got ${String(pinnedMatches.length)}`);

  // 2. Hostile x86-64 routine with 65 dispatch sites sharing one table MUST refuse early with `prove-term-budget`.
  const manyCode: number[] = [];
  const siteFixups: number[] = [];
  for (let s = 0; s < 65; s++) {
    manyCode.push(0x48, 0x83, 0xfe, 0x04); // cmp rsi, 4
    const jaeAt = manyCode.length + 2;
    manyCode.push(0x0f, 0x83, 0, 0, 0, 0); // jae rel32 (next/default)
    siteFixups.push(jaeAt);
    const leaAt = manyCode.length;
    manyCode.push(0x48, 0x8d, 0x0d, ...le32(tableVa - (codeVa + leaAt + 7)));
    manyCode.push(0x48, 0x63, 0x04, 0xb1, 0x48, 0x01, 0xc8, 0xff, 0xe0);
  }
  const manyDefOff = manyCode.length;
  manyCode.push(0xb8, 0xff, 0x00, 0x00, 0x00, 0xc3);
  const manyTargetOff = manyCode.length;
  manyCode.push(0xb8, 0x0a, 0x00, 0x00, 0x00, 0xc3);
  for (let s = 0; s < siteFixups.length; s++) {
    const pos = siteFixups[s]!;
    const target = s + 1 < siteFixups.length ? siteFixups[s + 1]! - 6 : manyDefOff;
    const rel = target - (pos + 4);
    const bs = le32(rel);
    for (let k = 0; k < 4; k++) manyCode[pos + k] = bs[k]!;
  }
  const manyRo: number[] = [];
  for (let c = 0; c < 4; c++) manyRo.push(...le32(codeVa + manyTargetOff - tableVa));
  const manyRes = emitX64ProofVcs(manyCode, specRes.spec, null, false, false, [], null, {
    codeVa,
    roRegions: [{ va: tableVa, bytes: manyRo }],
    isPie: true,
  });
  assert.equal(manyRes.ok, false, "65 jump-table dispatch sites must fail closed");
  if (!manyRes.ok) assert.equal(manyRes.code, "prove-term-budget");

  // 3. Hostile AArch64 routine with TWO valid 600-entry tables (2400 + 2400 = 4800 B > 4096 B)
  // MUST refuse early with `prove-term-budget` before allocating the second table slice.
  const halfCount = 600;
  const tbl1Va = 0x2000;
  const tbl2Va = 0x3000;
  const twoBigWords: number[] = [
    // Site 1 (table at 0x2000, 600 entries = 2400 B):
    (0xf100003f | ((halfCount & 0xfff) << 10)) >>> 0, // 00: cmp x1, #600
    0x540000e2, // 04: b.hs site2 (+28 -> 0x20)
    arm64AdrpWord(3, 1), // 08: adrp x3, #1 (0x2000)
    arm64AddImmWord(3, 3, 0), // 0c: add x3, x3, #0
    0xb8a17864, // 10: ldrsw x4, [x3, x1, lsl #2]
    0x8b040064, // 14: add x4, x3, x4
    0xd61f0080, // 18: br x4
    0xd503201f, // 1c: nop
    // Site 2 (table at 0x3000, 600 entries = 2400 B -> aggregate 4800 B > 4096 B):
    (0xf100003f | ((halfCount & 0xfff) << 10)) >>> 0, // 20: cmp x1, #600
    0x540000c2, // 24: b.hs default (+24 -> 0x3c)
    arm64AdrpWord(3, 2), // 28: adrp x3, #2 (0x3000)
    arm64AddImmWord(3, 3, 0), // 2c: add x3, x3, #0
    0xb8a17864, // 30: ldrsw x4, [x3, x1, lsl #2]
    0x8b040064, // 34: add x4, x3, x4
    0xd61f0080, // 38: br x4
    0xd2801fe0, // 3c: default: mov x0, #255
    0xd65f03c0, // 40: ret
    0xd2800140, // 44: case: mov x0, #10
    0xd65f03c0, // 48: ret
  ];
  const ro1: number[] = [];
  const ro2: number[] = [];
  for (let c = 0; c < halfCount; c++) {
    ro1.push(...le32(codeVa + 0x44 - tbl1Va));
    ro2.push(...le32(codeVa + 0x44 - tbl2Va));
  }
  const bigRes = emitArm64ProofVcs(arm64Words(twoBigWords), specRes.spec, null, false, false, [], null, {
    codeVa,
    roRegions: [
      { va: tbl1Va, bytes: ro1 },
      { va: tbl2Va, bytes: ro2 },
    ],
    isPie: true,
  });
  assert.equal(bigRes.ok, false, "4800-byte aggregate jump tables must exceed 4096-byte pinning budget");
  if (!bigRes.ok) assert.equal(bigRes.code, "prove-term-budget");
});
