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
