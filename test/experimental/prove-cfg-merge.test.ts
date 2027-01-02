import assert from "node:assert/strict";
import { test } from "node:test";

import {
  MAX_ACYCLIC_STEPS,
  MAX_JT_ARMS,
  MAX_TOTAL_SMT_CHARS,
  MAX_VC_CHARS,
  buildBalancedIteBvTable,
  tryHoistGuardedMemStore,
} from "../../src/experimental/prove/cfg-merge.ts";
import {
  emitArm64ProofVcs,
  emitWasm32ProofVcs,
  emitX64ProofVcs,
  evaluateEntryWitnessPlanSync,
  parseAndValidateSpec,
  resolveSolver,
  runSmt2,
} from "../../src/experimental/prove/index.ts";
import type { JumpTableContext } from "../../src/verify/jump-tables.ts";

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

function lebU32(n: number): number[] {
  const out: number[] = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

function lebS32(n: number): number[] {
  const out: number[] = [];
  let v = n | 0;
  for (;;) {
    let b = v & 0x7f;
    v >>= 7;
    const done = (v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0);
    if (!done) b |= 0x80;
    out.push(b);
    if (done) break;
  }
  return out;
}

function wasmSection(id: number, payload: number[]): number[] {
  return [id, ...lebU32(payload.length), ...payload];
}

function wasmVec(items: number[][]): number[] {
  const out: number[] = [...lebU32(items.length)];
  for (const it of items) out.push(...it);
  return out;
}

function wasmStr(s: string): number[] {
  const bs = Array.from(Buffer.from(s, "utf8"));
  return [...lebU32(bs.length), ...bs];
}

function buildWasmSingleFunc(
  params: number[],
  results: number[],
  body: number[],
  exportName: string = "f",
): number[] {
  const typeSec = wasmSection(1, wasmVec([[0x60, ...lebU32(params.length), ...params, ...lebU32(results.length), ...results]]));
  const funcSec = wasmSection(3, [0x01, 0x00]);
  const memSec = wasmSection(5, [0x01, 0x00, 0x01]);
  const expSec = wasmSection(7, vecWithMem(exportName));
  const codeSec = wasmSection(10, wasmVec([[...lebU32(body.length), ...body]]));
  return [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...funcSec,
    ...memSec,
    ...expSec,
    ...codeSec,
  ];
}

function vecWithMem(exportName: string): number[] {
  return wasmVec([
    [...wasmStr(exportName), 0x00, 0x00],
    [...wasmStr("memory"), 0x02, 0x00],
  ]);
}

test("unified prove caps and compact balanced ite rodata table folding", () => {
  assert.equal(MAX_ACYCLIC_STEPS, 4096);
  assert.equal(MAX_VC_CHARS, 8_388_608);
  assert.equal(MAX_TOTAL_SMT_CHARS, 67_108_864);
  assert.equal(MAX_JT_ARMS, 256);

  // 256-entry byte DFA with 200 identical entries collapses adjacent runs into compact leaves.
  const dfaEntries: string[] = [];
  for (let i = 0; i < 256; i++) {
    dfaEntries.push(i < 200 ? "#x00000010" : "#x00000020");
  }
  const tree = buildBalancedIteBvTable(dfaEntries, "idx", (n) => "#x" + n.toString(16).padStart(16, "0"));
  const iteCount = (tree.match(/\(ite /g) ?? []).length;
  assert.ok(iteCount <= 8, `256-entry two-class table should fold to <= 8 ite nodes, got ${String(iteCount)}`);
});

test("x86-64 CFG join-point ite merge collapses 2^9 = 512 paths (with memory stores, guarded div, and dead arm) + negative controls", () => {
  const solver = resolveSolver("auto");
  if (!solver.ok) return;

  // Routine `f(x: rdi, out: rsi [8B rw], d: rdx) -> rax`:
  //   xor r8d, r8d                    ; r8 = popcount of low 8 bits of rdi
  //   for k = 0..7:
  //     mov byte ptr [rsi + k], 0     ; init out[k] = 0
  //     test rdi, (1 << k)
  //     jz skip_k
  //     add r8, 1
  //     mov byte ptr [rsi + k], 1
  //     skip_k:
  //   ; Guarded division (good: `test rdx, rdx; jz skip_div`, buggy: `cmp rdx, 1; je skip_div`):
  //   mov rax, r8
  //   mov rcx, rdx                    ; divisor in rcx
  //   test rcx, rcx (or cmp rcx, 1)
  //   jz/je skip_div
  //   xor edx, edx
  //   div rcx                         ; rax = r8 / d
  //   skip_div:
  //   ; Dead branch (`r8 <= 8`, so `rax <= 8`, never >= 9):
  //   cmp rax, 9
  //   jb live_exit
  //   mov eax, 999                    ; dead instruction!
  //   live_exit:
  //   ret
  const buildX64Diamond = (buggyDivGuard: boolean): { code: number[]; deadBranchOff: number; deadMovOff: number } => {
    const code: number[] = [];
    code.push(0x45, 0x31, 0xc0); // xor r8d, r8d
    for (let k = 0; k < 8; k++) {
      // mov byte ptr [rsi + k], 0
      code.push(0xc6, 0x46, k, 0x00);
      // test edi, (1 << k): f7 c7 imm32
      code.push(0xf7, 0xc7, ...le32(1 << k));
      // jz +8 (add r8, 1 is 4 B; mov byte ptr [rsi+k], 1 is 4 B -> 8 B)
      code.push(0x74, 0x08);
      code.push(0x49, 0x83, 0xc0, 0x01); // add r8, 1 (4 B)
      code.push(0xc6, 0x46, k, 0x01); // mov byte ptr [rsi + k], 1 (4 B)
    }
    code.push(0x4c, 0x89, 0xc0); // mov rax, r8
    code.push(0x0f, 0xb6, 0xca); // movzx ecx, dl (8-bit param d in cl)
    if (!buggyDivGuard) {
      code.push(0x84, 0xc9); // test cl, cl
      code.push(0x74, 0x05); // jz +5 (div cl [2] + movzx eax, al [3] = 5 B)
    } else {
      code.push(0x80, 0xf9, 0x01); // cmp cl, 1
      code.push(0x74, 0x05); // je +5 (BUG: lets cl == 0 reach div cl!)
    }
    code.push(0xf6, 0xf1); // div cl (ax / cl -> al, ah) (2 B)
    code.push(0x0f, 0xb6, 0xc0); // movzx eax, al (3 B)
    code.push(0x48, 0x83, 0xf8, 0x09); // cmp rax, 9
    const deadBranchOff = code.length;
    code.push(0x72, 0x05); // jb +5 (live_exit)
    const deadMovOff = code.length;
    code.push(0xb8, ...le32(999)); // mov eax, 999 (5 B, DEAD!)
    code.push(0xc3); // ret
    return { code, deadBranchOff, deadMovOff };
  };

  // Spec: out[k] == ((x >> k) & 1) for k = 0..7, and r == (d == 0 ? sum : sum / d)
  const lit64 = (v: number) => ({ op: "lit", sort: "u64", v });
  const lit8 = (v: number) => ({ op: "lit", sort: "u8", v });
  const xParam = { op: "param", name: "x" };
  const dParam = { op: "param", name: "d" };
  const bitExpr = (k: number) => ({
    op: "bitand",
    a: { op: "lshr", a: xParam, b: lit8(k) },
    b: lit8(1),
  });
  let sumExpr: Record<string, unknown> = bitExpr(0);
  for (let k = 1; k < 8; k++) {
    sumExpr = { op: "add", a: sumExpr, b: bitExpr(k) };
  }
  const makeSpec = (wrongOffset: number) => {
    const ensures: unknown[] = [];
    for (let k = 0; k < 8; k++) {
      ensures.push({
        op: "eq",
        a: { op: "load_u8", mem: "post", ptr: "out", off: lit64(k) },
        b: {
          op: "ite",
          cond: { op: "eq", a: bitExpr(k), b: lit8(0) },
          then: lit8(0),
          else: lit8(1),
        },
      });
    }
    const expectedR = {
      op: "ite",
      cond: { op: "eq", a: dParam, b: lit8(0) },
      then: wrongOffset === 0 ? sumExpr : { op: "add", a: sumExpr, b: lit8(wrongOffset) },
      else: { op: "udiv", a: sumExpr, b: dParam },
    };
    ensures.push({ op: "eq", a: { op: "result", name: "r" }, b: expectedR });
    const parsed = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "x", kind: "int", sort: "u8" },
          { name: "out", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 8 },
          { name: "d", kind: "int", sort: "u8" },
        ],
        returns: [{ name: "r", sort: "u8" }],
        requires: [],
        ensures,
      }),
      null,
    );
    assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.message);
    return parsed.ok ? parsed.spec : null!;
  };

  // Positive: 2^9 = 512 paths collapse to 1 proof exit VC and prove with Z3!
  const good = buildX64Diamond(false);
  const goodSpec = makeSpec(0);
  const emitted = emitX64ProofVcs(good.code, goodSpec, null);
  assert.equal(emitted.ok, true, emitted.ok ? "" : `${emitted.code}: ${emitted.message}`);
  if (!emitted.ok) return;
  const proofVcs = emitted.vcs.filter((v) => v.kind === "proof");
  assert.equal(proofVcs.length, 1, `expected 1 merged proof VC for 512-path CFG, got ${String(proofVcs.length)}`);
  for (const vc of emitted.vcs) {
    const r = runSmt2(solver.solver, vc.smt2, 30_000);
    assert.equal(r.status, vc.kind === "non_vacuity" ? "sat" : "unsat", `${vc.name}: ${r.status} ${r.detail}`);
  }

  // Path coverage soundness on merged CFG: dead arm (`jb` fallthrough arm 0) MUST be infeasible
  // and its dead `mov eax, 999` instruction MUST NOT be credited in `feasible_insns`!
  assert.ok(emitted.pathCoveragePlan !== null);
  const cov = evaluateEntryWitnessPlanSync({
    plan: emitted.pathCoveragePlan!,
    sliceOffset: 0,
    solver: solver.solver,
    timeoutMs: 15_000,
  });
  assert.equal(cov.feasible_insns.includes(good.deadMovOff), false, "dead instruction inside merged CFG must not be marked feasible");
  const deadArmInfeasible = cov.infeasible_arms.some((a) => a.image_offset === good.deadBranchOff && a.arm === 0);
  assert.equal(deadArmInfeasible, true, "dead branch arm inside merged CFG must be classified infeasible");

  // Negative 1: wrong spec MUST refute (`sat`).
  const badSpecEmit = emitX64ProofVcs(good.code, makeSpec(1), null);
  assert.equal(badSpecEmit.ok, true);
  if (!badSpecEmit.ok) return;
  const badSpecProof = badSpecEmit.vcs.find((v) => v.kind === "proof")!;
  assert.equal(runSmt2(solver.solver, badSpecProof.smt2, 30_000).status, "sat", "wrong spec on merged x64 CFG must refute");

  // Negative 2: buggy div guard (`d == 0` can reach `div rcx`) MUST refute (`sat`) via branch-guarded safetyObligation!
  const buggyDiv = buildX64Diamond(true);
  const buggyDivEmit = emitX64ProofVcs(buggyDiv.code, goodSpec, null);
  assert.equal(buggyDivEmit.ok, true);
  if (!buggyDivEmit.ok) return;
  const buggyDivProof = buggyDivEmit.vcs.find((v) => v.kind === "proof")!;
  assert.equal(runSmt2(solver.solver, buggyDivProof.smt2, 30_000).status, "sat", "buggy div guard on merged x64 CFG must refute");
});

test("x86-64 raised acyclic step cap (> 256) and separation of true CFG cycles vs prove-step-limit", () => {
  const solver = resolveSolver("auto");
  if (!solver.ok) return;

  const makeConstSpec = (v: number) => {
    const parsed = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v } }],
      }),
      null,
    );
    assert.equal(parsed.ok, true);
    return parsed.ok ? parsed.spec : null!;
  };

  // Positive: 320-step straight-line routine (`xor eax, eax` + 318x `add rax, 1` + `ret`) > legacy 256 cap.
  const longCode: number[] = [0x31, 0xc0]; // xor eax, eax
  for (let i = 0; i < 318; i++) longCode.push(0x48, 0x83, 0xc0, 0x01); // add rax, 1
  longCode.push(0xc3); // ret
  const longEmit = emitX64ProofVcs(longCode, makeConstSpec(318), null);
  assert.equal(longEmit.ok, true, longEmit.ok ? "" : `${longEmit.code}: ${longEmit.message}`);
  if (!longEmit.ok) return;
  for (const vc of longEmit.vcs) {
    assert.equal(runSmt2(solver.solver, vc.smt2, 30_000).status, vc.kind === "non_vacuity" ? "sat" : "unsat");
  }

  // Negative 1: true CFG cycle without invariant STILL returns `prove-missing-invariant`.
  const cycleCode = [0x48, 0x83, 0xc0, 0x01, 0xeb, 0xfa]; // 0: add rax, 1; 4: jmp 0
  const cycleEmit = emitX64ProofVcs(cycleCode, makeConstSpec(0), null);
  assert.equal(cycleEmit.ok, false);
  if (!cycleEmit.ok) assert.equal(cycleEmit.code, "prove-missing-invariant");

  // Negative 2: acyclic routine exceeding 4096 steps fails closed with `prove-step-limit` (NOT `prove-missing-invariant`).
  const overCapCode: number[] = [0x31, 0xc0];
  for (let i = 0; i < 4100; i++) overCapCode.push(0x90); // nop
  overCapCode.push(0xc3);
  const overCapEmit = emitX64ProofVcs(overCapCode, makeConstSpec(0), null);
  assert.equal(overCapEmit.ok, false);
  if (!overCapEmit.ok) assert.equal(overCapEmit.code, "prove-step-limit");
});

test("x86-64 256-arm jump table proves with compact ite rodata lemma, refutes wrong spec / off-by-one guard, and refuses 257 arms", () => {
  const solver = resolveSolver("auto");
  if (!solver.ok) return;

  // Build an N-entry x86-64 jump table (`cmp rsi, guardN; jae default; lea rcx, [rip+tbl]; movsxd rax, [rcx+rsi*4]; add rax, rcx; jmp rax`).
  // Case `c` returns `(c & 0xff) ^ 0x55` (`mov eax, val; ret`), default returns `0x100`.
  const buildLargeX64Switch = (
    numCases: number,
    guardLimit: number,
  ): { code: number[]; ctx: JumpTableContext } => {
    const codeVa = 0x10000;
    const tableVa = 0x20000;
    const code: number[] = [];
    // cmp rsi, imm32 (48 81 fe imm32)
    code.push(0x48, 0x81, 0xfe, ...le32(guardLimit));
    const jaeDispIdx = code.length + 2;
    code.push(0x0f, 0x83, 0, 0, 0, 0); // jae rel32 default
    const leaOff = code.length;
    code.push(0x48, 0x8d, 0x0d, ...le32(tableVa - (codeVa + leaOff + 7))); // lea rcx, [rip + disp]
    code.push(0x48, 0x63, 0x04, 0xb1); // movsxd rax, dword ptr [rcx + rsi*4]
    code.push(0x48, 0x01, 0xc8); // add rax, rcx
    code.push(0xff, 0xe0); // jmp rax
    const defaultOff = code.length;
    const jaeRel = le32(defaultOff - (jaeDispIdx + 4));
    for (let i = 0; i < 4; i++) code[jaeDispIdx + i] = jaeRel[i]!;
    code.push(0xb8, ...le32(0x100), 0xc3); // mov eax, 0x100; ret
    const caseOffsets: number[] = [];
    for (let c = 0; c < numCases; c++) {
      caseOffsets.push(code.length);
      code.push(0xb8, ...le32((c & 0xff) ^ 0x55), 0xc3); // mov eax, (c&0xff)^0x55; ret
    }
    const roBytes: number[] = [];
    for (const off of caseOffsets) roBytes.push(...le32(codeVa + off - tableVa));
    return { code, ctx: { codeVa, roRegions: [{ va: tableVa, bytes: roBytes }], isPie: true } };
  };

  const make256Spec = (xorConst: number) => {
    const idx = { op: "param", name: "idx" };
    const lit = (v: number) => ({ op: "lit", sort: "u64", v });
    const parsed = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "unused", kind: "int", sort: "u64" },
          { name: "idx", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          {
            op: "eq",
            a: { op: "result", name: "r" },
            b: {
              op: "ite",
              cond: { op: "ult", a: idx, b: lit(256) },
              then: { op: "bitxor", a: idx, b: lit(xorConst) },
              else: lit(0x100),
            },
          },
        ],
      }),
      null,
    );
    assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.message);
    return parsed.ok ? parsed.spec : null!;
  };

  // Positive: 256-arm jump table emits compact `(define-fun ro_tbl_0 ...)` and proves end-to-end with Z3!
  const sw256 = buildLargeX64Switch(256, 256);
  const spec256 = make256Spec(0x55);
  const emitted = emitX64ProofVcs(sw256.code, spec256, null, false, false, [], null, sw256.ctx);
  assert.equal(emitted.ok, true, emitted.ok ? "" : `${emitted.code}: ${emitted.message}`);
  if (!emitted.ok) return;
  const mainProof = emitted.vcs.find((v) => v.name === "vc_entry_0_ret");
  assert.ok(mainProof !== undefined, "256-arm switch should merge into vc_entry_0_ret");
  assert.equal(mainProof.smt2.includes("(define-fun ro_tbl_0 "), true, "256-arm jump table must emit compact ite ro_tbl_0 define-fun");
  assert.equal((mainProof.smt2.match(/\(assert \(= \(select s0_mem /g) ?? []).length, 0, "large jump table must not spam per-byte select asserts");
  for (const vc of emitted.vcs) {
    const r = runSmt2(solver.solver, vc.smt2, 30_000);
    assert.equal(r.status, vc.kind === "non_vacuity" ? "sat" : "unsat", `x64 256-arm ${vc.name}: ${r.status} ${r.detail}`);
  }

  // Negative 1: wrong spec (`xorConst = 0x54`) MUST refute (`sat`).
  const badSpecEmit = emitX64ProofVcs(sw256.code, make256Spec(0x54), null, false, false, [], null, sw256.ctx);
  assert.equal(badSpecEmit.ok, true);
  if (!badSpecEmit.ok) return;
  const badPost = badSpecEmit.vcs.find((v) => v.name === "vc_entry_0_ret")!;
  assert.equal(runSmt2(solver.solver, badPost.smt2, 30_000).status, "sat", "wrong spec on 256-arm x64 switch must refute");

  // Negative 2: off-by-one guard (`cmp rsi, 257` with 256-entry table) -> discoverJumpTables or vc_jt_exhaust refutes!
  const offByOne = buildLargeX64Switch(256, 257);
  const offByOneEmit = emitX64ProofVcs(offByOne.code, spec256, null, false, false, [], null, offByOne.ctx);
  if (offByOneEmit.ok) {
    const jtVcs = offByOneEmit.vcs.filter((v) => v.name.startsWith("vc_jt_exhaust_"));
    assert.ok(jtVcs.length > 0);
    let anySat = false;
    for (const vc of jtVcs) {
      if (runSmt2(solver.solver, vc.smt2, 30_000).status === "sat") anySat = true;
    }
    assert.equal(anySat, true, "off-by-one 256-arm guard must refute on vc_jt_exhaust");
  }

  // Negative 3: 257 unique target arms exceeds `MAX_X64_JT_ARMS = 256` and MUST fail closed.
  const sw257 = buildLargeX64Switch(257, 257);
  const emit257 = emitX64ProofVcs(sw257.code, spec256, null, false, false, [], null, sw257.ctx);
  assert.equal(emit257.ok, false, "257 unique jump-table arms must fail closed");
});

test("AArch64 CFG join-point ite merge (2^8 = 256 paths with memory stores), raised step cap, cycle vs step-limit, and 256-arm jump table", () => {
  const solver = resolveSolver("auto");
  if (!solver.ok) return;

  // 1. 8 sequential `tbz` branches with `strb` memory stores + dead arm (`cmp x2, #9; b.lo live; mov x2, #999; live:`)
  const words: number[] = [
    0xd2800002, // mov x2, #0 (accumulator)
    0xd2800023, // mov x3, #1
  ];
  for (let k = 0; k < 8; k++) {
    // strb wzr, [x1, #k]: 3900003f | (k << 10)
    words.push((0x3900003f | (k << 10)) >>> 0);
    // tbz x0, #k, +12 (skip 2 insns -> +3 words): 36000060 | (k << 19)
    words.push((0x36000060 | (k << 19)) >>> 0);
    words.push(0x91000442); // add x2, x2, #1
    words.push((0x39000023 | (k << 10)) >>> 0); // strb w3, [x1, #k]
  }
  words.push(0xf100245f); // cmp x2, #9
  const deadBranchOff = words.length * 4;
  words.push(0x54000043); // b.lo +8 (live)
  const deadMovOff = words.length * 4;
  words.push(0xd2807ce2); // mov x2, #999 (DEAD!)
  words.push(0xaa0203e0); // mov x0, x2
  words.push(0xd65f03c0); // ret
  const armDiamondCode = arm64Words(words);

  const lit64 = (v: number) => ({ op: "lit", sort: "u64", v });
  const lit8 = (v: number) => ({ op: "lit", sort: "u8", v });
  const xParam = { op: "param", name: "x" };
  const bitExpr = (k: number) => ({ op: "bitand", a: { op: "lshr", a: xParam, b: lit64(k) }, b: lit64(1) });
  let sumExpr: Record<string, unknown> = bitExpr(0);
  for (let k = 1; k < 8; k++) sumExpr = { op: "add", a: sumExpr, b: bitExpr(k) };
  const makeArmDiamondSpec = (delta: number) => {
    const ensures: unknown[] = [];
    for (let k = 0; k < 8; k++) {
      ensures.push({
        op: "eq",
        a: { op: "load_u8", mem: "post", ptr: "out", off: lit64(k) },
        b: { op: "ite", cond: { op: "eq", a: bitExpr(k), b: lit64(0) }, then: lit8(0), else: lit8(1) },
      });
    }
    ensures.push({
      op: "eq",
      a: { op: "result", name: "r" },
      b: delta === 0 ? sumExpr : { op: "add", a: sumExpr, b: lit64(delta) },
    });
    const parsed = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "x", kind: "int", sort: "u64" },
          { name: "out", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 8 },
        ],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures,
      }),
      null,
    );
    assert.equal(parsed.ok, true);
    return parsed.ok ? parsed.spec : null!;
  };

  const armEm = emitArm64ProofVcs(armDiamondCode, makeArmDiamondSpec(0), null);
  assert.equal(armEm.ok, true, armEm.ok ? "" : `${armEm.code}: ${armEm.message}`);
  if (!armEm.ok) return;
  assert.equal(armEm.vcs.filter((v) => v.kind === "proof").length, 1, "ARM64 256-path CFG should collapse to 1 proof VC");
  for (const vc of armEm.vcs) {
    assert.equal(runSmt2(solver.solver, vc.smt2, 30_000).status, vc.kind === "non_vacuity" ? "sat" : "unsat");
  }
  const armCov = evaluateEntryWitnessPlanSync({
    plan: armEm.pathCoveragePlan!,
    sliceOffset: 0,
    solver: solver.solver,
    timeoutMs: 15_000,
  });
  assert.equal(armCov.feasible_insns.includes(deadMovOff), false, "ARM64 dead instruction must not be marked feasible");
  assert.equal(armCov.infeasible_arms.some((a) => a.image_offset === deadBranchOff && a.arm === 0), true);

  // Negative: wrong spec on merged ARM64 CFG refutes (`sat`).
  const armBad = emitArm64ProofVcs(armDiamondCode, makeArmDiamondSpec(1), null);
  assert.equal(armBad.ok, true);
  if (armBad.ok) {
    const p = armBad.vcs.find((v) => v.kind === "proof")!;
    assert.equal(runSmt2(solver.solver, p.smt2, 30_000).status, "sat", "wrong spec on merged ARM64 CFG must refute");
  }

  // 2. Raised acyclic step cap (> 256) + cycle vs `prove-step-limit`
  const makeConstSpec = (v: number) => {
    const parsed = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v } }],
      }),
      null,
    );
    assert.equal(parsed.ok, true);
    return parsed.ok ? parsed.spec : null!;
  };
  const longArmWords: number[] = [0xd2800000]; // mov x0, #0
  for (let i = 0; i < 318; i++) longArmWords.push(0x91000400); // add x0, x0, #1
  longArmWords.push(0xd65f03c0); // ret
  const longArmEmit = emitArm64ProofVcs(arm64Words(longArmWords), makeConstSpec(318), null);
  assert.equal(longArmEmit.ok, true, longArmEmit.ok ? "" : `${longArmEmit.code}: ${longArmEmit.message}`);
  if (longArmEmit.ok) {
    for (const vc of longArmEmit.vcs) {
      assert.equal(runSmt2(solver.solver, vc.smt2, 30_000).status, vc.kind === "non_vacuity" ? "sat" : "unsat");
    }
  }
  const armCycle = emitArm64ProofVcs(arm64Words([0x14000000]), makeConstSpec(0), null); // b 0
  assert.equal(armCycle.ok, false);
  if (!armCycle.ok) assert.equal(armCycle.code, "prove-missing-invariant");

  const armOverCap: number[] = [0xd2800000];
  for (let i = 0; i < 4100; i++) armOverCap.push(0xd503201f); // nop
  armOverCap.push(0xd65f03c0);
  const armOverEmit = emitArm64ProofVcs(arm64Words(armOverCap), makeConstSpec(0), null);
  assert.equal(armOverEmit.ok, false);
  if (!armOverEmit.ok) assert.equal(armOverEmit.code, "prove-step-limit");

  // 3. 256-arm AArch64 `adrp + add + ldrsw + add + br` jump table with compact `ite` rodata lemma
  const buildLargeArm64Switch = (numCases: number, guardLimit: number): { code: number[]; ctx: JumpTableContext } => {
    const codeVa = 0x10000;
    const tableVa = 0x20000;
    const pageDelta = Math.floor(tableVa / 4096) - Math.floor((codeVa + 8) / 4096);
    const ws: number[] = [
      (0xf100003f | ((guardLimit & 0xfff) << 10)) >>> 0, // 00: cmp x1, #guardLimit
      0x540000c2, // 04: b.hs +24 (0x1c: default)
      arm64AdrpWord(3, pageDelta), // 08: adrp x3, #pageDelta
      arm64AddImmWord(3, 3, 0), // 0c: add x3, x3, #0
      0xb8a17864, // 10: ldrsw x4, [x3, x1, lsl #2]
      0x8b040064, // 14: add x4, x3, x4
      0xd61f0080, // 18: br x4
      0xd2802000, // 1c: mov x0, #0x100 (default)
      0xd65f03c0, // 20: ret
    ];
    const caseOffsets: number[] = [];
    for (let c = 0; c < numCases; c++) {
      caseOffsets.push(ws.length * 4);
      const val = (c & 0xff) ^ 0x55;
      ws.push((0xd2800000 | ((val & 0xffff) << 5)) >>> 0); // mov x0, #val
      ws.push(0xd65f03c0); // ret
    }
    const roBytes: number[] = [];
    for (const off of caseOffsets) roBytes.push(...le32(codeVa + off - tableVa));
    return { code: arm64Words(ws), ctx: { codeVa, roRegions: [{ va: tableVa, bytes: roBytes }], isPie: true } };
  };

  const makeArm256Spec = (xorConst: number) => {
    const idx = { op: "param", name: "idx" };
    const lit = (v: number) => ({ op: "lit", sort: "u64", v });
    const parsed = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "unused", kind: "int", sort: "u64" },
          { name: "idx", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          {
            op: "eq",
            a: { op: "result", name: "r" },
            b: {
              op: "ite",
              cond: { op: "ult", a: idx, b: lit(256) },
              then: { op: "bitxor", a: idx, b: lit(xorConst) },
              else: lit(0x100),
            },
          },
        ],
      }),
      null,
    );
    assert.equal(parsed.ok, true);
    return parsed.ok ? parsed.spec : null!;
  };

  const armSw256 = buildLargeArm64Switch(256, 256);
  const armSpec256 = makeArm256Spec(0x55);
  const armSwEmit = emitArm64ProofVcs(armSw256.code, armSpec256, null, false, false, [], null, armSw256.ctx);
  assert.equal(armSwEmit.ok, true, armSwEmit.ok ? "" : `${armSwEmit.code}: ${armSwEmit.message}`);
  if (!armSwEmit.ok) return;
  const armMainProof = armSwEmit.vcs.find((v) => v.name === "vc_entry_0_ret");
  assert.ok(armMainProof !== undefined, "ARM64 256-arm switch should merge into vc_entry_0_ret");
  assert.equal(armMainProof.smt2.includes("(define-fun ro_tbl_0 "), true, "ARM64 256-arm switch must emit compact ro_tbl_0");
  for (const vc of armSwEmit.vcs) {
    assert.equal(runSmt2(solver.solver, vc.smt2, 30_000).status, vc.kind === "non_vacuity" ? "sat" : "unsat", `arm64 256-arm ${vc.name}`);
  }

  // Negative: wrong spec refutes (`sat`), 257 arms fails closed.
  const armSwBad = emitArm64ProofVcs(armSw256.code, makeArm256Spec(0x54), null, false, false, [], null, armSw256.ctx);
  assert.equal(armSwBad.ok, true);
  if (armSwBad.ok) {
    assert.equal(runSmt2(solver.solver, armSwBad.vcs.find((v) => v.name === "vc_entry_0_ret")!.smt2, 30_000).status, "sat");
  }
  const armSw257 = buildLargeArm64Switch(257, 257);
  const armSw257Emit = emitArm64ProofVcs(armSw257.code, armSpec256, null, false, false, [], null, armSw257.ctx);
  assert.equal(armSw257Emit.ok, false, "ARM64 257 unique jump-table arms must fail closed");
});

test("wasm32 CFG join-point ite merge collapses 2^9 = 512 paths WITH memory stores & guarded i32.div_u + raised step cap + cycle vs step-limit", () => {
  const solver = resolveSolver("auto");
  if (!solver.ok) return;

  const I32 = 0x7f;
  // 1. 8 sequential `if` diamonds WITH `i32.store8` memory writes + 1 guarded `i32.div_u` (2^9 = 512 paths,
  //    not handled by `tryMergePureWasmIfDiamond` because of memory stores and div_u trap checks!).
  const buildWasmMemDivMod = (buggyDivGuard: boolean): number[] => {
    const body: number[] = [
      0x01, 0x01, I32, // local3 = acc (i32)
      0x41, 0x00, 0x21, 0x03, // acc = 0
    ];
    for (let k = 0; k < 8; k++) {
      // i32.store8(out + k, 0)
      body.push(0x20, 0x01, 0x41, 0x00, 0x3a, 0x00, ...lebU32(k));
      // if ((x >> k) & 1) { acc += 1; i32.store8(out + k, 1); }
      body.push(
        0x20, 0x00, 0x41, ...lebS32(k), 0x76, 0x41, 0x01, 0x71, // (x >>> k) & 1
        0x04, 0x40, // if (empty)
        0x20, 0x03, 0x41, 0x01, 0x6a, 0x21, 0x03, // acc += 1
        0x20, 0x01, 0x41, 0x01, 0x3a, 0x00, ...lebU32(k), // out[k] = 1
        0x0b, // end
      );
    }
    // Guarded division: if (d != 0) acc = acc /_u d  (buggy: if (d != 1) acc = acc /_u d)
    body.push(
      0x20, 0x02, 0x41, ...lebS32(buggyDivGuard ? 1 : 0), 0x47, // d != 0 (or d != 1)
      0x04, 0x40, // if
      0x20, 0x03, 0x20, 0x02, 0x6e, 0x21, 0x03, // acc = i32.div_u(acc, d)
      0x0b, // end
      0x20, 0x03, // return acc
      0x0b, // end func
    );
    return buildWasmSingleFunc([I32, I32, I32], [I32], body, "f");
  };

  const lit32 = (v: number) => ({ op: "lit", sort: "u32", v });
  const lit64 = (v: number) => ({ op: "lit", sort: "u64", v });
  const lit8 = (v: number) => ({ op: "lit", sort: "u8", v });
  const xParam = { op: "param", name: "x" };
  const dParam = { op: "param", name: "d" };
  const bitExpr = (k: number) => ({ op: "bitand", a: { op: "lshr", a: xParam, b: lit32(k) }, b: lit32(1) });
  let sumExpr: Record<string, unknown> = bitExpr(0);
  for (let k = 1; k < 8; k++) sumExpr = { op: "add", a: sumExpr, b: bitExpr(k) };
  const makeWasmDiamondSpec = (delta: number) => {
    const ensures: unknown[] = [];
    for (let k = 0; k < 8; k++) {
      ensures.push({
        op: "eq",
        a: { op: "load_u8", mem: "post", ptr: "out", off: lit64(k) },
        b: { op: "ite", cond: { op: "eq", a: bitExpr(k), b: lit32(0) }, then: lit8(0), else: lit8(1) },
      });
    }
    ensures.push({
      op: "eq",
      a: { op: "result", name: "r" },
      b: {
        op: "ite",
        cond: { op: "eq", a: dParam, b: lit32(0) },
        then: delta === 0 ? sumExpr : { op: "add", a: sumExpr, b: lit32(delta) },
        else: { op: "udiv", a: sumExpr, b: dParam },
      },
    });
    const parsed = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "x", kind: "int", sort: "u32" },
          { name: "out", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 8 },
          { name: "d", kind: "int", sort: "u32" },
        ],
        returns: [{ name: "r", sort: "u32" }],
        requires: [{ op: "ule", a: { op: "param", name: "out" }, b: lit64(65528) }],
        ensures,
      }),
      null,
    );
    assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.message);
    return parsed.ok ? parsed.spec : null!;
  };

  const goodBytes = buildWasmMemDivMod(false);
  const wSpec = makeWasmDiamondSpec(0);
  const wEmit = emitWasm32ProofVcs(goodBytes, "f", wSpec, null);
  assert.equal(wEmit.ok, true, wEmit.ok ? "" : `${wEmit.code}: ${wEmit.message}`);
  if (!wEmit.ok) return;
  assert.equal(wEmit.vcs.filter((v) => v.kind === "proof").length, 1, "wasm32 512-path memory+div CFG must collapse to 1 proof VC");
  for (const vc of wEmit.vcs) {
    assert.equal(runSmt2(solver.solver, vc.smt2, 30_000).status, vc.kind === "non_vacuity" ? "sat" : "unsat", `wasm32 ${vc.name}`);
  }

  // Negative 1: wrong spec MUST refute (`sat`).
  const wBadSpec = emitWasm32ProofVcs(goodBytes, "f", makeWasmDiamondSpec(1), null);
  assert.equal(wBadSpec.ok, true);
  if (wBadSpec.ok) {
    assert.equal(runSmt2(solver.solver, wBadSpec.vcs.find((v) => v.kind === "proof")!.smt2, 30_000).status, "sat");
  }

  // Negative 2: buggy div guard (`d == 0` can reach `i32.div_u`) MUST refute (`sat`) via branch-guarded `trapChecks`!
  const buggyBytes = buildWasmMemDivMod(true);
  const wBugEmit = emitWasm32ProofVcs(buggyBytes, "f", wSpec, null);
  assert.equal(wBugEmit.ok, true);
  if (wBugEmit.ok) {
    assert.equal(runSmt2(solver.solver, wBugEmit.vcs.find((v) => v.kind === "proof")!.smt2, 30_000).status, "sat", "buggy wasm div guard must refute");
  }

  // 2. Straight-line Wasm routine > 512 steps (e.g. 600 steps) proves; cycle -> prove-missing-invariant; > 4096 -> prove-step-limit
  const makeWasmConstSpec = (v: number) => {
    const parsed = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v } }],
      }),
      null,
    );
    assert.equal(parsed.ok, true);
    return parsed.ok ? parsed.spec : null!;
  };
  const longBody: number[] = [0x00, 0x41, 0x00]; // 0 locals; i32.const 0
  for (let i = 0; i < 300; i++) longBody.push(0x41, 0x01, 0x6a); // 600 insns: i32.const 1; i32.add
  longBody.push(0x0b); // end
  const longBytes = buildWasmSingleFunc([], [I32], longBody);
  const longEmit = emitWasm32ProofVcs(longBytes, "f", makeWasmConstSpec(300), null);
  assert.equal(longEmit.ok, true, longEmit.ok ? "" : `${longEmit.code}: ${longEmit.message}`);
  if (longEmit.ok) {
    for (const vc of longEmit.vcs) {
      assert.equal(runSmt2(solver.solver, vc.smt2, 30_000).status, vc.kind === "non_vacuity" ? "sat" : "unsat");
    }
  }

  // Cycle without invariant -> `prove-missing-invariant`
  const cycleBody = [0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x41, 0x00, 0x0b]; // loop; br 0; end; i32.const 0; end
  const cycleBytes = buildWasmSingleFunc([], [I32], cycleBody);
  const cycEmit = emitWasm32ProofVcs(cycleBytes, "f", makeWasmConstSpec(0), null);
  assert.equal(cycEmit.ok, false);
  if (!cycEmit.ok) assert.equal(cycEmit.code, "prove-missing-invariant");

  // Acyclic > 4096 steps -> `prove-step-limit`
  const overBody: number[] = [0x00, 0x41, 0x00];
  for (let i = 0; i < 4100; i++) overBody.push(0x01); // nop
  overBody.push(0x0b);
  const overBytes = buildWasmSingleFunc([], [I32], overBody);
  const overEmit = emitWasm32ProofVcs(overBytes, "f", makeWasmConstSpec(0), null);
  assert.equal(overEmit.ok, false);
  if (!overEmit.ok) assert.equal(overEmit.code, "prove-step-limit");

  // 3. Lane-backed `v128` local updated inside > 64-path branching CFG (2^8 = 256 paths):
  //    exact spec PROVES and false spec REFUTES (`sat`).
  const V128 = 0x7b;
  const v128Body: number[] = [
    0x02, 0x01, I32, 0x02, V128, // local1 = acc (i32), local2 = v0 (v128), local3 = v1 (v128)
    0x41, 0x00, 0x21, 0x01, // acc = 0
    0x41, 0x01, 0xfd, 0x0f, 0x21, 0x02, // v0 = i8x16.splat(1)
    0x41, 0x05, 0xfd, 0x0f, 0x21, 0x03, // v1 = i8x16.splat(5)
    // Branch 0 updates lane-backed v128 local2 when bit 0 is set:
    0x20, 0x00, 0x41, 0x01, 0x71, // x & 1
    0x04, 0x40,
    0x20, 0x03, 0x21, 0x02, // v0 = v1 (splat 5)
    0x0b,
  ];
  for (let k = 1; k < 8; k++) {
    // 7 more non-pure (memory-writing) branches so total paths = 2^8 = 256 > 64:
    v128Body.push(
      0x20, 0x00, 0x41, ...lebS32(k), 0x76, 0x41, 0x01, 0x71,
      0x04, 0x40,
      0x20, 0x01, 0x41, 0x01, 0x6a, 0x21, 0x01, // acc += 1
      0x41, 0x00, 0x41, 0x01, 0x3a, 0x00, ...lebU32(k), // mem[k] = 1 (forces general CFG merge)
      0x0b,
    );
  }
  v128Body.push(
    0x20, 0x02, 0xfd, 0x16, 0x00, // i8x16.extract_lane_u 0 (v0): 5 if (x&1) else 1
    0x0b,
  );
  const v128Bytes = buildWasmSingleFunc([I32], [I32], v128Body, "f");
  const v128GoodSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [
        {
          op: "eq",
          a: { op: "result", name: "r" },
          b: {
            op: "ite",
            cond: { op: "eq", a: { op: "bitand", a: { op: "param", name: "x" }, b: lit32(1) }, b: lit32(0) },
            then: lit32(1),
            else: lit32(5),
          },
        },
      ],
    }),
    null,
  );
  const v128BadSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: lit32(1) }],
    }),
    null,
  );
  assert.equal(v128GoodSpec.ok && v128BadSpec.ok, true);
  if (v128GoodSpec.ok && v128BadSpec.ok) {
    const vGood = emitWasm32ProofVcs(v128Bytes, "f", v128GoodSpec.spec, null);
    assert.equal(vGood.ok, true, vGood.ok ? "" : `${vGood.code}: ${vGood.message}`);
    if (vGood.ok) {
      assert.equal(vGood.vcs.filter((v) => v.kind === "proof").length, 1);
      for (const vc of vGood.vcs) {
        assert.equal(runSmt2(solver.solver, vc.smt2, 30_000).status, vc.kind === "non_vacuity" ? "sat" : "unsat");
      }
    }
    const vBad = emitWasm32ProofVcs(v128Bytes, "f", v128BadSpec.spec, null);
    assert.equal(vBad.ok, true);
    if (vBad.ok) {
      assert.equal(runSmt2(solver.solver, vBad.vcs.find((v) => v.kind === "proof")!.smt2, 30_000).status, "sat", "false v128 spec on merged CFG must refute");
    }
  }
});

test("review regression 1: multi-byte conditional store hoisting binds each step linearly (O(M), no 2^M term-budget blowup)", () => {
  // Unit test: 16-byte chained store (e.g. SSE/NEON/Wasm v128 store) hoisted against base `s0_mem`.
  const defs = new Map<string, string>();
  let prev = "s0_mem";
  for (let b = 0; b < 16; b++) {
    const sym = "tm_" + String(b + 1);
    defs.set(sym, "(store " + prev + " (bvadd s0_rsi #x" + b.toString(16).padStart(16, "0") + ") #x" + (0x10 + b).toString(16) + ")");
    prev = sym;
  }
  const boundDefs: string[] = [];
  let nextId = 100;
  const res = tryHoistGuardedMemStore(
    "tb_guard",
    prev,
    "s0_mem",
    (sym) => defs.get(sym),
    (expr) => {
      const sym = "tm_" + String(nextId++);
      boundDefs.push("(= " + sym + " " + expr + ")");
      return sym;
    },
  );
  assert.equal(res.matched, true);
  if (!res.matched) return;
  assert.ok(res.mem !== null);
  assert.equal(boundDefs.length, 16);
  let totalChars = 0;
  for (const d of boundDefs) totalChars += d.length;
  assert.ok(totalChars < 3_000, `16-byte hoisted store must stay O(M) (< 3000 chars), got ${String(totalChars)}`);

  // End-to-end x86-64: 256-path CFG containing a conditional 16-byte SSE2 vector store
  // (`movdqu [rsi], xmm0`, 16 chained byte stores) proves with Z3 without `prove-term-budget`!
  const solver = resolveSolver("auto");
  if (!solver.ok) return;
  const code: number[] = [
    0x31, 0xc0, // xor eax, eax
    0x66, 0x0f, 0xef, 0xc0, // pxor xmm0, xmm0
    // Branch 0: if (rdi & 1) { movdqu [rsi], xmm0; add eax, 1 }
    0xf7, 0xc7, ...le32(1), // test edi, 1
    0x74, 0x07, // jz +7 (movdqu [rsi], xmm0 [4 B] + add eax, 1 [3 B])
    0xf3, 0x0f, 0x7f, 0x06, // movdqu xmmword ptr [rsi], xmm0 (4 B -> 16-byte store!)
    0x83, 0xc0, 0x01, // add eax, 1 (3 B)
  ];
  for (let k = 1; k < 8; k++) {
    code.push(0xf7, 0xc7, ...le32(1 << k)); // test edi, (1 << k)
    code.push(0x74, 0x03); // jz +3
    code.push(0x83, 0xc0, 0x01); // add eax, 1 (3 B)
  }
  code.push(0xc3); // ret
  const lit64 = (v: number) => ({ op: "lit", sort: "u64", v });
  const xParam = { op: "param", name: "x" };
  const bit0 = { op: "bitand", a: xParam, b: lit64(1) };
  const makeVecStoreSpec = (wrongLo: number) => {
    const parsed = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "x", kind: "int", sort: "u64" },
          { name: "out", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 16 },
        ],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          {
            op: "eq",
            a: { op: "load_u64", mem: "post", ptr: "out", off: lit64(0) },
            b: {
              op: "ite",
              cond: { op: "eq", a: bit0, b: lit64(0) },
              then: { op: "load_u64", mem: "pre", ptr: "out", off: lit64(0) },
              else: lit64(wrongLo),
            },
          },
          {
            op: "eq",
            a: { op: "load_u64", mem: "post", ptr: "out", off: lit64(8) },
            b: {
              op: "ite",
              cond: { op: "eq", a: bit0, b: lit64(0) },
              then: { op: "load_u64", mem: "pre", ptr: "out", off: lit64(8) },
              else: lit64(0),
            },
          },
        ],
      }),
      null,
    );
    assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.message);
    return parsed.ok ? parsed.spec : null!;
  };
  const okEmit = emitX64ProofVcs(code, makeVecStoreSpec(0), null);
  assert.equal(okEmit.ok, true, okEmit.ok ? "" : `${okEmit.code}: ${okEmit.message}`);
  if (okEmit.ok) {
    const xProof = okEmit.vcs.find((v) => v.kind === "proof")!;
    assert.ok(xProof.smt2.length < 30_000, `x86-64 16-byte conditional movdqu VC must stay compact (< 30 KB), got ${String(xProof.smt2.length)}`);
  }

  // End-to-end AArch64: 256-path CFG with conditional 16-byte NEON `str q0, [x1]` vector store proves & refutes with Z3!
  const aWs: number[] = [
    0x6e201c00, // eor v0.16b, v0.16b, v0.16b
    0xd2800002, // mov x2, #0
    0x36000060, // tbz x0, #0, +12
    0x3d800020, // str q0, [x1] (16-byte NEON vector store!)
    0x91000442, // add x2, x2, #1
  ];
  for (let k = 1; k < 8; k++) {
    aWs.push((0x36000040 | (k << 19)) >>> 0); // tbz x0, #k, +8
    aWs.push(0x91000442); // add x2, x2, #1
  }
  aWs.push(0xaa0203e0, 0xd65f03c0); // mov x0, x2; ret
  const aVecOk = emitArm64ProofVcs(arm64Words(aWs), makeVecStoreSpec(0), null);
  assert.equal(aVecOk.ok, true, aVecOk.ok ? "" : `${aVecOk.code}: ${aVecOk.message}`);
  if (aVecOk.ok) {
    assert.equal(aVecOk.vcs.filter((v) => v.kind === "proof").length, 1);
    const aProof = aVecOk.vcs.find((v) => v.kind === "proof")!;
    assert.ok(aProof.smt2.length < 15_000, `ARM64 16-byte conditional str q0 VC must stay compact, got ${String(aProof.smt2.length)}`);
    for (const vc of aVecOk.vcs) {
      assert.equal(runSmt2(solver.solver, vc.smt2, 30_000).status, vc.kind === "non_vacuity" ? "sat" : "unsat");
    }
  }
  const aVecBad = emitArm64ProofVcs(arm64Words(aWs), makeVecStoreSpec(1), null);
  assert.equal(aVecBad.ok, true);
  if (aVecBad.ok) {
    assert.equal(runSmt2(solver.solver, aVecBad.vcs.find((v) => v.kind === "proof")!.smt2, 30_000).status, "sat", "wrong 16-byte vector store spec must refute");
  }
});

test("review regressions 2 & 3: large jump-table non-vacuity rejects contradicting requires, and unaligned 4-byte rodata reads prove (x86-64 + AArch64)", () => {
  const solver = resolveSolver("auto");
  if (!solver.ok) return;

  const codeVa = 0x10000;
  const tableVa = 0x20000;

  // Build 256-entry x86-64 switch whose default arm reads an UNALIGNED 4-byte dword at `[tableVa + 1]`:
  //   cmp rsi, 256; jae default; lea rcx, [rip+tbl]; movsxd rax, [rcx+rsi*4]; add rax, rcx; jmp rax
  //   default: lea rcx, [rip+tbl]; mov eax, dword ptr [rcx + 1]; ret
  //   case c (0..255): mov eax, c; ret
  const xCode: number[] = [];
  xCode.push(0x48, 0x81, 0xfe, ...le32(256)); // cmp rsi, 256
  const xJaeDispIdx = xCode.length + 2;
  xCode.push(0x0f, 0x83, 0, 0, 0, 0); // jae default
  const xLea1Off = xCode.length;
  xCode.push(0x48, 0x8d, 0x0d, ...le32(tableVa - (codeVa + xLea1Off + 7)));
  xCode.push(0x48, 0x63, 0x04, 0xb1, 0x48, 0x01, 0xc8, 0xff, 0xe0);
  const xDefOff = xCode.length;
  const xJaeRel = le32(xDefOff - (xJaeDispIdx + 4));
  for (let i = 0; i < 4; i++) xCode[xJaeDispIdx + i] = xJaeRel[i]!;
  const xLea2Off = xCode.length;
  xCode.push(0x48, 0x8d, 0x0d, ...le32(tableVa - (codeVa + xLea2Off + 7))); // lea rcx, [rip + tbl]
  xCode.push(0x8b, 0x41, 0x01); // mov eax, dword ptr [rcx + 1] (UNALIGNED 4-byte read from large table!)
  xCode.push(0xc3); // ret
  const xCaseOffs: number[] = [];
  for (let c = 0; c < 256; c++) {
    xCaseOffs.push(xCode.length);
    xCode.push(0xb8, ...le32(c), 0xc3);
  }
  const xRoBytes: number[] = [];
  for (const off of xCaseOffs) xRoBytes.push(...le32(codeVa + off - tableVa));
  const xUnalignedWord =
    ((xRoBytes[1]! & 0xff) |
      ((xRoBytes[2]! & 0xff) << 8) |
      ((xRoBytes[3]! & 0xff) << 16) |
      ((xRoBytes[4]! & 0xff) << 24)) >>> 0;
  const xCtx: JumpTableContext = { codeVa, roRegions: [{ va: tableVa, bytes: xRoBytes }], isPie: false };

  // Build 256-entry AArch64 switch whose default arm reads an UNALIGNED 4-byte word at `[tableVa + 1]`:
  const pageDelta1 = Math.floor(tableVa / 4096) - Math.floor((codeVa + 8) / 4096);
  const pageDelta2 = Math.floor(tableVa / 4096) - Math.floor((codeVa + 0x1c) / 4096);
  const aWs: number[] = [
    (0xf100003f | ((256 & 0xfff) << 10)) >>> 0, // 00: cmp x1, #256
    0x540000c2, // 04: b.hs +24 (0x1c: default)
    arm64AdrpWord(3, pageDelta1), // 08: adrp x3, #pageDelta1
    arm64AddImmWord(3, 3, 0), // 0c: add x3, x3, #0
    0xb8a17864, // 10: ldrsw x4, [x3, x1, lsl #2]
    0x8b040064, // 14: add x4, x3, x4
    0xd61f0080, // 18: br x4
    arm64AdrpWord(3, pageDelta2), // 1c: default: adrp x3, #pageDelta2
    arm64AddImmWord(3, 3, 0), // 20: add x3, x3, #0
    0xb8401060, // 24: ldur w0, [x3, #1] (UNALIGNED 4-byte read from large table!)
    0xd65f03c0, // 28: ret
  ];
  const aCaseOffs: number[] = [];
  for (let c = 0; c < 256; c++) {
    aCaseOffs.push(aWs.length * 4);
    aWs.push((0xd2800000 | ((c & 0xffff) << 5)) >>> 0);
    aWs.push(0xd65f03c0);
  }
  const aRoBytes: number[] = [];
  for (const off of aCaseOffs) aRoBytes.push(...le32(codeVa + off - tableVa));
  const aUnalignedWord =
    ((aRoBytes[1]! & 0xff) |
      ((aRoBytes[2]! & 0xff) << 8) |
      ((aRoBytes[3]! & 0xff) << 16) |
      ((aRoBytes[4]! & 0xff) << 24)) >>> 0;
  const aCode = arm64Words(aWs);
  const aCtx: JumpTableContext = { codeVa, roRegions: [{ va: tableVa, bytes: aRoBytes }], isPie: false };

  // Regression 2 (non-vacuity): `requires` contradicting byte 0 of the 1024-byte jump table MUST make `vc_non_vacuity` `unsat`!
  const makeContradictingSpec = (byte0: number) => {
    const parsed = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 4 },
          { name: "idx", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "r", sort: "u64" }],
        requires: [
          { op: "eq", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: tableVa } },
          { op: "ne", a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } }, b: { op: "lit", sort: "u8", v: byte0 } },
        ],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 12345 } }],
      }),
      null,
    );
    assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.message);
    return parsed.ok ? parsed.spec : null!;
  };

  const xVacEmit = emitX64ProofVcs(xCode, makeContradictingSpec(xRoBytes[0]!), null, false, false, [], null, xCtx);
  assert.equal(xVacEmit.ok, true, xVacEmit.ok ? "" : `${xVacEmit.code}: ${xVacEmit.message}`);
  if (xVacEmit.ok) {
    const nv = xVacEmit.vcs.find((v) => v.kind === "non_vacuity")!;
    assert.equal(runSmt2(solver.solver, nv.smt2, 30_000).status, "unsat", "x86-64 vc_non_vacuity must detect precondition contradicting large jump table");
  }

  const aVacEmit = emitArm64ProofVcs(aCode, makeContradictingSpec(aRoBytes[0]!), null, false, false, [], null, aCtx);
  assert.equal(aVacEmit.ok, true, aVacEmit.ok ? "" : `${aVacEmit.code}: ${aVacEmit.message}`);
  if (aVacEmit.ok) {
    const nv = aVacEmit.vcs.find((v) => v.kind === "non_vacuity")!;
    assert.equal(runSmt2(solver.solver, nv.smt2, 30_000).status, "unsat", "AArch64 vc_non_vacuity must detect precondition contradicting large jump table");
  }

  // Regression 3 (unaligned 4-byte read from large jump table): exact value PROVES, wrong value REFUTES!
  const makeUnalignedSpec = (expectedDefault: number) => {
    const idx = { op: "param", name: "idx" };
    const lit = (v: number) => ({ op: "lit", sort: "u64", v });
    const parsed = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "unused", kind: "int", sort: "u64" },
          { name: "idx", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          {
            op: "eq",
            a: { op: "result", name: "r" },
            b: {
              op: "ite",
              cond: { op: "ult", a: idx, b: lit(256) },
              then: idx,
              else: lit(expectedDefault),
            },
          },
        ],
      }),
      null,
    );
    assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.message);
    return parsed.ok ? parsed.spec : null!;
  };

  const xUnOk = emitX64ProofVcs(xCode, makeUnalignedSpec(xUnalignedWord), null, false, false, [], null, xCtx);
  assert.equal(xUnOk.ok, true, xUnOk.ok ? "" : `${xUnOk.code}: ${xUnOk.message}`);
  if (xUnOk.ok) {
    for (const vc of xUnOk.vcs) {
      assert.equal(runSmt2(solver.solver, vc.smt2, 30_000).status, vc.kind === "non_vacuity" ? "sat" : "unsat", `x64 unaligned ${vc.name}`);
    }
  }
  const xUnBad = emitX64ProofVcs(xCode, makeUnalignedSpec((xUnalignedWord ^ 1) >>> 0), null, false, false, [], null, xCtx);
  assert.equal(xUnBad.ok, true);
  if (xUnBad.ok) {
    assert.equal(runSmt2(solver.solver, xUnBad.vcs.find((v) => v.name === "vc_entry_0_ret")!.smt2, 30_000).status, "sat", "x64 wrong unaligned read spec must refute");
  }

  const aUnOk = emitArm64ProofVcs(aCode, makeUnalignedSpec(aUnalignedWord), null, false, false, [], null, aCtx);
  assert.equal(aUnOk.ok, true, aUnOk.ok ? "" : `${aUnOk.code}: ${aUnOk.message}`);
  if (aUnOk.ok) {
    for (const vc of aUnOk.vcs) {
      assert.equal(runSmt2(solver.solver, vc.smt2, 30_000).status, vc.kind === "non_vacuity" ? "sat" : "unsat", `arm64 unaligned ${vc.name}`);
    }
  }
  const aUnBad = emitArm64ProofVcs(aCode, makeUnalignedSpec((aUnalignedWord ^ 1) >>> 0), null, false, false, [], null, aCtx);
  assert.equal(aUnBad.ok, true);
  if (aUnBad.ok) {
    assert.equal(runSmt2(solver.solver, aUnBad.vcs.find((v) => v.name === "vc_entry_0_ret")!.smt2, 30_000).status, "sat", "arm64 wrong unaligned read spec must refute");
  }
});
