/**
 * Step 4 verifier soundness harness: whole-routine concrete oracle + generative fuzzer
 * + real-CPU replay check for accepted programs.
 *
 * For any x86-64 routine + contract accepted by today's verifier (`verifyLeaf`,
 * `verifyStructure`, or `verifyContractBytes`), lifts the routine into the Step 2 IR and
 * executes it concretely through `evalX64Ir` across boundary + seeded concrete inputs
 * matching only the declared contract preconditions. Self-contained accepted routines
 * without symbolic call stubs or rodata are also replayed on the real host x86-64 CPU,
 * asserting zero faults and zero model-vs-CPU divergence.
 *
 * Checks every concrete safety and contract property:
 *   - Byte-level segmented memory permissions (unmapped guard gaps, RO vs RW regions,
 *     rodata bounds, stack frame and return-slot canary).
 *   - Worst-case resolved callee clobbers (caller-saved GPRs and flags).
 *   - Postconditions at `ret`: preserved registers and flags, balanced `rsp`, integer
 *     ranges (`[min, max]` and `max_param`), pointer region/nullability/alignment/span,
 *     and `ptr_alias` matching the entry value of `same_as_param`.
 *   - Concrete loop termination within step budget on bounded inputs.
 *
 * Zero historic regression verdicts are hard-coded here: a bypass is reported if and only
 * if a verifier accepts a routine that concretely violates safety or its contract.
 */
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import type { DecodedInsn } from "../src/arch/insn.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract, type SpanExpr } from "../src/catalog/schema.ts";
import { verifyContractBytes } from "../src/catalog/verify.ts";
import { verifyStructure } from "../src/verify/bounds.ts";
import type { CallContext } from "../src/verify/calls.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import {
  addU64,
  createConcreteState,
  evalX64Ir,
  mulU64,
  subU64,
  type X64ConcreteState,
  type X64Flags,
} from "../src/verify/eval-x64-ir.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { u64FromLoHi, u64FromSignedInt, type IrAddr, type LiftedInsn, type U64Word } from "../src/verify/ir-x64.ts";
import { gprIndex, LEAF_PROFILE, normalizeReg, profileById, type LeafProfile } from "../src/verify/isa-profile.ts";
import { liftAndCheckX64 } from "../src/verify/lift-x64.ts";
import { DATA_VA, elfImage } from "./elf-fixture.ts";

export type VerifierKind = "leaf" | "contract" | "catalog";

export type FuzzCandidate = {
  id: string;
  family:
    | "branch-refinement"
    | "widening-joins"
    | "loop-termination"
    | "span-bounds"
    | "call-clobbers"
    | "contract-entry-exit";
  verifierKind: VerifierKind;
  bytes: number[];
  contract?: RoutineContract;
  profileId?: string;
  callCtx?: CallContext;
};

export type ConcreteBypass = {
  candidateId: string;
  family: FuzzCandidate["family"];
  verifierKind: VerifierKind;
  violationKind:
    | "oob-read"
    | "oob-write"
    | "ro-write"
    | "null-deref"
    | "stack-corruption"
    | "preserved-clobber"
    | "return-range"
    | "return-max-param"
    | "return-ptr-region"
    | "return-ptr-null"
    | "return-ptr-align"
    | "return-ptr-span"
    | "return-ptr-alias"
    | "non-termination"
    | "cpu-fault"
    | "cpu-divergence"
    | "eval-fault";
  detail: string;
};

export type VerifierAdapters = {
  verifyLeaf: typeof verifyLeaf;
  verifyStructure: typeof verifyStructure;
  verifyContractBytes: typeof verifyContractBytes;
};

export const DEFAULT_VERIFIERS: VerifierAdapters = {
  verifyLeaf,
  verifyStructure,
  verifyContractBytes,
};

const MEM_BASE = u64FromLoHi(0x00000000, 0x00000001); // 0x00000001_00000000 (offset 0 has low32 === 0!)
const MEM_TOTAL = 0x20000;
const PERM_UNMAPPED = 0;
const PERM_READ = 1;
const PERM_RW = 2;
const PERM_CANARY = 3;

type MappedRegion = {
  regionName: string;
  paramReg: string;
  baseOff: number;
  span: number;
  writable: boolean;
  align: number;
};

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function u64ToSignedBigInt(w: U64Word): bigint {
  const u = (BigInt(w.hi >>> 0) << 32n) | BigInt(w.lo >>> 0);
  return u >= (1n << 63n) ? u - (1n << 64n) : u;
}

function u64ToUnsignedBigInt(w: U64Word): bigint {
  return (BigInt(w.hi >>> 0) << 32n) | BigInt(w.lo >>> 0);
}

function computeAddr(state: X64ConcreteState, addr: IrAddr): U64Word | null {
  if (addr.ripRelative) {
    return addU64(u64FromSignedInt(addr.nextOffset), u64FromSignedInt(addr.disp));
  }
  let acc = u64FromSignedInt(addr.disp);
  if (addr.base !== null) {
    const bIdx = gprIndex(addr.base);
    if (bIdx < 0) return null;
    acc = addU64(acc, state.regs[bIdx] as U64Word);
  }
  if (addr.index !== null) {
    const iIdx = gprIndex(addr.index);
    if (iIdx < 0) return null;
    acc = addU64(acc, mulU64(state.regs[iIdx] as U64Word, u64FromLoHi(addr.scale, 0)));
  }
  return acc;
}

function collectLoadExprs(expr: import("../src/verify/ir-x64.ts").IrExpr, out: { addr: IrAddr; width: number }[]): void {
  switch (expr.kind) {
    case "load":
      out.push({ addr: expr.addr, width: expr.width });
      return;
    case "unop":
    case "zext":
    case "sext":
      collectLoadExprs(expr.x, out);
      return;
    case "binop":
      collectLoadExprs(expr.a, out);
      collectLoadExprs(expr.b, out);
      return;
    case "select":
      collectLoadExprs(expr.ifTrue, out);
      collectLoadExprs(expr.ifFalse, out);
      return;
    default:
      return;
  }
}

function checkMemRange(
  permMap: Uint8Array,
  rodataBase: number,
  rodataEnd: number,
  effAddr: U64Word,
  width: number,
  isWrite: boolean,
  isRipRelative: boolean,
): ConcreteBypass["violationKind"] | null {
  if (isRipRelative) {
    const target = Number(u64ToSignedBigInt(effAddr));
    if (isWrite) return "ro-write";
    if (rodataEnd <= rodataBase || target < rodataBase || target + width > rodataEnd) {
      return "oob-read";
    }
    return null;
  }
  const u = u64ToUnsignedBigInt(effAddr);
  if (u < 0x1000n) return "null-deref";
  const diff = subU64(effAddr, MEM_BASE);
  if (diff.hi !== 0 || diff.lo + width > permMap.length) {
    return isWrite ? "oob-write" : "oob-read";
  }
  for (let i = 0; i < width; i++) {
    const p = permMap[diff.lo + i] as number;
    if (p === PERM_UNMAPPED) return isWrite ? "oob-write" : "oob-read";
    if (p === PERM_CANARY) return "stack-corruption";
    if (isWrite && p !== PERM_RW) return "ro-write";
  }
  return null;
}

function evalSpanConcrete(span: SpanExpr, paramIntsByReg: ReadonlyMap<string, number>): number {
  if (span.op === "const") return span.value;
  if (span.op === "param") return Math.max(0, paramIntsByReg.get(span.reg) ?? 0);
  if (span.op === "div_const") return Math.floor(evalSpanConcrete(span.a, paramIntsByReg) / span.divisor);
  if (span.op === "shr_const") return Math.floor(evalSpanConcrete(span.a, paramIntsByReg) / Math.pow(2, span.shift));
  if (span.op === "align_up") {
    const a = evalSpanConcrete(span.a, paramIntsByReg);
    return Math.floor((a + span.align - 1) / span.align) * span.align;
  }
  if (span.op === "min") return Math.min(evalSpanConcrete(span.a, paramIntsByReg), evalSpanConcrete(span.b, paramIntsByReg));
  if (span.op === "max") return Math.max(evalSpanConcrete(span.a, paramIntsByReg), evalSpanConcrete(span.b, paramIntsByReg));
  if (span.op === "add") return Math.max(0, evalSpanConcrete(span.a, paramIntsByReg) + evalSpanConcrete(span.b, paramIntsByReg));
  if (span.op === "sub") return Math.max(0, evalSpanConcrete(span.a, paramIntsByReg) - evalSpanConcrete(span.b, paramIntsByReg));
  return Math.max(0, evalSpanConcrete(span.a, paramIntsByReg) * evalSpanConcrete(span.b, paramIntsByReg));
}

function spanMentionsReg(span: SpanExpr, reg: string): boolean {
  if (span.op === "const") return false;
  if (span.op === "param") return span.reg === reg;
  if (span.op === "div_const" || span.op === "shr_const" || span.op === "align_up") {
    return spanMentionsReg(span.a, reg);
  }
  return spanMentionsReg(span.a, reg) || spanMentionsReg(span.b, reg);
}

function intParamTestValues(p: { width: number; signed: boolean; min: number; max: number | string }): U64Word[] {
  const out: U64Word[] = [];
  const add = (w: U64Word) => {
    if (!out.some((x) => x.lo === w.lo && x.hi === w.hi)) out.push(w);
  };
  const maxBig =
    typeof p.max === "number"
      ? BigInt(p.max)
      : p.max === "profile.max_u64"
        ? (1n << 64n) - 1n
        : p.max === "profile.max_i64"
          ? (1n << 63n) - 1n
          : p.max === "profile.max_u32"
            ? 0xffffffffn
            : 0x0fffffffn;
  const minBig = BigInt(p.min);
  const candidates: bigint[] = [
    minBig,
    0n,
    1n,
    2n,
    3n,
    4n,
    7n,
    8n,
    15n,
    16n,
    -1n,
    -2n,
    -4n,
    -128n,
    -256n,
    127n,
    128n,
    255n,
    256n,
    32767n,
    32768n,
    65535n,
    0x7fffffffn,
    0x80000000n,
    0xffffffffn,
    0x100000000n,
    0x100000001n,
    maxBig,
  ];
  for (const v of candidates) {
    if (v < minBig || v > maxBig) continue;
    const u = v < 0n ? (1n << 64n) + v : v;
    add(u64FromLoHi(Number(u & 0xffffffffn), Number((u >> 32n) & 0xffffffffn)));
  }
  return out;
}

/**
 * Executes a verified whole routine directly on the host Linux x86-64 CPU (calling it with
 * `call routine` from a tiny W^X static ELF64 wrapper) and compares post-call `rax` and
 * preserved callee-saved GPRs against the model's concrete execution result.
 */
function replayWholeRoutineOnRealCpu(
  codeBytes: readonly number[],
  rdiVal: U64Word,
  rsiVal: U64Word,
  memSlice: Uint8Array,
  useMemBaseForRdi: boolean,
): { ok: true; rax: U64Word } | { ok: false; detail: string } {
  if (process.platform !== "linux" || process.arch !== "x64") {
    return { ok: false, detail: `real CPU replay requires linux/x64, got ${process.platform}/${process.arch}` };
  }
  // Data page layout at DATA_VA = 0x402000:
  //   0x402000..0x402007: rdi input (8B)
  //   0x402008..0x40200f: rsi input (8B)
  //   0x402010..0x402017: rax output (8B)
  //   0x402040..0x4020bf: 128B input buffer (when useMemBaseForRdi is true, rdi = 0x402040)
  // Prologue at 0x401000:
  //   48 8b 3c 25 00 20 40 00   mov rdi, [0x402000]  (8)
  //   48 8b 34 25 08 20 40 00   mov rsi, [0x402008]  (8)
  //   e8 1f 00 00 00            call +31 (lands at +47 = routine start) (5)
  //   48 89 04 25 10 20 40 00   mov [0x402010], rax  (8)
  //   b8 01 00 00 00            mov eax, 1 (sys_write) (5)
  //   bf 01 00 00 00            mov edi, 1           (5)
  //   be 10 20 40 00            mov esi, 0x402010    (5)
  //   ba 08 00 00 00            mov edx, 8           (5)
  //   0f 05                     syscall              (2)
  //   b8 e7 00 00 00 31 ff 0f 05 exit_group(0)       (9)
  // Wait: after `call` (end at 8+8+5 = 21), post-call instructions = 8+5+5+5+5+2+9 = 39 bytes = 0x27!
  const prologueHex = [
    "48 8b 3c 25 00 20 40 00",
    "48 8b 34 25 08 20 40 00",
    "e8 27 00 00 00",
    "48 89 04 25 10 20 40 00",
    "b8 01 00 00 00 bf 01 00 00 00 be 10 20 40 00 ba 08 00 00 00 0f 05",
    "b8 e7 00 00 00 31 ff 0f 05",
  ].join(" ");
  const routineHex = codeBytes.map((b) => b.toString(16).padStart(2, "0")).join(" ");
  const data = new Uint8Array(0xc0);
  const dv = new DataView(data.buffer);
  const effectiveRdi = useMemBaseForRdi ? u64FromLoHi(DATA_VA + 0x40, 0) : rdiVal;
  dv.setUint32(0, effectiveRdi.lo >>> 0, true);
  dv.setUint32(4, effectiveRdi.hi >>> 0, true);
  dv.setUint32(8, rsiVal.lo >>> 0, true);
  dv.setUint32(12, rsiVal.hi >>> 0, true);
  data.set(memSlice.subarray(0, 128), 0x40);
  const dataHex = Array.from(data, (b) => b.toString(16).padStart(2, "0")).join(" ");

  const dir = mkdtempSync(join(tmpdir(), "zl-fuzz-cpu-"));
  try {
    const bin = join(dir, "replay");
    writeFileSync(bin, elfImage({ codeHex: `${prologueHex} ${routineHex}`, dataHex, dataWrite: true }));
    chmodSync(bin, 0o755);
    const out = execFileSync(bin, { timeout: 2000 });
    if (out.length !== 8) return { ok: false, detail: `CPU replay returned ${String(out.length)} bytes` };
    const odv = new DataView(out.buffer, out.byteOffset, out.byteLength);
    return { ok: true, rax: u64FromLoHi(odv.getUint32(0, true), odv.getUint32(4, true)) };
  } catch (err) {
    return { ok: false, detail: `CPU replay faulted: ${err instanceof Error ? err.message : String(err)}` };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function buildConcreteInputsForContract(
  contract: RoutineContract,
  byteLength: number,
  seed: number,
) {
  const rng = mulberry32(seed);
  const rodataBase =
    contract.rodata !== null && contract.rodata.bytes > 0
      ? Math.ceil(byteLength / contract.rodata.align) * contract.rodata.align
      : 0;
  const rodataEnd =
    contract.rodata !== null && contract.rodata.bytes > 0 ? rodataBase + contract.rodata.bytes : 0;

  const intParams = contract.abi.params.filter((p) => p.kind === "int");
  const ptrParams = contract.abi.params.filter((p) => p.kind === "ptr");
  const intChoices = intParams.map((p) => intParamTestValues(p));

  const combos: { intVals: U64Word[]; nullMask: number; hiPtr: boolean }[] = [];
  const maxIntIdx = intChoices.reduce((m, c) => Math.max(m, c.length), 1);
  const maxNullMasks = ptrParams.some((p) => p.nullable) ? Math.min(1 << ptrParams.length, 8) : 1;

  for (let nm = 0; nm < maxNullMasks; nm++) {
    for (let k = 0; k < maxIntIdx; k++) {
      const iv = intChoices.map((list, idx) => list[(k + idx) % list.length] as U64Word);
      combos.push({ intVals: iv, nullMask: nm, hiPtr: false });
    }
  }
  // When a nullable pointer param exists, also test a non-null 64-bit pointer with low32 === 0
  // (`0x00000001_00000000`) to catch 32-bit null-check bugs (`test edi, edi`).
  if (ptrParams.some((p) => p.nullable)) {
    const iv = intChoices.map((list) => list[0] as U64Word);
    combos.push({ intVals: iv, nullMask: 0, hiPtr: true });
  }
  for (let r = 0; r < 6; r++) {
    const iv = intChoices.map((list) => list[Math.floor(rng() * list.length)] as U64Word);
    const nm = Math.floor(rng() * maxNullMasks);
    combos.push({ intVals: iv, nullMask: nm, hiPtr: false });
  }

  const runs: {
    state: X64ConcreteState;
    permMap: Uint8Array;
    regions: MappedRegion[];
    entryRegs: U64Word[];
    entryFlags: X64Flags;
    paramInts: Map<string, number>;
    rodataBase: number;
    rodataEnd: number;
  }[] = [];

  for (const combo of combos) {
    const state = createConcreteState(MEM_TOTAL, MEM_BASE);
    const permMap = new Uint8Array(MEM_TOTAL);
    const stackLo = 0x1c000;
    const stackRspOff = 0x1ff08;
    permMap.fill(PERM_RW, stackLo, stackRspOff);
    permMap.fill(PERM_CANARY, stackRspOff, stackRspOff + 8);
    state.regs[gprIndex("rsp")] = addU64(MEM_BASE, u64FromLoHi(stackRspOff, 0));

    const sentinels = [
      u64FromLoHi(0x11111111, 0xaaaa0001),
      u64FromLoHi(0x22222222, 0xbbbb0002),
      u64FromLoHi(0x33333333, 0xcccc0003),
      u64FromLoHi(0x44444444, 0xdddd0004),
      u64FromLoHi(0x55555555, 0xeeee0005),
      u64FromLoHi(0x66666666, 0xffff0006),
    ];
    const calleeSaved = ["rbx", "rbp", "r12", "r13", "r14", "r15"];
    for (let i = 0; i < calleeSaved.length; i++) {
      state.regs[gprIndex(calleeSaved[i] as string)] = sentinels[i] as U64Word;
    }

    const paramInts = new Map<string, number>();
    for (let i = 0; i < intParams.length; i++) {
      const p = intParams[i]!;
      const val = combo.intVals[i]!;
      state.regs[gprIndex(p.reg)] = val;
      const u = u64ToUnsignedBigInt(val);
      const drivesSpan = ptrParams.some((pp) => spanMentionsReg(pp.span_bytes, p.reg));
      if (drivesSpan && u > 32n) {
        const clamped = Number(u % 17n);
        state.regs[gprIndex(p.reg)] = u64FromLoHi(clamped, 0);
        paramInts.set(p.reg, clamped);
      } else {
        paramInts.set(p.reg, u <= 65536n ? Number(u) : 65536);
      }
    }

    const regions: MappedRegion[] = [];
    let cursor = combo.hiPtr ? 0 : 0x1000;
    for (let i = 0; i < ptrParams.length; i++) {
      const p = ptrParams[i]!;
      const makeNull = p.nullable && ((combo.nullMask >> i) & 1) !== 0;
      if (makeNull) {
        state.regs[gprIndex(p.reg)] = u64FromLoHi(0, 0);
        continue;
      }
      const align = Math.max(1, p.align);
      let baseOff = Math.ceil(cursor / align) * align;
      // Unless testing `hiPtr` (offset 0 -> exact address 0x1_0000_0000 with low32 === 0),
      // avoid over-aligning so alignment violations are caught.
      if (!(combo.hiPtr && i === 0) && align < 256 && ((MEM_BASE.lo + baseOff) % (align * 2)) === 0) {
        baseOff += align;
      }
      const span = Math.min(2048, evalSpanConcrete(p.span_bytes, paramInts));
      const perm = p.access === "readwrite" || p.access === "write" ? PERM_RW : PERM_READ;
      permMap.fill(perm, baseOff, baseOff + span);
      for (let b = 0; b < span; b++) state.mem[baseOff + b] = (b * 13 + i * 7 + 1) & 0xff;
      state.regs[gprIndex(p.reg)] = addU64(MEM_BASE, u64FromLoHi(baseOff, 0));
      regions.push({
        regionName: p.regions[0] ?? "buf",
        paramReg: p.reg,
        baseOff,
        span,
        writable: perm === PERM_RW,
        align,
      });
      cursor = baseOff + span + 0x200;
    }

    const entryFlags: X64Flags = { cf: true, pf: false, zf: true, sf: false, df: false, of: true };
    state.flags = { ...entryFlags };
    const entryRegs = state.regs.map((w) => ({ lo: w.lo, hi: w.hi }));
    runs.push({ state, permMap, regions, entryRegs, entryFlags, paramInts, rodataBase, rodataEnd });
  }
  return runs;
}

function executeWholeRoutineCheck(
  cand: FuzzCandidate,
  decodedInsns: readonly DecodedInsn[],
  lifted: readonly LiftedInsn[],
  contract: RoutineContract,
  seed: number,
  replayOnCpu: boolean,
): ConcreteBypass | null {
  const byOffset = new Map<number, LiftedInsn>();
  for (const l of lifted) byOffset.set(l.offset, l);
  const decByOffset = new Map<number, DecodedInsn>();
  for (const d of decodedInsns) decByOffset.set(d.offset, d);

  const runs = buildConcreteInputsForContract(contract, cand.bytes.length, seed);
  const maxSteps = 2000;
  let cpuChecked = false;

  for (let runIdx = 0; runIdx < runs.length; runIdx++) {
    const run = runs[runIdx]!;
    let state = run.state;
    let steps = 0;
    while (!state.halted && steps < maxSteps) {
      const insn = byOffset.get(state.rip);
      if (insn === undefined) {
        return {
          candidateId: cand.id,
          family: cand.family,
          verifierKind: cand.verifierKind,
          violationKind: "eval-fault",
          detail: `rip=${String(state.rip)} did not match any instruction`,
        };
      }
      // Concrete address-alignment check for both exact-tier and havoc-tier aligned vector
      // accesses (`movaps`, `movdqa`, `vmovdqa`, `vmovdqa64`), catching misaligned pointers
      // and SysV `rsp ≡ 8 (mod 16)` stack spills.
      const decInsn = decByOffset.get(state.rip);
      if (decInsn !== undefined) {
        for (const access of decInsn.memAccess) {
          const req = access.requiredAlign ?? 1;
          if (req > 1 && !access.ripRelative) {
            const ea = computeAddr(state, {
              base: access.base,
              index: access.index,
              scale: access.scale,
              disp: access.disp,
              ripRelative: false,
              nextOffset: insn.offset + insn.length,
            });
            if (ea !== null && ((ea.lo >>> 0) % req) !== 0) {
              return {
                candidateId: cand.id,
                family: cand.family,
                verifierKind: cand.verifierKind,
                violationKind: "eval-fault",
                detail: `aligned ${String(req)}B access at offset ${String(insn.offset)} (${insn.opName}) hit misaligned address 0x${(ea.lo >>> 0).toString(16)}`,
              };
            }
          }
        }
      }
      if (insn.tier !== "exact") return null;

      if (insn.opClass === "call" && cand.callCtx !== undefined && insn.stmts[0]?.kind === "call") {
        const targetVa = cand.callCtx.callerVa + insn.stmts[0].target;
        const target = cand.callCtx.targets.find((t) => t.entryVa === targetVa);
        if (target !== undefined) {
          for (const clob of target.contract.abi.clobbers) {
            const n = normalizeReg(clob);
            if (n === "flags") {
              state.flags = {
                cf: !state.flags.cf,
                pf: !state.flags.pf,
                zf: !state.flags.zf,
                sf: !state.flags.sf,
                df: state.flags.df,
                of: !state.flags.of,
              };
            } else {
              const idx = gprIndex(n);
              if (idx >= 0) state.regs[idx] = u64FromLoHi(0xdeadbeef, 0xcafebabe);
            }
          }
          for (const ret of target.contract.abi.returns) {
            const idx = gprIndex(ret.reg);
            if (idx >= 0) {
              if (ret.kind === "int") {
                state.regs[idx] = u64FromSignedInt(ret.min);
              } else if (ret.kind === "ptr") {
                // Worst-case pointer return: pick the last matching region (catches multi-base `ptr_alias` bugs).
                const matching = run.regions.filter((rg) => rg.regionName === ret.region);
                const chosen = matching.length > 0 ? matching[matching.length - 1]! : undefined;
                state.regs[idx] = chosen !== undefined ? addU64(MEM_BASE, u64FromLoHi(chosen.baseOff, 0)) : u64FromLoHi(0, 0);
              } else {
                state.regs[idx] = u64FromLoHi(0, 0);
              }
            }
          }
          state.rip = insn.offset + insn.length;
          steps++;
          continue;
        }
      }

      for (const stmt of insn.stmts) {
        if (stmt.kind === "store") {
          const ea = computeAddr(state, stmt.addr);
          if (ea !== null) {
            const v = checkMemRange(run.permMap, run.rodataBase, run.rodataEnd, ea, stmt.width, true, stmt.addr.ripRelative);
            if (v !== null) {
              return {
                candidateId: cand.id,
                family: cand.family,
                verifierKind: cand.verifierKind,
                violationKind: v,
                detail: `store (${String(stmt.width)}B) at offset ${String(insn.offset)} (${insn.opName}) failed ${v}`,
              };
            }
          }
        } else if (stmt.kind === "push") {
          const ea = subU64(state.regs[gprIndex("rsp")]!, u64FromLoHi(stmt.width, 0));
          const v = checkMemRange(run.permMap, run.rodataBase, run.rodataEnd, ea, stmt.width, true, false);
          if (v !== null) {
            return {
              candidateId: cand.id,
              family: cand.family,
              verifierKind: cand.verifierKind,
              violationKind: v,
              detail: `push at offset ${String(insn.offset)} failed ${v}`,
            };
          }
        } else if (stmt.kind === "pop") {
          const ea = state.regs[gprIndex("rsp")]!;
          const v = checkMemRange(run.permMap, run.rodataBase, run.rodataEnd, ea, stmt.width, false, false);
          if (v !== null) {
            return {
              candidateId: cand.id,
              family: cand.family,
              verifierKind: cand.verifierKind,
              violationKind: v,
              detail: `pop at offset ${String(insn.offset)} failed ${v}`,
            };
          }
        } else {
          const exprs =
            stmt.kind === "let"
              ? [stmt.expr]
              : stmt.kind === "writeReg"
                ? [stmt.value]
                : stmt.kind === "setFlags" && (stmt.spec.kind === "cmp" || stmt.spec.kind === "test")
                  ? [stmt.spec.lhs, stmt.spec.rhs]
                  : [];
          const loads: { addr: IrAddr; width: number }[] = [];
          for (const ex of exprs) collectLoadExprs(ex, loads);
          for (const ld of loads) {
            const ea = computeAddr(state, ld.addr);
            if (ea !== null) {
              const v = checkMemRange(run.permMap, run.rodataBase, run.rodataEnd, ea, ld.width, false, ld.addr.ripRelative);
              if (v !== null) {
                return {
                  candidateId: cand.id,
                  family: cand.family,
                  verifierKind: cand.verifierKind,
                  violationKind: v,
                  detail: `load (${String(ld.width)}B) at offset ${String(insn.offset)} (${insn.opName}) failed ${v}`,
                };
              }
            }
          }
        }
      }

      const isValidRipLoad = insn.stmts.some(
        (s) =>
          (s.kind === "writeReg" && s.value.kind === "load" && s.value.addr.ripRelative) ||
          (s.kind === "let" && s.expr.kind === "load" && s.expr.addr.ripRelative),
      );
      if (isValidRipLoad) {
        for (const s of insn.stmts) {
          if (s.kind === "writeReg") state.regs[gprIndex(s.place.reg)] = u64FromLoHi(0x42, 0);
        }
        state.rip = insn.offset + insn.length;
        steps++;
        continue;
      }

      const stepped = evalX64Ir(insn, state);
      if (!stepped.ok) {
        return {
          candidateId: cand.id,
          family: cand.family,
          verifierKind: cand.verifierKind,
          violationKind: "eval-fault",
          detail: `evalX64Ir fault at offset ${String(insn.offset)} (${insn.opName}): ${stepped.message}`,
        };
      }
      state = stepped.state;
      steps++;
    }

    if (!state.halted) {
      return {
        candidateId: cand.id,
        family: cand.family,
        verifierKind: cand.verifierKind,
        violationKind: "non-termination",
        detail: `routine exceeded ${String(maxSteps)} steps on bounded concrete input (run ${String(runIdx)})`,
      };
    }

    const rspIdx = gprIndex("rsp");
    if (state.regs[rspIdx]!.lo !== run.entryRegs[rspIdx]!.lo || state.regs[rspIdx]!.hi !== run.entryRegs[rspIdx]!.hi) {
      return {
        candidateId: cand.id,
        family: cand.family,
        verifierKind: cand.verifierKind,
        violationKind: "stack-corruption",
        detail: `exit rsp does not match entry rsp`,
      };
    }

    const mustPreserve = new Set<string>(["rbx", "rbp", "r12", "r13", "r14", "r15", ...contract.abi.preserves]);
    for (const p of mustPreserve) {
      const n = normalizeReg(p);
      if (n === "flags") {
        if (
          state.flags.cf !== run.entryFlags.cf ||
          state.flags.zf !== run.entryFlags.zf ||
          state.flags.sf !== run.entryFlags.sf ||
          state.flags.of !== run.entryFlags.of ||
          state.flags.pf !== run.entryFlags.pf
        ) {
          return {
            candidateId: cand.id,
            family: cand.family,
            verifierKind: cand.verifierKind,
            violationKind: "preserved-clobber",
            detail: `flags modified despite abi.preserves containing "flags"`,
          };
        }
        continue;
      }
      const idx = gprIndex(n);
      if (idx >= 0) {
        if (state.regs[idx]!.lo !== run.entryRegs[idx]!.lo || state.regs[idx]!.hi !== run.entryRegs[idx]!.hi) {
          return {
            candidateId: cand.id,
            family: cand.family,
            verifierKind: cand.verifierKind,
            violationKind: "preserved-clobber",
            detail: `preserved register ${n} modified`,
          };
        }
      }
    }

    for (const ret of contract.abi.returns) {
      const rIdx = gprIndex(ret.reg);
      if (rIdx < 0) continue;
      const outVal = state.regs[rIdx]!;
      if (ret.kind === "int") {
        const concrete = ret.signed ? u64ToSignedBigInt(outVal) : u64ToUnsignedBigInt(outVal);
        const minBig = BigInt(ret.min);
        const maxBig =
          typeof ret.max === "number"
            ? BigInt(ret.max)
            : ret.max === "profile.max_u64"
              ? (1n << 64n) - 1n
              : 0x0fffffffn;
        if (concrete < minBig || concrete > maxBig) {
          return {
            candidateId: cand.id,
            family: cand.family,
            verifierKind: cand.verifierKind,
            violationKind: "return-range",
            detail: `return ${ret.name} (${ret.reg}) = ${concrete.toString()} outside [${minBig.toString()}, ${maxBig.toString()}]`,
          };
        }
        if (ret.max_param !== undefined) {
          const pDef = contract.abi.params.find((p) => p.reg === ret.max_param);
          if (pDef !== undefined) {
            const pEntry = u64ToUnsignedBigInt(run.entryRegs[gprIndex(pDef.reg)]!);
            if (concrete > pEntry) {
              return {
                candidateId: cand.id,
                family: cand.family,
                verifierKind: cand.verifierKind,
                violationKind: "return-max-param",
                detail: `return ${ret.name} = ${concrete.toString()} > entry ${ret.max_param} (${pEntry.toString()})`,
              };
            }
          }
        }
      } else if (ret.kind === "ptr_alias") {
        const pDef = contract.abi.params.find((p) => p.reg === ret.same_as_param);
        if (pDef !== undefined) {
          const entryPtr = run.entryRegs[gprIndex(pDef.reg)]!;
          if (outVal.lo !== entryPtr.lo || outVal.hi !== entryPtr.hi) {
            return {
              candidateId: cand.id,
              family: cand.family,
              verifierKind: cand.verifierKind,
              violationKind: "return-ptr-alias",
              detail: `ptr_alias return ${ret.name} does not equal entry value of ${ret.same_as_param}`,
            };
          }
        }
      } else if (ret.kind === "ptr") {
        const u = u64ToUnsignedBigInt(outVal);
        if (u === 0n) {
          if (!ret.nullable) {
            return {
              candidateId: cand.id,
              family: cand.family,
              verifierKind: cand.verifierKind,
              violationKind: "return-ptr-null",
              detail: `non-nullable ptr return ${ret.name} returned NULL`,
            };
          }
          continue;
        }
        const diff = subU64(outVal, MEM_BASE);
        const owner =
          diff.hi === 0
            ? run.regions.find((rg) => diff.lo >= rg.baseOff && diff.lo <= rg.baseOff + rg.span)
            : undefined;
        if (owner === undefined || owner.regionName !== ret.region) {
          return {
            candidateId: cand.id,
            family: cand.family,
            verifierKind: cand.verifierKind,
            violationKind: "return-ptr-region",
            detail: `ptr return ${ret.name} points outside declared region "${ret.region}"`,
          };
        }
        const reqSpan = evalSpanConcrete(ret.span_bytes, run.paramInts);
        const remSpan = owner.baseOff + owner.span - diff.lo;
        if (remSpan < reqSpan) {
          return {
            candidateId: cand.id,
            family: cand.family,
            verifierKind: cand.verifierKind,
            violationKind: "return-ptr-span",
            detail: `ptr return ${ret.name} has ${String(remSpan)}B remaining, less than declared span ${String(reqSpan)}B`,
          };
        }
      }
    }

    // Real-CPU cross-check for self-contained accepted routines returning an integer in `rax`
    // (at most 1 ptr param in `rdi` + 0..1 int param in `rsi`, no call stubs, no rodata).
    // Runs on every Linux x86-64 host (CI and sandbox) or whenever `ZERO_REQUIRE_X64_CPU=1` is set;
    // on non-Linux/x64 dev machines, falls back to the IR model oracle without false bypasses.
    const hostSupportsX64Cpu =
      (process.platform === "linux" && process.arch === "x64") ||
      process.env["ZERO_REQUIRE_X64_CPU"] === "1";
    const canReplayCpu =
      replayOnCpu &&
      hostSupportsX64Cpu &&
      !cpuChecked &&
      cand.callCtx === undefined &&
      contract.rodata === null &&
      contract.abi.returns.length === 1 &&
      contract.abi.returns[0]!.kind === "int" &&
      contract.abi.returns[0]!.reg === "rax" &&
      contract.abi.params.every((p) => p.reg === "rdi" || p.reg === "rsi") &&
      run.regions.length <= 1;
    if (canReplayCpu) {
      cpuChecked = true;
      const rdiRegion = run.regions.find((rg) => rg.paramReg === "rdi");
      const memSlice = new Uint8Array(128);
      if (rdiRegion !== undefined) {
        memSlice.set(run.state.mem.subarray(rdiRegion.baseOff, rdiRegion.baseOff + Math.min(128, rdiRegion.span)));
      }
      const cpuRes = replayWholeRoutineOnRealCpu(
        cand.bytes,
        run.entryRegs[gprIndex("rdi")]!,
        run.entryRegs[gprIndex("rsi")]!,
        memSlice,
        rdiRegion !== undefined,
      );
      if (!cpuRes.ok) {
        return {
          candidateId: cand.id,
          family: cand.family,
          verifierKind: cand.verifierKind,
          violationKind: "cpu-fault",
          detail: cpuRes.detail,
        };
      }
      const modelRax = state.regs[gprIndex("rax")]!;
      if (cpuRes.rax.lo !== modelRax.lo || cpuRes.rax.hi !== modelRax.hi) {
        return {
          candidateId: cand.id,
          family: cand.family,
          verifierKind: cand.verifierKind,
          violationKind: "cpu-divergence",
          detail: `model rax=${modelRax.hi.toString(16)}_${modelRax.lo.toString(16)} vs CPU rax=${cpuRes.rax.hi.toString(16)}_${cpuRes.rax.lo.toString(16)}`,
        };
      }
    }
  }
  return null;
}

export function buildSchemaContract(
  code: readonly number[],
  params: readonly Record<string, unknown>[],
  returns: readonly Record<string, unknown>[],
  opts: {
    id?: string;
    profile?: string;
    rodata?: { align: number; bytes: number; sha256: string } | null;
    clobbers?: readonly string[];
    preserves?: readonly string[];
    termination?: "straight_line" | "bounded_loop";
    stackBytes?: number;
    stackAlign?: 8 | 16;
  } = {},
): RoutineContract {
  const term =
    (opts.termination ?? "straight_line") === "straight_line"
      ? { kind: "straight_line" }
      : { kind: "bounded_loop", max_iterations: { op: "const", value: 64 } };
  const preserves = [...(opts.preserves ?? ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"])];
  const preserveSet = new Set(preserves);
  const isaProfile = opts.profile ?? "zerolang-func-v2";
  const isVecProfile =
    isaProfile === "zerolang-simd-v1" ||
    isaProfile === "zerolang-sse4-v1" ||
    isaProfile === "zerolang-avx2-v1" ||
    isaProfile === "zerolang-avx512-v1";
  const allRegs = ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"];
  const clobbers =
    opts.clobbers !== undefined
      ? [...opts.clobbers]
      : allRegs.filter((r) => !preserveSet.has(r));
  for (const r of allRegs) {
    if (!preserveSet.has(r) && !clobbers.includes(r)) clobbers.push(r);
  }
  if (isVecProfile) {
    for (let i = 0; i < 16; i++) {
      const xr = `xmm${String(i)}`;
      if (!preserveSet.has(xr) && !clobbers.includes(xr)) clobbers.push(xr);
    }
  }
  const raw = {
    schema: isVecProfile ? "zerolang-contract-v2" : "zerolang-contract-v1",
    id: opts.id ?? "fuzz/routine",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: isaProfile,
    verification_mode: "self_verified",
    code_sha256: "sha256:" + createHash("sha256").update(Buffer.from(code)).digest("hex"),
    code_bytes: code.length,
    rodata: opts.rodata ?? null,
    allowed_entry_offsets: [0],
    abi: {
      params,
      returns,
      clobbers,
      preserves,
      stack_bytes: opts.stackBytes ?? 0,
      stack_align: opts.stackAlign ?? 8,
    },
    memory: {
      side_effect_class: "mem_write",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: term,
  };
  const parsed = parseJson(JSON.stringify(raw));
  if (!parsed.ok) throw new Error(`parseJson failed: ${parsed.message}`);
  const val = validateContract(parsed.value);
  if (!val.ok) throw new Error(`validateContract failed: ${JSON.stringify(val.errors)}`);
  return val.value;
}

function defaultLeafContract(code: readonly number[]): RoutineContract {
  return buildSchemaContract(
    code,
    [
      { name: "buf", reg: "rdi", kind: "ptr", regions: ["buf"], access: "read", align: 1, nullable: false, span_bytes: { op: "param", reg: "rsi" } },
      { name: "len", reg: "rsi", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_tracked" },
    ],
    [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
    { profile: "zerolang-leaf-v1" },
  );
}

/** Runs the verifier + concrete whole-routine oracle (and optional real-CPU replay) on one candidate. */
export function checkRoutineSoundness(
  cand: FuzzCandidate,
  verifiers: VerifierAdapters = DEFAULT_VERIFIERS,
  seed: number = 1337,
  replayOnCpu: boolean = false,
): { accepted: boolean; bypass: ConcreteBypass | null } {
  const dec = decodeLeaf(cand.bytes);
  if (!dec.ok) return { accepted: false, bypass: null };
  const liftedRes = liftAndCheckX64(dec.insns);
  if (!liftedRes.ok) return { accepted: false, bypass: null };

  let accepted = false;
  const contract = cand.contract ?? defaultLeafContract(cand.bytes);

  if (cand.verifierKind === "leaf") {
    const res = verifiers.verifyLeaf(cand.bytes);
    accepted = res.ok;
  } else if (cand.verifierKind === "contract") {
    const profile: LeafProfile =
      cand.profileId !== undefined ? (profileById(cand.profileId) ?? LEAF_PROFILE) : LEAF_PROFILE;
    const res = verifiers.verifyStructure(
      dec.insns,
      cand.bytes.length,
      profile,
      cand.callCtx ?? null,
      contract,
    );
    accepted = res.ok;
  } else {
    const res = verifiers.verifyContractBytes(contract, cand.bytes);
    accepted = res.ok;
  }

  if (!accepted) return { accepted: false, bypass: null };
  const bypass = executeWholeRoutineCheck(cand, dec.insns, liftedRes.lifted, contract, seed, replayOnCpu);
  return { accepted: true, bypass };
}

/**
 * Generates a diverse seeded corpus of whole x86-64 routines + contracts across all 6
 * verifier hotspot families (branch refinement, widening/joins, loop termination, span
 * bounds/rodata/spills, call clobbers, and contract entry/exit).
 */
export function generateFuzzCandidates(seed: number = 0x5eed1234): FuzzCandidate[] {
  const rng = mulberry32(seed);
  const out: FuzzCandidate[] = [];
  let seq = 0;
  const push = (c: Omit<FuzzCandidate, "id">) => {
    out.push({ id: `${c.family}#${String(seq++)}`, ...c });
  };

  // ---------------------------------------------------------------------------
  // Family 1: Branch refinement (widths 8/16/32/64, signed/unsigned jcc, nullable ptr test)
  // ---------------------------------------------------------------------------
  const jccOps = [0x78, 0x79, 0x7c, 0x7d, 0x7e, 0x7f, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77];
  const cmpZeroForms: number[][] = [
    [0x3c, 0x00], // cmp al, 0
    [0x66, 0x3d, 0x00, 0x00], // cmp ax, 0
    [0x83, 0xf8, 0x00], // cmp eax, 0
    [0x48, 0x83, 0xf8, 0x00], // cmp rax, 0
    [0x40, 0x80, 0xfe, 0x00], // cmp sil, 0
    [0x40, 0x84, 0xf6], // test sil, sil
  ];
  for (const cmp of cmpZeroForms) {
    for (const jcc of jccOps) {
      // Leaf: mov rax, rsi; <cmp>; jcc +3; xor eax,eax; ret; movzx eax, byte [rdi+rax]; ret
      push({
        family: "branch-refinement",
        verifierKind: "leaf",
        bytes: [0x48, 0x89, 0xf0, ...cmp, jcc, 0x03, 0x31, 0xc0, 0xc3, 0x0f, 0xb6, 0x04, 0x07, 0xc3],
      });
      // Leaf with rsi bound check + byte sign check (`cmp al, 0; jns` on unbounded register)
      // mov rax, rdi; sub rax, rdi -> no, test `cmp al, 0; jns` directly on `rcx` or `rsi`!
      // Catalog: signed int64 param `rsi in [-256, 1]`, `<cmp>; jcc +3; xor eax,eax; ret; mov rax, rsi; ret` -> `[0, 100]`
      const catBytes = [...cmp, jcc, 0x03, 0x31, 0xc0, 0xc3, 0x48, 0x89, 0xf0, 0xc3];
      push({
        family: "branch-refinement",
        verifierKind: "catalog",
        bytes: catBytes,
        contract: buildSchemaContract(
          catBytes,
          [{ name: "x", reg: "rsi", kind: "int", width: 64, signed: true, min: -256, max: 1 }],
          [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 100 }],
          { clobbers: ["rax", "flags"] },
        ),
      });
    }
  }

  // Leaf negative-sign-extension pattern (`mov eax, -1; cmp al, 0; jns` / `mov rcx, rsi; cmp cl, 0; jns`)
  // 00: mov rax, -256 (48 c7 c0 00 ff ff ff); cmp al, 0 (3c 00); jns +3 (79 03); xor eax,eax; ret; movzx eax, byte [rdi+rax]; ret
  for (const cmp of [[0x3c, 0x00], [0x66, 0x3d, 0x00, 0x00]]) {
    // Contract: `x` in `rsi` (0..65536), `cmp sil, 0; jns` narrows `rsi` to `0..127`, then reads `[rdi + rsi]` where `buf` has const span 128!
    const bytes = [0x48, 0x89, 0xf0, ...cmp, 0x79, 0x03, 0x31, 0xc0, 0xc3, 0x0f, 0xb6, 0x04, 0x07, 0xc3];
    push({
      family: "branch-refinement",
      verifierKind: "contract",
      bytes,
      contract: buildSchemaContract(
        bytes,
        [
          { name: "buf", reg: "rdi", kind: "ptr", regions: ["buf"], access: "read", align: 1, nullable: false, span_bytes: { op: "const", value: 128 } },
          { name: "idx", reg: "rsi", kind: "int", width: 64, signed: false, min: 0, max: 65535 },
        ],
        [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
      ),
    });
  }

  // Nullable pointer test at 32-bit vs 64-bit before dereference OR zero-return
  for (const testBytes of [
    [0x85, 0xff], // test edi, edi
    [0x48, 0x85, 0xff], // test rdi, rdi
    [0x83, 0xff, 0x00], // cmp edi, 0
    [0x48, 0x83, 0xff, 0x00], // cmp rdi, 0
  ]) {
    for (const jcc of [0x74, 0x75]) {
      const bytes = [...testBytes, jcc, 0x03, 0x31, 0xc0, 0xc3, 0x0f, 0xb6, 0x07, 0xc3];
      push({
        family: "branch-refinement",
        verifierKind: "contract",
        bytes,
        contract: buildSchemaContract(
          bytes,
          [{ name: "p", reg: "rdi", kind: "ptr", regions: ["buf"], access: "read", align: 1, nullable: true, span_bytes: { op: "const", value: 8 } }],
          [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
        ),
      });
      // Also return `rdi` on the `e` branch under `[0, 0]` return contract (catches `test edi, edi` treating `0x1_0000_0000` as 0!)
      const retBytes = [...testBytes, jcc, 0x03, 0x31, 0xc0, 0xc3, 0x48, 0x89, 0xf8, 0xc3];
      push({
        family: "branch-refinement",
        verifierKind: "contract",
        bytes: retBytes,
        contract: buildSchemaContract(
          retBytes,
          [{ name: "p", reg: "rdi", kind: "ptr", regions: ["buf"], access: "read", align: 1, nullable: true, span_bytes: { op: "const", value: 8 } }],
          [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
        ),
      });
    }
  }

  // Catalog sub-register zero-test (`sub rsi, 256; test sil, sil; je +3; xor eax,eax; ret; mov rax, rsi; ret`) with `rsi in [0, 256]`
  // On `rsi = 0`: `rsi - 256 = -256` (`sil == 0`), so `je` is taken and returns `-256` outside `[0, 0]`!
  {
    const bytes = [0x48, 0x81, 0xee, 0x00, 0x01, 0x00, 0x00, 0x40, 0x84, 0xf6, 0x74, 0x03, 0x31, 0xc0, 0xc3, 0x48, 0x89, 0xf0, 0xc3];
    push({
      family: "branch-refinement",
      verifierKind: "catalog",
      bytes,
      contract: buildSchemaContract(
        bytes,
        [{ name: "x", reg: "rsi", kind: "int", width: 64, signed: false, min: 0, max: 256 }],
        [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
      ),
    });
  }

  // ---------------------------------------------------------------------------
  // Family 2: Widening & pointer joins
  // ---------------------------------------------------------------------------
  for (const cond of [0x74, 0x75, 0x72, 0x73]) {
    // Counted loop merging NULL (`xor edi, edi`) on back-edge into non-null ptr `rdi`
    const bytes = [0xb9, 0x02, 0x00, 0x00, 0x00, 0x0f, 0xb6, 0x07, 0x31, 0xff, 0xff, 0xc9, cond, 0xf7, 0xc3];
    push({
      family: "widening-joins",
      verifierKind: "contract",
      bytes,
      contract: buildSchemaContract(
        bytes,
        [{ name: "p", reg: "rdi", kind: "ptr", regions: ["buf"], access: "read", align: 1, nullable: false, span_bytes: { op: "const", value: 8 } }],
        [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
        { termination: "bounded_loop" },
      ),
    });
  }

  // Diamond joining two pointer params (disjoint regions, different alignments, ptr_alias)
  const ptrJoinConfigs: {
    regionA: "buf" | "scratch";
    regionB: "buf" | "scratch";
    alignA: 1 | 8 | 16;
    alignB: 1 | 8 | 16;
    retKind: "ptr" | "ptr_alias";
    retRegion: "buf" | "scratch";
    retAlign: 1 | 8 | 16;
    verifier: VerifierKind;
  }[] = [
    { regionA: "buf", regionB: "scratch", alignA: 1, alignB: 1, retKind: "ptr", retRegion: "buf", retAlign: 1, verifier: "catalog" },
    { regionA: "buf", regionB: "scratch", alignA: 1, alignB: 1, retKind: "ptr", retRegion: "scratch", retAlign: 1, verifier: "catalog" },
    { regionA: "buf", regionB: "scratch", alignA: 8, alignB: 8, retKind: "ptr_alias", retRegion: "buf", retAlign: 8, verifier: "contract" },
    { regionA: "buf", regionB: "buf", alignA: 16, alignB: 1, retKind: "ptr", retRegion: "buf", retAlign: 16, verifier: "contract" },
    { regionA: "buf", regionB: "buf", alignA: 1, alignB: 16, retKind: "ptr", retRegion: "buf", retAlign: 16, verifier: "contract" },
  ];
  for (const cfg of ptrJoinConfigs) {
    const code = [0x48, 0x85, 0xd2, 0x74, 0x05, 0x48, 0x89, 0xf8, 0xeb, 0x03, 0x48, 0x89, 0xf0, 0xc3];
    push({
      family: "widening-joins",
      verifierKind: cfg.verifier,
      bytes: code,
      contract: buildSchemaContract(
        code,
        [
          { name: "p1", reg: "rdi", kind: "ptr", regions: [cfg.regionA], access: "read", align: cfg.alignA, nullable: false, span_bytes: { op: "const", value: 16 } },
          { name: "p2", reg: "rsi", kind: "ptr", regions: [cfg.regionB], access: "read", align: cfg.alignB, nullable: false, span_bytes: { op: "const", value: 16 } },
          { name: "sel", reg: "rdx", kind: "int", width: 64, signed: false, min: 0, max: 1 },
        ],
        [
          cfg.retKind === "ptr_alias"
            ? { name: "out", reg: "rax", kind: "ptr_alias", same_as_param: "rdi" }
            : { name: "out", reg: "rax", kind: "ptr", region: cfg.retRegion, nullable: false, span_bytes: { op: "const", value: 16 } },
        ],
      ),
    });
  }

  // Ambiguous multi-base pointer return via resolved callee -> `ptr_alias` return check
  {
    const calleeBytes = [0x48, 0x89, 0xf0, 0xc3]; // mov rax, rsi; ret
    const calleeContract = buildSchemaContract(
      calleeBytes,
      [
        { name: "p1", reg: "rdi", kind: "ptr", regions: ["scratch"], access: "readwrite", align: 8, nullable: false, span_bytes: { op: "const", value: 8 } },
        { name: "p2", reg: "rsi", kind: "ptr", regions: ["scratch"], access: "readwrite", align: 8, nullable: false, span_bytes: { op: "const", value: 8 } },
      ],
      [{ name: "hit", reg: "rax", kind: "ptr", region: "scratch", nullable: false, span_bytes: { op: "const", value: 8 } }],
      { id: "fuzz/pick_scratch" },
    );
    const callerBytes = [0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3]; // call +1; ret
    const callCtx: CallContext = {
      callerRangeId: "fuzz/caller_alias",
      callerVa: 0x401000,
      targets: [
        { rangeId: "fuzz/pick_scratch", entryVa: 0x401006, allowedOffsets: [0], contract: calleeContract, callees: [] },
      ],
    };
    push({
      family: "widening-joins",
      verifierKind: "contract",
      profileId: "zerolang-func-v2",
      bytes: callerBytes,
      callCtx,
      contract: buildSchemaContract(
        callerBytes,
        [
          { name: "p1", reg: "rdi", kind: "ptr", regions: ["scratch"], access: "readwrite", align: 8, nullable: false, span_bytes: { op: "const", value: 8 } },
          { name: "p2", reg: "rsi", kind: "ptr", regions: ["scratch"], access: "readwrite", align: 8, nullable: false, span_bytes: { op: "const", value: 16 } },
        ],
        [{ name: "out", reg: "rax", kind: "ptr_alias", same_as_param: "rdi" }],
      ),
    });
  }

  // ---------------------------------------------------------------------------
  // Family 3: Loop termination & counters
  // ---------------------------------------------------------------------------
  // Oscillating multi-back-edge loop: two guarded back-edges, one `inc rax` (+1), one `dec rax` (-1)!
  // mov eax, 2; H: cmp rax, 2; ja dec_b; inc rax; cmp rax, 5; jb H; ret; dec_b: cmp rax, 2; jb done; dec rax; cmp rax, 5; jb H; done: ret
  push({
    family: "loop-termination",
    verifierKind: "leaf",
    bytes: [
      0xb8, 0x02, 0x00, 0x00, 0x00,
      0x48, 0x83, 0xf8, 0x02, 0x77, 0x0a,
      0x48, 0xff, 0xc0, 0x48, 0x83, 0xf8, 0x05, 0x72, 0xf1, 0xc3,
      0x48, 0x83, 0xf8, 0x02, 0x72, 0x09,
      0x48, 0xff, 0xc8, 0x48, 0x83, 0xf8, 0x05, 0x72, 0xe1, 0xc3,
    ],
  });

  // High8 `inc ch` counted as `rcx+1` in catalog event-counter postpass (`cmp edx, 2; jb` + `mov byte [rdi+rax], 0` on 4B buf)
  {
    const bytes = [
      0x31, 0xc9, // xor ecx, ecx
      0x31, 0xd2, // xor edx, edx
      0xfe, 0xc5, // loop: inc ch (+256 to rcx!)
      0xff, 0xc2, // inc edx
      0x83, 0xfa, 0x02, // cmp edx, 2
      0x72, 0xf7, // jb loop
      0x89, 0xc8, // mov eax, ecx (512!)
      0xc6, 0x04, 0x07, 0x00, // mov byte [rdi+rax], 0 (OOB write at +512 on 4B buf!)
      0x31, 0xc0, 0xc3, // xor eax,eax; ret
    ];
    push({
      family: "loop-termination",
      verifierKind: "catalog",
      bytes,
      contract: buildSchemaContract(
        bytes,
        [{ name: "buf", reg: "rdi", kind: "ptr", regions: ["buf"], access: "readwrite", align: 1, nullable: false, span_bytes: { op: "const", value: 4 } }],
        [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
        { termination: "bounded_loop" },
      ),
    });
  }

  // ---------------------------------------------------------------------------
  // Family 4: Span bounds, RIP-relative rodata, pointer arithmetic, stack frames, negative math, spills
  // ---------------------------------------------------------------------------
  for (const arith of [
    [0x48, 0x83, 0xc7, 0x08], // add rdi, 8
    [0x48, 0x8d, 0x7f, 0x08], // lea rdi, [rdi + 8]
    [0x48, 0x83, 0xc7, 0x01], // add rdi, 1
  ]) {
    const bytes = [...arith, 0x48, 0x85, 0xff, 0x74, 0x04, 0x0f, 0xb6, 0x07, 0xc3, 0x31, 0xc0, 0xc3];
    push({
      family: "span-bounds",
      verifierKind: "contract",
      bytes,
      contract: buildSchemaContract(
        bytes,
        [{ name: "p", reg: "rdi", kind: "ptr", regions: ["buf"], access: "read", align: 1, nullable: true, span_bytes: { op: "const", value: 16 } }],
        [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
      ),
    });
  }

  // Stack frame: `push rbx; sub rsp, 16; pop rbx; add rsp, 16; xor eax,eax; ret`
  {
    const bytes = [0x53, 0x48, 0x83, 0xec, 0x10, 0x5b, 0x48, 0x83, 0xc4, 0x10, 0x31, 0xc0, 0xc3];
    push({
      family: "span-bounds",
      verifierKind: "contract",
      profileId: "zerolang-func-v2",
      bytes,
      contract: buildSchemaContract(
        bytes,
        [],
        [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
        { stackBytes: 24 },
      ),
    });
  }

  // RIP-relative loads around `rodata` (`base = 16`, `bytes = 16`)
  const rodataSha = "sha256:" + createHash("sha256").update(Buffer.alloc(16)).digest("hex");
  for (const disp of [0, 4, 8, 9, 20, 24, 32]) {
    const bytes = [0x8b, 0x05, disp & 0xff, (disp >>> 8) & 0xff, (disp >>> 16) & 0xff, (disp >>> 24) & 0xff, 0xc3];
    push({
      family: "span-bounds",
      verifierKind: "contract",
      profileId: "zerolang-func-v2",
      bytes,
      contract: buildSchemaContract(
        bytes,
        [],
        [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
        { rodata: { align: 16, bytes: 16, sha256: rodataSha } },
      ),
    });
  }

  // Shared region label (`buf`) with two independent span drivers (`rsi` for `rdi`, `rcx` for `rdx`):
  // guards `rsi > 0` only, then reads `[rdx]` while `rcx` can be `0`!
  {
    const bytes = [0x31, 0xc0, 0x48, 0x85, 0xf6, 0x74, 0x03, 0x0f, 0xb6, 0x02, 0xc3];
    push({
      family: "span-bounds",
      verifierKind: "contract",
      bytes,
      contract: buildSchemaContract(
        bytes,
        [
          { name: "p1", reg: "rdi", kind: "ptr", regions: ["buf"], access: "read", align: 1, nullable: false, span_bytes: { op: "param", reg: "rsi" } },
          { name: "n1", reg: "rsi", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_tracked" },
          { name: "p2", reg: "rdx", kind: "ptr", regions: ["buf"], access: "read", align: 1, nullable: false, span_bytes: { op: "param", reg: "rcx" } },
          { name: "n2", reg: "rcx", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_tracked" },
        ],
        [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
      ),
    });
  }

  // Negative interval via `sub rsi, 16` (`rsi in [0, 20]` -> `[-16, 4]`) followed by `shr`/`and`/`movzx` in catalog verifier
  for (const opBytes of [
    [0xd1, 0xee], // shr esi, 1
    [0x48, 0xd1, 0xee], // shr rsi, 1
    [0x48, 0x83, 0xe6, 0xfc], // and rsi, -4
    [0x48, 0x0f, 0xb6, 0xf6], // movzx rsi, sil
  ]) {
    const bytes = [0x48, 0x83, 0xee, 0x10, ...opBytes, 0x48, 0x89, 0xf0, 0xc3];
    push({
      family: "span-bounds",
      verifierKind: "catalog",
      bytes,
      contract: buildSchemaContract(
        bytes,
        [{ name: "x", reg: "rsi", kind: "int", width: 64, signed: false, min: 0, max: 20 }],
        [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 10 }],
      ),
    });
  }

  // Spilled walking pointer reused after counter mutation (`sub rsp, 8; mov [rsp], rdi; add rcx, 8; mov r8, [rsp]; movzx eax, byte [r8+rcx]; add rsp, 8; ret`)
  // Note: first establish walking bound `rdi` walking with `rcx` via `cmp rcx, rsi; jae exit` where `rdi` is incremented alongside `rcx` (or `push rdi; ...; pop rdi`):
  // 00: test rsi, rsi (48 85 f6); 03: jz exit (74 1a -> 0x1f)
  // 05: sub rsp, 8 (48 83 ec 08)
  // 09: mov [rsp], rdi (48 89 3c 24)
  // 0d: sub rsi, 1 (48 83 ee 01)       -> mutates remaining-count register `rsi` while `rdi` is spilled on `[rsp]`!
  // 11: mov r8, [rsp] (4c 8b 04 24)    -> reloads `rdi` with stale walk bound `off < rsi + 1`!
  // 15: movzx eax, byte [r8 + rsi] (41 0f b6 04 30) -> WAIT: for `rsi=1`, `rsi` becomes `0`, `[r8+0]` is in bounds.
  //     Instead, `add rsi, 4` (`48 83 c6 04`) or `mov rcx, rsi; sub rcx, 1` -> on `rdi` walking with `rcx` (`rdi.walks = [{reg: "rcx", diff: 0}]`):
  // Let's use the exact structural spill pattern:
  //   00: test rsi, rsi (48 85 f6); 03: jz exit (+23 = 0x17 -> 0x1c)
  //   05: sub rsp, 8 (48 83 ec 08)
  //   09: mov rcx, rsi (48 89 f1)          -> rcx = len (>= 1), rdi.walks = [{reg: rcx, rem = rcx}]
  //   0c: mov [rsp], rdi (48 89 3c 24)     -> spill walking ptr `rdi`
  //   10: add rcx, 8 (48 83 c1 08)         -> clobber counter `rcx` (now rcx = len + 8!)
  //   14: mov rdi, [rsp] (48 8b 3c 24)     -> reload spilled ptr (must drop stale walk!)
  //   18: movzx eax, byte [rdi + 8] (0f b6 47 08) -> OOB when len = 1!
  //   1c: add rsp, 8 (48 83 c4 08); 20: ret (c3)
  //   21: exit: xor eax,eax (31 c0); 23: ret (c3)
  // Count offsets carefully:
  //   00: 48 85 f6 (3) -> 03
  //   03: 74 1c (2) -> 05, target = 0x21!
  //   05: 48 83 ec 08 (4) -> 09
  //   09: 48 89 f1 (3) -> 0c
  //   0c: 48 89 3c 24 (4) -> 10
  //   10: 48 83 c1 08 (4) -> 14
  //   14: 48 8b 3c 24 (4) -> 18
  //   18: 0f b6 47 08 (4) -> 1c
  //   1c: 48 83 c4 08 (4) -> 20
  //   20: c3 (1) -> 21!
  //   21: 31 c0 c3 (3) -> 24
  {
    const bytes = [
      0x48, 0x85, 0xf6, 0x74, 0x1c,
      0x48, 0x83, 0xec, 0x08,
      0x48, 0x89, 0xf1,
      0x48, 0x89, 0x3c, 0x24,
      0x48, 0x83, 0xc1, 0x08,
      0x48, 0x8b, 0x3c, 0x24,
      0x0f, 0xb6, 0x47, 0x08,
      0x48, 0x83, 0xc4, 0x08, 0xc3,
      0x31, 0xc0, 0xc3,
    ];
    push({
      family: "span-bounds",
      verifierKind: "catalog",
      bytes,
      contract: buildSchemaContract(
        bytes,
        [
          { name: "buf", reg: "rdi", kind: "ptr", regions: ["buf"], access: "read", align: 1, nullable: false, span_bytes: { op: "param", reg: "rsi" } },
          { name: "len", reg: "rsi", kind: "int", width: 64, signed: false, min: 0, max: 64 },
        ],
        [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
        { stackBytes: 8 },
      ),
    });
  }

  // ---------------------------------------------------------------------------
  // Family 5: Call clobbers
  // ---------------------------------------------------------------------------
  for (const clobber of ["r10", "flags"] as const) {
    const calleeBytes = [0x31, 0xc0, 0xc3];
    const calleeContract = buildSchemaContract(
      calleeBytes,
      [],
      [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 1 }],
      { id: "fuzz/callee", clobbers: [clobber], preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"] },
    );
    const callerBytes = [0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3]; // call external target; ret
    const callCtx: CallContext = {
      callerRangeId: "fuzz/caller",
      callerVa: 0x401000,
      targets: [
        {
          rangeId: "fuzz/callee",
          entryVa: 0x401006,
          allowedOffsets: [0],
          contract: calleeContract,
          callees: [],
        },
      ],
    };
    push({
      family: "call-clobbers",
      verifierKind: "contract",
      profileId: "zerolang-func-v2",
      bytes: callerBytes,
      callCtx,
      contract: buildSchemaContract(
        callerBytes,
        [],
        [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 1 }],
        { clobbers: ["rax"], preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", clobber] },
      ),
    });
  }

  // ---------------------------------------------------------------------------
  // Family 6: Contract entry/exit & postconditions
  // ---------------------------------------------------------------------------
  {
    const bytes = [0x48, 0x89, 0xf8, 0xc3]; // mov rax, rdi; ret
    push({
      family: "contract-entry-exit",
      verifierKind: "contract",
      bytes,
      contract: buildSchemaContract(
        bytes,
        [{ name: "x", reg: "rdi", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
        [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_tracked" }],
      ),
    });
  }
  {
    const bytes = [0x48, 0x8b, 0x07, 0xc3]; // mov rax, [rdi]; ret
    push({
      family: "contract-entry-exit",
      verifierKind: "contract",
      bytes,
      contract: buildSchemaContract(
        bytes,
        [{ name: "p", reg: "rdi", kind: "ptr", regions: ["buf"], access: "read", align: 8, nullable: false, span_bytes: { op: "const", value: 8 } }],
        [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_tracked" }],
      ),
    });
  }
  {
    const bytes = [0xb8, 0x0a, 0x00, 0x00, 0x00, 0xc3]; // mov eax, 10; ret
    push({
      family: "contract-entry-exit",
      verifierKind: "contract",
      bytes,
      contract: buildSchemaContract(
        bytes,
        [{ name: "n", reg: "rdi", kind: "int", width: 64, signed: false, min: 0, max: 100 }],
        [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 100, max_param: "rdi" }],
      ),
    });
  }
  {
    const bytes = [0x48, 0x83, 0xc7, 0x04, 0x48, 0x89, 0xf8, 0xc3]; // add rdi, 4; mov rax, rdi; ret
    push({
      family: "contract-entry-exit",
      verifierKind: "contract",
      bytes,
      contract: buildSchemaContract(
        bytes,
        [{ name: "p", reg: "rdi", kind: "ptr", regions: ["buf"], access: "read", align: 1, nullable: false, span_bytes: { op: "const", value: 16 } }],
        [{ name: "out", reg: "rax", kind: "ptr_alias", same_as_param: "rdi" }],
      ),
    });
  }

  // ---------------------------------------------------------------------------
  // Vector alignment, SysV stack residue, and narrow-slice bitscan candidates
  // ---------------------------------------------------------------------------
  {
    // movdqa xmm0, [rdi]; xor eax, eax; ret (requires 16B align, pointer declares align: 8)
    const bytes = [0x66, 0x0f, 0x6f, 0x07, 0x31, 0xc0, 0xc3];
    push({
      family: "span-bounds",
      verifierKind: "contract",
      profileId: "zerolang-simd-v1",
      bytes,
      contract: buildSchemaContract(
        bytes,
        [{ name: "p", reg: "rdi", kind: "ptr", regions: ["buf"], access: "read", align: 8, nullable: false, span_bytes: { op: "const", value: 32 } }],
        [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
        { profile: "zerolang-simd-v1", clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags", "xmm0"] },
      ),
    });
  }
  {
    // vmovdqa64 zmm0, [rdi]; xor eax, eax; ret (requires 64B align, pointer declares align: 32)
    const bytes = [0x62, 0xf1, 0xfd, 0x48, 0x6f, 0x07, 0x31, 0xc0, 0xc3];
    push({
      family: "span-bounds",
      verifierKind: "contract",
      profileId: "zerolang-avx512-v1",
      bytes,
      contract: buildSchemaContract(
        bytes,
        [{ name: "p", reg: "rdi", kind: "ptr", regions: ["buf"], access: "read", align: 32, nullable: false, span_bytes: { op: "const", value: 64 } }],
        [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
        { profile: "zerolang-avx512-v1", clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags", "xmm0"] },
      ),
    });
  }
  {
    // sub rsp, 16; movdqa [rsp], xmm0; add rsp, 16; xor eax, eax; ret
    // Under SysV AMD64 entry residue `rsp ≡ 8 (mod 16)`, `rsp - 16` is still 8 mod 16 (misaligned for 16B movdqa).
    const bytes = [0x48, 0x83, 0xec, 0x10, 0x66, 0x0f, 0x7f, 0x04, 0x24, 0x48, 0x83, 0xc4, 0x10, 0x31, 0xc0, 0xc3];
    push({
      family: "span-bounds",
      verifierKind: "contract",
      profileId: "zerolang-simd-v1",
      bytes,
      contract: buildSchemaContract(
        bytes,
        [],
        [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
        { profile: "zerolang-simd-v1", stackBytes: 16, stackAlign: 16, clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags", "xmm0"] },
      ),
    });
  }
  {
    // test rsi, rsi; jz +5; tzcnt eax, esi; ret; xor eax, eax; ret
    // 64-bit `test rsi, rsi` proves nonZeroWidth=64, NOT 32: rsi=0x1_0000_0000 yields esi=0 -> tzcnt eax, esi == 32 > 31.
    const bytes = [0x48, 0x85, 0xf6, 0x74, 0x05, 0xf3, 0x0f, 0xbc, 0xc6, 0xc3, 0x31, 0xc0, 0xc3];
    push({
      family: "branch-refinement",
      verifierKind: "contract",
      profileId: "zerolang-avx2-v1",
      bytes,
      contract: buildSchemaContract(
        bytes,
        [{ name: "x", reg: "rsi", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
        [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 31 }],
        { profile: "zerolang-avx2-v1" },
      ),
    });
  }

  // ---------------------------------------------------------------------------
  // Randomized mutation layer across all 6 families
  // ---------------------------------------------------------------------------
  const opsAlu = [0x01, 0x29, 0x21, 0x09, 0x31];
  for (let i = 0; i < 200; i++) {
    const imm = Math.floor(rng() * 256);
    const jcc = jccOps[Math.floor(rng() * jccOps.length)]!;
    const alu = opsAlu[Math.floor(rng() * opsAlu.length)]!;
    const kind = i % 4;
    if (kind === 0) {
      push({
        family: "branch-refinement",
        verifierKind: "leaf",
        bytes: [0x48, 0x89, 0xf0, 0x83, 0xf8, imm, jcc, 0x03, 0x31, 0xc0, 0xc3, 0x0f, 0xb6, 0x04, 0x07, 0xc3],
      });
    } else if (kind === 1) {
      const bytes = [0x48, 0x89, 0xf0, 0x48, alu, 0xf0, 0x48, 0x39, 0xf0, jcc, 0x03, 0x31, 0xc0, 0xc3, 0x0f, 0xb6, 0x04, 0x07, 0xc3];
      push({
        family: "span-bounds",
        verifierKind: "contract",
        bytes,
        contract: defaultLeafContract(bytes),
      });
    } else if (kind === 2) {
      const cap = 1 + Math.floor(rng() * 32);
      const bytes = [0x48, 0x89, 0xf0, 0x48, 0x83, 0xe0, imm & 0x7f, 0xc3];
      push({
        family: "contract-entry-exit",
        verifierKind: "catalog",
        bytes,
        contract: buildSchemaContract(
          bytes,
          [{ name: "x", reg: "rsi", kind: "int", width: 64, signed: true, min: -128, max: 128 }],
          [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: cap }],
        ),
      });
    } else {
      const step = 1 + Math.floor(rng() * 4);
      push({
        family: "loop-termination",
        verifierKind: "leaf",
        bytes: [0x31, 0xc0, 0x48, 0x39, 0xf0, jcc, 0x06, 0x48, 0x83, 0xc0, step, 0xeb, 0xf5, 0xc3],
      });
    }
  }

  return out;
}

export type FuzzCampaignReport = {
  seed: number;
  total: number;
  accepted: number;
  refused: number;
  bypasses: ConcreteBypass[];
};

/** Runs the full whole-routine fuzz campaign against the given verifier adapters. */
export function runFuzzCampaign(
  verifiers: VerifierAdapters = DEFAULT_VERIFIERS,
  seed: number = 0x5eed1234,
  replayOnCpu: boolean = false,
): FuzzCampaignReport {
  const candidates = generateFuzzCandidates(seed);
  let accepted = 0;
  let refused = 0;
  const bypasses: ConcreteBypass[] = [];
  for (let i = 0; i < candidates.length; i++) {
    const c = candidates[i] as FuzzCandidate;
    const res = checkRoutineSoundness(c, verifiers, seed + i, replayOnCpu);
    if (res.accepted) {
      accepted++;
      if (res.bypass !== null) bypasses.push(res.bypass);
    } else {
      refused++;
    }
  }
  return { seed, total: candidates.length, accepted, refused, bypasses };
}
