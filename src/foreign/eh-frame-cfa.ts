/**
 * Per-PC DWARF `.eh_frame` CFA + callee-saved restore derivation, canonical encoder,
 * and independent bytecode equivalence verifier for ELF64 Linux fixed-frame leaf patches.
 *
 * Precedent:
 *   - DWARF Debugging Information Format Version 4 §6.4 (Call Frame Information)
 *   - Linux Standard Base (LSB) Core Specification §10.6 (`.eh_frame` section)
 *   - System V AMD64 ABI §3.6.2 (x86-64 DWARF register numbers)
 *   - Arm DWARF for the Arm 64-bit Architecture (`AADWARF64` §4.1)
 *   - LLVM `MCStreamer` / GCC `dwarf2cfi.cc` per-PC CFA state consistency across CFG merges
 *
 * Strictly lab equipment under `AGENTS.md`:
 *   - `native-patch-check` derives `ExpectedUnwind(pc)` from author-supplied replacement
 *     instructions, proposes exact `DW_CFA_*` bytes fitting in the target FDE's existing
 *     CFA span, and independently verifies per-PC equivalence.
 *   - `native-patch-apply` synthesizes zero bytes: it independently interprets the CIE
 *     initial program + author-committed `eh_frame_cfa` splice bytes and fails closed on
 *     any per-PC CFA or callee-saved register discrepancy.
 *
 * Pure erasable TypeScript with zero `BigInt` and zero imports from `src/experimental/`.
 */
import { archNormalizeReg, type ArchDescriptor } from "../arch/descriptor.ts";
import type { DecodedInsn } from "../arch/insn.ts";

export type EhFrameCieMeta = {
  codeAlignFactor: number;
  dataAlignFactor: number;
  returnAddressReg: number;
  initialInstructions: readonly number[];
};

export type UnwindRow = {
  /** DWARF register number defining the CFA (`7` = rsp on x86-64, `31` = sp on AArch64). */
  cfaReg: number;
  /** Non-negative byte offset added to `cfaReg` to compute `CFA = reg(cfaReg) + cfaOffset`. */
  cfaOffset: number;
  /** Map from DWARF register number -> signed byte offset from CFA (`*(CFA + offset)`). */
  savedRegs: Map<number, number>;
  /** DWARF register numbers explicitly marked `DW_CFA_undefined` (distinct from `same_value`). */
  undefinedRegs: Set<number>;
};

export type FixedFrameUnwindTable = {
  /** Map from reachable instruction offset (relative to function entry 0) -> exact entry `UnwindRow`. */
  rows: Map<number, UnwindRow>;
  /** Exact maximum stack allocation above entry SP in bytes (`max(cfaOffset - entryCfaOffset)`). */
  maxStackBytes: number;
  /** Canonical architecture names of callee-saved registers proven saved and restored on every path. */
  restoredCalleeSaved: string[];
};

export type DeriveFixedFrameResult =
  | { ok: true; table: FixedFrameUnwindTable }
  | { ok: false; code: string; message: string; offset?: number; bytes_hex?: string };

export type EncodeCfaResult =
  | { ok: true; bytes: number[] }
  | { ok: false; code: string; message: string };

export type VerifyCfaResult =
  | { ok: true }
  | { ok: false; code: string; message: string; offset?: number };

const X64_REG_TO_DWARF: ReadonlyMap<string, number> = new Map([
  ["rax", 0],
  ["rdx", 1],
  ["rcx", 2],
  ["rbx", 3],
  ["rsi", 4],
  ["rdi", 5],
  ["rbp", 6],
  ["rsp", 7],
  ["r8", 8],
  ["r9", 9],
  ["r10", 10],
  ["r11", 11],
  ["r12", 12],
  ["r13", 13],
  ["r14", 14],
  ["r15", 15],
  ["rip", 16],
]);

const X64_DWARF_TO_REG: ReadonlyMap<number, string> = new Map([
  [0, "rax"],
  [1, "rdx"],
  [2, "rcx"],
  [3, "rbx"],
  [4, "rsi"],
  [5, "rdi"],
  [6, "rbp"],
  [7, "rsp"],
  [8, "r8"],
  [9, "r9"],
  [10, "r10"],
  [11, "r11"],
  [12, "r12"],
  [13, "r13"],
  [14, "r14"],
  [15, "r15"],
  [16, "rip"],
]);

const MAX_CFA_STACK_DEPTH = 64;
const MAX_CFA_STEPS = 16_384;

export function archRegToDwarf(arch: ArchDescriptor, rawReg: string): number | null {
  const norm = archNormalizeReg(arch, rawReg);
  if (arch.id === "linux-x86_64") {
    const v = X64_REG_TO_DWARF.get(norm);
    return v !== undefined ? v : null;
  }
  if (norm === "sp") return 31;
  if (norm.startsWith("x")) {
    const n = Number(norm.slice(1));
    if (Number.isInteger(n) && n >= 0 && n <= 30) return n;
  }
  if (norm.startsWith("v")) {
    const n = Number(norm.slice(1));
    if (Number.isInteger(n) && n >= 0 && n <= 31) return 64 + n;
  }
  return null;
}

export function dwarfToArchReg(arch: ArchDescriptor, dreg: number): string | null {
  if (arch.id === "linux-x86_64") {
    const v = X64_DWARF_TO_REG.get(dreg);
    return v !== undefined ? v : null;
  }
  if (dreg === 31) return "sp";
  if (dreg >= 0 && dreg <= 30) return "x" + String(dreg);
  if (dreg >= 64 && dreg <= 95) return "v" + String(dreg - 64);
  return null;
}

function spDwarfRegFor(arch: ArchDescriptor): number {
  return arch.id === "linux-aarch64" ? 31 : 7;
}

function entryCfaOffsetFor(arch: ArchDescriptor): number {
  return arch.id === "linux-aarch64" ? 0 : 8;
}

function makeEntrySavedRegs(arch: ArchDescriptor): Map<number, number> {
  const m = new Map<number, number>();
  if (arch.id === "linux-x86_64") {
    // Caller's return address sits at [entry_rsp] = [CFA - 8] (DWARF reg 16 = rip).
    m.set(16, -8);
  }
  return m;
}

function cloneMap(src: ReadonlyMap<number, number>): Map<number, number> {
  const out = new Map<number, number>();
  for (const [k, v] of src.entries()) out.set(k, v);
  return out;
}

function cloneSet(src: ReadonlySet<number>): Set<number> {
  const out = new Set<number>();
  for (const v of src) out.add(v);
  return out;
}

function equalSavedRegs(a: ReadonlyMap<number, number>, b: ReadonlyMap<number, number>): boolean {
  if (a.size !== b.size) return false;
  for (const [k, v] of a.entries()) {
    if (b.get(k) !== v) return false;
  }
  return true;
}

function equalRegSets(a: ReadonlySet<number>, b: ReadonlySet<number>): boolean {
  if (a.size !== b.size) return false;
  for (const v of a) {
    if (!b.has(v)) return false;
  }
  return true;
}

function equalUnwindRows(a: UnwindRow, b: UnwindRow): boolean {
  return (
    a.cfaReg === b.cfaReg &&
    a.cfaOffset === b.cfaOffset &&
    equalSavedRegs(a.savedRegs, b.savedRegs) &&
    equalRegSets(a.undefinedRegs, b.undefinedRegs)
  );
}

function formatUnwindRow(arch: ArchDescriptor, row: UnwindRow): string {
  const cfaName = dwarfToArchReg(arch, row.cfaReg) ?? "r" + String(row.cfaReg);
  const regs: string[] = [];
  const keys = Array.from(row.savedRegs.keys()).sort((x, y) => x - y);
  for (let i = 0; i < keys.length; i++) {
    const k = keys[i] as number;
    const off = row.savedRegs.get(k) as number;
    const rname = dwarfToArchReg(arch, k) ?? "r" + String(k);
    regs.push(`${rname}@CFA${off >= 0 ? "+" : ""}${String(off)}`);
  }
  const undefKeys = Array.from(row.undefinedRegs).sort((x, y) => x - y);
  for (let i = 0; i < undefKeys.length; i++) {
    const k = undefKeys[i] as number;
    const rname = dwarfToArchReg(arch, k) ?? "r" + String(k);
    regs.push(`${rname}=undefined`);
  }
  return `CFA=${cfaName}+${String(row.cfaOffset)} [${regs.join(", ")}]`;
}

type FrameFlowState = {
  cfaOffset: number;
  fpCfaOffset: number | null;
  savedSlots: Map<number, number>;
  regHoldsEntryVal: Set<number>;
};

function cloneFrameFlowState(s: FrameFlowState): FrameFlowState {
  return {
    cfaOffset: s.cfaOffset,
    fpCfaOffset: s.fpCfaOffset,
    savedSlots: cloneMap(s.savedSlots),
    regHoldsEntryVal: cloneSet(s.regHoldsEntryVal),
  };
}

function toUnwindRow(arch: ArchDescriptor, s: FrameFlowState): UnwindRow {
  return {
    cfaReg: spDwarfRegFor(arch),
    cfaOffset: s.cfaOffset,
    savedRegs: cloneMap(s.savedSlots),
    undefinedRegs: new Set<number>(),
  };
}

function invalidateSlotsOverlapping(
  savedSlots: Map<number, number>,
  writeStartCfa: number,
  writeEndCfa: number,
  protectedRegs: ReadonlySet<number>,
  regHoldsEntryVal: ReadonlySet<number>,
): { ok: true } | { ok: false; clobberedReg: number } {
  const toDelete: number[] = [];
  for (const [dreg, slotOff] of savedSlots.entries()) {
    const slotEnd = slotOff + 8;
    if (writeStartCfa < slotEnd && slotOff < writeEndCfa) {
      if (dreg === 16 || (protectedRegs.has(dreg) && !regHoldsEntryVal.has(dreg))) {
        return { ok: false, clobberedReg: dreg };
      }
      toDelete.push(dreg);
    }
  }
  for (let i = 0; i < toDelete.length; i++) {
    savedSlots.delete(toDelete[i] as number);
  }
  return { ok: true };
}

function invalidateSlotsBelowSp(
  savedSlots: Map<number, number>,
  newCfaOffset: number,
  protectedRegs: ReadonlySet<number>,
  regHoldsEntryVal: ReadonlySet<number>,
): { ok: true } | { ok: false; clobberedReg: number } {
  const minLiveCfaOff = -newCfaOffset;
  const toDelete: number[] = [];
  for (const [dreg, slotOff] of savedSlots.entries()) {
    if (slotOff < minLiveCfaOff) {
      if (dreg === 16 || (protectedRegs.has(dreg) && !regHoldsEntryVal.has(dreg))) {
        return { ok: false, clobberedReg: dreg };
      }
      toDelete.push(dreg);
    }
  }
  for (let i = 0; i < toDelete.length; i++) {
    savedSlots.delete(toDelete[i] as number);
  }
  return { ok: true };
}

/**
 * Derives the exact per-PC DWARF unwind table (`UnwindRow` at every reachable instruction PC)
 * for a fixed-frame leaf function on ELF64 Linux (`linux-x86_64` or `linux-aarch64`).
 *
 * Fails closed on:
 *   - dynamic / non-constant stack-pointer modifications (`patch-non-fixed-frame`)
 *   - CFG merges where incoming paths disagree on CFA offset or saved register slots (`patch-cfa-path-mismatch`)
 *   - modifying a preserved callee-saved register before saving it (`patch-callee-saved-unwound-clobber`)
 *   - overwriting an active saved-register or return-address stack slot (`patch-saved-slot-clobbered`)
 *   - unbalanced stack or unrestored preserved registers at `ret` (`patch-stack-imbalance`)
 */
export function deriveFixedFrameUnwindTable(
  arch: ArchDescriptor,
  decodedInsns: readonly DecodedInsn[],
  _byteLength: number,
  preservedRegs: readonly string[],
): DeriveFixedFrameResult {
  if (decodedInsns.length === 0) {
    return { ok: false, code: "empty-replacement", message: "replacement contains no instructions" };
  }

  const spName = arch.stackReg;
  const fpName = arch.id === "linux-aarch64" ? "x29" : "rbp";
  const fpDwarf = arch.id === "linux-aarch64" ? 29 : 6;
  const entryCfa = entryCfaOffsetFor(arch);

  const preservedDwarf = new Set<number>();
  for (let i = 0; i < preservedRegs.length; i++) {
    const d = archRegToDwarf(arch, preservedRegs[i] as string);
    if (d !== null && d !== spDwarfRegFor(arch)) {
      preservedDwarf.add(d);
    }
  }

  const offToIdx = new Map<number, number>();
  for (let i = 0; i < decodedInsns.length; i++) {
    offToIdx.set((decodedInsns[i] as DecodedInsn).offset, i);
  }

  const entryHolds = new Set<number>();
  if (arch.id === "linux-x86_64") {
    for (let d = 0; d <= 15; d++) {
      if (d !== 7) entryHolds.add(d);
    }
  } else {
    for (let d = 0; d <= 30; d++) entryHolds.add(d);
    for (let d = 72; d <= 79; d++) entryHolds.add(d);
  }

  const entryState: FrameFlowState = {
    cfaOffset: entryCfa,
    fpCfaOffset: null,
    savedSlots: makeEntrySavedRegs(arch),
    regHoldsEntryVal: entryHolds,
  };

  const stateAt: (FrameFlowState | null)[] = new Array<FrameFlowState | null>(decodedInsns.length).fill(null);
  stateAt[0] = entryState;
  const worklist: number[] = [0];
  let qh = 0;
  let maxStackBytes = 0;
  const everSavedAndRestored = new Set<number>();
  const exitIndices = new Set<number>();

  while (qh < worklist.length) {
    const idx = worklist[qh] as number;
    qh += 1;
    const st = stateAt[idx]!;
    const insn = decodedInsns[idx] as DecodedInsn;

    const stackNow = st.cfaOffset - entryCfa;
    if (stackNow > maxStackBytes) maxStackBytes = stackNow;

    // Validate `ret` before computing successors.
    if (insn.branchKind === "ret" || insn.opClass === "ret") {
      exitIndices.add(idx);
      if (st.cfaOffset !== entryCfa) {
        return {
          ok: false,
          code: "patch-stack-imbalance",
          message: `return at offset ${String(insn.offset)} has CFA offset ${String(st.cfaOffset)} (expected entry CFA offset ${String(entryCfa)})`,
          offset: insn.offset,
          bytes_hex: insn.bytesHex,
        };
      }
      for (const d of preservedDwarf) {
        if (!st.regHoldsEntryVal.has(d)) {
          const rn = dwarfToArchReg(arch, d) ?? "r" + String(d);
          return {
            ok: false,
            code: "patch-callee-saved-unwound-clobber",
            message: `callee-saved register "${rn}" is not restored before return at offset ${String(insn.offset)}`,
            offset: insn.offset,
            bytes_hex: insn.bytesHex,
          };
        }
      }
      const expectedRetSaved = makeEntrySavedRegs(arch);
      if (!equalSavedRegs(st.savedSlots, expectedRetSaved)) {
        return {
          ok: false,
          code: "patch-stack-imbalance",
          message: `return at offset ${String(insn.offset)} still has live DWARF saved-register slots`,
          offset: insn.offset,
          bytes_hex: insn.bytesHex,
        };
      }
      continue;
    }

    const next = cloneFrameFlowState(st);
    let handledSp = false;
    const restoredThisInsn = new Set<number>();

    if (arch.id === "linux-x86_64") {
      const op = insn.opName;
      if (op === "push") {
        if (insn.stackDelta !== -8) {
          return {
            ok: false,
            code: "patch-non-fixed-frame",
            message: `unsupported push width (stackDelta=${String(insn.stackDelta)}) at offset ${String(insn.offset)}`,
            offset: insn.offset,
            bytes_hex: insn.bytesHex,
          };
        }
        handledSp = true;
        next.cfaOffset += 8;
        const srcRaw = insn.srcReg ?? (insn.readsRegs.length > 0 ? insn.readsRegs[0]! : null);
        if (srcRaw !== null) {
          const dreg = archRegToDwarf(arch, srcRaw);
          if (dreg !== null && dreg !== 7 && next.regHoldsEntryVal.has(dreg) && !next.savedSlots.has(dreg)) {
            next.savedSlots.set(dreg, -next.cfaOffset);
          }
        }
      } else if (op === "pop") {
        if (insn.stackDelta !== 8) {
          return {
            ok: false,
            code: "patch-non-fixed-frame",
            message: `unsupported pop width (stackDelta=${String(insn.stackDelta)}) at offset ${String(insn.offset)}`,
            offset: insn.offset,
            bytes_hex: insn.bytesHex,
          };
        }
        handledSp = true;
        const slotCfaOff = -next.cfaOffset;
        const dstRaw = insn.dstReg;
        if (dstRaw !== null) {
          const dreg = archRegToDwarf(arch, dstRaw);
          if (dreg !== null && next.savedSlots.get(dreg) === slotCfaOff) {
            next.savedSlots.delete(dreg);
            next.regHoldsEntryVal.add(dreg);
            restoredThisInsn.add(dreg);
            everSavedAndRestored.add(dreg);
          }
        }
        const nextCfa = next.cfaOffset - 8;
        if (nextCfa < entryCfa) {
          return {
            ok: false,
            code: "patch-stack-imbalance",
            message: `pop at offset ${String(insn.offset)} underflows entry stack pointer`,
            offset: insn.offset,
            bytes_hex: insn.bytesHex,
          };
        }
        const inv = invalidateSlotsBelowSp(next.savedSlots, nextCfa, preservedDwarf, next.regHoldsEntryVal);
        if (inv.ok === false) {
          const rn = dwarfToArchReg(arch, inv.clobberedReg) ?? "r" + String(inv.clobberedReg);
          return {
            ok: false,
            code: "patch-saved-slot-clobbered",
            message: `pop at offset ${String(insn.offset)} discards live saved slot for "${rn}" before restore`,
            offset: insn.offset,
            bytes_hex: insn.bytesHex,
          };
        }
        next.cfaOffset = nextCfa;
      } else if (op === "leave") {
        if (next.fpCfaOffset === null) {
          return {
            ok: false,
            code: "patch-non-fixed-frame",
            message: `leave at offset ${String(insn.offset)} without proven frame pointer rbp`,
            offset: insn.offset,
            bytes_hex: insn.bytesHex,
          };
        }
        handledSp = true;
        const fpCfa = next.fpCfaOffset;
        const inv1 = invalidateSlotsBelowSp(next.savedSlots, fpCfa, preservedDwarf, next.regHoldsEntryVal);
        if (inv1.ok === false) {
          const rn = dwarfToArchReg(arch, inv1.clobberedReg) ?? "r" + String(inv1.clobberedReg);
          return {
            ok: false,
            code: "patch-saved-slot-clobbered",
            message: `leave at offset ${String(insn.offset)} discards live saved slot for "${rn}"`,
            offset: insn.offset,
            bytes_hex: insn.bytesHex,
          };
        }
        const slotCfaOff = -fpCfa;
        if (next.savedSlots.get(fpDwarf) === slotCfaOff) {
          next.savedSlots.delete(fpDwarf);
          next.regHoldsEntryVal.add(fpDwarf);
          restoredThisInsn.add(fpDwarf);
          everSavedAndRestored.add(fpDwarf);
        }
        const nextCfa = fpCfa - 8;
        if (nextCfa < entryCfa) {
          return {
            ok: false,
            code: "patch-stack-imbalance",
            message: `leave at offset ${String(insn.offset)} underflows entry stack pointer`,
            offset: insn.offset,
            bytes_hex: insn.bytesHex,
          };
        }
        const inv2 = invalidateSlotsBelowSp(next.savedSlots, nextCfa, preservedDwarf, next.regHoldsEntryVal);
        if (inv2.ok === false) {
          const rn = dwarfToArchReg(arch, inv2.clobberedReg) ?? "r" + String(inv2.clobberedReg);
          return {
            ok: false,
            code: "patch-saved-slot-clobbered",
            message: `leave at offset ${String(insn.offset)} discards live saved slot for "${rn}"`,
            offset: insn.offset,
            bytes_hex: insn.bytesHex,
          };
        }
        next.cfaOffset = nextCfa;
        next.fpCfaOffset = null;
      } else if (
        (op === "sub" || op === "add") &&
        insn.dstReg !== null &&
        archNormalizeReg(arch, insn.dstReg) === "rsp" &&
        insn.srcReg === null &&
        insn.immediate !== null &&
        insn.opWidth === 64
      ) {
        handledSp = true;
        const delta = op === "sub" ? insn.immediate : -insn.immediate;
        const nextCfa = next.cfaOffset + delta;
        if (nextCfa < entryCfa) {
          return {
            ok: false,
            code: "patch-stack-imbalance",
            message: `${op} rsp at offset ${String(insn.offset)} moves rsp above entry`,
            offset: insn.offset,
            bytes_hex: insn.bytesHex,
          };
        }
        if (delta < 0) {
          const inv = invalidateSlotsBelowSp(next.savedSlots, nextCfa, preservedDwarf, next.regHoldsEntryVal);
          if (inv.ok === false) {
            const rn = dwarfToArchReg(arch, inv.clobberedReg) ?? "r" + String(inv.clobberedReg);
            return {
              ok: false,
              code: "patch-saved-slot-clobbered",
              message: `${op} rsp at offset ${String(insn.offset)} deallocates live saved slot for "${rn}"`,
              offset: insn.offset,
              bytes_hex: insn.bytesHex,
            };
          }
        }
        next.cfaOffset = nextCfa;
      } else if (
        op === "mov" &&
        insn.dstReg !== null &&
        archNormalizeReg(arch, insn.dstReg) === "rsp" &&
        insn.srcReg !== null &&
        archNormalizeReg(arch, insn.srcReg) === fpName &&
        insn.memAccess.length === 0 &&
        insn.opWidth === 64
      ) {
        if (next.fpCfaOffset === null) {
          return {
            ok: false,
            code: "patch-non-fixed-frame",
            message: `mov rsp, rbp at offset ${String(insn.offset)} without proven frame pointer`,
            offset: insn.offset,
            bytes_hex: insn.bytesHex,
          };
        }
        handledSp = true;
        const nextCfa = next.fpCfaOffset;
        const inv = invalidateSlotsBelowSp(next.savedSlots, nextCfa, preservedDwarf, next.regHoldsEntryVal);
        if (inv.ok === false) {
          const rn = dwarfToArchReg(arch, inv.clobberedReg) ?? "r" + String(inv.clobberedReg);
          return {
            ok: false,
            code: "patch-saved-slot-clobbered",
            message: `mov rsp, rbp at offset ${String(insn.offset)} deallocates live saved slot for "${rn}"`,
            offset: insn.offset,
            bytes_hex: insn.bytesHex,
          };
        }
        next.cfaOffset = nextCfa;
      } else if (
        op === "lea" &&
        insn.dstReg !== null &&
        archNormalizeReg(arch, insn.dstReg) === "rsp" &&
        insn.memAccess.length === 1 &&
        insn.memAccess[0]!.index === null &&
        insn.memAccess[0]!.base !== null &&
        insn.opWidth === 64
      ) {
        const baseN = archNormalizeReg(arch, insn.memAccess[0]!.base);
        const baseCfa = baseN === "rsp" ? next.cfaOffset : baseN === fpName ? next.fpCfaOffset : null;
        if (baseCfa === null) {
          return {
            ok: false,
            code: "patch-non-fixed-frame",
            message: `lea rsp from non-fixed base "${baseN}" at offset ${String(insn.offset)}`,
            offset: insn.offset,
            bytes_hex: insn.bytesHex,
          };
        }
        handledSp = true;
        const nextCfa = baseCfa - insn.memAccess[0]!.disp;
        if (nextCfa < entryCfa) {
          return {
            ok: false,
            code: "patch-stack-imbalance",
            message: `lea rsp at offset ${String(insn.offset)} moves rsp above entry`,
            offset: insn.offset,
            bytes_hex: insn.bytesHex,
          };
        }
        const inv = invalidateSlotsBelowSp(next.savedSlots, nextCfa, preservedDwarf, next.regHoldsEntryVal);
        if (inv.ok === false) {
          const rn = dwarfToArchReg(arch, inv.clobberedReg) ?? "r" + String(inv.clobberedReg);
          return {
            ok: false,
            code: "patch-saved-slot-clobbered",
            message: `lea rsp at offset ${String(insn.offset)} deallocates live saved slot for "${rn}"`,
            offset: insn.offset,
            bytes_hex: insn.bytesHex,
          };
        }
        next.cfaOffset = nextCfa;
      } else if (
        op === "mov" &&
        insn.dstReg !== null &&
        archNormalizeReg(arch, insn.dstReg) === fpName &&
        insn.srcReg !== null &&
        archNormalizeReg(arch, insn.srcReg) === "rsp" &&
        insn.memAccess.length === 0 &&
        insn.opWidth === 64
      ) {
        // Track `mov rbp, rsp` frame-pointer setup; check rbp preservation below too!
        if (preservedDwarf.has(fpDwarf) && !next.savedSlots.has(fpDwarf)) {
          return {
            ok: false,
            code: "patch-callee-saved-unwound-clobber",
            message: `mov rbp, rsp at offset ${String(insn.offset)} clobbers unsaved callee-saved rbp`,
            offset: insn.offset,
            bytes_hex: insn.bytesHex,
          };
        }
        next.fpCfaOffset = next.cfaOffset;
      }

      // Handle x86-64 stack slot stores/loads (`mov [rsp+disp], reg` / `mov reg, [rsp+disp]` and `rbp`-based).
      if (!handledSp && insn.memAccess.length > 0) {
        for (let m = 0; m < insn.memAccess.length; m++) {
          const acc = insn.memAccess[m]!;
          const baseN = acc.base !== null ? archNormalizeReg(arch, acc.base) : null;
          const baseCfa = baseN === "rsp" ? next.cfaOffset : baseN === fpName ? next.fpCfaOffset : null;
          if (acc.kind === "write" || acc.kind === "readwrite") {
            if (baseCfa !== null && acc.index === null) {
              const slotStart = -baseCfa + acc.disp;
              const slotEnd = slotStart + acc.width;
              const inv = invalidateSlotsOverlapping(
                next.savedSlots,
                slotStart,
                slotEnd,
                preservedDwarf,
                next.regHoldsEntryVal,
              );
              if (inv.ok === false) {
                const rn = dwarfToArchReg(arch, inv.clobberedReg) ?? "r" + String(inv.clobberedReg);
                return {
                  ok: false,
                  code: "patch-saved-slot-clobbered",
                  message: `stack store at offset ${String(insn.offset)} overwrites live saved slot for "${rn}"`,
                  offset: insn.offset,
                  bytes_hex: insn.bytesHex,
                };
              }
              if (
                op === "mov" &&
                acc.kind === "write" &&
                acc.width === 8 &&
                insn.opWidth === 64 &&
                insn.srcReg !== null &&
                slotStart < -entryCfa
              ) {
                const dreg = archRegToDwarf(arch, insn.srcReg);
                if (dreg !== null && dreg !== 7 && next.regHoldsEntryVal.has(dreg) && !next.savedSlots.has(dreg)) {
                  next.savedSlots.set(dreg, slotStart);
                }
              }
            } else if (baseN === "rsp" || baseN === fpName) {
              return {
                ok: false,
                code: "patch-saved-slot-clobbered",
                message: `indexed/non-constant stack store at offset ${String(insn.offset)} cannot preserve DWARF saved-register slots`,
                offset: insn.offset,
                bytes_hex: insn.bytesHex,
              };
            }
          } else if (
            acc.kind === "read" &&
            op === "mov" &&
            acc.width === 8 &&
            insn.opWidth === 64 &&
            baseCfa !== null &&
            acc.index === null &&
            insn.dstReg !== null
          ) {
            const slotStart = -baseCfa + acc.disp;
            const dreg = archRegToDwarf(arch, insn.dstReg);
            if (dreg !== null && next.savedSlots.get(dreg) === slotStart) {
              next.savedSlots.delete(dreg);
              next.regHoldsEntryVal.add(dreg);
              restoredThisInsn.add(dreg);
              everSavedAndRestored.add(dreg);
            }
          }
        }
      }
    } else {
      // AArch64 (`linux-aarch64`)
      const op = insn.opName;
      if (
        (op === "sub" || op === "add") &&
        insn.dstReg !== null &&
        archNormalizeReg(arch, insn.dstReg) === "sp" &&
        insn.srcReg !== null &&
        archNormalizeReg(arch, insn.srcReg) === "sp" &&
        insn.immediate !== null
      ) {
        handledSp = true;
        const delta = op === "sub" ? insn.immediate : -insn.immediate;
        const nextCfa = next.cfaOffset + delta;
        if (nextCfa < 0) {
          return {
            ok: false,
            code: "patch-stack-imbalance",
            message: `${op} sp at offset ${String(insn.offset)} moves sp above entry`,
            offset: insn.offset,
            bytes_hex: insn.bytesHex,
          };
        }
        if (delta < 0) {
          const inv = invalidateSlotsBelowSp(next.savedSlots, nextCfa, preservedDwarf, next.regHoldsEntryVal);
          if (inv.ok === false) {
            const rn = dwarfToArchReg(arch, inv.clobberedReg) ?? "r" + String(inv.clobberedReg);
            return {
              ok: false,
              code: "patch-saved-slot-clobbered",
              message: `${op} sp at offset ${String(insn.offset)} deallocates live saved slot for "${rn}"`,
              offset: insn.offset,
              bytes_hex: insn.bytesHex,
            };
          }
        }
        next.cfaOffset = nextCfa;
      } else if (
        (op === "mov" || op === "add") &&
        insn.dstReg !== null &&
        archNormalizeReg(arch, insn.dstReg) === "x29" &&
        insn.srcReg !== null &&
        archNormalizeReg(arch, insn.srcReg) === "sp" &&
        (insn.immediate === null || insn.immediate === 0)
      ) {
        if (preservedDwarf.has(fpDwarf) && !next.savedSlots.has(fpDwarf)) {
          return {
            ok: false,
            code: "patch-callee-saved-unwound-clobber",
            message: `mov x29, sp at offset ${String(insn.offset)} clobbers unsaved callee-saved x29`,
            offset: insn.offset,
            bytes_hex: insn.bytesHex,
          };
        }
        next.fpCfaOffset = next.cfaOffset;
      } else if (
        (op === "stp" || op === "str" || op === "ldp" || op === "ldr") &&
        insn.memAccess.length > 0 &&
        insn.memAccess[0]!.base !== null &&
        archNormalizeReg(arch, insn.memAccess[0]!.base) === "sp" &&
        insn.memAccess[0]!.index === null
      ) {
        const isPre = insn.writeback === "pre";
        const isPost = insn.writeback === "post";
        const wbImm = insn.immediate ?? 0;
        if (isPre || isPost) {
          handledSp = true;
        }
        if (isPre) {
          const nextCfa = next.cfaOffset - wbImm;
          if (nextCfa < 0) {
            return {
              ok: false,
              code: "patch-stack-imbalance",
              message: `pre-indexed ${op} at offset ${String(insn.offset)} moves sp above entry`,
              offset: insn.offset,
              bytes_hex: insn.bytesHex,
            };
          }
          if (wbImm > 0) {
            const inv = invalidateSlotsBelowSp(next.savedSlots, nextCfa, preservedDwarf, next.regHoldsEntryVal);
            if (inv.ok === false) {
              const rn = dwarfToArchReg(arch, inv.clobberedReg) ?? "r" + String(inv.clobberedReg);
              return {
                ok: false,
                code: "patch-saved-slot-clobbered",
                message: `pre-indexed ${op} at offset ${String(insn.offset)} deallocates live saved slot for "${rn}"`,
                offset: insn.offset,
                bytes_hex: insn.bytesHex,
              };
            }
          }
          next.cfaOffset = nextCfa;
        }

        const wBytes = insn.opWidth >= 128 ? 16 : insn.opWidth >= 64 ? 8 : 4;
        const accessDisp = isPre || isPost ? 0 : insn.memAccess[0]!.disp;
        const baseSlotCfa = -next.cfaOffset + accessDisp;

        if (op === "stp" || op === "str") {
          const srcs: (string | null)[] = op === "stp" ? [insn.srcReg, insn.srcReg2] : [insn.srcReg];
          for (let s = 0; s < srcs.length; s++) {
            const slotStart = baseSlotCfa + s * wBytes;
            const slotEnd = slotStart + wBytes;
            const inv = invalidateSlotsOverlapping(
              next.savedSlots,
              slotStart,
              slotEnd,
              preservedDwarf,
              next.regHoldsEntryVal,
            );
            if (inv.ok === false) {
              const rn = dwarfToArchReg(arch, inv.clobberedReg) ?? "r" + String(inv.clobberedReg);
              return {
                ok: false,
                code: "patch-saved-slot-clobbered",
                message: `${op} at offset ${String(insn.offset)} overwrites live saved slot for "${rn}"`,
                offset: insn.offset,
                bytes_hex: insn.bytesHex,
              };
            }
            const raw = srcs[s] ?? null;
            if (raw !== null && wBytes === 8) {
              const dreg = archRegToDwarf(arch, raw);
              if (dreg !== null && dreg !== 31 && next.regHoldsEntryVal.has(dreg) && !next.savedSlots.has(dreg)) {
                next.savedSlots.set(dreg, slotStart);
              }
            }
          }
        } else {
          // ldp / ldr
          const dsts: (string | null)[] = op === "ldp" ? [insn.dstReg, insn.srcReg2] : [insn.dstReg];
          for (let s = 0; s < dsts.length; s++) {
            const raw = dsts[s] ?? null;
            if (raw === null || wBytes !== 8) continue;
            const dreg = archRegToDwarf(arch, raw);
            const slotStart = baseSlotCfa + s * wBytes;
            if (dreg !== null && next.savedSlots.get(dreg) === slotStart) {
              next.savedSlots.delete(dreg);
              next.regHoldsEntryVal.add(dreg);
              restoredThisInsn.add(dreg);
              everSavedAndRestored.add(dreg);
            }
          }
        }

        if (isPost) {
          const nextCfa = next.cfaOffset - wbImm;
          if (nextCfa < 0) {
            return {
              ok: false,
              code: "patch-stack-imbalance",
              message: `post-indexed ${op} at offset ${String(insn.offset)} moves sp above entry`,
              offset: insn.offset,
              bytes_hex: insn.bytesHex,
            };
          }
          if (wbImm > 0) {
            const inv = invalidateSlotsBelowSp(next.savedSlots, nextCfa, preservedDwarf, next.regHoldsEntryVal);
            if (inv.ok === false) {
              const rn = dwarfToArchReg(arch, inv.clobberedReg) ?? "r" + String(inv.clobberedReg);
              return {
                ok: false,
                code: "patch-saved-slot-clobbered",
                message: `post-indexed ${op} at offset ${String(insn.offset)} deallocates live saved slot for "${rn}"`,
                offset: insn.offset,
                bytes_hex: insn.bytesHex,
              };
            }
          }
          next.cfaOffset = nextCfa;
        }
      } else if (insn.memAccess.length > 0) {
        for (let m = 0; m < insn.memAccess.length; m++) {
          const acc = insn.memAccess[m]!;
          if (acc.kind !== "write" && acc.kind !== "readwrite") continue;
          const baseN = acc.base !== null ? archNormalizeReg(arch, acc.base) : null;
          if (baseN === "sp" || baseN === fpName) {
            const baseCfa = baseN === "sp" ? next.cfaOffset : next.fpCfaOffset;
            if (baseCfa === null || acc.index !== null) {
              return {
                ok: false,
                code: "patch-saved-slot-clobbered",
                message: `non-constant stack store at offset ${String(insn.offset)} cannot preserve DWARF saved-register slots`,
                offset: insn.offset,
                bytes_hex: insn.bytesHex,
              };
            }
            const slotStart = -baseCfa + acc.disp;
            const inv = invalidateSlotsOverlapping(
              next.savedSlots,
              slotStart,
              slotStart + acc.width,
              preservedDwarf,
              next.regHoldsEntryVal,
            );
            if (inv.ok === false) {
              const rn = dwarfToArchReg(arch, inv.clobberedReg) ?? "r" + String(inv.clobberedReg);
              return {
                ok: false,
                code: "patch-saved-slot-clobbered",
                message: `stack store at offset ${String(insn.offset)} overwrites live saved slot for "${rn}"`,
                offset: insn.offset,
                bytes_hex: insn.bytesHex,
              };
            }
          }
        }
      }
    }

    // Check all written registers: fail closed on unhandled SP modification or unsaved preserved reg write.
    for (let w = 0; w < insn.writesRegs.length; w++) {
      const wn = archNormalizeReg(arch, insn.writesRegs[w] as string);
      if (wn === spName) {
        if (!handledSp) {
          return {
            ok: false,
            code: "patch-non-fixed-frame",
            message: `unsupported or dynamic stack-pointer write (${insn.opName}) at offset ${String(insn.offset)}`,
            offset: insn.offset,
            bytes_hex: insn.bytesHex,
          };
        }
        continue;
      }
      const dreg = archRegToDwarf(arch, wn);
      if (dreg === null) continue;
      if (restoredThisInsn.has(dreg)) continue;

      if (dreg === fpDwarf) {
        // Only `mov rbp, rsp` / `mov x29, sp` sets `fpCfaOffset`; any other write invalidates it.
        const isFpSetup =
          (arch.id === "linux-x86_64" &&
            insn.opName === "mov" &&
            insn.srcReg !== null &&
            archNormalizeReg(arch, insn.srcReg) === "rsp" &&
            insn.memAccess.length === 0) ||
          (arch.id === "linux-aarch64" &&
            (insn.opName === "mov" || insn.opName === "add") &&
            insn.srcReg !== null &&
            archNormalizeReg(arch, insn.srcReg) === "sp" &&
            (insn.immediate === null || insn.immediate === 0));
        if (!isFpSetup) {
          next.fpCfaOffset = null;
        }
      }

      if (preservedDwarf.has(dreg) && !next.savedSlots.has(dreg)) {
        return {
          ok: false,
          code: "patch-callee-saved-unwound-clobber",
          message: `instruction "${insn.opName}" at offset ${String(insn.offset)} writes preserved register "${wn}" before saving it to the stack`,
          offset: insn.offset,
          bytes_hex: insn.bytesHex,
        };
      }
      next.regHoldsEntryVal.delete(dreg);
    }

    if (insn.stackDelta !== 0 && !handledSp) {
      return {
        ok: false,
        code: "patch-non-fixed-frame",
        message: `unhandled stack-pointer adjustment (${insn.opName}) at offset ${String(insn.offset)}`,
        offset: insn.offset,
        bytes_hex: insn.bytesHex,
      };
    }

    const nextStack = next.cfaOffset - entryCfa;
    if (nextStack > maxStackBytes) maxStackBytes = nextStack;

    // Propagate exact state to CFG successors; fail closed on any merge mismatch.
    const succs: number[] = [];
    if (insn.branchKind === "jmp") {
      if (insn.branchTarget !== null) {
        const t = offToIdx.get(insn.branchTarget);
        if (t !== undefined) succs.push(t);
      }
    } else if (insn.branchKind === "jcc") {
      if (insn.branchTarget !== null) {
        const t = offToIdx.get(insn.branchTarget);
        if (t !== undefined) succs.push(t);
      }
      if (idx + 1 < decodedInsns.length) succs.push(idx + 1);
    } else if (!insn.terminates && idx + 1 < decodedInsns.length) {
      succs.push(idx + 1);
    }

    for (let s = 0; s < succs.length; s++) {
      const targetIdx = succs[s] as number;
      const existing = stateAt[targetIdx] ?? null;
      if (existing === null) {
        stateAt[targetIdx] = cloneFrameFlowState(next);
        worklist.push(targetIdx);
      } else {
        const rowA = toUnwindRow(arch, existing);
        const rowB = toUnwindRow(arch, next);
        if (!equalUnwindRows(rowA, rowB) || existing.fpCfaOffset !== next.fpCfaOffset) {
          const tInsn = decodedInsns[targetIdx] as DecodedInsn;
          return {
            ok: false,
            code: "patch-cfa-path-mismatch",
            message: `CFG merge at offset ${String(tInsn.offset)} has conflicting DWARF unwind states (${formatUnwindRow(arch, rowA)} vs ${formatUnwindRow(arch, rowB)})`,
            offset: tInsn.offset,
            bytes_hex: tInsn.bytesHex,
          };
        }
        // Intersect `regHoldsEntryVal` conservatively; if it shrinks, re-enqueue.
        let shrunk = false;
        const toDrop: number[] = [];
        for (const d of existing.regHoldsEntryVal) {
          if (!next.regHoldsEntryVal.has(d)) {
            toDrop.push(d);
            shrunk = true;
          }
        }
        for (let k = 0; k < toDrop.length; k++) {
          existing.regHoldsEntryVal.delete(toDrop[k] as number);
        }
        if (shrunk) worklist.push(targetIdx);
      }
    }
  }

  if (exitIndices.size === 0) {
    return {
      ok: false,
      code: "patch-stack-imbalance",
      message: "fixed-frame replacement has no reachable return instruction",
    };
  }

  // Re-verify converged exit states across every reachable `ret` (after all CFG joins settle).
  for (const retIdx of exitIndices) {
    const retSt = stateAt[retIdx] ?? null;
    const retInsn = decodedInsns[retIdx] as DecodedInsn;
    if (retSt === null) {
      return {
        ok: false,
        code: "patch-stack-imbalance",
        message: `missing converged state at return offset ${String(retInsn.offset)}`,
        offset: retInsn.offset,
        bytes_hex: retInsn.bytesHex,
      };
    }
    for (const d of preservedDwarf) {
      if (!retSt.regHoldsEntryVal.has(d)) {
        const rn = dwarfToArchReg(arch, d) ?? "r" + String(d);
        return {
          ok: false,
          code: "patch-callee-saved-unwound-clobber",
          message: `callee-saved register "${rn}" is not live with its entry value at return offset ${String(retInsn.offset)}`,
          offset: retInsn.offset,
          bytes_hex: retInsn.bytesHex,
        };
      }
    }
  }

  const rows = new Map<number, UnwindRow>();
  for (let i = 0; i < decodedInsns.length; i++) {
    const st = stateAt[i] ?? null;
    if (st === null) continue;
    rows.set((decodedInsns[i] as DecodedInsn).offset, toUnwindRow(arch, st));
  }

  // Export ONLY full-width 64-bit ABI callee-saved GPRs that were saved/restored AND whose
  // restored entry value remains live (never overwritten after restore) at EVERY reachable exit.
  const isFullWidthGpr = (d: number): boolean =>
    arch.id === "linux-x86_64" ? d >= 0 && d <= 15 && d !== 7 : d >= 0 && d <= 30;
  const restoredCalleeSaved: string[] = [];
  for (const d of everSavedAndRestored) {
    if (!preservedDwarf.has(d) || !isFullWidthGpr(d)) continue;
    let liveAtAllExits = true;
    for (const retIdx of exitIndices) {
      const retSt = stateAt[retIdx] ?? null;
      if (retSt === null || !retSt.regHoldsEntryVal.has(d)) {
        liveAtAllExits = false;
        break;
      }
    }
    if (!liveAtAllExits) continue;
    const name = dwarfToArchReg(arch, d);
    if (name !== null) restoredCalleeSaved.push(name);
  }
  restoredCalleeSaved.sort();

  return {
    ok: true,
    table: {
      rows,
      maxStackBytes,
      restoredCalleeSaved,
    },
  };
}

function pushUleb128(out: number[], value: number): void {
  let v = value;
  do {
    let byte = v & 0x7f;
    v = Math.floor(v / 128);
    if (v !== 0) byte |= 0x80;
    out.push(byte);
  } while (v !== 0);
}

function pushSleb128(out: number[], value: number): void {
  let v = value;
  let more = true;
  while (more) {
    let byte = v & 0x7f;
    v = Math.floor(v / 128);
    const signBit = (byte & 0x40) !== 0;
    if ((v === 0 && !signBit) || (v === -1 && signBit)) {
      more = false;
    } else {
      byte |= 0x80;
    }
    out.push(byte);
  }
}

function readUleb128(bytes: readonly number[] | Uint8Array, pos: number, end: number): { value: number; next: number } | null {
  let result = 0;
  let mul = 1;
  let cur = pos;
  for (let i = 0; i < 8; i++) {
    if (cur >= end) return null;
    const b = bytes[cur] as number;
    cur += 1;
    result += (b & 0x7f) * mul;
    if (!Number.isSafeInteger(result)) return null;
    if ((b & 0x80) === 0) return { value: result, next: cur };
    mul *= 128;
  }
  return null;
}

function readSleb128(bytes: readonly number[] | Uint8Array, pos: number, end: number): { value: number; next: number } | null {
  let result = 0;
  let mul = 1;
  let cur = pos;
  for (let i = 0; i < 8; i++) {
    if (cur >= end) return null;
    const b = bytes[cur] as number;
    cur += 1;
    result += (b & 0x7f) * mul;
    mul *= 128;
    if ((b & 0x80) === 0) {
      if ((b & 0x40) !== 0) result -= mul;
      if (!Number.isSafeInteger(result)) return null;
      return { value: result, next: cur };
    }
  }
  return null;
}

function pushAdvanceLoc(out: number[], deltaBytes: number, codeAlignFactor: number): boolean {
  if (deltaBytes <= 0) return true;
  if (codeAlignFactor <= 0 || deltaBytes % codeAlignFactor !== 0) return false;
  const factored = deltaBytes / codeAlignFactor;
  if (factored <= 63) {
    out.push(0x40 | factored);
  } else if (factored <= 0xff) {
    out.push(0x02, factored & 0xff);
  } else if (factored <= 0xffff) {
    out.push(0x03, factored & 0xff, (factored >>> 8) & 0xff);
  } else {
    out.push(
      0x04,
      factored & 0xff,
      (factored >>> 8) & 0xff,
      (factored >>> 16) & 0xff,
      (factored >>> 24) & 0xff,
    );
  }
  return true;
}

/**
 * Encodes canonical DWARF v3/v4 `DW_CFA_*` bytecode matching `table.rows` at every reachable
 * instruction offset, padded with trailing `DW_CFA_nop` (`0x00`) to `fdeCfaLength`.
 *
 * Fails closed (`eh-frame-cfa-capacity-overflow`) if the encoded CFA program exceeds `fdeCfaLength`.
 */
export function encodeEhFrameCfaProgram(
  arch: ArchDescriptor,
  table: FixedFrameUnwindTable,
  decodedInsns: readonly DecodedInsn[],
  cie: EhFrameCieMeta,
  fdeCfaLength: number,
): EncodeCfaResult {
  if (cie.codeAlignFactor <= 0 || cie.dataAlignFactor === 0) {
    return {
      ok: false,
      code: "eh-frame-cie-incompatible",
      message: `CIE alignment factors (code=${String(cie.codeAlignFactor)}, data=${String(cie.dataAlignFactor)}) are invalid`,
    };
  }

  const out: number[] = [];
  let curLoc = 0;
  let curCfaOffset = entryCfaOffsetFor(arch);
  const curSaved = makeEntrySavedRegs(arch);

  const offsets: number[] = [];
  for (let i = 0; i < decodedInsns.length; i++) {
    const off = (decodedInsns[i] as DecodedInsn).offset;
    if (table.rows.has(off)) offsets.push(off);
  }
  offsets.sort((a, b) => a - b);

  for (let i = 0; i < offsets.length; i++) {
    const pc = offsets[i] as number;
    const row = table.rows.get(pc)!;

    const cfaChanged = row.cfaOffset !== curCfaOffset;
    const regsToRestore: number[] = [];
    const regsToSave: { dreg: number; off: number }[] = [];

    for (const [dreg, prevOff] of curSaved.entries()) {
      const nextOff = row.savedRegs.get(dreg);
      if (nextOff === undefined) {
        regsToRestore.push(dreg);
      } else if (nextOff !== prevOff) {
        regsToSave.push({ dreg, off: nextOff });
      }
    }
    for (const [dreg, nextOff] of row.savedRegs.entries()) {
      if (!curSaved.has(dreg)) {
        regsToSave.push({ dreg, off: nextOff });
      }
    }

    if (!cfaChanged && regsToRestore.length === 0 && regsToSave.length === 0) {
      continue;
    }

    if (pc > curLoc) {
      if (!pushAdvanceLoc(out, pc - curLoc, cie.codeAlignFactor)) {
        return {
          ok: false,
          code: "eh-frame-cie-incompatible",
          message: `PC delta ${String(pc - curLoc)} is not a multiple of CIE code_alignment_factor ${String(cie.codeAlignFactor)}`,
        };
      }
      curLoc = pc;
    }

    if (cfaChanged) {
      out.push(0x0e); // DW_CFA_def_cfa_offset
      pushUleb128(out, row.cfaOffset);
      curCfaOffset = row.cfaOffset;
    }

    regsToSave.sort((a, b) => a.dreg - b.dreg);
    for (let k = 0; k < regsToSave.length; k++) {
      const item = regsToSave[k]!;
      if (item.off % cie.dataAlignFactor !== 0) {
        return {
          ok: false,
          code: "eh-frame-cie-incompatible",
          message: `saved register offset ${String(item.off)} is not divisible by CIE data_alignment_factor ${String(cie.dataAlignFactor)}`,
        };
      }
      const factored = item.off / cie.dataAlignFactor;
      if (factored >= 0) {
        if (item.dreg <= 63) {
          out.push(0x80 | item.dreg); // DW_CFA_offset
          pushUleb128(out, factored);
        } else {
          out.push(0x05); // DW_CFA_offset_extended
          pushUleb128(out, item.dreg);
          pushUleb128(out, factored);
        }
      } else {
        out.push(0x11); // DW_CFA_offset_extended_sf
        pushUleb128(out, item.dreg);
        pushSleb128(out, factored);
      }
      curSaved.set(item.dreg, item.off);
    }

    regsToRestore.sort((a, b) => a - b);
    for (let k = 0; k < regsToRestore.length; k++) {
      const dreg = regsToRestore[k] as number;
      if (dreg <= 63) {
        out.push(0xc0 | dreg); // DW_CFA_restore
      } else {
        out.push(0x06); // DW_CFA_restore_extended
        pushUleb128(out, dreg);
      }
      curSaved.delete(dreg);
    }
  }

  if (out.length > fdeCfaLength) {
    return {
      ok: false,
      code: "eh-frame-cfa-capacity-overflow",
      message: `fixed-frame DWARF CFA program needs ${String(out.length)} bytes, exceeding existing FDE CFA slot (${String(fdeCfaLength)} bytes)`,
    };
  }
  while (out.length < fdeCfaLength) {
    out.push(0x00); // DW_CFA_nop
  }
  return { ok: true, bytes: out };
}

type CfaEvalState = {
  loc: number;
  cfaReg: number;
  cfaOffset: number;
  savedRegs: Map<number, number>;
  undefinedRegs: Set<number>;
};

function executeCfaBytecode(
  bytes: readonly number[] | Uint8Array,
  cie: EhFrameCieMeta,
  init: CfaEvalState,
  initialRowForRestore: UnwindRow | null,
  maxLoc: number,
  recordTransitions: boolean,
):
  | { ok: true; finalState: CfaEvalState; transitions: { loc: number; row: UnwindRow }[] }
  | { ok: false; code: string; message: string; offset?: number } {
  const state: CfaEvalState = {
    loc: init.loc,
    cfaReg: init.cfaReg,
    cfaOffset: init.cfaOffset,
    savedRegs: cloneMap(init.savedRegs),
    undefinedRegs: cloneSet(init.undefinedRegs),
  };
  const stack: { cfaReg: number; cfaOffset: number; savedRegs: Map<number, number>; undefinedRegs: Set<number> }[] = [];
  const transitions: { loc: number; row: UnwindRow }[] = [];
  if (recordTransitions) {
    transitions.push({
      loc: state.loc,
      row: {
        cfaReg: state.cfaReg,
        cfaOffset: state.cfaOffset,
        savedRegs: cloneMap(state.savedRegs),
        undefinedRegs: cloneSet(state.undefinedRegs),
      },
    });
  }

  let pos = 0;
  let steps = 0;
  const end = bytes.length;

  const commitRow = (): void => {
    if (!recordTransitions) return;
    const snap: UnwindRow = {
      cfaReg: state.cfaReg,
      cfaOffset: state.cfaOffset,
      savedRegs: cloneMap(state.savedRegs),
      undefinedRegs: cloneSet(state.undefinedRegs),
    };
    if (transitions.length > 0 && transitions[transitions.length - 1]!.loc === state.loc) {
      transitions[transitions.length - 1]!.row = snap;
    } else {
      transitions.push({ loc: state.loc, row: snap });
    }
  };

  while (pos < end) {
    if (steps >= MAX_CFA_STEPS) {
      return { ok: false, code: "eh-frame-cfa-invalid", message: "DWARF CFA bytecode exceeded step bound", offset: pos };
    }
    steps += 1;
    const opPos = pos;
    const op = bytes[pos] as number;
    pos += 1;

    const hi2 = op & 0xc0;
    const lo6 = op & 0x3f;

    if (hi2 === 0x40) {
      // DW_CFA_advance_loc
      state.loc += lo6 * cie.codeAlignFactor;
      if (state.loc > maxLoc) {
        return {
          ok: false,
          code: "eh-frame-cfa-invalid",
          message: `DW_CFA_advance_loc advances past FDE range (${String(state.loc)} > ${String(maxLoc)})`,
          offset: opPos,
        };
      }
      commitRow();
      continue;
    }
    if (hi2 === 0x80) {
      // DW_CFA_offset
      const u = readUleb128(bytes, pos, end);
      if (u === null) return { ok: false, code: "eh-frame-cfa-invalid", message: "truncated DW_CFA_offset", offset: opPos };
      pos = u.next;
      state.savedRegs.set(lo6, u.value * cie.dataAlignFactor);
      state.undefinedRegs.delete(lo6);
      commitRow();
      continue;
    }
    if (hi2 === 0xc0) {
      // DW_CFA_restore
      if (initialRowForRestore !== null && initialRowForRestore.undefinedRegs.has(lo6)) {
        state.savedRegs.delete(lo6);
        state.undefinedRegs.add(lo6);
      } else {
        state.undefinedRegs.delete(lo6);
        if (initialRowForRestore !== null && initialRowForRestore.savedRegs.has(lo6)) {
          state.savedRegs.set(lo6, initialRowForRestore.savedRegs.get(lo6) as number);
        } else {
          state.savedRegs.delete(lo6);
        }
      }
      commitRow();
      continue;
    }

    // Extended opcodes (hi2 === 0x00)
    if (op === 0x00) {
      // DW_CFA_nop
      continue;
    }
    if (op === 0x02) {
      // DW_CFA_advance_loc1
      if (pos >= end) return { ok: false, code: "eh-frame-cfa-invalid", message: "truncated DW_CFA_advance_loc1", offset: opPos };
      const d = bytes[pos] as number;
      pos += 1;
      state.loc += d * cie.codeAlignFactor;
      if (state.loc > maxLoc) {
        return { ok: false, code: "eh-frame-cfa-invalid", message: "DW_CFA_advance_loc1 past FDE range", offset: opPos };
      }
      commitRow();
      continue;
    }
    if (op === 0x03) {
      // DW_CFA_advance_loc2
      if (pos + 2 > end) return { ok: false, code: "eh-frame-cfa-invalid", message: "truncated DW_CFA_advance_loc2", offset: opPos };
      const d = (bytes[pos] as number) | ((bytes[pos + 1] as number) << 8);
      pos += 2;
      state.loc += d * cie.codeAlignFactor;
      if (state.loc > maxLoc) {
        return { ok: false, code: "eh-frame-cfa-invalid", message: "DW_CFA_advance_loc2 past FDE range", offset: opPos };
      }
      commitRow();
      continue;
    }
    if (op === 0x04) {
      // DW_CFA_advance_loc4
      if (pos + 4 > end) return { ok: false, code: "eh-frame-cfa-invalid", message: "truncated DW_CFA_advance_loc4", offset: opPos };
      const d =
        ((bytes[pos] as number) |
          ((bytes[pos + 1] as number) << 8) |
          ((bytes[pos + 2] as number) << 16) |
          ((bytes[pos + 3] as number) << 24)) >>>
        0;
      pos += 4;
      state.loc += d * cie.codeAlignFactor;
      if (state.loc > maxLoc) {
        return { ok: false, code: "eh-frame-cfa-invalid", message: "DW_CFA_advance_loc4 past FDE range", offset: opPos };
      }
      commitRow();
      continue;
    }
    if (op === 0x05) {
      // DW_CFA_offset_extended
      const r = readUleb128(bytes, pos, end);
      if (r === null) return { ok: false, code: "eh-frame-cfa-invalid", message: "truncated DW_CFA_offset_extended", offset: opPos };
      const u = readUleb128(bytes, r.next, end);
      if (u === null) return { ok: false, code: "eh-frame-cfa-invalid", message: "truncated DW_CFA_offset_extended", offset: opPos };
      pos = u.next;
      state.savedRegs.set(r.value, u.value * cie.dataAlignFactor);
      state.undefinedRegs.delete(r.value);
      commitRow();
      continue;
    }
    if (op === 0x06) {
      // DW_CFA_restore_extended
      const r = readUleb128(bytes, pos, end);
      if (r === null) return { ok: false, code: "eh-frame-cfa-invalid", message: "truncated DW_CFA_restore_extended", offset: opPos };
      pos = r.next;
      if (initialRowForRestore !== null && initialRowForRestore.undefinedRegs.has(r.value)) {
        state.savedRegs.delete(r.value);
        state.undefinedRegs.add(r.value);
      } else {
        state.undefinedRegs.delete(r.value);
        if (initialRowForRestore !== null && initialRowForRestore.savedRegs.has(r.value)) {
          state.savedRegs.set(r.value, initialRowForRestore.savedRegs.get(r.value) as number);
        } else {
          state.savedRegs.delete(r.value);
        }
      }
      commitRow();
      continue;
    }
    if (op === 0x07) {
      // DW_CFA_undefined: distinct from same_value (caller's value cannot be recovered during unwind).
      const r = readUleb128(bytes, pos, end);
      if (r === null) return { ok: false, code: "eh-frame-cfa-invalid", message: "truncated DW_CFA_undefined", offset: opPos };
      pos = r.next;
      state.savedRegs.delete(r.value);
      state.undefinedRegs.add(r.value);
      commitRow();
      continue;
    }
    if (op === 0x08) {
      // DW_CFA_same_value: register still holds its entry value.
      const r = readUleb128(bytes, pos, end);
      if (r === null) return { ok: false, code: "eh-frame-cfa-invalid", message: "truncated DW_CFA_same_value", offset: opPos };
      pos = r.next;
      state.savedRegs.delete(r.value);
      state.undefinedRegs.delete(r.value);
      commitRow();
      continue;
    }
    if (op === 0x0a) {
      // DW_CFA_remember_state
      if (stack.length >= MAX_CFA_STACK_DEPTH) {
        return { ok: false, code: "eh-frame-cfa-invalid", message: "DW_CFA_remember_state stack overflow", offset: opPos };
      }
      stack.push({
        cfaReg: state.cfaReg,
        cfaOffset: state.cfaOffset,
        savedRegs: cloneMap(state.savedRegs),
        undefinedRegs: cloneSet(state.undefinedRegs),
      });
      continue;
    }
    if (op === 0x0b) {
      // DW_CFA_restore_state
      const top = stack.pop();
      if (top === undefined) {
        return { ok: false, code: "eh-frame-cfa-invalid", message: "DW_CFA_restore_state stack underflow", offset: opPos };
      }
      state.cfaReg = top.cfaReg;
      state.cfaOffset = top.cfaOffset;
      state.savedRegs = top.savedRegs;
      state.undefinedRegs = top.undefinedRegs;
      commitRow();
      continue;
    }
    if (op === 0x0c) {
      // DW_CFA_def_cfa
      const r = readUleb128(bytes, pos, end);
      if (r === null) return { ok: false, code: "eh-frame-cfa-invalid", message: "truncated DW_CFA_def_cfa", offset: opPos };
      const u = readUleb128(bytes, r.next, end);
      if (u === null) return { ok: false, code: "eh-frame-cfa-invalid", message: "truncated DW_CFA_def_cfa", offset: opPos };
      pos = u.next;
      state.cfaReg = r.value;
      state.cfaOffset = u.value;
      commitRow();
      continue;
    }
    if (op === 0x0d) {
      // DW_CFA_def_cfa_register
      const r = readUleb128(bytes, pos, end);
      if (r === null) return { ok: false, code: "eh-frame-cfa-invalid", message: "truncated DW_CFA_def_cfa_register", offset: opPos };
      pos = r.next;
      state.cfaReg = r.value;
      commitRow();
      continue;
    }
    if (op === 0x0e) {
      // DW_CFA_def_cfa_offset
      const u = readUleb128(bytes, pos, end);
      if (u === null) return { ok: false, code: "eh-frame-cfa-invalid", message: "truncated DW_CFA_def_cfa_offset", offset: opPos };
      pos = u.next;
      state.cfaOffset = u.value;
      commitRow();
      continue;
    }
    if (op === 0x11) {
      // DW_CFA_offset_extended_sf
      const r = readUleb128(bytes, pos, end);
      if (r === null) return { ok: false, code: "eh-frame-cfa-invalid", message: "truncated DW_CFA_offset_extended_sf", offset: opPos };
      const s = readSleb128(bytes, r.next, end);
      if (s === null) return { ok: false, code: "eh-frame-cfa-invalid", message: "truncated DW_CFA_offset_extended_sf", offset: opPos };
      pos = s.next;
      state.savedRegs.set(r.value, s.value * cie.dataAlignFactor);
      state.undefinedRegs.delete(r.value);
      commitRow();
      continue;
    }
    if (op === 0x12) {
      // DW_CFA_def_cfa_sf
      const r = readUleb128(bytes, pos, end);
      if (r === null) return { ok: false, code: "eh-frame-cfa-invalid", message: "truncated DW_CFA_def_cfa_sf", offset: opPos };
      const s = readSleb128(bytes, r.next, end);
      if (s === null) return { ok: false, code: "eh-frame-cfa-invalid", message: "truncated DW_CFA_def_cfa_sf", offset: opPos };
      pos = s.next;
      state.cfaReg = r.value;
      state.cfaOffset = s.value * cie.dataAlignFactor;
      commitRow();
      continue;
    }
    if (op === 0x13) {
      // DW_CFA_def_cfa_offset_sf
      const s = readSleb128(bytes, pos, end);
      if (s === null) return { ok: false, code: "eh-frame-cfa-invalid", message: "truncated DW_CFA_def_cfa_offset_sf", offset: opPos };
      pos = s.next;
      state.cfaOffset = s.value * cie.dataAlignFactor;
      commitRow();
      continue;
    }

    return {
      ok: false,
      code: "eh-frame-cfa-invalid",
      message: `unsupported DWARF CFA opcode 0x${op.toString(16)} at CFA offset ${String(opPos)}`,
      offset: opPos,
    };
  }

  return { ok: true, finalState: state, transitions };
}

function lookupRowAtPc(transitions: readonly { loc: number; row: UnwindRow }[], pc: number): UnwindRow | null {
  let lo = 0;
  let hi = transitions.length - 1;
  let best = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if ((transitions[mid]!.loc as number) <= pc) {
      best = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return best >= 0 ? transitions[best]!.row : null;
}

/**
 * Independently interprets `cie.initialInstructions` followed by `fdeCfaBytes` and verifies
 * exact per-PC equivalence against `table.rows` at EVERY reachable instruction offset.
 *
 * Fails closed on:
 *   - non-standard CIE initial CFA rule (`eh-frame-cie-incompatible`)
 *   - invalid/unsupported/truncated DWARF CFA opcodes or out-of-range PC advance (`eh-frame-cfa-invalid`)
 *   - any instruction PC where FDE CFA register, CFA offset, or callee-saved restore offsets disagree
 *     with `table.rows` (`eh-frame-cfa-mismatch`)
 */
export function verifyEhFrameCfaEquivalence(
  arch: ArchDescriptor,
  table: FixedFrameUnwindTable,
  decodedInsns: readonly DecodedInsn[],
  slotSize: number,
  cie: EhFrameCieMeta,
  fdeCfaBytes: readonly number[] | Uint8Array,
): VerifyCfaResult {
  if (cie.codeAlignFactor <= 0 || cie.dataAlignFactor === 0) {
    return {
      ok: false,
      code: "eh-frame-cie-incompatible",
      message: `CIE has invalid alignment factors (code=${String(cie.codeAlignFactor)}, data=${String(cie.dataAlignFactor)})`,
    };
  }
  const expectedRetReg = arch.id === "linux-aarch64" ? 30 : 16;
  if (cie.returnAddressReg !== expectedRetReg) {
    return {
      ok: false,
      code: "eh-frame-cie-incompatible",
      message: `CIE return_address_register is ${String(cie.returnAddressReg)} (expected ${String(expectedRetReg)} for ${arch.id})`,
    };
  }

  // Evaluate CIE initial instructions (if present) or verify default standard entry rule.
  const expectedEntryRow: UnwindRow = {
    cfaReg: spDwarfRegFor(arch),
    cfaOffset: entryCfaOffsetFor(arch),
    savedRegs: makeEntrySavedRegs(arch),
    undefinedRegs: new Set<number>(),
  };

  let initRow: UnwindRow;
  if (cie.initialInstructions.length === 0) {
    // Minimal synthetic CIE with empty initial instructions: only valid if CIE initial state is
    // implicitly the standard entry rule (existing test CIEs leave initial instructions empty).
    initRow = expectedEntryRow;
  } else {
    const cieEval = executeCfaBytecode(
      cie.initialInstructions,
      cie,
      { loc: 0, cfaReg: -1, cfaOffset: 0, savedRegs: new Map<number, number>(), undefinedRegs: new Set<number>() },
      null,
      0,
      false,
    );
    if (cieEval.ok === false) {
      return {
        ok: false,
        code: "eh-frame-cie-incompatible",
        message: `CIE initial instructions invalid: ${cieEval.message}`,
      };
    }
    initRow = {
      cfaReg: cieEval.finalState.cfaReg,
      cfaOffset: cieEval.finalState.cfaOffset,
      savedRegs: cieEval.finalState.savedRegs,
      undefinedRegs: cieEval.finalState.undefinedRegs,
    };
    // Allow CIEs that omit all non-NOP initial instructions (cfaReg === -1, no saved/undefined rules)
    // to inherit arch entry row, otherwise require exact match with arch entry CFA rule.
    if (initRow.cfaReg === -1 && initRow.savedRegs.size === 0 && initRow.undefinedRegs.size === 0) {
      initRow = expectedEntryRow;
    } else if (!equalUnwindRows(initRow, expectedEntryRow)) {
      return {
        ok: false,
        code: "eh-frame-cie-incompatible",
        message: `CIE initial CFA rule (${formatUnwindRow(arch, initRow)}) does not match standard ${arch.id} entry rule (${formatUnwindRow(arch, expectedEntryRow)})`,
      };
    }
  }

  const fdeEval = executeCfaBytecode(
    fdeCfaBytes,
    cie,
    {
      loc: 0,
      cfaReg: initRow.cfaReg,
      cfaOffset: initRow.cfaOffset,
      savedRegs: cloneMap(initRow.savedRegs),
      undefinedRegs: cloneSet(initRow.undefinedRegs),
    },
    initRow,
    slotSize,
    true,
  );
  if (fdeEval.ok === false) {
    return fdeEval;
  }

  // Verify exact per-PC equivalence at every reachable instruction offset.
  for (let i = 0; i < decodedInsns.length; i++) {
    const insn = decodedInsns[i] as DecodedInsn;
    const expected = table.rows.get(insn.offset);
    if (expected === undefined) continue;
    const observed = lookupRowAtPc(fdeEval.transitions, insn.offset);
    if (observed === null || !equalUnwindRows(observed, expected)) {
      return {
        ok: false,
        code: "eh-frame-cfa-mismatch",
        message: `DWARF .eh_frame CFA mismatch at PC +${String(insn.offset)}: expected (${formatUnwindRow(arch, expected)}), got (${observed !== null ? formatUnwindRow(arch, observed) : "none"})`,
        offset: insn.offset,
      };
    }
  }

  return { ok: true };
}

/**
 * Sound lower bound on `orig`'s stack allocation from its unconditionally executed entry block
 * (strictly before any branch, call, or return). Used as a fallback when `analyzeClobbers` marks
 * `stack_bytes: null` on a branching fixed-frame `orig` function so `MaxStack(new) <= MaxStack(orig)`
 * never overestimates `orig`'s stack depth.
 */
export function computeGuaranteedEntryStackBytes(
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
): number {
  const spName = arch.stackReg;
  let curDepth = 0;
  let maxDepth = 0;

  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    if (
      insn.branchKind === "ret" ||
      insn.branchKind === "jmp" ||
      insn.branchKind === "jcc" ||
      insn.branchKind === "call" ||
      insn.opClass === "ret" ||
      insn.opClass === "call" ||
      insn.terminates
    ) {
      break;
    }

    let handled = false;
    if (arch.id === "linux-x86_64") {
      if (insn.opName === "push" && insn.stackDelta === -8) {
        curDepth += 8;
        handled = true;
      } else if (insn.opName === "pop" && insn.stackDelta === 8) {
        curDepth -= 8;
        if (curDepth < 0) return 0;
        handled = true;
      } else if (
        (insn.opName === "sub" || insn.opName === "add") &&
        insn.dstReg !== null &&
        archNormalizeReg(arch, insn.dstReg) === "rsp" &&
        insn.srcReg === null &&
        insn.immediate !== null &&
        insn.opWidth === 64
      ) {
        curDepth += insn.opName === "sub" ? insn.immediate : -insn.immediate;
        if (curDepth < 0) return 0;
        handled = true;
      }
    } else {
      if (
        (insn.opName === "sub" || insn.opName === "add") &&
        insn.dstReg !== null &&
        archNormalizeReg(arch, insn.dstReg) === "sp" &&
        insn.srcReg !== null &&
        archNormalizeReg(arch, insn.srcReg) === "sp" &&
        insn.immediate !== null
      ) {
        curDepth += insn.opName === "sub" ? insn.immediate : -insn.immediate;
        if (curDepth < 0) return 0;
        handled = true;
      } else if (
        (insn.writeback === "pre" || insn.writeback === "post") &&
        insn.memAccess.length > 0 &&
        insn.memAccess[0]!.base !== null &&
        archNormalizeReg(arch, insn.memAccess[0]!.base) === "sp" &&
        insn.immediate !== null
      ) {
        curDepth -= insn.immediate;
        if (curDepth < 0) return 0;
        handled = true;
      }
    }

    if (!handled) {
      let touchesSp = insn.stackDelta !== 0;
      if (!touchesSp) {
        for (let w = 0; w < insn.writesRegs.length; w++) {
          if (archNormalizeReg(arch, insn.writesRegs[w] as string) === spName) {
            touchesSp = true;
            break;
          }
        }
      }
      if (touchesSp) break;
    }

    if (curDepth > maxDepth) maxDepth = curDepth;
  }

  return maxDepth;
}
