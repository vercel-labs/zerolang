/**
 * The verifier's abstract state, read one instruction at a time.
 *
 * `zero lsp` hover and `zero observe --flow` both show what the verifier proved before an
 * instruction: the registers it can account for, the length bound, the frame below the
 * entry `rsp`, the last flag fact, and the regions a pointer may name. Both read it here,
 * from `structureStates`, which is the same pipeline `verifyStructure` runs. A span the
 * verifier refuses has no state, and this module reports the refusal instead of a partial
 * answer: nothing is guessed for bytes that were not proved.
 *
 * Reading is all this module does. It runs no instruction, writes no byte, and keeps no
 * state beyond the answer it returns.
 */
import type { RoutineContract } from "../catalog/schema.ts";
import { verifyStructure } from "./bounds.ts";
import type { CallContext } from "./calls.ts";
import { assertNever, ptrBases, type CmpOperand, type FlagFact, type FlowState, type FrameSlot, type PtrVal, type RegVal, type SIntVal } from "./domain.ts";
import { DEFAULT_ARCH, archById, archRegName64, type ArchDescriptor } from "../arch/descriptor.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import { crossCheckForArch, decodeForArch, profileVerdictForArch } from "../arch/dispatch.ts";
import { LEAF_PROFILE, REG8_NO_REX, regName, type LeafProfile } from "./isa-profile.ts";

/** A register the verifier can account for, and what it holds. */
export type FlowRegister = {
  name: string;
  value:
    | { kind: "int"; lo: number; hi: number; max_minus_len: number | null }
    | {
      kind: "ptr";
      region: string;
      off_lo: number;
      off_hi: number;
      nullable: boolean;
      max_off_minus_len: number | null;
    };
};

/** One eight-byte slot of the frame below the entry `rsp`, with what it holds. */
export type FlowSlot = { depth: number; value: string };

/** A region a pointer may name, with the length bounds proven for it. */
export type FlowRegion = {
  id: string;
  len_lo: number;
  len_hi: number;
  writable: boolean;
  /** True when the region's length moves with the length variable's own bounds. */
  related: boolean;
};

/** What the verifier proved before one instruction. */
export type FlowSummary = {
  /** The length bound of the region the length variable measures. */
  length: { region: string; lo: number; hi: number };
  /** Registers holding an int or a pointer, in register order. */
  registers: FlowRegister[];
  /** Callee-saved registers still holding the value they arrived with. */
  saved: string[];
  frame: { rsp_offset: number; frame_bytes: number; pushes: number; slots: FlowSlot[] };
  /** The last comparison the flags hold, as `cmp rdx,rsi`, or null. */
  flags: string | null;
  regions: FlowRegion[];
};

/** One instruction, with the state it is read in. */
export type FlowStep = {
  offset: number;
  length: number;
  bytes_hex: string;
  op: string;
  /** The offset a direct transfer reaches, or null for every other instruction. */
  target: number | null;
  state: FlowSummary;
};

export type FlowReport = { ok: true; steps: FlowStep[] } | FlowRefusal;

export type FlowRefusal = {
  ok: false;
  code: string;
  message: string;
  offset: number | null;
};

/**
 * A register at the width the comparison read it. `cmp al, 0` sets SF from the low byte,
 * so naming `rax` there would describe a condition the flags never held.
 */
function cmpRegText(reg: number, sub: string, arch: ArchDescriptor = DEFAULT_ARCH): string {
  if (arch.id === "linux-aarch64") {
    if (sub === "low32") {
      return (arch.gpr32[reg] as string) ?? archRegName64(arch, reg);
    }
    return archRegName64(arch, reg);
  }
  if (sub === "low8") {
    return regName(reg, 8, reg >= 4);
  }
  if (sub === "high8") {
    return REG8_NO_REX[reg + 4] as string;
  }
  if (sub === "low16") {
    return regName(reg, 16, false);
  }
  if (sub === "low32") {
    return regName(reg, 32, false);
  }
  return archRegName64(arch, reg);
}

/** A comparison operand the way the source writes it: its own register name or a signed number. */
function operandText(operand: CmpOperand, arch: ArchDescriptor = DEFAULT_ARCH): string {
  return operand.kind === "reg" ? cmpRegText(operand.reg, operand.sub, arch) : String(operand.signedVal);
}

/** The last flag fact as one phrase, or null when the flags hold nothing. */
function flagText(flags: FlagFact | null, arch: ArchDescriptor = DEFAULT_ARCH): string | null {
  if (flags === null) {
    return null;
  }
  if (flags.kind === "cmp") {
    return "cmp " + operandText(flags.lhs, arch) + "," + operandText(flags.rhs, arch);
  }
  if (flags.kind === "testMask") {
    return "test " + archRegName64(arch, flags.reg) + "," + String(flags.mask);
  }
  const name = cmpRegText(flags.reg, flags.sub, arch);
  if (flags.kind === "testSelf") {
    return "test " + name + "," + name;
  }
  return "zf(" + name + ") = 0";
}

/** A slot's contents: the register it saved, the value it spilled, or scratch. */
function slotText(slot: FrameSlot, arch: ArchDescriptor = DEFAULT_ARCH): string {
  if (slot.kind === "savedReg") {
    return "saved " + archRegName64(arch, slot.origReg);
  }
  if (slot.kind === "spill") {
    return "spill " + valueText(slot.value);
  }
  return "local";
}

/** A value the way a reader writes it: `0..15`, `ptr buf[0..0]`, `any`. */
function valueText(value: RegVal): string {
  switch (value.tag) {
    case "int":
      return value.lo === value.hi ? String(value.lo) : String(value.lo) + ".." + String(value.hi);
    case "sint":
      return value.lo === value.hi
        ? `s${String(value.width)}(${String(value.lo)})`
        : `s${String(value.width)}(${String(value.lo)}..${String(value.hi)})`;
    case "ptr": {
      let text = "ptr " + ptrBases(value).join("|") + "[" + String(value.offLo) + ".." + String(value.offHi) + "]";
      if (value.nullable) {
        text += " may be null";
      }
      return text;
    }
    case "saved":
      return "saved";
    case "top":
      return "any";
    default:
      return assertNever(value);
  }
}

const UINT32_MOD = 0x1_0000_0000;
const UINT32_MAX = 0xffff_ffff;

/**
 * Full 64-bit register interval for a signed integer value.
 * On x86-64 and AArch64, 32-bit register writes zero-extend to 64 bits, so a negative `sint(32)`
 * holds a positive 64-bit value in `[0, 0xffffffff]` rather than a negative 64-bit integer.
 */
function fullWidthSintBounds(value: SIntVal): { lo: number; hi: number } {
  if (value.width === 64) {
    return { lo: value.lo, hi: value.hi };
  }
  if (value.lo >= 0) {
    return { lo: value.lo, hi: value.hi };
  }
  if (value.hi < 0) {
    return { lo: value.lo + UINT32_MOD, hi: value.hi + UINT32_MOD };
  }
  // Straddles zero: `[0, hi] U [lo + 2^32, 2^32 - 1]`, whose sound convex hull is `[0, 2^32 - 1]`.
  return { lo: 0, hi: UINT32_MAX };
}

/** What the verifier proved in one state, in the shape both readers print. */
export function summarizeState(state: FlowState, arch: ArchDescriptor = DEFAULT_ARCH): FlowSummary {
  const registers: FlowRegister[] = [];
  const saved: string[] = [];
  for (let index = 0; index < state.regs.length; index++) {
    const value = state.regs[index];
    if (value === undefined) continue;
    switch (value.tag) {
      case "top":
        continue;
      case "saved":
        if (value.origReg === index) {
          saved.push(archRegName64(arch, index));
        }
        continue;
      case "int":
        registers.push({
          name: archRegName64(arch, index),
          value: {
            kind: "int",
            lo: value.lo,
            hi: value.hi,
            max_minus_len: value.maxMinusLen,
          },
        });
        continue;
      case "sint": {
        const bounds = fullWidthSintBounds(value);
        registers.push({
          name: archRegName64(arch, index),
          value: {
            kind: "int",
            lo: bounds.lo,
            hi: bounds.hi,
            max_minus_len: null,
          },
        });
        continue;
      }
      case "ptr": {
        const ptr: PtrVal = value;
        registers.push({
          name: archRegName64(arch, index),
          value: {
            kind: "ptr",
            region: ptrBases(ptr).join("|"),
            off_lo: ptr.offLo,
            off_hi: ptr.offHi,
            nullable: ptr.nullable,
            max_off_minus_len: ptr.maxOffMinusLen,
          },
        });
        continue;
      }
      default:
        assertNever(value);
    }
  }
  const slots: FlowSlot[] = [];
  const sortedDepths = Array.from(state.frame.slots.keys()).sort((a, b) => a - b);
  for (let i = 0; i < sortedDepths.length; i++) {
    const depth = sortedDepths[i] as number;
    const slot = state.frame.slots.get(depth);
    if (slot !== undefined && slot.kind !== "local") {
      slots.push({ depth, value: slotText(slot, arch) });
    }
  }
  const regions: FlowRegion[] = [];
  for (const region of state.regions) {
    regions.push({
      id: region.id,
      len_lo: region.lenLo,
      len_hi: region.lenHi,
      writable: region.writable,
      related: region.related,
    });
  }
  return {
    length: { region: state.lengthRegion, lo: state.lenLo, hi: state.lenHi },
    registers,
    saved,
    frame: {
      rsp_offset: state.frame.rspOffset,
      frame_bytes: state.frame.frameAlloc,
      pushes: state.frame.pushes,
      slots,
    },
    flags: flagText(state.flags, arch),
    regions,
  };
}

/**
 * The state before every instruction of one leaf, or the verifier's first refusal.
 *
 * The bytes are read exactly as `verifyLeaf` reads them: decoded here, checked against
 * the profile's allowlist, then solved by `structureStates`. Nothing is reported for a
 * span that does not reach a proof. A caller that knows where the range sits in a project
 * passes the same call context the verifier used, so a call resolves the same way.
 */
export function leafFlow(
  bytes: readonly number[],
  profile: LeafProfile = LEAF_PROFILE,
  contract: RoutineContract | null = null,
  callCtx: CallContext | null = null,
): FlowReport {
  if (bytes.length > profile.maxLeafBytes) {
    const label = profile.id === "zerolang-leaf-v1" ? "the v1 maximum" : "profile " + profile.id + " maximum";
    return {
      ok: false,
      code: "capacity-overflow",
      message: "leaf is " + String(bytes.length) + " bytes; " + label + " is " + String(profile.maxLeafBytes),
      offset: 0,
    };
  }
  const arch: ArchDescriptor = archById(profile.target) ?? DEFAULT_ARCH;
  const decoded = decodeForArch(arch, bytes);
  if (decoded.ok === false) {
    return { ok: false, code: decoded.code, message: decoded.message, offset: decoded.offset };
  }
  for (const insn of decoded.insns) {
    const verdict = profileVerdictForArch(arch, profile.id, insn);
    if (verdict.ok === false) {
      return { ok: false, code: verdict.code, message: verdict.message, offset: insn.offset };
    }
  }
  // `verifyLeaf` proves a span only when both decoders agree on it, so a disagreement is a
  // refusal here too: a state read from one decoder's view of bytes the other rejects is a
  // proof for a span the verifier never accepted.
  const cross = crossCheckForArch(arch, bytes, decoded.insns);
  if (cross.ok === false) {
    return { ok: false, code: cross.code, message: cross.message, offset: null };
  }
  // The per-instruction checks are part of the proof, so a leaf the verifier refuses for an
  // unsafe access or an unproven return has no state to report. Reading the states without
  // them would present a proved state for a routine that was rejected.
  const solved = verifyStructure(decoded.insns, bytes.length, profile, callCtx, contract);
  if (solved.ok === false) {
    return { ok: false, code: solved.code, message: solved.message, offset: solved.offset };
  }
  const steps: FlowStep[] = [];
  for (let i = 0; i < decoded.insns.length; i++) {
    const insn = decoded.insns[i] as DecodedInsn;
    steps.push({
      offset: insn.offset,
      length: insn.length,
      bytes_hex: insn.bytesHex,
      op: insn.opName,
      target: insn.branchTarget,
      state: summarizeState(solved.states[i] as FlowState, arch),
    });
  }
  return { ok: true, steps: steps };
}

/** One line per register, then the frame, the flags, and the regions. */
export function flowLines(summary: FlowSummary, arch: ArchDescriptor = DEFAULT_ARCH): string[] {
  const lines: string[] = [];
  lines.push("len " + summary.length.region + " " + String(summary.length.lo) + ".." + String(summary.length.hi));
  for (const register of summary.registers) {
    const value = register.value;
    if (value.kind === "int") {
      const text = value.lo === value.hi ? String(value.lo) : String(value.lo) + ".." + String(value.hi);
      lines.push(register.name + " " + text);
      continue;
    }
    let text = "ptr " + value.region + "[" + String(value.off_lo) + ".." + String(value.off_hi) + "]";
    if (value.nullable) {
      text += " may be null";
    }
    lines.push(register.name + " " + text);
  }
  if (summary.saved.length > 0) {
    lines.push("callee-saved " + summary.saved.join(" ") + " unchanged");
  }
  const frame = summary.frame;
  let frameText = arch.stackReg + " entry-" + String(frame.rsp_offset) + ", frame " + String(frame.frame_bytes) + " bytes";
  if (frame.pushes > 0) {
    frameText += ", " + String(frame.pushes) + (frame.pushes === 1 ? " push" : " pushes");
  }
  lines.push(frameText);
  for (const slot of frame.slots) {
    lines.push("slot " + String(slot.depth) + ": " + slot.value);
  }
  if (summary.flags !== null) {
    lines.push("flags " + summary.flags);
  }
  for (const region of summary.regions) {
    if (region.id === summary.length.region) {
      continue;
    }
    lines.push(
      "region " + region.id + " " + String(region.len_lo) + ".." + String(region.len_hi) +
        (region.writable ? " writable" : " read-only"),
    );
  }
  return lines;
}
