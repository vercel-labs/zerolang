/**
 * Callee contract-conformance verifier (`verifyRoutineAgainstContract`).
 *
 * Proves that a byte-native catalog routine (or an edited `catalog-fork` copy) actually
 * satisfies its declared `contract.json`:
 *   1. enforces `immutable-syscall-range` if a fork attempts to modify an audited syscall;
 *   2. dual-decodes the bytes (self-contained: no external calls);
 *   3. seeds the abstract interpreter from `contract.abi.params` (multi-region pointers,
 *      read/write permissions, fixed capacities, symbolic length bounds, integer ranges);
 *   4. certifies CFG reducibility, loop termination, memory bounds, stack ceiling,
 *      preserved registers, return postconditions, and (for audited syscall primitives)
 *      exact pinned Linux x86_64 syscall numbers and W^X `mmap` flags.
 */
import { createHash } from "node:crypto";

import type {
  IntLimit,
  IntReturn,
  PtrReturn,
  RoutineContract,
  SideEffectClass,
  SpanExpr,
} from "../catalog/schema.ts";
import { checkAccess, type AccessProblem, type LeafFacts, type Violation } from "./bounds.ts";
import { toHex } from "./bytes.ts";
import { buildCfg } from "./cfg.ts";
import { crossCheck, type Disagreement } from "./cross-check.ts";
import { decodeLeaf, type DecodedInsn } from "./decode-x64.ts";
import {
  MAX_TRACKED,
  intVal,
  isInt,
  isPtr,
  isSignedInt,
  regionPtrVal,
  regIndex,
  topVal,
  type FlowState,
  type PtrBase,
  type PtrVal,
  type RegVal,
} from "./domain.ts";
import { CALLEE_SAVED, LEAF_PROFILE, normalizeReg, type LeafProfile } from "./isa-profile.ts";
import { certifyLoops } from "./loops.ts";
import { solveFlow, syscallRegionSlot } from "./transfer.ts";

export type RoutineVerifyOptions = {
  isFork?: boolean;
};

export type RoutineVerifyResult = {
  ok: boolean;
  code: string;
  message: string;
  origin: "catalog" | "catalog-fork";
  id: string;
  version: string;
  sha256: string;
  bytes: number;
  facts: LeafFacts | null;
  oracle: {
    used: boolean;
    name: string | null;
    checked: number;
  };
  offset: number | null;
  bytesHex: string | null;
  violatedInvariant: string | null;
  disagreements: Disagreement[];
};

const MAX_ROUTINE_BYTES = 4096;

function sha256Bytes(bytes: readonly number[]): string {
  const buf = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    buf[i] = bytes[i] as number;
  }
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

function evalLimit(limit: IntLimit, maxInputBytes: number): number {
  if (typeof limit === "number") {
    return limit;
  }
  if (limit === "profile.max_input_bytes" || limit === "profile.max_copy_bytes") {
    return maxInputBytes;
  }
  return MAX_TRACKED;
}

function expectedSyscallNr(effect: SideEffectClass): number | null {
  if (effect === "syscall:read") return 0;
  if (effect === "syscall:write") return 1;
  if (effect === "syscall:exit") return 231;
  if (effect === "syscall:mmap_rw") return 9;
  return null;
}

type SpanBounds = { lo: number; hi: number; maxMinusLen: number | null };

/** Bounds of a `span_bytes` expression over the state it is evaluated in. */
function evalSpanBounds(expr: SpanExpr, state: FlowState): SpanBounds | null {
  if (expr.op === "const") {
    return expr.value < 0 ? null : { lo: expr.value, hi: expr.value, maxMinusLen: null };
  }
  if (expr.op === "param") {
    const idx = regIndex(expr.reg);
    if (idx < 0) return null;
    const val = state.regs[idx] as RegVal;
    if (!isInt(val) || val.lo < 0) {
      return null;
    }
    return { lo: val.lo, hi: val.hi, maxMinusLen: val.maxMinusLen };
  }
  const a = evalSpanBounds(expr.a, state);
  const b = evalSpanBounds(expr.b, state);
  if (a === null || b === null) {
    return null;
  }
  if (expr.op === "add") {
    const hi = a.hi + b.hi;
    if (hi > MAX_TRACKED) return null;
    const rel =
      a.maxMinusLen !== null && b.lo === b.hi
        ? a.maxMinusLen + b.hi
        : b.maxMinusLen !== null && a.lo === a.hi
          ? b.maxMinusLen + a.hi
          : null;
    return { lo: a.lo + b.lo, hi, maxMinusLen: rel };
  }
  if (expr.op === "sub") {
    const lo = a.lo - b.hi;
    const hi = a.hi - b.lo;
    if (lo < 0 || hi < lo) return null;
    const rel = a.maxMinusLen !== null && b.lo >= 0 ? a.maxMinusLen - b.lo : null;
    return { lo, hi, maxMinusLen: rel };
  }
  const hi = a.hi * b.hi;
  if (hi > MAX_TRACKED) return null;
  const rel =
    a.maxMinusLen !== null && b.lo === 1 && b.hi === 1
      ? a.maxMinusLen
      : b.maxMinusLen !== null && a.lo === 1 && a.hi === 1
        ? b.maxMinusLen
        : null;
  return { lo: a.lo * b.lo, hi, maxMinusLen: rel };
}

/** Structural equality of two span expressions: the same term, not merely an equal range. */
function sameSpanExpr(a: SpanExpr, b: SpanExpr): boolean {
  if (a.op === "const") return b.op === "const" && a.value === b.value;
  if (a.op === "param") return b.op === "param" && a.reg === b.reg;
  if (b.op === "const" || b.op === "param") return false;
  if (a.op !== b.op) return false;
  return sameSpanExpr(a.a, b.a) && sameSpanExpr(a.b, b.b);
}

type ReturnProblem = { code: string; message: string };

function returnProblem(code: string, message: string): ReturnProblem {
  return { code, message };
}

/**
 * True when the byte range a syscall touches, [ptr.offHi, ptr.offHi + count.hi), is
 * proven inside the region behind `ptr`. The kernel acts at the live rsi/rdx, so the
 * proof is made against the live count and the region's own capacity or length bound.
 */
function provenInsideRegion(
  ptr: PtrVal,
  count: { lo: number; hi: number; maxMinusLen: number | null },
  state: FlowState,
  profile: LeafProfile,
): boolean {
  if (ptr.offLo < 0) {
    return false;
  }
  if (count.hi === 0) {
    return true;
  }
  const end = ptr.offHi + count.hi;
  if (ptr.fixedCap !== null) {
    return end <= ptr.fixedCap;
  }
  if (ptr.lenParamSlot === null || end > profile.maxInputBytes) {
    return false;
  }
  if (end <= state.lenLo) {
    return true;
  }
  if (ptr.offHi === 0 && count.maxMinusLen !== null && count.maxMinusLen <= 0) {
    return true;
  }
  return count.lo === count.hi && ptr.maxOffMinusLen !== null && ptr.maxOffMinusLen + count.hi <= 0;
}

/**
 * An audited `read` writes the buffer at rsi and an audited `write` reads it; neither
 * access appears in the decoded instruction, so the callee checker proves the implicit
 * effect here: a traced, non-null buffer that may target neither the control stack nor a
 * read-only region, with its full live length proven inside the region.
 */
function checkSyscallBuffer(
  state: FlowState,
  profile: LeafProfile,
  kernelWrites: boolean,
): AccessProblem | null {
  const buffer = state.regs[regIndex("rsi")] as RegVal;
  if (!isPtr(buffer)) {
    return {
      code: "illegal-memory-access",
      message: "the syscall buffer in rsi is not a proven pointer to a verified memory region",
    };
  }
  if (buffer.base === "stack") {
    return {
      code: "illegal-memory-access",
      message: "the syscall buffer may not target the control stack",
    };
  }
  if (buffer.nullable) {
    return {
      code: "null-pointer-deref",
      message: "the syscall buffer in rsi is nullable and has no dominating non-null guard",
    };
  }
  if (kernelWrites && !buffer.writable) {
    return {
      code: "illegal-memory-access",
      message: `region "${buffer.base}" through rsi is read-only, but the kernel writes the syscall buffer`,
    };
  }
  const count = state.regs[regIndex("rdx")] as RegVal;
  if (!isInt(count) || count.lo < 0) {
    return {
      code: "illegal-memory-access",
      message: "the syscall length in rdx is not a proven non-negative integer",
    };
  }
  if (!provenInsideRegion(buffer, count, state, profile)) {
    return {
      code: "illegal-memory-access",
      message:
        `the syscall buffer [${String(buffer.offLo)}, ${String(buffer.offHi + count.hi)}) is not proven inside region "${buffer.base}"` +
        " for its live length",
    };
  }
  return null;
}

/**
 * The full range of an integer of the declared width. A return declared over its whole
 * width asserts only the ABI width, which the ABI itself guarantees: the caller reads the
 * low `width` bits. Anything narrower is a capability and must be proven from the value.
 */
function fullWidthRange(width: number, signed: boolean): { min: number; max: number } {
  if (width >= 64) {
    return { min: signed ? -(MAX_TRACKED + 1) : 0, max: MAX_TRACKED };
  }
  const max = Math.pow(2, signed ? width - 1 : width) - 1;
  return { min: signed ? -(max + 1) : 0, max };
}

function checkIntReturn(
  ret: IntReturn,
  val: RegVal,
  entryInt: ReadonlyMap<string, { lo: number; hi: number }>,
  primaryLenReg: string | null,
  profile: LeafProfile,
): ReturnProblem | null {
  const limit = evalLimit(ret.max, profile.maxInputBytes);
  const inRange = (isInt(val) || isSignedInt(val)) && val.lo >= ret.min && val.hi <= limit;
  if (!inRange) {
    const whole = fullWidthRange(ret.width, ret.signed);
    const assertsWidthOnly = ret.min <= whole.min && Math.min(limit, MAX_TRACKED) >= whole.max;
    if (!assertsWidthOnly) {
      return returnProblem(
        "contract-violation",
        `return ${ret.reg} is not proven within the declared range [${String(ret.min)}, ${String(limit)}]`,
      );
    }
  }
  if (ret.max_param !== undefined) {
    const entry = entryInt.get(ret.max_param);
    if (entry === undefined) {
      return returnProblem(
        "contract-violation",
        `return ${ret.reg} declares max_param ${ret.max_param}, which is not a declared integer parameter`,
      );
    }
    const proven =
      isInt(val) &&
      ((ret.max_param === primaryLenReg && val.maxMinusLen !== null && val.maxMinusLen <= 0) ||
        val.hi <= entry.lo);
    if (!proven) {
      return returnProblem(
        "contract-violation",
        `return ${ret.reg} is not proven <= max_param ${ret.max_param} [${String(entry.lo)}, ${String(entry.hi)}]`,
      );
    }
  }
  return null;
}

function checkPtrReturn(
  ret: PtrReturn,
  val: RegVal,
  state: FlowState,
  profile: LeafProfile,
  mappings: ReadonlyMap<number, SpanExpr>,
): ReturnProblem | null {
  if (ret.nullable && isInt(val) && val.lo === 0 && val.hi === 0) {
    return null;
  }
  if (!isPtr(val)) {
    return returnProblem(
      "contract-violation",
      `return ${ret.reg} is not a proven pointer, but the contract declares a "${ret.region}" pointer`,
    );
  }
  if (val.base !== ret.region) {
    return returnProblem(
      "contract-violation",
      `return ${ret.reg} points into region "${val.base}", not the declared region "${ret.region}"`,
    );
  }
  if (val.offLo < 0) {
    return returnProblem(
      "contract-violation",
      `return ${ret.reg} starts before its region (offset ${String(val.offLo)})`,
    );
  }
  const callersWrite = ret.region !== "buf" && ret.region !== "rodata";
  if (callersWrite && !val.writable) {
    return returnProblem(
      "contract-violation",
      `return ${ret.reg} is not proven writable, but the contract grants write access to region "${ret.region}"`,
    );
  }
  if (!ret.nullable && val.nullable) {
    return returnProblem(
      "contract-violation",
      `return ${ret.reg} may be null, but the contract declares the return non-nullable`,
    );
  }
  const span = evalSpanBounds(ret.span_bytes, state);
  if (span === null || span.lo < 0) {
    return returnProblem(
      "contract-violation",
      `the declared span for return ${ret.reg} cannot be bounded to a non-negative length`,
    );
  }
  const end = val.offHi + span.hi;
  let covered = false;
  if (val.fixedCap !== null) {
    covered = end <= val.fixedCap;
  } else if (val.lenParamSlot !== null) {
    covered =
      end <= profile.maxInputBytes &&
      (end <= state.lenLo ||
        (val.offHi === 0 && span.maxMinusLen !== null && span.maxMinusLen <= 0) ||
        (span.lo === span.hi && val.maxOffMinusLen !== null && val.maxOffMinusLen + span.hi <= 0));
  } else {
    const sizeExpr = mappings.get(val.slot);
    if (sizeExpr !== undefined) {
      const size = evalSpanBounds(sizeExpr, state);
      covered = (size !== null && end <= size.lo) || sameSpanExpr(ret.span_bytes, sizeExpr);
    }
  }
  if (!covered) {
    return returnProblem(
      "contract-violation",
      `region "${ret.region}" behind return ${ret.reg} is not proven to hold the declared span of ${String(span.hi)} byte(s)`,
    );
  }
  return null;
}

function makeFail(
  base: RoutineVerifyResult,
  code: string,
  message: string,
  invariant: string,
  insn: DecodedInsn | null,
): RoutineVerifyResult {
  return {
    ...base,
    ok: false,
    code,
    message,
    offset: insn === null ? 0 : insn.offset,
    bytesHex: insn === null ? "" : insn.bytesHex,
    violatedInvariant: invariant,
  };
}

export function verifyRoutineAgainstContract(
  bytes: readonly number[],
  contract: RoutineContract,
  options?: RoutineVerifyOptions,
): RoutineVerifyResult {
  const isFork = options?.isFork === true;
  const origin: "catalog" | "catalog-fork" = isFork ? "catalog-fork" : "catalog";
  const actualSha = sha256Bytes(bytes);

  const base: RoutineVerifyResult = {
    ok: false,
    code: "rejected",
    message: "",
    origin,
    id: contract.id,
    version: contract.version,
    sha256: actualSha,
    bytes: bytes.length,
    facts: null,
    oracle: { used: false, name: null, checked: 0 },
    offset: null,
    bytesHex: null,
    violatedInvariant: null,
    disagreements: [],
  };

  // 1. Non-forkable syscall boundary enforcement.
  if (isFork && contract.verification_mode === "audited_syscall_primitive") {
    return makeFail(
      base,
      "immutable-syscall-range",
      `cannot fork audited syscall primitive ${contract.id}@${contract.version}`,
      "immutable syscall primitive",
      null,
    );
  }

  // 2. Unmodified catalog digest & length check.
  if (!isFork) {
    if (bytes.length !== contract.code_bytes || actualSha !== contract.code_sha256) {
      return makeFail(
        base,
        "catalog-digest-mismatch",
        `routine bytes (${String(bytes.length)} B, ${actualSha}) disagree with contract (${String(contract.code_bytes)} B, ${contract.code_sha256})`,
        "catalog digest",
        null,
      );
    }
  }

  if (bytes.length === 0) {
    return makeFail(base, "undecodable", "routine contains no bytes", "decoding", null);
  }
  if (bytes.length > MAX_ROUTINE_BYTES) {
    return makeFail(
      base,
      "capacity-overflow",
      `routine is ${String(bytes.length)} bytes; maximum verifiable catalog routine size is ${String(MAX_ROUTINE_BYTES)}`,
      "routine size",
      null,
    );
  }

  // 3. Decode (strictly position-independent; syscall only for audited_syscall_primitive).
  const isSyscallPrimitive = contract.verification_mode === "audited_syscall_primitive";
  const syscallTerminates = isSyscallPrimitive && contract.memory.side_effect_class === "syscall:exit";
  const decoded = decodeLeaf(bytes, { allowSyscall: isSyscallPrimitive, syscallTerminates });
  if (decoded.ok === false) {
    return {
      ...base,
      code: decoded.code,
      message: decoded.message,
      offset: decoded.offset,
      bytesHex: decoded.bytesHex,
      violatedInvariant: "decoding",
    };
  }
  const insns = decoded.insns;

  // Catalog routines must be strictly self-contained (zero external calls -> zero linker/relocs).
  for (const insn of insns) {
    if (insn.opClass === "call") {
      return makeFail(
        base,
        "opcode-not-allowed",
        "catalog routines must be self-contained with no external call instructions",
        "position independence",
        insn,
      );
    }
  }

  // 4. Build CFG and check allowed_entry_offsets lie on decoded instruction boundaries.
  const indexOf = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    indexOf.set((insns[i] as DecodedInsn).offset, i);
  }
  for (const entryOff of contract.allowed_entry_offsets) {
    if (!indexOf.has(entryOff)) {
      return makeFail(
        base,
        "entry-into-interior",
        `declared allowed_entry_offsets entry +${String(entryOff)} is not an instruction boundary`,
        "entry boundary",
        null,
      );
    }
  }

  // A declared entry offset is a second way into the same bytes, so the whole analysis is
  // solved from every one of them: each entry starts from the declared parameters alone,
  // with an empty stack and untouched callee-saved registers, and any fact earned on a
  // path from another entry is left behind rather than assumed.
  const entryIndices: number[] = [];
  for (const entryOff of contract.allowed_entry_offsets) {
    const idx = indexOf.get(entryOff);
    if (idx !== undefined && entryIndices.indexOf(idx) < 0) {
      entryIndices.push(idx);
    }
  }

  const built = buildCfg(insns, indexOf, bytes.length);
  if (built.ok === false) {
    const v: Violation = built.violation;
    return {
      ...base,
      code: v.code,
      message: v.message,
      offset: v.offset,
      bytesHex: v.bytesHex,
      violatedInvariant: v.violatedInvariant,
    };
  }
  const cfg = built.cfg;

  // 5. Seed entry FlowState directly from contract.abi.params.
  const routineProfile: LeafProfile = {
    ...LEAF_PROFILE,
    id: contract.isa_profile,
    maxLeafBytes: MAX_ROUTINE_BYTES,
    maxStackBytes: Math.max(64, contract.abi.stack_bytes + 8),
    inputPointerReg: "",
    inputLengthReg: "",
  };
  if (isSyscallPrimitive) {
    const effect = contract.memory.side_effect_class;
    routineProfile.syscallResult =
      effect === "syscall:read"
        ? "read"
        : effect === "syscall:write"
          ? "write"
          : effect === "syscall:mmap_rw"
            ? "mmap"
            : "exit";
  }

  let primaryLenReg: string | null = null;
  for (const param of contract.abi.params) {
    if ((param.kind === "ptr" || param.kind === "struct_ptr") && param.span_bytes.op === "param") {
      if (primaryLenReg === null) {
        primaryLenReg = param.span_bytes.reg;
      }
    }
  }

  let entryLenLo = 0;
  let entryLenHi = routineProfile.maxInputBytes;
  if (primaryLenReg !== null) {
    for (const param of contract.abi.params) {
      if (param.kind === "int" && param.reg === primaryLenReg) {
        entryLenLo = Math.max(0, param.min);
        entryLenHi = Math.min(evalLimit(param.max, routineProfile.maxInputBytes), routineProfile.maxInputBytes);
      }
    }
  }

  const initial: FlowState = {
    regs: [],
    lenLo: entryLenLo,
    lenHi: entryLenHi,
    stack: [],
    flags: null,
  };
  for (let i = 0; i < 16; i++) {
    initial.regs.push(topVal());
  }
  for (const saved of CALLEE_SAVED) {
    initial.regs[regIndex(saved)] = { tag: "saved", origReg: saved };
  }

  const excludedLoopRegs: string[] = [];
  const entryPtrByReg = new Map<string, PtrVal>();
  const entryIntByReg = new Map<string, { lo: number; hi: number }>();
  const mmapRegions = new Map<number, SpanExpr>();
  let nextSlot = 1;
  for (const param of contract.abi.params) {
    const idx = regIndex(param.reg);
    if (param.kind === "int") {
      const maxVal = evalLimit(param.max, routineProfile.maxInputBytes);
      if (param.reg === primaryLenReg) {
        initial.regs[idx] = intVal(entryLenLo, entryLenHi, 0, 0);
        excludedLoopRegs.push(param.reg);
      } else if (param.min >= 0 && maxVal <= MAX_TRACKED && param.min <= maxVal) {
        initial.regs[idx] = intVal(param.min, maxVal, null, null);
      } else {
        initial.regs[idx] = topVal();
      }
      const seeded = initial.regs[idx] as RegVal;
      if (isInt(seeded)) {
        entryIntByReg.set(param.reg, { lo: seeded.lo, hi: seeded.hi });
      }
    } else {
      const slot = nextSlot;
      nextSlot += 1;
      const baseRegion: PtrBase = param.regions[0] as PtrBase;
      const writable = param.access !== "read";
      let fixedCap: number | null = null;
      let lenSlot: number | null = null;
      if (param.span_bytes.op === "const") {
        fixedCap = param.span_bytes.value;
      } else if (param.span_bytes.op === "param") {
        if (param.span_bytes.reg === primaryLenReg) {
          lenSlot = 0;
        } else {
          lenSlot = regIndex(param.span_bytes.reg) + 100;
        }
      }
      const pv = regionPtrVal(baseRegion, slot, writable, param.nullable, 0, 0, null, fixedCap, lenSlot);
      initial.regs[idx] = pv;
      entryPtrByReg.set(param.reg, pv);
      excludedLoopRegs.push(param.reg);
    }
  }

  // 6. Solve abstract interpretation.
  const flow = solveFlow(insns, cfg, routineProfile, null, initial, entryIndices);
  if (flow.ok === false) {
    const v = flow.violation;
    return {
      ...base,
      code: v.code,
      message: v.message,
      offset: v.offset,
      bytesHex: v.bytesHex,
      violatedInvariant: v.violatedInvariant,
    };
  }
  const states = flow.states;

  // 7. Loop termination certification + termination kind conformance.
  const certified = certifyLoops(insns, cfg, states, routineProfile, null, excludedLoopRegs);
  if (certified.ok === false) {
    const v = certified.violation;
    return {
      ...base,
      code: v.code,
      message: v.message,
      offset: v.offset,
      bytesHex: v.bytesHex,
      violatedInvariant: v.violatedInvariant,
    };
  }
  if (contract.termination.kind === "straight_line" && certified.loops > 0) {
    return makeFail(
      base,
      "contract-violation",
      `contract declares straight_line termination, but routine contains ${String(certified.loops)} loop(s)`,
      "termination conformance",
      insns[0] as DecodedInsn,
    );
  }

  // 8. Check memory bounds, stack ceiling, preserved registers, syscall invariants, and return postconditions.
  let maxStackBytes = 0;
  let branches = 0;
  let syscallCount = 0;
  const calleeSavedUsed = new Set<string>();

  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    const state = states[i] as FlowState;
    const frameBytes = state.stack.length * 8;
    if (frameBytes > maxStackBytes) {
      maxStackBytes = frameBytes;
    }
    if (frameBytes > contract.abi.stack_bytes) {
      return makeFail(
        base,
        "contract-violation",
        `routine uses ${String(frameBytes)} stack bytes, exceeding contract stack_bytes (${String(contract.abi.stack_bytes)})`,
        "stack conformance",
        insn,
      );
    }
    if (insn.branchTarget !== null) {
      branches += 1;
    }

    for (const written of insn.writesRegs) {
      const reg = normalizeReg(written);
      if (CALLEE_SAVED.indexOf(reg) >= 0) {
        calleeSavedUsed.add(reg);
      } else if (reg !== "rsp" && contract.abi.preserves.indexOf(reg) >= 0) {
        return makeFail(
          base,
          "contract-violation",
          `instruction modifies ${reg}, which contract.abi.preserves promises to leave unchanged`,
          "preserved registers",
          insn,
        );
      }
    }

    // `flags` is a member of the same partition as the registers. A callee that promises
    // to preserve it must leave every flag bit as it found it, so no instruction on any
    // path may write one: a caller that keeps its comparison facts across the call would
    // otherwise branch on stale flags. Flag writes are only permitted once the contract
    // declares `flags` clobbered.
    if (insn.flagEffect !== "none" && contract.abi.preserves.indexOf("flags") >= 0) {
      return makeFail(
        base,
        "contract-violation",
        "instruction modifies the flags, which contract.abi.preserves promises to leave unchanged",
        "preserved registers",
        insn,
      );
    }

    if (insn.opClass === "syscall") {
      syscallCount += 1;
      const expectedNr = expectedSyscallNr(contract.memory.side_effect_class);
      const raxVal = state.regs[regIndex("rax")] as RegVal;
      if (expectedNr === null || !isInt(raxVal) || raxVal.lo !== expectedNr || raxVal.hi !== expectedNr) {
        return makeFail(
          base,
          "contract-violation",
          `syscall instruction does not prove exact Linux syscall number eax=${String(expectedNr ?? -1)} for ${contract.memory.side_effect_class}`,
          "syscall number",
          insn,
        );
      }
      if (contract.memory.side_effect_class === "syscall:mmap_rw") {
        const sizeVal = state.regs[regIndex("rdi")] as RegVal;
        if (!isInt(sizeVal) || sizeVal.lo < 0) {
          return makeFail(
            base,
            "contract-violation",
            "syscall:mmap_rw must statically prove the requested mapping size in rdi",
            "mapping size",
            insn,
          );
        }
        // The mapping's length is exactly the requested size, so a pointer return whose
        // declared span is that same term is proven to fit.
        mmapRegions.set(syscallRegionSlot(insn.offset), { op: "param", reg: "rdi" });
        const protVal = state.regs[regIndex("rdx")] as RegVal;
        const flagsVal = state.regs[regIndex("r10")] as RegVal;
        if (!isInt(protVal) || protVal.lo !== 3 || protVal.hi !== 3) {
          return makeFail(
            base,
            "contract-violation",
            "syscall:mmap_rw must statically prove rdx == 3 (PROT_READ|PROT_WRITE, never PROT_EXEC)",
            "W^X mmap policy",
            insn,
          );
        }
        if (!isInt(flagsVal) || flagsVal.lo !== 0x22 || flagsVal.hi !== 0x22) {
          return makeFail(
            base,
            "contract-violation",
            "syscall:mmap_rw must statically prove r10 == 0x22 (MAP_PRIVATE|MAP_ANONYMOUS)",
            "anonymous mmap policy",
            insn,
          );
        }
      }
      const effect = contract.memory.side_effect_class;
      if (effect === "syscall:read" || effect === "syscall:write") {
        const problem = checkSyscallBuffer(state, routineProfile, effect === "syscall:read");
        if (problem !== null) {
          return makeFail(base, problem.code, problem.message, "syscall buffer access", insn);
        }
      }
    }

    if (insn.memAccess.length > 0 && insn.opName !== "push" && insn.opName !== "pop" && insn.opName !== "lea") {
      const problem = checkAccess(insn, state, routineProfile);
      if (problem !== null) {
        return makeFail(base, problem.code, problem.message, "memory access", insn);
      }
    }

    if (insn.opName === "ret") {
      for (const ret of contract.abi.returns) {
        const idx = regIndex(ret.reg);
        if (idx < 0) {
          return makeFail(
            base,
            "contract-violation",
            `return register ${ret.reg} is not a general-purpose register`,
            "return postcondition",
            insn,
          );
        }
        const val = state.regs[idx] as RegVal;
        let problem: ReturnProblem | null = null;
        if (ret.kind === "ptr_alias") {
          const expected = entryPtrByReg.get(ret.same_as_param);
          if (
            expected === undefined ||
            !isPtr(val) ||
            val.base !== expected.base ||
            val.slot !== expected.slot ||
            val.offLo !== 0 ||
            val.offHi !== 0
          ) {
            problem = returnProblem(
              "contract-violation",
              `return ${ret.reg} does not preserve ptr_alias of parameter ${ret.same_as_param}`,
            );
          }
        } else if (ret.kind === "int") {
          problem = checkIntReturn(ret, val, entryIntByReg, primaryLenReg, routineProfile);
        } else if (ret.kind === "ptr") {
          problem = checkPtrReturn(ret, val, state, routineProfile, mmapRegions);
        } else {
          problem = returnProblem(
            "contract-violation",
            "a declared return uses an unsupported return kind",
          );
        }
        if (problem !== null) {
          return makeFail(base, problem.code, problem.message, "return postcondition", insn);
        }
      }
    }
  }

  if (isSyscallPrimitive && syscallCount !== 1) {
    return makeFail(
      base,
      "contract-violation",
      `audited_syscall_primitive must contain exactly 1 syscall instruction (found ${String(syscallCount)})`,
      "syscall count",
      insns[0] as DecodedInsn,
    );
  }

  // 9. Confirm decode against independent external oracle (`objdump` / `llvm-objdump`).
  const cross = crossCheck(bytes, insns);
  if (cross.ok === false) {
    return {
      ...base,
      code: cross.code,
      message: cross.message,
      disagreements: cross.disagreements,
      violatedInvariant: "decoder cross-check",
    };
  }

  const facts: LeafFacts = {
    bytes: bytes.length,
    instructions: insns.length,
    loops: certified.loops,
    stackBytes: maxStackBytes,
    calleeSavedUsed: Array.from(calleeSavedUsed).sort(),
    branches,
    calls: 0,
  };

  return {
    ...base,
    ok: true,
    code: "verified",
    message: isFork ? "catalog fork conforms to contract" : "catalog routine verified against contract",
    facts,
    oracle: { used: true, name: cross.oracle, checked: cross.checked },
  };
}

export { toHex };
