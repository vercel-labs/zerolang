/**
 * The contract engine: the one place that turns a `zerolang-contract-v1`/`v2` routine
 * contract into the verifier's entry state, and the one place that checks what a `ret`
 * has to leave behind.
 *
 * `verifyLeaf` and `zero catalog verify` both bind parameters through here, so a routine
 * judged as a catalog bundle and the same bytes judged as a leaf are judged by the same
 * rules. Nothing here accepts on faith: a span it cannot bound, a region it cannot name,
 * or a postcondition it cannot prove is a refusal with a code.
 *
 * Two limits come from the abstract domain rather than from the contracts. it tracks
 * non-negative values below 2^32, so a parameter whose declared range reaches below zero
 * is refused, and a declared return range that reaches below zero is not range-checked.
 */
import {
  findShadowedParamRegister,
  type ContractParam,
  type ContractReturn,
  type IntLimit,
  type PtrReturn,
  type RoutineContract,
  type SpanExpr,
} from "../catalog/schema.ts";
import { clampAlign, defaultEntryStackResidue, MAX_ALIGN } from "./align.ts";
import { profileAllowsVector } from "./isa-policy.ts";
import type { CallTarget } from "./calls.ts";
import type { Violation } from "./cfg.ts";
import { DEFAULT_ARCH, archById, archGprIndex, archNormalizeReg, type ArchDescriptor } from "../arch/descriptor.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import {
  MAX_TRACKED,
  MAX_WALK_COEFF,
  READ_ONLY_REGIONS,
  emptyFrame,
  evalWalkInterval,
  findRegionState,
  intVal,
  isInt,
  isPtr,
  noWritten,
  ptrBases,
  ptrIsAmbiguous,
  ptrVal,
  regionLength,
  regionLogicalId,
  regIndex,
  topVal,
  type FlowState,
  type PtrVal,
  type RegionState,
  type RegVal,
} from "./domain.ts";
import type { LeafProfile } from "./isa-profile.ts";

/** The most length variables one routine may declare. */
export const MAX_LENGTH_VARS = 4;

/** The most distinct regions one routine may name. */
export const MAX_REGIONS = 8;

export type IntRange = { reg: string; lo: number; hi: number };

export type ContractEntry = { ok: true; state: FlowState } | { ok: false; violation: Violation };

function refuse(code: string, insn: DecodedInsn | null, invariant: string, message: string): Violation {
  return {
    ok: false,
    code: code,
    offset: insn === null ? 0 : insn.offset,
    bytesHex: insn === null ? "" : insn.bytesHex,
    violatedInvariant: invariant,
    message: message,
  };
}

/**
 * The number an `IntLimit` names. `profile.max_u64` is wider than the tracked domain, so
 * it resolves to the domain's ceiling: the model holds an unknown value inside the range
 * the analysis can reason about, never a value it cannot.
 */
export function limitValue(limit: IntLimit, profile: LeafProfile): number {
  if (limit === "profile.max_input_bytes") return profile.maxInputBytes;
  if (limit === "profile.max_copy_bytes") return profile.maxInputBytes;
  if (limit === "profile.max_tracked") return MAX_TRACKED;
  if (limit === "profile.max_u64") return MAX_TRACKED;
  return limit;
}

function widthMax(width: number): number {
  if (width === 8) return 255;
  if (width === 16) return 65535;
  return MAX_TRACKED;
}

function isWideU64Limit(width: number, limit: IntLimit): boolean {
  if (width !== 64) {
    return false;
  }
  if (limit === "profile.max_u64") {
    return true;
  }
  return typeof limit === "number" && limit > MAX_TRACKED;
}

/**
 * Exact upper bound under which an integer parameter is proved in `contractEntryState`:
 * `min(declaredLimit, widthMax(width))`, or `null` when `width === 64` with an untrackably
 * wide limit (`profile.max_u64` or literal `> MAX_TRACKED`).
 */
export function intParamClampedMax(
  width: 8 | 16 | 32 | 64,
  limit: IntLimit,
  profile: LeafProfile,
): number | null {
  if (isWideU64Limit(width, limit)) {
    return null;
  }
  const declared = limitValue(limit, profile);
  const clamp = widthMax(width);
  return declared < clamp ? declared : clamp;
}

function paramRange(param: ContractParam, profile: LeafProfile): IntRange | null {
  if (param.kind !== "int") {
    return null;
  }
  const hi = intParamClampedMax(param.width, param.max, profile);
  if (hi === null) {
    return null;
  }
  return { reg: param.reg, lo: param.min, hi: hi };
}

function findRange(ranges: readonly IntRange[], reg: string): IntRange | null {
  for (const range of ranges) {
    if (range.reg === reg) {
      return range;
    }
  }
  return null;
}

function addIntRange(ranges: IntRange[], range: IntRange): void {
  for (let i = 0; i < ranges.length; i++) {
    if ((ranges[i] as IntRange).reg === range.reg) {
      ranges[i] = range;
      return;
    }
  }
  ranges.push(range);
}

/** The span expression's own parameter register, when it names exactly one. */
function spanParam(expr: SpanExpr): string | null {
  if (expr.op === "param") {
    return expr.reg;
  }
  return null;
}

/**
 * Recognizes a linear span `scale * param(reg) + bias` with `scale >= 1` and `bias >= 0`,
 * such as `param("x1")`, `mul(param("x1"), const(8))`, or `add(mul(param("x1"), const(8)), const(16))`.
 */
function linearSpan(expr: SpanExpr): { reg: string; scale: number; bias: number } | null {
  if (expr.op === "param") {
    return { reg: expr.reg, scale: 1, bias: 0 };
  }
  if (expr.op === "mul") {
    if (expr.a.op === "param" && expr.b.op === "const" && expr.b.value >= 1 && expr.b.value <= MAX_WALK_COEFF) {
      return { reg: expr.a.reg, scale: expr.b.value, bias: 0 };
    }
    if (expr.b.op === "param" && expr.a.op === "const" && expr.a.value >= 1 && expr.a.value <= MAX_WALK_COEFF) {
      return { reg: expr.b.reg, scale: expr.a.value, bias: 0 };
    }
    return null;
  }
  if (expr.op === "add") {
    if (expr.b.op === "const" && expr.b.value >= 0) {
      const inner = linearSpan(expr.a);
      if (inner !== null && inner.bias + expr.b.value <= MAX_TRACKED) {
        return { reg: inner.reg, scale: inner.scale, bias: inner.bias + expr.b.value };
      }
    }
    if (expr.a.op === "const" && expr.a.value >= 0) {
      const inner = linearSpan(expr.b);
      if (inner !== null && inner.bias + expr.a.value <= MAX_TRACKED) {
        return { reg: inner.reg, scale: inner.scale, bias: inner.bias + expr.a.value };
      }
    }
    return null;
  }
  return null;
}

/**
 * The interval a span expression covers, given the declared ranges of the integer
 * parameters. Null means an operand has no bounded value, so the span cannot be used.
 */
export function spanInterval(
  expr: SpanExpr,
  ranges: readonly IntRange[],
  profile: LeafProfile,
): { lo: number; hi: number } | null {
  if (expr.op === "const") {
    if (expr.value < 0 || expr.value > MAX_TRACKED) {
      return null;
    }
    return { lo: expr.value, hi: expr.value };
  }
  if (expr.op === "param") {
    const range = findRange(ranges, expr.reg);
    if (range === null || range.lo < 0) {
      return null;
    }
    return { lo: range.lo, hi: range.hi };
  }
  const a = spanInterval(expr.a, ranges, profile);
  const b = spanInterval(expr.b, ranges, profile);
  if (a === null || b === null) {
    return null;
  }
  if (expr.op === "add") {
    const hi = a.hi + b.hi;
    if (hi > MAX_TRACKED) {
      return null;
    }
    return { lo: a.lo + b.lo, hi: hi };
  }
  if (expr.op === "sub") {
    const lo = a.lo - b.hi;
    if (lo < 0) {
      return null;
    }
    return { lo: lo, hi: a.hi - b.lo };
  }
  const hi = a.hi * b.hi;
  if (hi > MAX_TRACKED) {
    return null;
  }
  return { lo: a.lo * b.lo, hi: hi };
}

function isReadOnlyRegion(id: string): boolean {
  return READ_ONLY_REGIONS.indexOf(id) >= 0;
}

type PtrBinding = {
  reg: string;
  region: string;
  spanLo: number;
  spanHi: number;
  driver: string | null;
  spanScale: number;
  spanBias: number;
  writable: boolean;
  align: number;
  nullable: boolean;
};

/**
 * Builds the abstract state a routine enters with, from its contract.
 *
 * The length variable is the integer parameter the pointer spans are written in terms of.
 * One routine may name only one, because the domain keeps one pair of moving length
 * bounds; spans written as constants need none, and a region whose span is a constant is
 * checked against that constant. A pointer parameter with write access may not name a
 * region the profile keeps read-only.
 */
export function contractEntryState(contract: RoutineContract, profile: LeafProfile): ContractEntry {
  if (contract.target !== profile.target) {
    return {
      ok: false,
      violation: refuse(
        "contract-violation",
        null,
        "target architecture",
        `contract targets "${contract.target}", not "${profile.target}"`,
      ),
    };
  }
  const ranges: IntRange[] = [];
  const wideIntRegs: string[] = [];
  for (const param of contract.abi.params) {
    if (param.kind !== "int") {
      continue;
    }
    if (param.min < 0) {
      return {
        ok: false,
        violation: refuse(
          "contract-unsupported",
          null,
          "parameter range",
          `parameter ${param.name} (${param.reg}) may hold a negative value, which the integer domain does not track`,
        ),
      };
    }
    const range = paramRange(param, profile);
    if (range === null) {
      wideIntRegs.push(param.reg);
      continue;
    }
    if (range.lo > range.hi) {
      return {
        ok: false,
        violation: refuse(
          "contract-violation",
          null,
          "parameter range",
          `parameter ${param.name} (${param.reg}) min ${String(range.lo)} exceeds ${String(param.width)}-bit clamped max ${String(range.hi)}`,
        ),
      };
    }
    addIntRange(ranges, range);
  }

  const bindings: PtrBinding[] = [];
  const regions: RegionState[] = [];
  const lengthVars: string[] = [];
  for (const param of contract.abi.params) {
    if (param.kind !== "ptr" && param.kind !== "struct_ptr") {
      continue;
    }
    const writable = param.access !== "read";
    let region: string | null = null;
    for (const id of param.regions) {
      if (!writable || !isReadOnlyRegion(id)) {
        region = id;
        break;
      }
    }
    if (region === null) {
      return {
        ok: false,
        violation: refuse(
          "region-permission",
          null,
          "parameter regions",
          `parameter ${param.name} (${param.reg}) declares ${param.access} access only in read-only regions`,
        ),
      };
    }
    const span = spanInterval(param.span_bytes, ranges, profile);
    if (span === null) {
      return {
        ok: false,
        violation: refuse(
          "contract-unsupported",
          null,
          "parameter span",
          `the span of parameter ${param.name} (${param.reg}) has no bound in the tracked domain`,
        ),
      };
    }
    const lin = linearSpan(param.span_bytes);
    const driver = lin === null ? null : lin.reg;
    const spanScale = lin === null ? 1 : lin.scale;
    const spanBias = lin === null ? 0 : lin.bias;
    if (driver !== null && lengthVars.indexOf(driver) < 0) {
      if (lengthVars.length >= MAX_LENGTH_VARS) {
        return {
          ok: false,
          violation: refuse(
            "contract-unsupported",
            null,
            "length variables",
            `the contract names more than ${String(MAX_LENGTH_VARS)} length variables`,
          ),
        };
      }
      lengthVars.push(driver);
    }
    // `spanInterval` has already evaluated `"profile.max_input_bytes"` to `profile.maxInputBytes`
    // and bounded every span to `[0, MAX_TRACKED]`. Explicit larger constant or scaled spans
    // (such as lookup tables or NEON tile buffers) keep their declared upper bound.
    const spanHi = span.hi;
    bindings.push({
      reg: param.reg,
      region: region,
      spanLo: span.lo,
      spanHi: spanHi,
      driver: driver,
      spanScale: spanScale,
      spanBias: spanBias,
      writable: writable,
      align: param.align,
      nullable: param.nullable,
    });
  }

  const lengthVar = contractLengthVar(contract);
  let lengthRegion = "buf";
  let stateLo = 0;
  let stateHi = profile.maxInputBytes;
  if (lengthVar !== null) {
    const range = findRange(ranges, lengthVar);
    if (range === null) {
      return {
        ok: false,
        violation: refuse(
          "contract-unsupported",
          null,
          "length variable",
          `pointer spans name "${lengthVar}", which no integer parameter declares`,
        ),
      };
    }
    stateLo = range.lo;
    stateHi = range.hi;
  }

  for (const binding of bindings) {
    if (regions.length >= MAX_REGIONS) {
      return {
        ok: false,
        violation: refuse(
          "contract-unsupported",
          null,
          "regions",
          `the contract names more than ${String(MAX_REGIONS)} regions`,
        ),
      };
    }
    let regionId = binding.region;
    let used = false;
    for (const existing of regions) {
      if (existing.id === regionId) {
        used = true;
        break;
      }
    }
    if (used) {
      regionId = binding.region + "#" + binding.reg;
    }
    binding.region = regionId;
    const regEntry: RegionState = {
      id: regionId,
      lenLo: binding.spanLo,
      lenHi: binding.spanHi,
      writable: binding.writable,
      related: binding.driver !== null && binding.driver === lengthVar,
      drivers: binding.driver === null ? [] : [binding.driver],
      baseAlign: binding.align,
    };
    if (binding.spanScale !== 1) regEntry.spanScale = binding.spanScale;
    if (binding.spanBias !== 0) regEntry.spanBias = binding.spanBias;
    regions.push(regEntry);
    if (lengthVar !== null && binding.driver === lengthVar) {
      lengthRegion = binding.region;
    }
  }
  for (const region of regions) {
    if (region.lenLo > region.lenHi) {
      return {
        ok: false,
        violation: refuse(
          "contract-unsupported",
          null,
          "parameter spans",
          `the declarations for region "${region.id}" disagree: one span is empty`,
        ),
      };
    }
  }

  // A pinned constant block is validated here and checked directly by RIP-relative bounds
  // without merging its span into any pointer parameter's region.
  if (contract.rodata !== null && contract.rodata.bytes > 0) {
    if (contract.rodata.bytes > MAX_TRACKED) {
      return {
        ok: false,
        violation: refuse(
          "contract-unsupported",
          null,
          "rodata",
          `the pinned constant segment is ${String(contract.rodata.bytes)} bytes, past the tracked range`,
        ),
      };
    }
  }

  const arch = archById(profile.target) ?? DEFAULT_ARCH;
  const regs: RegVal[] = new Array<RegVal>(arch.gprCount);
  for (let i = 0; i < arch.gprCount; i++) {
    regs[i] = topVal();
  }
  for (const name of profile.calleeSaved) {
    const index = archGprIndex(arch, name);
    if (index >= 0) {
      regs[index] = { tag: "saved", origReg: index };
    }
  }
  for (const reg of wideIntRegs) {
    const index = archGprIndex(arch, reg);
    if (index < 0) {
      return {
        ok: false,
        violation: refuse(
          "contract-unsupported",
          null,
          "parameter registers",
          `parameter register "${reg}" is not a general-purpose register`,
        ),
      };
    }
    regs[index] = topVal();
  }
  for (const range of ranges) {
    const index = archGprIndex(arch, range.reg);
    if (index < 0) {
      return {
        ok: false,
        violation: refuse(
          "contract-unsupported",
          null,
          "parameter registers",
          `parameter register "${range.reg}" is not a general-purpose register`,
        ),
      };
    }
    if (range.reg === lengthVar) {
      regs[index] = intVal(range.lo, range.hi, 0, 0);
    } else {
      regs[index] = intVal(range.lo, range.hi, null, null);
    }
  }
  for (const binding of bindings) {
    const index = archGprIndex(arch, binding.reg);
    if (index < 0) {
      return {
        ok: false,
        violation: refuse(
          "contract-unsupported",
          null,
          "parameter registers",
          `parameter register "${binding.reg}" is not a general-purpose register`,
        ),
      };
    }
    let regAlign = 1;
    for (let ri = 0; ri < regions.length; ri++) {
      const r = regions[ri]!;
      if (r.id === binding.region) {
        regAlign = clampAlign(r.baseAlign);
        break;
      }
    }
    regs[index] = ptrVal(0, 0, null, binding.region, binding.nullable, undefined, undefined, MAX_ALIGN, regAlign);
  }

  return {
    ok: true,
    state: {
      regs: regs,
      lenLo: stateLo,
      lenHi: stateHi,
      lengthRegion: lengthRegion,
      regions: regions,
      frame: emptyFrame(
        contract.abi.stack_align === 16 ? defaultEntryStackResidue(arch.callReturnPushBytes) : "mod8_any",
      ),
      flags: null,
      written: noWritten(arch.gprCount),
    },
  };
}

function isWritableParam(contract: RoutineContract, reg: string): boolean {
  for (const param of contract.abi.params) {
    if (param.kind !== "ptr" && param.kind !== "struct_ptr") {
      continue;
    }
    if (param.reg === reg) {
      return param.access !== "read";
    }
  }
  return false;
}

function canonicalContractReg(arch: ArchDescriptor, written: string): string {
  const reg = archNormalizeReg(arch, written);
  if (arch.id === "linux-x86_64" && (reg.startsWith("ymm") || reg.startsWith("zmm"))) {
    const suffix = reg.slice(3);
    const num = Number(suffix);
    if (Number.isInteger(num) && num >= 0 && num < 32) {
      return "xmm" + String(num);
    }
  }
  return reg;
}

function checkOneWrittenReg(
  contract: RoutineContract,
  insn: DecodedInsn,
  profile: LeafProfile,
  arch: ArchDescriptor,
  written: string,
  fromCallee: boolean,
): Violation | null {
  const reg = canonicalContractReg(arch, written);
  if (reg === profile.stackReg) {
    return null;
  }
  if (reg === "flags") {
    if (contract.abi.preserves.indexOf("flags") >= 0) {
      return refuse(
        "preserved-register",
        insn,
        "preserved registers",
        fromCallee
          ? "call clobbers flags, which the contract declares in abi.preserves"
          : "modifies flags, which the contract declares in abi.preserves",
      );
    }
    return null;
  }
  if (arch.vectorRegs.indexOf(reg) >= 0 || arch.vectorRegsExt.indexOf(reg) >= 0) {
    if (contract.abi.preserves.indexOf(reg) >= 0) {
      return refuse(
        "preserved-register",
        insn,
        "preserved registers",
        `writes ${reg}, which the contract declares in abi.preserves`,
      );
    }
    if (contract.schema === "zerolang-contract-v2" && contract.abi.clobbers.indexOf(reg) < 0) {
      return refuse(
        "undeclared-write",
        insn,
        "clobbered registers",
        `writes ${reg}, which the contract does not declare in abi.clobbers`,
      );
    }
    return null;
  }
  if (arch.calleeSaved.indexOf(reg) >= 0) {
    return null;
  }
  if (contract.abi.clobbers.indexOf(reg) >= 0) {
    return null;
  }
  let declaredReturn = false;
  for (const ret of contract.abi.returns) {
    if (ret.reg === reg) {
      declaredReturn = true;
    }
  }
  if (declaredReturn) {
    return null;
  }
  if (contract.abi.preserves.indexOf(reg) >= 0) {
    return refuse(
      "preserved-register",
      insn,
      "preserved registers",
      fromCallee
        ? `call clobbers ${reg}, which the contract declares in abi.preserves`
        : `writes ${reg}, which the contract declares in abi.preserves`,
    );
  }
  return refuse(
    "undeclared-write",
    insn,
    "clobbered registers",
    fromCallee
      ? `call clobbers ${reg}, which the contract declares in neither abi.clobbers nor abi.returns`
      : `writes ${reg}, which the contract declares in neither abi.clobbers nor abi.returns`,
  );
}

/**
 * Checks the register discipline a contract declares over the whole body: nothing it
 * preserves may be written (directly or via a resolved callee), and every register it
 * writes must be a clobber or a declared return. A preserved callee-saved register is
 * written by the `push` that saves it, so it is left to the stack rules, which prove the
 * restore.
 */
export function checkContractRegisters(
  contract: RoutineContract,
  insns: readonly DecodedInsn[],
  profile: LeafProfile,
  callTargets: ReadonlyMap<number, CallTarget> | null = null,
): Violation | null {
  const arch = archById(profile.target) ?? DEFAULT_ARCH;
  for (const insn of insns) {
    if (insn.flagEffect !== "none" && contract.abi.preserves.indexOf("flags") >= 0) {
      return refuse(
        "preserved-register",
        insn,
        "preserved registers",
        "modifies flags, which the contract declares in abi.preserves",
      );
    }
    for (const written of insn.writesRegs) {
      const problem = checkOneWrittenReg(contract, insn, profile, arch, written, false);
      if (problem !== null) {
        return problem;
      }
    }
    if (insn.opClass === "call" && callTargets !== null) {
      const target = callTargets.get(insn.offset);
      if (target !== undefined) {
        for (const clobbered of target.contract.abi.clobbers) {
          const problem = checkOneWrittenReg(contract, insn, profile, arch, clobbered, true);
          if (problem !== null) {
            return problem;
          }
        }
        for (const ret of target.contract.abi.returns) {
          const problem = checkOneWrittenReg(contract, insn, profile, arch, ret.reg, true);
          if (problem !== null) {
            return problem;
          }
        }
      }
    }
  }
  return null;
}

function ptrWalkBounds(
  state: FlowState,
  value: PtrVal,
  related: boolean,
  scale: number = 1,
  bias: number = 0,
): { offLo: number; offHi: number; maxOffMinusLen: number | null } {
  let offLo = value.offLo;
  let offHi = value.offHi;
  let maxOffMinusLen =
    related && scale === 1 && value.maxOffMinusLen !== null ? value.maxOffMinusLen - bias : null;
  for (const walk of value.walks) {
    if (walk.lenScale > 0 && !related) {
      continue;
    }
    const index = walk.reg;
    if (index < 0 || index >= state.regs.length) {
      continue;
    }
    const counter = state.regs[index] as RegVal;
    if (!isInt(counter)) {
      continue;
    }
    const interval = evalWalkInterval(walk, counter, state.lenLo, state.lenHi);
    if (interval === null) {
      continue;
    }
    if (walk.coeff > 0) {
      if (related && walk.lenScale === scale) {
        const prod = walk.coeff * counter.lo;
        const rel = walk.sum - prod - bias;
        if (Number.isSafeInteger(prod) && Number.isSafeInteger(rel)) {
          if (maxOffMinusLen === null || rel < maxOffMinusLen) {
            maxOffMinusLen = rel;
          }
        }
      }
    } else {
      const m = -walk.coeff;
      if (related && walk.lenScale === 0 && m === scale && counter.maxMinusLen !== null) {
        const prod = m * counter.maxMinusLen;
        const rel = walk.sum + prod - bias;
        if (Number.isSafeInteger(prod) && Number.isSafeInteger(rel)) {
          if (maxOffMinusLen === null || rel < maxOffMinusLen) {
            maxOffMinusLen = rel;
          }
        }
      }
    }
    if (interval.lo > offLo) {
      offLo = interval.lo;
    }
    if (interval.hi < offHi) {
      offHi = interval.hi;
    }
  }
  return { offLo: offLo, offHi: offHi, maxOffMinusLen: maxOffMinusLen };
}

/**
 * The declared ranges, narrowed by what the path proves about each parameter register the
 * routine has not written. A span the leaf measures with a parameter therefore carries the
 * guard it has already passed: a return span bounded above at 64 bytes is a 64-byte span,
 * not the entry maximum. A register the routine has written keeps its declared range,
 * because the span the contract declares is written over the value the caller passed.
 */
function stateIntRanges(state: FlowState, contract: RoutineContract, profile: LeafProfile): IntRange[] {
  const arch = archById(profile.target) ?? DEFAULT_ARCH;
  const ranges: IntRange[] = [];
  for (const param of contract.abi.params) {
    const entry = paramRange(param, profile);
    if (entry === null || entry.lo < 0) {
      continue;
    }
    let lo = entry.lo;
    let hi = entry.hi;
    const index = archGprIndex(arch, param.reg);
    if (index >= 0 && index < state.written.length && !state.written[index]) {
      const value = state.regs[index] as RegVal;
      if (isInt(value)) {
        if (value.lo > lo) {
          lo = value.lo;
        }
        if (value.hi < hi) {
          hi = value.hi;
        }
      }
    }
    if (lo <= hi) {
      addIntRange(ranges, { reg: param.reg, lo: lo, hi: hi });
    }
  }
  return ranges;
}

function intParamEntryMin(contract: RoutineContract, reg: string): number | null {
  for (const param of contract.abi.params) {
    if (param.kind === "int" && param.reg === reg) {
      return param.min;
    }
  }
  return null;
}

/**
 * The contract's length variable: the driver of the first pointer parameter whose span is a
 * linear expression. The entry state measures every related region against this register, so
 * the return bounds (`max_param`, the `lenLo`/`maxMinusLen` proofs) must name it too: a bare
 * span could name a different register than the one the entry state counts, and a proof that
 * measures the length pair would then be read as a bound on that other parameter.
 */
function contractLengthVar(contract: RoutineContract): string | null {
  for (const param of contract.abi.params) {
    if (param.kind !== "ptr" && param.kind !== "struct_ptr") {
      continue;
    }
    const linear = linearSpan(param.span_bytes);
    if (linear !== null) {
      return linear.reg;
    }
  }
  return null;
}

function returnValue(state: FlowState, reg: string, arch: ArchDescriptor = DEFAULT_ARCH): RegVal {
  const index = archGprIndex(arch, reg);
  if (index < 0) {
    return topVal();
  }
  return state.regs[index] as RegVal;
}

function resolveParamReg(
  contract: RoutineContract,
  refReg: string,
  expectedKind: "int" | "ptr",
): string | null {
  for (let i = 0; i < contract.abi.params.length; i++) {
    const param = contract.abi.params[i]!;
    if (param.reg !== refReg) continue;
    if (expectedKind === "int" && param.kind === "int") return param.reg;
    if (expectedKind === "ptr" && (param.kind === "ptr" || param.kind === "struct_ptr")) return param.reg;
  }
  return null;
}

/**
 * Checks one declared return at a `ret`. An integer return with a non-negative range must
 * sit inside it, a pointer return inside the declared region and span, and an alias
 * return must still point where the parameter it aliases points.
 */
export function checkReturnValue(
  contract: RoutineContract,
  ret: ContractReturn,
  state: FlowState,
  insn: DecodedInsn,
  profile: LeafProfile,
): Violation | null {
  const shadowed = findShadowedParamRegister(contract);
  if (shadowed !== null) {
    return refuse(
      "contract-violation",
      insn,
      "parameter naming",
      `parameter ${shadowed.paramName} (${shadowed.paramReg}) shadows an architectural register name`,
    );
  }
  const arch = archById(profile.target) ?? DEFAULT_ARCH;
  if (ret.kind === "f32" || ret.kind === "f64" || ret.kind === "vec4f") {
    if (!profileAllowsVector(profile.id)) {
      return refuse(
        "return-value",
        insn,
        "return value",
        `return ${ret.name} (${ret.reg}) is a vector value, which profile "${profile.id}" does not admit`,
      );
    }
    return null;
  }
  const value = returnValue(state, ret.reg, arch);
  if (
    ret.kind === "ptr" &&
    ret.nullable &&
    value.tag === "int" &&
    value.lo === 0 &&
    value.hi === 0
  ) {
    return null;
  }
  if (value.tag === "top") {
    // A signed return that allows negative values (e.g. -1 / -EINVAL error sentinels)
    // produces wrapped/untracked values in the non-negative domain, so `top` stays lenient
    // here while named non-negative values below are strictly checked against declared max.
    if (ret.kind === "int" && ret.min < 0) {
      return null;
    }
    // An unknown 64-bit value only satisfies a full unsigned 64-bit return with no
    // parameter upper bound. Any bounded return (including 32-bit or profile.max_tracked)
    // must fail closed.
    if (
      ret.kind === "int" &&
      ret.width === 64 &&
      !ret.signed &&
      ret.min === 0 &&
      ret.max === "profile.max_u64" &&
      ret.max_param === undefined
    ) {
      return null;
    }
    return refuse(
      "return-value",
      insn,
      "return value",
      `return ${ret.name} (${ret.reg}) has no value the analysis can name`,
    );
  }
  if (ret.kind === "int") {
    // A pointer the analysis bound to a verified region is an address, and an address is an
    // unsigned 64-bit value: it satisfies a full-width unsigned integer return exactly as the
    // unknown 64-bit value above did, with a stronger fact behind it. A narrower return still
    // refuses it, because the address range is not inside the declared bound.
    let allDeclaredRegions = isPtr(value);
    if (allDeclaredRegions) {
      const candidateBases = ptrBases(value as PtrVal);
      for (let bi = 0; bi < candidateBases.length; bi++) {
        if (findRegionState(state, candidateBases[bi] as string) === null) {
          allDeclaredRegions = false;
          break;
        }
      }
    }
    if (
      allDeclaredRegions &&
      ret.width === 64 &&
      !ret.signed &&
      ret.min === 0 &&
      ret.max === "profile.max_u64" &&
      ret.max_param === undefined
    ) {
      return null;
    }
    if (!isInt(value)) {
      if (ret.min < 0) {
        return null;
      }
      return refuse(
        "return-value",
        insn,
        "return value",
        `return ${ret.name} (${ret.reg}) is declared an integer but holds something else`,
      );
    }
    const clamp = widthMax(ret.width);
    const declared = limitValue(ret.max, profile);
    const hi = declared < clamp ? declared : clamp;
    let outOfRange = false;
    let effectiveHi = value.hi;
    if (ret.signed && ret.min < 0 && ret.width < 64) {
      // Narrow signed returns (8/16/32-bit) can carry negative values as two's-complement
      // unsigned bit patterns inside [2^(W-1), 2^W - 1] in the non-negative domain.
      const signBit = Math.pow(2, ret.width - 1);
      const mod = Math.pow(2, ret.width);
      if (value.hi >= mod) {
        outOfRange = true;
      } else if (value.lo >= signBit) {
        const signedLo = value.lo - mod;
        const signedHi = value.hi - mod;
        outOfRange = signedLo < ret.min || signedHi > hi;
        effectiveHi = signedHi;
      } else if (value.hi >= signBit) {
        // Interval straddles the sign bit: non-negative half [value.lo, signBit - 1]
        // and negative half [-signBit, value.hi - mod].
        outOfRange = signBit - 1 > hi || -signBit < ret.min;
        effectiveHi = signBit - 1;
      } else {
        outOfRange = value.lo < ret.min || value.hi > hi;
      }
    } else {
      outOfRange = value.lo < ret.min || value.hi > hi;
    }
    if (outOfRange) {
      return refuse(
        "return-range-violation",
        insn,
        "return value",
        `return ${ret.name} (${ret.reg}) can be ${String(value.lo)}..${String(value.hi)}, outside the declared ${String(ret.min)}..${String(hi)}`,
      );
    }
    if (ret.max_param !== undefined) {
      const paramReg = resolveParamReg(contract, ret.max_param, "int");
      if (paramReg === null) {
        return refuse(
          "contract-violation",
          insn,
          "return value",
          `return ${ret.name} (${ret.reg}) max_param ${ret.max_param} does not reference a declared integer parameter register`,
        );
      }
      const paramMin = intParamEntryMin(contract, paramReg);
      const lengthVar = contractLengthVar(contract);
      const isLenParam = lengthVar !== null && lengthVar === paramReg;
      const provenByMin = paramMin !== null && paramMin >= 0 && effectiveHi <= paramMin;
      const provenByLenRel = isLenParam && (effectiveHi <= 0 || (value.maxMinusLen !== null && value.maxMinusLen <= 0));
      const provenByLenLo = isLenParam && effectiveHi <= state.lenLo;
      const paramPreserved = contract.abi.preserves.indexOf(paramReg) >= 0;
      const liveParam = paramPreserved ? returnValue(state, paramReg, arch) : topVal();
      const provenByLiveMin = isInt(liveParam) && effectiveHi <= liveParam.lo;
      if (!provenByMin && !provenByLenRel && !provenByLenLo && !provenByLiveMin) {
        return refuse(
          "return-range-violation",
          insn,
          "return value",
          `return ${ret.name} (${ret.reg}) is not proven <= max_param ${ret.max_param}`,
        );
      }
    }
    return null;
  }
  if (ret.kind !== "ptr" && ret.kind !== "ptr_alias") {
    return refuse(
      "return-value",
      insn,
      "return value",
      `return ${ret.name} (${ret.reg}) is a vector value, which the integer domain does not track`,
    );
  }
  if (!isPtr(value)) {
    return refuse(
      "return-value",
      insn,
      "return value",
      `return ${ret.name} (${ret.reg}) is declared a pointer but holds no proven pointer`,
    );
  }
  if (ret.kind === "ptr" && !ret.nullable && value.nullable) {
    return refuse(
      "return-value",
      insn,
      "return value",
      `return ${ret.name} (${ret.reg}) may be the null pointer, which the contract does not allow`,
    );
  }
  if (ret.kind === "ptr_alias") {
    const paramReg = resolveParamReg(contract, ret.same_as_param, "ptr");
    if (paramReg === null) {
      return refuse(
        "contract-violation",
        insn,
        "return value",
        `return ${ret.name} (${ret.reg}) same_as_param ${ret.same_as_param} does not reference a declared pointer parameter register`,
      );
    }
    const entry = contractEntryState(contract, profile);
    const aliased = entry.ok ? returnValue(entry.state, paramReg, arch) : topVal();
    if (
      !isPtr(aliased) ||
      ptrIsAmbiguous(value) ||
      ptrIsAmbiguous(aliased) ||
      aliased.base !== value.base ||
      (value.nullable && !aliased.nullable)
    ) {
      return refuse(
        "return-value",
        insn,
        "return value",
        `return ${ret.name} (${ret.reg}) must alias entry parameter ${ret.same_as_param}, which holds a different region, multiple candidate regions, or no region at all`,
      );
    }
    if (value.offLo !== 0 || value.offHi !== 0) {
      return refuse(
        "return-value",
        insn,
        "return value",
        `return ${ret.name} (${ret.reg}) points at offset ${String(value.offLo)}..${String(value.offHi)} of its region, not entry offset 0 of parameter ${ret.same_as_param}`,
      );
    }
    return null;
  }
  const ptrRet = ret as PtrReturn;
  const range = spanInterval(ptrRet.span_bytes, stateIntRanges(state, contract, profile), profile);
  if (range === null) {
    return refuse(
      "return-range-violation",
      insn,
      "return value",
      `return ${ret.name} (${ret.reg}) declares a span that cannot be bounded in the tracked domain`,
    );
  }
  const retSpanDriver = spanParam(ptrRet.span_bytes);
  const candidateBases = ptrBases(value);
  for (let bi = 0; bi < candidateBases.length; bi++) {
    const candidateBase = candidateBases[bi] as string;
    if (regionLogicalId(candidateBase) !== ptrRet.region) {
      return refuse(
        "return-range-violation",
        insn,
        "return value",
        `return ${ret.name} (${ret.reg}) points into "${candidateBase}", not the declared region "${ptrRet.region}"`,
      );
    }
    const region = regionLength(state, candidateBase, arch);
    if (region === null) {
      return refuse(
        "return-range-violation",
        insn,
        "return value",
        `return ${ret.name} (${ret.reg}) points into "${candidateBase}", which has no proven span`,
      );
    }
    const walked = ptrWalkBounds(state, value, region.related, region.scale, region.bias);
    if (walked.offLo < 0 || walked.offHi + range.hi > region.lenHi) {
      return refuse(
        "return-range-violation",
        insn,
        "return value",
        `return ${ret.name} (${ret.reg}) can point ${String(walked.offHi + range.hi)} bytes into a ${String(region.lenHi)}-byte region`,
      );
    }
    if (range.hi > 0) {
      const guardedByLenLo = walked.offHi + range.hi <= region.lenLo;
      const guardedByPtrRel =
        region.related &&
        walked.maxOffMinusLen !== null &&
        range.lo === range.hi &&
        walked.maxOffMinusLen + range.hi <= 0;
      const declared = findRegionState(state, candidateBase);
      const sameDriverAtZero =
        retSpanDriver !== null &&
        walked.offLo === 0 &&
        walked.offHi === 0 &&
        declared !== null &&
        declared.drivers.length === 1 &&
        declared.drivers[0] === retSpanDriver &&
        (declared.spanScale ?? 1) === 1 &&
        (declared.spanBias ?? 0) === 0;
      if (!guardedByLenLo && !guardedByPtrRel && !sameDriverAtZero) {
        return refuse(
          "return-range-violation",
          insn,
          "return value",
          `return ${ret.name} (${ret.reg}) does not prove a ${String(range.hi)}-byte readable span inside "${candidateBase}"`,
        );
      }
    }
  }
  return null;
}

/** Checks every return a contract declares, at one `ret`. */
export function checkContractReturns(
  contract: RoutineContract,
  state: FlowState,
  insn: DecodedInsn,
  profile: LeafProfile,
): Violation | null {
  for (const ret of contract.abi.returns) {
    const problem = checkReturnValue(contract, ret, state, insn, profile);
    if (problem !== null) {
      return problem;
    }
  }
  return null;
}

function callerAdmitsSideEffect(callerEffect: string, calleeEffect: string): boolean {
  if (calleeEffect === "pure") return true;
  if (callerEffect === calleeEffect) return true;
  if (callerEffect === "stateful_arena" && calleeEffect === "mem_write") return true;
  return false;
}

/**
 * Verifies that a tail-called callee's contract satisfies every obligation the caller's
 * own contract promises to its caller: side effects, preserved/clobbered registers, and
 * return postconditions.
 */
export function checkTailCallContractCompat(
  callerContract: RoutineContract,
  calleeContract: RoutineContract,
  postState: FlowState,
  insn: DecodedInsn,
  profile: LeafProfile,
): Violation | null {
  const arch = archById(profile.target) ?? DEFAULT_ARCH;
  if (!callerAdmitsSideEffect(callerContract.memory.side_effect_class, calleeContract.memory.side_effect_class)) {
    return refuse(
      "capability-denied",
      insn,
      "tail-call side-effect capability",
      `tail call to ${calleeContract.id}@${calleeContract.version} has side-effect class "${calleeContract.memory.side_effect_class}", which caller contract "${callerContract.memory.side_effect_class}" does not permit`,
    );
  }

  // Every register the callee clobbers or returns into is written before returning to the
  // caller's caller, so it must respect the caller contract's preserves/clobbers partition.
  const calleeWrites: string[] = [];
  for (const r of calleeContract.abi.clobbers) {
    if (calleeWrites.indexOf(r) < 0) calleeWrites.push(r);
  }
  for (const ret of calleeContract.abi.returns) {
    if (calleeWrites.indexOf(ret.reg) < 0) calleeWrites.push(ret.reg);
  }

  for (const written of calleeWrites) {
    if (written === profile.stackReg) {
      continue;
    }
    if (written === "flags") {
      if (callerContract.abi.preserves.indexOf("flags") >= 0) {
        return refuse(
          "preserved-register",
          insn,
          "tail-call preserved registers",
          `tail call to ${calleeContract.id}@${calleeContract.version} clobbers flags, which the caller contract declares in abi.preserves`,
        );
      }
      continue;
    }
    if (callerContract.abi.preserves.indexOf(written) >= 0) {
      return refuse(
        "preserved-register",
        insn,
        "tail-call preserved registers",
        `tail call to ${calleeContract.id}@${calleeContract.version} writes ${written}, which the caller contract declares in abi.preserves`,
      );
    }
    const normWritten = canonicalContractReg(arch, written);
    if (arch.vectorRegs.indexOf(normWritten) >= 0 || arch.vectorRegsExt.indexOf(normWritten) >= 0) {
      if (callerContract.schema === "zerolang-contract-v2" && callerContract.abi.clobbers.indexOf(written) < 0) {
        return refuse(
          "undeclared-write",
          insn,
          "tail-call clobbered registers",
          `tail call to ${calleeContract.id}@${calleeContract.version} writes ${written}, which the caller contract does not declare in abi.clobbers`,
        );
      }
      continue;
    }
    if (callerContract.abi.clobbers.indexOf(written) >= 0) {
      continue;
    }
    let declaredReturn = false;
    for (const ret of callerContract.abi.returns) {
      if (ret.reg === written) {
        declaredReturn = true;
        break;
      }
    }
    if (!declaredReturn) {
      return refuse(
        "undeclared-write",
        insn,
        "tail-call clobbered registers",
        `tail call to ${calleeContract.id}@${calleeContract.version} writes ${written}, which the caller contract declares in neither abi.clobbers nor abi.returns`,
      );
    }
  }

  for (const ret of callerContract.abi.returns) {
    if (ret.kind === "f32" || ret.kind === "f64" || ret.kind === "vec4f") {
      if (!profileAllowsVector(profile.id)) {
        return refuse(
          "return-value",
          insn,
          "tail-call return value",
          `return ${ret.name} (${ret.reg}) is a vector value, which profile "${profile.id}" does not admit`,
        );
      }
      if (calleeContract.abi.clobbers.indexOf(ret.reg) >= 0) {
        let matched = false;
        for (const cret of calleeContract.abi.returns) {
          if (cret.reg === ret.reg && cret.kind === ret.kind) {
            matched = true;
            break;
          }
        }
        if (!matched) {
          return refuse(
            "return-value",
            insn,
            "tail-call return value",
            `tail call to ${calleeContract.id}@${calleeContract.version} clobbers ${ret.reg} without returning a ${ret.kind} value there`,
          );
        }
      }
      continue;
    }
    const problem = checkReturnValue(callerContract, ret, postState, insn, profile);
    if (problem !== null) {
      return problem;
    }
  }

  return null;
}
