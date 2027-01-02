/**
 * Authenticated `leaf-v1` verification cache helper for `verifyLeaf`.
 *
 * Two-tier soundness design (content-addressed incremental query keys following
 * Nix/Bazel action keys, Rust Salsa, and RFC 8785 canonical serialization):
 * - Step 1 (context-independent): inspects the already-decoded instructions (from PR 2A's
 *   `SpanDecodeMemo`). When `contract === null` and `abiCtx === null` and a leaf has zero
 *   RIP-relative memory accesses, zero indirect jumps, zero `adr`/`adrp`/`br`, zero external
 *   calls or out-of-range tail jumps, and zero syscalls, its verification depends solely on
 *   `(verifier_fp, full_18_field_LeafProfile_digest, target, wordOrder, bytes_sha256)` —
 *   so unchanged sibling ranges in a multi-range ELF hit even when another range is edited.
 * - Step 2 (contextual): when a leaf carries an explicit `RoutineContract`, a foreign ABI
 *   context (`abiCtx`), or uses calls, proved syscalls, or read-only data/jump tables
 *   (still requiring `waiverWindows === null`), the key binds canonical tagged UTF-16-lossless
 *   serializations of `RoutineContract`, `ForeignAbiVerifyContext`, `CallContext`,
 *   `AllowedRangeSyscalls` (`Set`/`Map`), `codeVa`, `isPie`, and the payload records exact
 *   read-only byte slices `(va, len, sha256)` that are re-hashed and verified LIVE against
 *   `jumpTableCtx.roRegions` before accepting any hit.
 * - On every hit, `checkSourceTargets` still runs live when `source !== null`, and refusals
 *   or waived results (`waiverWindows !== null` or `waived.length > 0`) are never cached.
 */
import { createHash } from "node:crypto";

import type { ArchDescriptor } from "../arch/descriptor.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import { asArr, asObj, asSafeInt, asString, objGet, parseJson } from "../catalog/json.ts";
import type {
  ContractParam,
  ContractReturn,
  IntLimit,
  RecursionMeasureExpr,
  RecursionSpec,
  RodataSpec,
  RoutineContract,
  SpanExpr,
  StepContract,
} from "../catalog/schema.ts";
import type { LeafFacts } from "./bounds.ts";
import type { ProvedRecursionEdgeWitness } from "./recursion.ts";
import type { CallContext, CallTarget } from "./calls.ts";
import { computeVerifyCacheKey, type VerifyCacheCapability } from "./cache.ts";
import {
  assertNever,
  type CallerStackSlot,
  type CallerStackWindow,
  type ForeignAbiVerifyContext,
  type RegionState,
  type RegVal,
  type Walk,
} from "./domain.ts";
import type { LeafProfile } from "./isa-profile.ts";
import type { JumpTableContext, RoDataRegion } from "./jump-tables.ts";
import type { WordOrder } from "./parse-hex.ts";
import type { AllowedRangeSyscalls } from "./syscalls.ts";

export type RoSlicePin = {
  readonly va: number;
  readonly len: number;
  readonly sha256: string;
};

export type CachedLeafPayload = {
  readonly facts: LeafFacts;
  readonly oracleName: string | null;
  readonly oracleChecked: number;
  readonly tailCallOffsets: readonly number[];
  readonly roSlices: readonly RoSlicePin[];
};

const MAX_RO_SLICE_BYTES = 64 * 1024;
const MAX_RO_SLICES = 32;

function sha256Text(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/**
 * Lossless UTF-16 code-unit hex encoding so embedded separators AND ill-formed Unicode
 * (such as lone surrogates `"\uD800"` vs replacement char `"\uFFFD"`) can never collide
 * when hashed as UTF-8.
 */
function encodeStr(s: string): string {
  const units: string[] = [];
  for (let i = 0; i < s.length; i++) {
    units.push(s.charCodeAt(i).toString(16).padStart(4, "0"));
  }
  return String(s.length) + ":" + units.join("");
}

function encodeStrList(items: readonly string[]): string {
  const encoded: string[] = [];
  for (let i = 0; i < items.length; i++) {
    encoded.push(encodeStr(items[i] as string));
  }
  return String(items.length) + "[" + encoded.join(",") + "]";
}

function encodeIntList(items: readonly number[]): string {
  return String(items.length) + "[" + items.join(",") + "]";
}

function sha256RegionSlice(region: RoDataRegion, startIdx: number, len: number): string {
  const buf = Buffer.allocUnsafe(len);
  for (let i = 0; i < len; i++) {
    buf[i] = (region.bytes[startIdx + i] as number) & 0xff;
  }
  return createHash("sha256").update(buf).digest("hex");
}

/**
 * Canonical SHA-256 digest of all 18 `LeafProfile` fields so any profile customization
 * (such as `maxLeafBytes`, `widenCap`, or register sets under the same `profile.id`)
 * produces a distinct cache key.
 */
export function computeLeafProfileDigest(profile: LeafProfile): string {
  const parts: string[] = [
    "id=" + encodeStr(profile.id),
    "target=" + encodeStr(profile.target),
    "abi=" + encodeStr(profile.abi),
    "maxLeafBytes=" + String(profile.maxLeafBytes),
    "maxInputBytes=" + String(profile.maxInputBytes),
    "maxStackBytes=" + String(profile.maxStackBytes),
    "maxFrameBytes=" + String(profile.maxFrameBytes),
    "maxLocalBytes=" + String(profile.maxLocalBytes),
    "redZoneBytes=" + String(profile.redZoneBytes),
    "widenCap=" + String(profile.widenCap),
    "allowedSideEffects=" + encodeStrList(profile.allowedSideEffects),
    "trapByte=" + String(profile.trapByte),
    "stackReg=" + encodeStr(profile.stackReg),
    "inputPointerReg=" + encodeStr(profile.inputPointerReg),
    "inputLengthReg=" + encodeStr(profile.inputLengthReg),
    "resultReg=" + encodeStr(profile.resultReg),
    "calleeSaved=" + encodeStrList(profile.calleeSaved),
    "calleeSavedSimd=" + encodeStrList(profile.calleeSavedSimd),
    "callerSaved=" + encodeStrList(profile.callerSaved),
  ];
  return sha256Text(parts.join(";"));
}

/**
 * Returns true when every decoded instruction is strictly self-contained inside `[0, byteLength)`:
 * zero RIP-relative memory accesses, zero indirect jumps, zero `adr`/`adrp`/`br`, zero external
 * calls or out-of-range tail jumps, and zero `syscall`/`svc` instructions.
 */
export function isContextIndependentLeaf(
  insns: readonly DecodedInsn[],
  byteLength: number,
): boolean {
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    if (
      insn.opClass === "call" ||
      insn.opClass === "jmp_indirect" ||
      insn.opClass === "syscall" ||
      insn.opClass === "adr" ||
      insn.opName === "adr" ||
      insn.opName === "adrp" ||
      insn.opName === "br"
    ) {
      return false;
    }
    if (insn.branchTarget !== null && (insn.branchTarget < 0 || insn.branchTarget >= byteLength)) {
      return false;
    }
    for (let r = 0; r < insn.readsRegs.length; r++) {
      if (insn.readsRegs[r] === "rip") {
        return false;
      }
    }
    for (let m = 0; m < insn.memAccess.length; m++) {
      const acc = insn.memAccess[m]!;
      if (acc.ripRelative || acc.base === "rip") {
        return false;
      }
    }
  }
  return true;
}

/** Tagged canonical serialization of `AllowedRangeSyscalls` (preserving `Set` and `Map` entries). */
export function serializeAllowedSyscalls(allowed: AllowedRangeSyscalls | null): string {
  if (allowed === null) return "none";
  const offsets: number[] = [];
  allowed.offsets.forEach((off: number) => {
    offsets.push(off);
  });
  offsets.sort((a, b) => a - b);

  const termOffsets: number[] = [];
  allowed.terminatingOffsets.forEach((off: number) => {
    termOffsets.push(off);
  });
  termOffsets.sort((a, b) => a - b);

  const namePairs: string[] = [];
  const nameOffsets: number[] = [];
  allowed.namesByOffset.forEach((_name: string, off: number) => {
    nameOffsets.push(off);
  });
  nameOffsets.sort((a, b) => a - b);
  for (let i = 0; i < nameOffsets.length; i++) {
    const off = nameOffsets[i] as number;
    const name = allowed.namesByOffset.get(off) ?? "";
    namePairs.push(String(off) + "=" + encodeStr(name));
  }
  return (
    "syscalls:off=" +
    encodeIntList(offsets) +
    ";term=" +
    encodeIntList(termOffsets) +
    ";names=" +
    encodeStrList(namePairs)
  );
}

function encodeNum(n: number): string {
  return n === 0 ? "0" : String(n);
}

function encodeIntLimit(limit: IntLimit): string {
  return typeof limit === "number" ? "n:" + encodeNum(limit) : "s:" + encodeStr(limit);
}

function encodeSpanExpr(expr: SpanExpr): string {
  switch (expr.op) {
    case "const":
      return "c:" + encodeNum(expr.value);
    case "param":
      return "p:" + encodeStr(expr.reg);
    case "add":
      return "add(" + encodeSpanExpr(expr.a) + "," + encodeSpanExpr(expr.b) + ")";
    case "sub":
      return "sub(" + encodeSpanExpr(expr.a) + "," + encodeSpanExpr(expr.b) + ")";
    case "mul":
      return "mul(" + encodeSpanExpr(expr.a) + "," + encodeSpanExpr(expr.b) + ")";
    case "div_const":
      return "div_const(" + encodeSpanExpr(expr.a) + "," + encodeNum(expr.divisor) + ")";
    case "shr_const":
      return "shr_const(" + encodeSpanExpr(expr.a) + "," + encodeNum(expr.shift) + ")";
    case "min":
      return "min(" + encodeSpanExpr(expr.a) + "," + encodeSpanExpr(expr.b) + ")";
    case "max":
      return "max(" + encodeSpanExpr(expr.a) + "," + encodeSpanExpr(expr.b) + ")";
    case "align_up":
      return "align_up(" + encodeSpanExpr(expr.a) + "," + encodeNum(expr.align) + ")";
    default:
      return assertNever(expr);
  }
}

function encodeContractParam(param: ContractParam): string {
  switch (param.kind) {
    case "int":
      return (
        "int:" +
        encodeStr(param.reg) +
        "," +
        encodeStr(param.name) +
        "," +
        String(param.width) +
        "," +
        (param.signed ? "1" : "0") +
        "," +
        encodeNum(param.min) +
        "," +
        encodeIntLimit(param.max)
      );
    case "ptr":
      return (
        "ptr:" +
        encodeStr(param.reg) +
        "," +
        encodeStr(param.name) +
        "," +
        encodeStr(param.access) +
        "," +
        encodeStrList(param.regions) +
        "," +
        encodeSpanExpr(param.span_bytes) +
        "," +
        String(param.align) +
        "," +
        (param.nullable ? "1" : "0") +
        "," +
        (param.exact_rodata_digest === undefined ? "undef" : "s:" + encodeStr(param.exact_rodata_digest)) +
        "," +
        (param.no_capture === undefined ? "undef" : param.no_capture ? "1" : "0")
      );
    case "struct_ptr":
      return (
        "sptr:" +
        encodeStr(param.reg) +
        "," +
        encodeStr(param.name) +
        "," +
        encodeStr(param.struct_type) +
        "," +
        encodeStr(param.access) +
        "," +
        encodeStrList(param.regions) +
        "," +
        encodeSpanExpr(param.span_bytes) +
        "," +
        String(param.align) +
        "," +
        (param.nullable ? "1" : "0") +
        "," +
        (param.no_capture === undefined ? "undef" : param.no_capture ? "1" : "0")
      );
    case "f32":
    case "f64":
    case "vec4f":
      return (
        "flt:" +
        encodeStr(param.kind) +
        "," +
        encodeStr(param.reg) +
        "," +
        encodeStr(param.name) +
        "," +
        (param.finite_only === undefined ? "undef" : param.finite_only ? "1" : "0")
      );
    default:
      return assertNever(param);
  }
}

function encodeContractReturn(ret: ContractReturn): string {
  switch (ret.kind) {
    case "int":
      return (
        "int:" +
        encodeStr(ret.reg) +
        "," +
        encodeStr(ret.name) +
        "," +
        String(ret.width) +
        "," +
        (ret.signed ? "1" : "0") +
        "," +
        encodeNum(ret.min) +
        "," +
        encodeIntLimit(ret.max) +
        "," +
        (ret.max_param === undefined ? "undef" : "s:" + encodeStr(ret.max_param))
      );
    case "ptr":
      return (
        "ptr:" +
        encodeStr(ret.reg) +
        "," +
        encodeStr(ret.name) +
        "," +
        encodeStr(ret.region) +
        "," +
        encodeSpanExpr(ret.span_bytes) +
        "," +
        (ret.nullable ? "1" : "0")
      );
    case "ptr_alias":
      return "alias:" + encodeStr(ret.reg) + "," + encodeStr(ret.name) + "," + encodeStr(ret.same_as_param);
    case "f32":
    case "f64":
    case "vec4f":
      return (
        "flt:" +
        encodeStr(ret.kind) +
        "," +
        encodeStr(ret.reg) +
        "," +
        encodeStr(ret.name) +
        "," +
        (ret.finite_only === undefined ? "undef" : ret.finite_only ? "1" : "0")
      );
    default:
      return assertNever(ret);
  }
}

function encodeRodataSpec(ro: RodataSpec | null): string {
  if (ro === null) return "none";
  return (
    "ro:" +
    encodeStr(ro.sha256) +
    "," +
    encodeNum(ro.bytes) +
    "," +
    String(ro.align) +
    "," +
    (ro.pc_rel_offset === undefined ? "undef" : "n:" + encodeNum(ro.pc_rel_offset))
  );
}

function encodeStepContract(sc: StepContract | undefined): string {
  if (sc === undefined) return "undef";
  return (
    "step:" +
    encodeStr(sc.api_shape) +
    "," +
    encodeStr(sc.state_reg) +
    "," +
    encodeNum(sc.state_bytes) +
    "," +
    String(sc.state_align) +
    "," +
    encodeNum(sc.state_version)
  );
}

function encodeRecursionMeasureExpr(expr: RecursionMeasureExpr | undefined): string {
  if (expr === undefined) return "undef";
  return "expr:" + encodeStr(expr.op) + "," + encodeStr(expr.hi_reg) + "," + encodeStr(expr.lo_reg);
}

function encodeRecursionSpec(rec: RecursionSpec | undefined): string {
  if (rec === undefined) return "undef";
  return (
    "rec:" +
    (rec.measure_reg === undefined ? "undef" : "reg:" + encodeStr(rec.measure_reg)) +
    "," +
    encodeRecursionMeasureExpr(rec.measure_expr) +
    "," +
    encodeNum(rec.max_depth) +
    "," +
    (rec.frame_bytes === undefined ? "undef" : "fb:" + encodeNum(rec.frame_bytes))
  );
}

function encodeDisjointPairs(pairs: readonly [string, string][]): string {
  const encoded: string[] = [];
  for (let i = 0; i < pairs.length; i++) {
    const pair = pairs[i]!;
    encoded.push("(" + encodeStr(pair[0]) + "," + encodeStr(pair[1]) + ")");
  }
  return String(pairs.length) + "[" + encoded.join(",") + "]";
}

/**
 * Tagged, prefix-free, UTF-16-lossless canonical serialization of `RoutineContract`.
 * Covers every field of `RoutineContract` with exhaustive union handling so any contract
 * mutation (ABI params/returns, bounds, alignment, nullability, clobbers/preserves,
 * stack budget/align, recursion, rodata, memory effects, disjoint pairs, termination,
 * status ABI, or step contract) produces a distinct cache key.
 */
export function serializeRoutineContract(contract: RoutineContract | null): string {
  if (contract === null) return "none";
  const paramParts: string[] = [];
  for (let i = 0; i < contract.abi.params.length; i++) {
    paramParts.push(encodeContractParam(contract.abi.params[i]!));
  }
  const returnParts: string[] = [];
  for (let i = 0; i < contract.abi.returns.length; i++) {
    returnParts.push(encodeContractReturn(contract.abi.returns[i]!));
  }
  const parts: string[] = [
    "schema=" + encodeStr(contract.schema),
    "id=" + encodeStr(contract.id),
    "ver=" + encodeStr(contract.version),
    "target=" + encodeStr(contract.target),
    "prof=" + encodeStr(contract.isa_profile),
    "mode=" + encodeStr(contract.verification_mode),
    "sha=" + encodeStr(contract.code_sha256),
    "bytes=" + encodeNum(contract.code_bytes),
    "ro=" + encodeRodataSpec(contract.rodata),
    "entries=" + encodeIntList(contract.allowed_entry_offsets),
    "status=" + (contract.status_abi === undefined ? "undef" : "s:" + encodeStr(contract.status_abi)),
    "step=" + encodeStepContract(contract.step_contract),
    "params=" + String(paramParts.length) + "[" + paramParts.join(",") + "]",
    "returns=" + String(returnParts.length) + "[" + returnParts.join(",") + "]",
    "clobbers=" + encodeStrList(contract.abi.clobbers),
    "preserves=" + encodeStrList(contract.abi.preserves),
    "stack=" + encodeNum(contract.abi.stack_bytes),
    "salign=" + String(contract.abi.stack_align),
    "rec=" + encodeRecursionSpec(contract.abi.recursion),
    "fx=" + encodeStr(contract.memory.side_effect_class),
    "disjoint=" + encodeDisjointPairs(contract.memory.disjoint_pairs),
    "writes=" + (contract.memory.writes_only_declared_params ? "1" : "0"),
    "term=" + encodeStr(contract.termination.kind),
    "maxiter=" + (contract.termination.max_iterations === null ? "none" : "expr:" + encodeSpanExpr(contract.termination.max_iterations)),
  ];
  return "contract:" + parts.join(";");
}

function encodeWalk(w: Walk): string {
  return (
    encodeNum(w.reg) +
    "," +
    encodeNum(w.reg2) +
    "," +
    encodeNum(w.coeff) +
    "," +
    encodeNum(w.lenScale) +
    "," +
    encodeNum(w.sum)
  );
}

function encodeRegVal(val: RegVal): string {
  switch (val.tag) {
    case "ptr": {
      const walkParts: string[] = [];
      for (let i = 0; i < val.walks.length; i++) {
        walkParts.push(encodeWalk(val.walks[i]!));
      }
      return (
        "ptr:" +
        encodeStr(val.base) +
        "," +
        (val.bases === undefined ? "undef" : "b:" + encodeStrList(val.bases)) +
        "," +
        encodeNum(val.offLo) +
        "," +
        encodeNum(val.offHi) +
        "," +
        (val.maxOffMinusLen === null ? "none" : "n:" + encodeNum(val.maxOffMinusLen)) +
        "," +
        String(walkParts.length) +
        "[" +
        walkParts.join(";") +
        "]" +
        "," +
        (val.nullable ? "1" : "0") +
        "," +
        (val.align === undefined ? "undef" : "n:" + encodeNum(val.align)) +
        "," +
        (val.offAlign === undefined ? "undef" : "n:" + encodeNum(val.offAlign)) +
        "," +
        (val.absAlign === undefined ? "undef" : "n:" + encodeNum(val.absAlign))
      );
    }
    case "int":
      return (
        "int:" +
        encodeNum(val.lo) +
        "," +
        encodeNum(val.hi) +
        "," +
        (val.minMinusLen === null ? "none" : "n:" + encodeNum(val.minMinusLen)) +
        "," +
        (val.maxMinusLen === null ? "none" : "n:" + encodeNum(val.maxMinusLen)) +
        "," +
        (val.scaledMaxMinusLen === undefined
          ? "undef"
          : "sc:" + encodeNum(val.scaledMaxMinusLen.scale) + "," + encodeNum(val.scaledMaxMinusLen.max)) +
        "," +
        encodeNum(val.align) +
        "," +
        (val.nonZeroWidth === undefined ? "undef" : "n:" + String(val.nonZeroWidth)) +
        "," +
        (val.maxBitWidth === undefined ? "undef" : "n:" + encodeNum(val.maxBitWidth))
      );
    case "sint":
      return (
        "sint:" +
        String(val.width) +
        "," +
        encodeNum(val.lo) +
        "," +
        encodeNum(val.hi) +
        "," +
        encodeNum(val.align)
      );
    case "saved":
      return "saved:" + encodeNum(val.origReg);
    case "top":
      return (
        "top:" +
        (val.nonZeroWidth === undefined ? "undef" : "n:" + String(val.nonZeroWidth)) +
        "," +
        (val.maxBitWidth === undefined ? "undef" : "n:" + encodeNum(val.maxBitWidth))
      );
    default:
      return assertNever(val);
  }
}

function encodeRegionState(region: RegionState): string {
  return (
    "reg:" +
    encodeStr(region.id) +
    "," +
    encodeNum(region.lenLo) +
    "," +
    encodeNum(region.lenHi) +
    "," +
    (region.writable ? "1" : "0") +
    "," +
    (region.related ? "1" : "0") +
    "," +
    encodeStrList(region.drivers) +
    "," +
    encodeNum(region.baseAlign) +
    "," +
    (region.spanScale === undefined ? "undef" : "n:" + encodeNum(region.spanScale)) +
    "," +
    (region.spanBias === undefined ? "undef" : "n:" + encodeNum(region.spanBias)) +
    "," +
    (region.noCapture === true ? "1" : "0")
  );
}

function encodeCallerStackSlot(slot: CallerStackSlot): string {
  return (
    "slot:" +
    encodeNum(slot.offset) +
    "," +
    encodeNum(slot.size) +
    "," +
    encodeStr(slot.access) +
    "," +
    (slot.initialValue === undefined ? "undef" : "v:" + encodeRegVal(slot.initialValue))
  );
}

function encodeCallerStackWindow(cs: CallerStackWindow | null): string {
  if (cs === null) return "none";
  const slotParts: string[] = [];
  for (let i = 0; i < cs.slots.length; i++) {
    slotParts.push(encodeCallerStackSlot(cs.slots[i]!));
  }
  return (
    "cs:" +
    encodeNum(cs.forbiddenPrefixBytes) +
    "," +
    encodeNum(cs.windowBytes) +
    "," +
    String(slotParts.length) +
    "[" +
    slotParts.join(";") +
    "]"
  );
}

function compareUtf16(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Tagged, prefix-free, UTF-16-lossless canonical serialization of `ForeignAbiVerifyContext`.
 * Covers every ABI, signature, preserved-register, stack-residue, SIMD, red-zone, caller-stack,
 * entry-register (`ReadonlyMap` sorted deterministically by UTF-16 code-unit order), and
 * entry-region field so any ABI or signature change produces a distinct cache key.
 */
export function serializeForeignAbiContext(abiCtx: ForeignAbiVerifyContext | null): string {
  if (abiCtx === null) return "none";
  let entryRegsStr = "undef";
  if (abiCtx.entryRegs !== undefined) {
    const keys: string[] = [];
    abiCtx.entryRegs.forEach((_val: RegVal, key: string) => {
      keys.push(key);
    });
    keys.sort(compareUtf16);
    const pairs: string[] = [];
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i] as string;
      const v = abiCtx.entryRegs.get(k);
      if (v !== undefined) {
        pairs.push(encodeStr(k) + "=" + encodeRegVal(v));
      }
    }
    entryRegsStr = "m:" + String(pairs.length) + "[" + pairs.join(";") + "]";
  }
  let entryRegionsStr = "undef";
  if (abiCtx.entryRegions !== undefined) {
    const regParts: string[] = [];
    for (let i = 0; i < abiCtx.entryRegions.length; i++) {
      regParts.push(encodeRegionState(abiCtx.entryRegions[i]!));
    }
    entryRegionsStr = "r:" + String(regParts.length) + "[" + regParts.join(";") + "]";
  }
  const parts: string[] = [
    "abi=" + encodeStr(abiCtx.abiId),
    "target=" + encodeStr(abiCtx.target),
    "sig=" + (abiCtx.signatureId === null ? "none" : "s:" + encodeStr(abiCtx.signatureId)),
    "pres=" + encodeStrList(abiCtx.preservedRegs),
    "res=" + encodeStr(abiCtx.entryStackResidue),
    "xmm15=" + (abiCtx.requireXmm15ZeroAtRet === undefined ? "undef" : abiCtx.requireXmm15ZeroAtRet ? "1" : "0"),
    "simd=" + (abiCtx.preservedSimdRegs === undefined ? "undef" : "l:" + encodeStrList(abiCtx.preservedSimdRegs)),
    "rz=" + (abiCtx.redZoneBytes === undefined ? "undef" : "n:" + encodeNum(abiCtx.redZoneBytes)),
    "cs=" + encodeCallerStackWindow(abiCtx.callerStack),
    "eregs=" + entryRegsStr,
    "eregions=" + entryRegionsStr,
    "lenLo=" + (abiCtx.lenLo === undefined ? "undef" : "n:" + encodeNum(abiCtx.lenLo)),
    "lenHi=" + (abiCtx.lenHi === undefined ? "undef" : "n:" + encodeNum(abiCtx.lenHi)),
    "lenReg=" + (abiCtx.lenReg === undefined ? "undef" : "n:" + encodeNum(abiCtx.lenReg)),
  ];
  return "abi:" + parts.join(";");
}

/** Tagged canonical serialization of `CallContext` (length-prefixed so commas/delimiters never collide). */
export function serializeCallContext(callCtx: CallContext | null): string {
  if (callCtx === null) return "none";
  const targetParts: string[] = [];
  for (let i = 0; i < callCtx.targets.length; i++) {
    const t = callCtx.targets[i] as CallTarget;
    const cStr = sha256Text(serializeRoutineContract(t.contract));
    targetParts.push(
      "id=" +
        encodeStr(t.rangeId) +
        ";va=" +
        String(t.entryVa) +
        ";offs=" +
        encodeIntList(t.allowedOffsets) +
        ";callees=" +
        encodeStrList(t.callees) +
        (t.verifiedFormKeys !== undefined ? ";fks=" + encodeStrList(t.verifiedFormKeys) : "") +
        ";c=" +
        cStr,
    );
  }
  return (
    "calls:va=" +
    String(callCtx.callerVa) +
    ";range=" +
    encodeStr(callCtx.callerRangeId) +
    ";t=" +
    encodeStrList(targetParts)
  );
}

/**
 * Extracts exact read-only slices from `jumpTableCtx.roRegions`.
 * Returns `null` (skipping the cache fail-closed) if ANY RO region overlaps the routine's
 * code range `[codeVa, codeVa + byteLength)` (so outside-leaf bytes in an overlapping RO
 * region can never be silently dropped) or if RO regions exceed the slice budget.
 */
export function collectRoSlicePins(
  jumpTableCtx: JumpTableContext | null,
  byteLength: number,
): RoSlicePin[] | null {
  if (jumpTableCtx === null) return [];
  const codeStart = jumpTableCtx.codeVa;
  const codeEnd = codeStart + byteLength;
  const pins: RoSlicePin[] = [];
  let totalBytes = 0;

  for (let i = 0; i < jumpTableCtx.roRegions.length; i++) {
    const region = jumpTableCtx.roRegions[i] as RoDataRegion;
    const rStart = region.va;
    const rEnd = region.va + region.bytes.length;
    // Fail closed (skip cache) if any RO region overlaps the routine's code span.
    if (rStart < codeEnd && rEnd > codeStart) {
      return null;
    }
    if (region.bytes.length === 0) continue;
    totalBytes += region.bytes.length;
    if (pins.length >= MAX_RO_SLICES || totalBytes > MAX_RO_SLICE_BYTES) {
      return null;
    }
    pins.push({
      va: rStart,
      len: region.bytes.length,
      sha256: sha256RegionSlice(region, 0, region.bytes.length),
    });
  }
  pins.sort((a, b) => (a.va !== b.va ? a.va - b.va : a.len - b.len));
  return pins;
}

/**
 * Re-validates every recorded read-only slice LIVE against `jumpTableCtx.roRegions`.
 * Returns `false` if `jumpTableCtx` is absent or any recorded slice is missing or changed.
 */
export function validateRoSlicesLive(
  pins: readonly RoSlicePin[],
  jumpTableCtx: JumpTableContext | null,
): boolean {
  if (pins.length === 0) return true;
  if (jumpTableCtx === null) return false;
  for (let i = 0; i < pins.length; i++) {
    const pin = pins[i] as RoSlicePin;
    let matched = false;
    for (let r = 0; r < jumpTableCtx.roRegions.length; r++) {
      const region = jumpTableCtx.roRegions[r] as RoDataRegion;
      if (pin.va >= region.va && pin.va + pin.len <= region.va + region.bytes.length) {
        const startIdx = pin.va - region.va;
        if (sha256RegionSlice(region, startIdx, pin.len) === pin.sha256) {
          matched = true;
        }
        break;
      }
    }
    if (!matched) return false;
  }
  return true;
}

export type LeafCachePlan = {
  readonly key: string;
  readonly roSlices: readonly RoSlicePin[];
};

/**
 * Computes the `leaf-v1` cache lookup/store plan, or `null` when this verification is
 * ineligible for caching (overlapping or oversized RO regions).
 * Callers must still require `waiverWindows === null`.
 */
export function buildLeafCachePlan(
  verifyCache: VerifyCacheCapability,
  arch: ArchDescriptor,
  profile: LeafProfile,
  bytesSha256: string,
  byteLength: number,
  insns: readonly DecodedInsn[],
  wordOrder: WordOrder,
  callCtx: CallContext | null,
  jumpTableCtx: JumpTableContext | null,
  allowedSyscalls: AllowedRangeSyscalls | null,
  contract: RoutineContract | null = null,
  abiCtx: ForeignAbiVerifyContext | null = null,
): LeafCachePlan | null {
  const profDigest = computeLeafProfileDigest(profile);
  if (contract === null && abiCtx === null && isContextIndependentLeaf(insns, byteLength)) {
    const optionsDigest = sha256Text(
      "leaf-v1:ci\0profile:" + profDigest + "\0wordOrder:" + wordOrder,
    );
    const key = computeVerifyCacheKey({
      verifierFp: verifyCache.verifierFp,
      unit: "leaf-v1",
      toolVersion: verifyCache.toolVersion,
      target: arch.id,
      optionsDigest,
      inputDigest: bytesSha256,
    });
    return { key, roSlices: [] };
  }

  // Contextual leaf-v1: bind RoutineContract, ForeignAbiVerifyContext, CallContext,
  // AllowedRangeSyscalls, and JumpTableContext metadata, and pin non-RX read-only slices
  // for live validation on hit.
  const roSlices = collectRoSlicePins(jumpTableCtx, byteLength);
  if (roSlices === null) {
    return null;
  }
  const jtMeta =
    jumpTableCtx === null
      ? "jt:none"
      : "jt:va=" + String(jumpTableCtx.codeVa) + ":pie=" + (jumpTableCtx.isPie === true ? "1" : "0");
  const roPinTag = roSlices.map((p) => String(p.va) + ":" + String(p.len) + ":" + p.sha256).join(",");
  const optionsDigest = sha256Text(
    "leaf-v1:ctx\0profile:" +
      profDigest +
      "\0wordOrder:" +
      wordOrder +
      "\0" +
      serializeRoutineContract(contract) +
      "\0" +
      serializeForeignAbiContext(abiCtx) +
      "\0" +
      serializeCallContext(callCtx) +
      "\0" +
      serializeAllowedSyscalls(allowedSyscalls) +
      "\0" +
      jtMeta +
      "\0ro:" +
      roPinTag,
  );
  const key = computeVerifyCacheKey({
    verifierFp: verifyCache.verifierFp,
    unit: "leaf-v1",
    toolVersion: verifyCache.toolVersion,
    target: arch.id,
    optionsDigest,
    inputDigest: bytesSha256,
  });
  return { key, roSlices };
}

export function serializeCachedLeafPayload(payload: CachedLeafPayload): string {
  return JSON.stringify(payload);
}

export function parseCachedLeafPayload(raw: string): CachedLeafPayload | null {
  const parsed = parseJson(raw);
  if (!parsed.ok) return null;
  const root = asObj(parsed.value);
  if (root === null) return null;

  const factsVal = objGet(root, "facts");
  const factsObj = factsVal !== null ? asObj(factsVal) : null;
  if (factsObj === null) return null;

  const bytesV = objGet(factsObj, "bytes");
  const insnsV = objGet(factsObj, "instructions");
  const loopsV = objGet(factsObj, "loops");
  const stackV = objGet(factsObj, "stackBytes");
  const csV = objGet(factsObj, "calleeSavedUsed");
  const brV = objGet(factsObj, "branches");
  const callsV = objGet(factsObj, "calls");

  const bytes = bytesV !== null ? asSafeInt(bytesV) : null;
  const instructions = insnsV !== null ? asSafeInt(insnsV) : null;
  const loops = loopsV !== null ? asSafeInt(loopsV) : null;
  const stackBytes = stackV !== null ? asSafeInt(stackV) : null;
  const csArr = csV !== null ? asArr(csV) : null;
  const branches = brV !== null ? asSafeInt(brV) : null;
  const calls = callsV !== null ? asSafeInt(callsV) : null;

  if (
    bytes === null ||
    instructions === null ||
    loops === null ||
    stackBytes === null ||
    csArr === null ||
    branches === null ||
    calls === null
  ) {
    return null;
  }

  const calleeSavedUsed: string[] = [];
  for (let i = 0; i < csArr.length; i++) {
    const s = asString(csArr[i]!);
    if (s === null) return null;
    calleeSavedUsed.push(s);
  }

  const facts: LeafFacts = {
    bytes,
    instructions,
    loops,
    stackBytes,
    calleeSavedUsed,
    branches,
    calls,
  };

  const maxRecV = objGet(factsObj, "maxRecursionDepth");
  if (maxRecV !== null && maxRecV.kind !== "null") {
    const n = asSafeInt(maxRecV);
    if (n === null) return null;
    facts.maxRecursionDepth = n;
  }
  const jtV = objGet(factsObj, "jumpTables");
  if (jtV !== null && jtV.kind !== "null") {
    const n = asSafeInt(jtV);
    if (n === null) return null;
    facts.jumpTables = n;
  }
  const jttV = objGet(factsObj, "jumpTableTargets");
  if (jttV !== null && jttV.kind !== "null") {
    const arr = asArr(jttV);
    if (arr === null) return null;
    const targets: number[] = [];
    for (let i = 0; i < arr.length; i++) {
      const n = asSafeInt(arr[i]!);
      if (n === null) return null;
      targets.push(n);
    }
    facts.jumpTableTargets = targets;
  }
  const ownFrameV = objGet(factsObj, "ownFrameBytes");
  if (ownFrameV !== null && ownFrameV.kind !== "null") {
    const n = asSafeInt(ownFrameV);
    if (n === null || n < 0) return null;
    facts.ownFrameBytes = n;
  } else if (calls > 0) {
    // Fail closed on stale cache payloads that omitted ownFrameBytes for a calling leaf.
    return null;
  }
  const recWitV = objGet(factsObj, "recursionEdgeWitnesses");
  if (recWitV !== null && recWitV.kind !== "null") {
    const arr = asArr(recWitV);
    if (arr === null) return null;
    const witnesses: ProvedRecursionEdgeWitness[] = [];
    for (let i = 0; i < arr.length; i++) {
      const wObj = asObj(arr[i]!);
      if (wObj === null) return null;
      const targetRangeId = asString(objGet(wObj, "targetRangeId"));
      const kind = asString(objGet(wObj, "kind"));
      const measureId = asString(objGet(wObj, "measureId"));
      const rankDecrease = asSafeInt(objGet(wObj, "rankDecrease"));
      const callStackBytes = asSafeInt(objGet(wObj, "callStackBytes"));
      if (
        targetRangeId === null ||
        targetRangeId.length === 0 ||
        (kind !== "call" && kind !== "tail_call") ||
        measureId === null ||
        measureId.trim().length === 0 ||
        rankDecrease === null ||
        rankDecrease < 0 ||
        callStackBytes === null ||
        callStackBytes < 0
      ) {
        return null;
      }
      witnesses.push({
        targetRangeId,
        kind,
        measureId,
        rankDecrease,
        callStackBytes,
      });
    }
    facts.recursionEdgeWitnesses = witnesses;
  } else if (facts.maxRecursionDepth !== undefined && facts.maxRecursionDepth > 0) {
    // Fail closed on stale cache payloads that omitted proved recursion witnesses.
    return null;
  }

  const oracleNameV = objGet(root, "oracleName");
  let oracleName: string | null = null;
  if (oracleNameV !== null && oracleNameV.kind !== "null") {
    const s = asString(oracleNameV);
    if (s === null) return null;
    oracleName = s;
  }
  const oracleCheckedV = objGet(root, "oracleChecked");
  const oracleChecked = oracleCheckedV !== null ? asSafeInt(oracleCheckedV) : null;
  if (oracleChecked === null || oracleChecked < 0) return null;

  const tailV = objGet(root, "tailCallOffsets");
  const tailArr = tailV !== null ? asArr(tailV) : null;
  if (tailArr === null) return null;
  const tailCallOffsets: number[] = [];
  for (let i = 0; i < tailArr.length; i++) {
    const n = asSafeInt(tailArr[i]!);
    if (n === null) return null;
    tailCallOffsets.push(n);
  }

  const roV = objGet(root, "roSlices");
  const roArr = roV !== null ? asArr(roV) : null;
  if (roArr === null) return null;
  const roSlices: RoSlicePin[] = [];
  for (let i = 0; i < roArr.length; i++) {
    const item = asObj(roArr[i]!);
    if (item === null) return null;
    const vaV = objGet(item, "va");
    const lenV = objGet(item, "len");
    const shaV = objGet(item, "sha256");
    const va = vaV !== null ? asSafeInt(vaV) : null;
    const len = lenV !== null ? asSafeInt(lenV) : null;
    const sha256 = shaV !== null ? asString(shaV) : null;
    if (va === null || len === null || len < 0 || sha256 === null || sha256.length !== 64) {
      return null;
    }
    roSlices.push({ va, len, sha256 });
  }

  return {
    facts,
    oracleName,
    oracleChecked,
    tailCallOffsets,
    roSlices,
  };
}
