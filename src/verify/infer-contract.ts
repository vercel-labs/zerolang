/**
 * Fail-closed contract inference for machine-code routines.
 *
 * Infers a complete `zerolang-contract-v1` signature from decoded machine code:
 *   - live-in parameter registers (SysV x86-64 / AAPCS64 order),
 *   - pointer vs. integer parameter roles, read/write access, and default `(ptr, len)` or
 *     `(dst, src, len)` spans,
 *   - exact register `clobbers` and `preserves` partitions,
 *   - stack usage, stack alignment, side-effect class, and termination kind,
 *   - return register and proven return range.
 *
 * Authors may supply partial non-default overrides (for example, a fixed span, a custom
 * integer range, or a writable buffer region). Every inferred contract is validated against
 * `validateContract` and verified end-to-end by `verifyLeaf` before being returned.
 * Anything unprovable fails closed.
 */
import { createHash } from "node:crypto";

import { DEFAULT_ARCH, archById, archGprIndex, archNormalizeReg, type ArchDescriptor } from "../arch/descriptor.ts";
import { decodeForArch, profileVerdictForArch } from "../arch/dispatch.ts";
import type { DecodedInsn, MemAccess } from "../arch/insn.ts";
import { asArr, asObj, asSafeInt, asString, objGet, type JsonObject, type JsonValue } from "../catalog/json.ts";
import {
  validateContract,
  type IntLimit,
  type RegionId,
  type RoutineContract,
  type SideEffectClass,
  type SpanExpr,
  type TerminationKind,
} from "../catalog/schema.ts";
import { structureStates, type LeafFacts } from "./bounds.ts";
import { callWritesRegs, type CallContext, type CallTarget } from "./calls.ts";
import { buildCfg, dominates, type Cfg } from "./cfg.ts";
import { MAX_TRACKED, isInt, type FlowState, type ForeignAbiVerifyContext, type RegVal } from "./domain.ts";
import type { JumpTableContext } from "./jump-tables.ts";
import { verifyLeaf, type VerifyResult } from "./index.ts";
import { LEAF_PROFILE, type LeafProfile } from "./isa-profile.ts";

export type ContractOverrides = {
  id?: string;
  version?: string;
  params?: readonly JsonValue[];
  returns?: readonly JsonValue[];
  disjoint_pairs?: readonly [string, string][];
  side_effect_class?: SideEffectClass;
  stack_align?: 8 | 16;
};

export type InferContractOptions = {
  id?: string;
  version?: string;
  profile?: LeafProfile;
  callCtx?: CallContext | null;
  overrides?: ContractOverrides | null;
  jumpTableCtx?: JumpTableContext | null;
  abiCtx?: ForeignAbiVerifyContext | null;
};

export type InferContractResult =
  | {
      ok: true;
      code: "verified";
      message: string;
      contract: RoutineContract;
      facts: LeafFacts;
      oracle: VerifyResult["oracle"];
    }
  | {
      ok: false;
      code: string;
      message: string;
      offset: number | null;
      bytesHex: string | null;
    };

const X64_ARG_REGS: readonly string[] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
const ARM64_ARG_REGS: readonly string[] = ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"];

function sideEffectAdmits(declared: SideEffectClass, required: SideEffectClass): boolean {
  if (required === "pure") return true;
  if (declared === required) return true;
  if (declared === "stateful_arena" && required === "mem_write") return true;
  return false;
}

function joinSideEffect(a: SideEffectClass, b: SideEffectClass): SideEffectClass | null {
  if (sideEffectAdmits(a, b)) return a;
  if (sideEffectAdmits(b, a)) return b;
  return null;
}

function argRegsFor(arch: ArchDescriptor): readonly string[] {
  return arch.id === "linux-aarch64" ? ARM64_ARG_REGS : X64_ARG_REGS;
}

function sha256Hex(bytes: readonly number[]): string {
  const buf = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    buf[i] = bytes[i] as number;
  }
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

function isSelfZeroXor(arch: ArchDescriptor, insn: DecodedInsn, reg: string): boolean {
  return (
    insn.opName === "xor" &&
    insn.memAccess.length === 0 &&
    insn.dstReg !== null &&
    insn.srcReg !== null &&
    insn.dstReg === insn.srcReg &&
    archNormalizeReg(arch, insn.dstReg) === reg &&
    (insn.opWidth === 32 || insn.opWidth === 64)
  );
}

/**
 * Backward liveness analysis over `cfg` using a postorder (reverse of RPO) worklist with a
 * strict fail-closed work cap. Includes memory address base/index registers and resolved
 * callee parameter uses, and kills full-width writes and callee clobbers/returns.
 * Returns `null` if the worklist cap is exceeded (caller fails closed with `analysis-limit`).
 */
function computeLiveInGprs(
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  callTargets: ReadonlyMap<number, CallTarget>,
  tailCallTargets: ReadonlyMap<number, CallTarget>,
): Set<string> | null {
  const n = insns.length;
  const numGprs = arch.gpr64.length;
  const useMask: boolean[][] = [];
  const defMask: boolean[][] = [];
  const liveIn: boolean[][] = [];

  for (let i = 0; i < n; i++) {
    const u: boolean[] = [];
    const d: boolean[] = [];
    const li: boolean[] = [];
    for (let r = 0; r < numGprs; r++) {
      u.push(false);
      d.push(false);
      li.push(false);
    }
    const insn = insns[i] as DecodedInsn;
    for (let j = 0; j < insn.readsRegs.length; j++) {
      const reg = archNormalizeReg(arch, insn.readsRegs[j] as string);
      if (isSelfZeroXor(arch, insn, reg)) continue;
      const idx = archGprIndex(arch, reg);
      if (idx >= 0) u[idx] = true;
    }
    // Include memory address base/index registers (e.g. immediate stores `mov byte [rdi], 1`
    // whose destination pointer is otherwise unused!).
    for (let j = 0; j < insn.memAccess.length; j++) {
      const m = insn.memAccess[j]!;
      if (m.base !== null) {
        const bReg = archNormalizeReg(arch, m.base);
        if (bReg !== arch.stackReg) {
          const bIdx = archGprIndex(arch, bReg);
          if (bIdx >= 0) u[bIdx] = true;
        }
      }
      if (m.index !== null) {
        const iReg = archNormalizeReg(arch, m.index);
        if (iReg !== arch.stackReg) {
          const iIdx = archGprIndex(arch, iReg);
          if (iIdx >= 0) u[iIdx] = true;
        }
      }
    }
    for (let j = 0; j < insn.writesRegs.length; j++) {
      const reg = archNormalizeReg(arch, insn.writesRegs[j] as string);
      const idx = archGprIndex(arch, reg);
      // Only a full 32- or 64-bit write kills the previous register value.
      const kills = insn.opWidth === 32 || insn.opWidth === 64 || insn.dstSubReg === "full64" || insn.dstSubReg === "low32";
      if (idx >= 0 && kills) d[idx] = true;
    }
    // Include resolved callee parameter reads and clobber/return writes.
    const callee = insn.opClass === "call"
      ? callTargets.get(insn.offset)
      : insn.opClass === "jmp"
        ? tailCallTargets.get(insn.offset)
        : undefined;
    if (callee !== undefined) {
      const cParams = callee.contract.abi.params;
      for (let p = 0; p < cParams.length; p++) {
        const pReg = archNormalizeReg(arch, (cParams[p]!).reg);
        const pIdx = archGprIndex(arch, pReg);
        if (pIdx >= 0) u[pIdx] = true;
      }
      const cWrites = callWritesRegs(callee.contract);
      for (let w = 0; w < cWrites.length; w++) {
        const wReg = archNormalizeReg(arch, cWrites[w] as string);
        const wIdx = archGprIndex(arch, wReg);
        if (wIdx >= 0) d[wIdx] = true;
      }
    }
    useMask.push(u);
    defMask.push(d);
    liveIn.push(li);
  }

  // Worklist seeded in postorder (reverse of cfg.rpo: exits first, entry last) for O(V + E) convergence.
  const work: number[] = [];
  const inQueue: boolean[] = [];
  for (let i = 0; i < n; i++) inQueue.push(false);
  for (let k = cfg.rpo.length - 1; k >= 0; k--) {
    const node = cfg.rpo[k] as number;
    if (!inQueue[node]) {
      inQueue[node] = true;
      work.push(node);
    }
  }
  for (let i = n - 1; i >= 0; i--) {
    if (!inQueue[i]) {
      inQueue[i] = true;
      work.push(i);
    }
  }

  const maxWork = Math.max(256, n * 32);
  let steps = 0;
  let head = 0;
  while (head < work.length) {
    steps += 1;
    if (steps > maxWork) {
      return null;
    }
    const i = work[head] as number;
    head += 1;
    inQueue[i] = false;

    const li = liveIn[i] as boolean[];
    const u = useMask[i] as boolean[];
    const d = defMask[i] as boolean[];
    const succs = cfg.succ[i] as number[];
    let nodeChanged = false;
    for (let r = 0; r < numGprs; r++) {
      let outBit = false;
      for (let s = 0; s < succs.length; s++) {
        const sIn = liveIn[succs[s] as number] as boolean[];
        if (sIn[r] === true) {
          outBit = true;
          break;
        }
      }
      const nextIn = (u[r] === true) || (outBit && d[r] !== true);
      if (nextIn !== li[r]) {
        li[r] = nextIn;
        nodeChanged = true;
      }
    }
    if (nodeChanged) {
      const preds = cfg.pred[i] as number[];
      for (let p = 0; p < preds.length; p++) {
        const pred = preds[p] as number;
        if (!inQueue[pred]) {
          inQueue[pred] = true;
          work.push(pred);
        }
      }
    }
  }

  const out = new Set<string>();
  if (n > 0) {
    const entry = liveIn[0] as boolean[];
    for (let r = 0; r < numGprs; r++) {
      if (entry[r] === true) {
        out.add(arch.gpr64[r] as string);
      }
    }
  }
  return out;
}

type PtrUsage = {
  read: boolean;
  write: boolean;
  hasIndexed: boolean;
  maxConstEnd: number;
};

/**
 * Forward provenance tracking from each entry ABI parameter register to classify which
 * live-in parameters are dereferenced as memory bases (and whether they are read, written,
 * indexed, or fixed-offset).
 */
function analyzePtrUsage(
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  liveArgs: readonly string[],
  callTargets: ReadonlyMap<number, CallTarget>,
  tailCallTargets: ReadonlyMap<number, CallTarget>,
): Map<string, PtrUsage> | null {
  const n = insns.length;
  const numGprs = arch.gpr64.length;
  // Track which entry arg reg (index into liveArgs, or -1) each GPR may alias.
  const inOrigin: (number[] | null)[] = [];
  for (let i = 0; i < n; i++) inOrigin.push(null);

  const init: number[] = [];
  for (let r = 0; r < numGprs; r++) init.push(-1);
  for (let a = 0; a < liveArgs.length; a++) {
    const gIdx = archGprIndex(arch, liveArgs[a] as string);
    if (gIdx >= 0) init[gIdx] = a;
  }
  inOrigin[0] = init;

  const work: number[] = [0];
  const inQueue: boolean[] = [];
  for (let i = 0; i < n; i++) inQueue.push(false);
  inQueue[0] = true;
  const maxSteps = Math.max(256, n * 32);
  let steps = 0;
  let head = 0;
  while (head < work.length) {
    steps += 1;
    if (steps > maxSteps) {
      return null;
    }
    const idx = work[head] as number;
    head += 1;
    inQueue[idx] = false;
    const cur = inOrigin[idx] ?? null;
    if (cur === null) continue;
    const out = cur.slice();
    const insn = insns[idx] as DecodedInsn;

    const callee = insn.opClass === "call"
      ? callTargets.get(insn.offset)
      : insn.opClass === "jmp"
        ? tailCallTargets.get(insn.offset)
        : undefined;
    if (callee !== undefined) {
      const cWrites = callWritesRegs(callee.contract);
      for (let w = 0; w < cWrites.length; w++) {
        const d = archGprIndex(arch, archNormalizeReg(arch, cWrites[w] as string));
        if (d >= 0) out[d] = -1;
      }
    } else if (
      insn.opName === "mov" &&
      insn.memAccess.length === 0 &&
      insn.dstReg !== null &&
      insn.srcReg !== null &&
      insn.opWidth === 64
    ) {
      const d = archGprIndex(arch, archNormalizeReg(arch, insn.dstReg));
      const s = archGprIndex(arch, archNormalizeReg(arch, insn.srcReg));
      if (d >= 0) out[d] = s >= 0 ? (cur[s] as number) : -1;
    } else if (insn.opName === "lea" && insn.addr32 !== true && insn.dstReg !== null && insn.memAccess.length === 1) {
      const m = insn.memAccess[0]!;
      const d = archGprIndex(arch, archNormalizeReg(arch, insn.dstReg));
      if (d >= 0) {
        const b = m.base !== null ? archGprIndex(arch, archNormalizeReg(arch, m.base)) : -1;
        out[d] = b >= 0 ? (cur[b] as number) : -1;
      }
    } else if (
      (insn.opName === "add" || insn.opName === "sub" || insn.opName === "inc" || insn.opName === "dec") &&
      insn.dstReg !== null &&
      insn.memAccess.length === 0 &&
      insn.opWidth === 64
    ) {
      // Keep pointer origin across pointer arithmetic (`add rdi, 1`, `add rdi, rcx`).
    } else {
      for (let w = 0; w < insn.writesRegs.length; w++) {
        const d = archGprIndex(arch, archNormalizeReg(arch, insn.writesRegs[w] as string));
        if (d >= 0) out[d] = -1;
      }
    }

    const succs = cfg.succ[idx] as number[];
    for (let s = 0; s < succs.length; s++) {
      const to = succs[s] as number;
      const prev = inOrigin[to] ?? null;
      if (prev === null) {
        inOrigin[to] = out.slice();
        if (!inQueue[to]) {
          inQueue[to] = true;
          work.push(to);
        }
      } else {
        let changed = false;
        const merged = prev.slice();
        for (let r = 0; r < numGprs; r++) {
          if (merged[r] !== out[r] && merged[r] !== -2) {
            merged[r] = -2;
            changed = true;
          }
        }
        if (changed) {
          inOrigin[to] = merged;
          if (!inQueue[to]) {
            inQueue[to] = true;
            work.push(to);
          }
        }
      }
    }
  }

  const usage = new Map<string, PtrUsage>();
  for (let i = 0; i < n; i++) {
    const insn = insns[i] as DecodedInsn;
    if (insn.opName === "lea" || insn.opName === "push" || insn.opName === "pop") continue;
    const orig = inOrigin[i] ?? null;
    if (orig === null) continue;
    for (let mIdx = 0; mIdx < insn.memAccess.length; mIdx++) {
      const m = insn.memAccess[mIdx]!;
      if (m.base === null) continue;
      const bName = archNormalizeReg(arch, m.base);
      if (bName === arch.stackReg) continue;
      const bIdx = archGprIndex(arch, bName);
      const argIdx = bIdx >= 0 ? (orig[bIdx] as number) : -1;
      if (argIdx < 0) continue;
      const argName = liveArgs[argIdx] as string;
      let u = usage.get(argName);
      if (u === undefined) {
        u = { read: false, write: false, hasIndexed: false, maxConstEnd: 0 };
        usage.set(argName, u);
      }
      if (m.kind === "read" || m.kind === "readwrite") u.read = true;
      if (m.kind === "write" || m.kind === "readwrite") u.write = true;
      if (m.index !== null || bName !== argName) {
        u.hasIndexed = true;
      } else if (m.disp >= 0) {
        const end = m.disp + m.width;
        if (end > u.maxConstEnd) u.maxConstEnd = end;
      } else {
        u.hasIndexed = true;
      }
    }
  }
  return usage;
}

const MAX_OVERRIDE_ENTRIES = 64;

function isValidOverrideRegName(name: string): boolean {
  if (name.length < 2 || name.length > 6) return false;
  const first = name.charCodeAt(0);
  if (first < 97 || first > 122) return false; // 'a'..'z'
  for (let i = 1; i < name.length; i++) {
    const c = name.charCodeAt(i);
    const isLower = c >= 97 && c <= 122;
    const isDigit = c >= 48 && c <= 57;
    if (!isLower && !isDigit) return false;
  }
  return true;
}

function validateOverrideRegList(
  arr: readonly JsonValue[],
  fieldName: string,
): { ok: true } | { ok: false; message: string } {
  if (arr.length > MAX_OVERRIDE_ENTRIES) {
    return {
      ok: false,
      message: `${fieldName} has ${String(arr.length)} entries, above limit ${String(MAX_OVERRIDE_ENTRIES)}`,
    };
  }
  const seen = new Set<string>();
  for (let i = 0; i < arr.length; i++) {
    const item = asObj(arr[i] as JsonValue);
    if (item === null) {
      return { ok: false, message: `${fieldName}[${String(i)}] must be a JSON object` };
    }
    const reg = asString(objGet(item, "reg"));
    if (reg === null || !isValidOverrideRegName(reg)) {
      return { ok: false, message: `${fieldName}[${String(i)}].reg must be a valid register name` };
    }
    if (seen.has(reg)) {
      return { ok: false, message: `${fieldName} contains duplicate register "${reg}"` };
    }
    seen.add(reg);
  }
  return { ok: true };
}

/** Parses an optional JSON overrides document for `zero infer-contract --overrides`. */
export function parseContractOverrides(raw: JsonValue): { ok: true; overrides: ContractOverrides } | { ok: false; message: string } {
  const obj = asObj(raw);
  if (obj === null) {
    return { ok: false, message: "contract overrides must be a JSON object" };
  }
  const overrides: ContractOverrides = {};
  const idVal = objGet(obj, "id");
  if (idVal !== null) {
    const s = asString(idVal);
    if (s === null || s.length === 0) return { ok: false, message: "overrides.id must be a non-empty string" };
    overrides.id = s;
  }
  const verVal = objGet(obj, "version");
  if (verVal !== null) {
    const s = asString(verVal);
    if (s === null || s.length === 0) return { ok: false, message: "overrides.version must be a non-empty string" };
    overrides.version = s;
  }
  const paramsVal = objGet(obj, "params");
  if (paramsVal !== null) {
    const arr = asArr(paramsVal);
    if (arr === null) return { ok: false, message: "overrides.params must be an array" };
    const checked = validateOverrideRegList(arr, "overrides.params");
    if (checked.ok === false) return checked;
    overrides.params = arr;
  }
  const retsVal = objGet(obj, "returns");
  if (retsVal !== null) {
    const arr = asArr(retsVal);
    if (arr === null) return { ok: false, message: "overrides.returns must be an array" };
    const checked = validateOverrideRegList(arr, "overrides.returns");
    if (checked.ok === false) return checked;
    overrides.returns = arr;
  }
  const disjointVal = objGet(obj, "disjoint_pairs");
  if (disjointVal !== null) {
    const arr = asArr(disjointVal);
    if (arr === null) return { ok: false, message: "overrides.disjoint_pairs must be an array" };
    if (arr.length > MAX_OVERRIDE_ENTRIES) {
      return {
        ok: false,
        message: `overrides.disjoint_pairs has ${String(arr.length)} entries, above limit ${String(MAX_OVERRIDE_ENTRIES)}`,
      };
    }
    const pairs: [string, string][] = [];
    for (let i = 0; i < arr.length; i++) {
      const pairArr = asArr(arr[i] as JsonValue);
      if (pairArr === null || pairArr.length !== 2) {
        return { ok: false, message: `overrides.disjoint_pairs[${String(i)}] must be a 2-element array` };
      }
      const a = asString(pairArr[0] as JsonValue);
      const b = asString(pairArr[1] as JsonValue);
      if (a === null || b === null || !isValidOverrideRegName(a) || !isValidOverrideRegName(b)) {
        return { ok: false, message: `overrides.disjoint_pairs[${String(i)}] entries must be valid register names` };
      }
      pairs.push([a, b]);
    }
    overrides.disjoint_pairs = pairs;
  }
  const seVal = objGet(obj, "side_effect_class");
  if (seVal !== null) {
    const s = asString(seVal);
    if (s !== "pure" && s !== "mem_write" && s !== "stateful_arena") {
      return { ok: false, message: "overrides.side_effect_class must be pure, mem_write, or stateful_arena" };
    }
    overrides.side_effect_class = s;
  }
  const alignVal = objGet(obj, "stack_align");
  if (alignVal !== null) {
    const n = asSafeInt(alignVal);
    if (n !== 8 && n !== 16) {
      return { ok: false, message: "overrides.stack_align must be 8 or 16" };
    }
    overrides.stack_align = n;
  }
  return { ok: true, overrides };
}

function jNull(): JsonValue {
  return { kind: "null" };
}
function jBool(value: boolean): JsonValue {
  return { kind: "bool", value };
}
function jNum(value: number): JsonValue {
  return { kind: "num", value };
}
function jStr(value: string): JsonValue {
  return { kind: "str", value };
}
function jArr(items: JsonValue[]): JsonValue {
  return { kind: "arr", items };
}
function jObj(entries: readonly [string, JsonValue][]): JsonObject {
  const keys: string[] = [];
  const values: JsonValue[] = [];
  for (let i = 0; i < entries.length; i++) {
    const pair = entries[i] as [string, JsonValue];
    keys.push(pair[0]);
    values.push(pair[1]);
  }
  return { kind: "obj", keys, values };
}
function jCloneObj(obj: JsonObject): JsonObject {
  return { kind: "obj", keys: obj.keys.slice(), values: obj.values.slice() };
}
function jSetKey(obj: JsonObject, key: string, val: JsonValue): void {
  const idx = obj.keys.indexOf(key);
  if (idx >= 0) {
    obj.values[idx] = val;
  } else {
    obj.keys.push(key);
    obj.values.push(val);
  }
}
function jSpanExpr(span: SpanExpr): JsonValue {
  if (span.op === "const") {
    return jObj([["op", jStr("const")], ["value", jNum(span.value)]]);
  }
  if (span.op === "param") {
    return jObj([["op", jStr("param")], ["reg", jStr(span.reg)]]);
  }
  return jObj([["op", jStr(span.op)], ["a", jSpanExpr(span.a)], ["b", jSpanExpr(span.b)]]);
}
function jIntLimit(lim: IntLimit): JsonValue {
  return typeof lim === "number" ? jNum(lim) : jStr(lim);
}

function mergeJsonOverrides(
  inferred: readonly JsonObject[],
  overrides: readonly JsonValue[] | undefined,
): JsonObject[] {
  const out: JsonObject[] = [];
  const indexByReg = new Map<string, number>();
  for (let i = 0; i < inferred.length; i++) {
    const cloned = jCloneObj(inferred[i] as JsonObject);
    const reg = asString(objGet(cloned, "reg"));
    if (reg !== null) indexByReg.set(reg, out.length);
    out.push(cloned);
  }
  if (overrides === undefined) return out;
  for (let i = 0; i < overrides.length; i++) {
    const ovObj = asObj(overrides[i] as JsonValue);
    if (ovObj === null) continue;
    const reg = asString(objGet(ovObj, "reg"));
    if (reg === null || !isValidOverrideRegName(reg)) continue;
    const foundIdx = indexByReg.get(reg);
    const merged: JsonObject = foundIdx !== undefined ? jCloneObj(out[foundIdx] as JsonObject) : jObj([]);
    for (let k = 0; k < ovObj.keys.length; k++) {
      jSetKey(merged, ovObj.keys[k] as string, ovObj.values[k] as JsonValue);
    }
    if (foundIdx !== undefined) {
      out[foundIdx] = merged;
    } else {
      indexByReg.set(reg, out.length);
      out.push(merged);
    }
  }
  return out;
}

const MAX_ENTRY_OFFSETS_PER_TARGET = 256;

type IndexedCallTargets = {
  /** Exact allowed target VA (`entryVa + offset`) -> CallTarget for O(1) resolution. */
  byAllowedVa: Map<number, CallTarget>;
  /** Targets sorted by `entryVa` for O(log T) interior-entry diagnostics on misses. */
  sorted: CallTarget[];
};

type CallTargetIndexResult =
  | { ok: true; index: IndexedCallTargets }
  | { ok: false; code: string; message: string };

function buildCallTargetIndex(ctx: CallContext): CallTargetIndexResult {
  const byAllowedVa = new Map<number, CallTarget>();
  const sorted = ctx.targets.slice().sort((a, b) => a.entryVa - b.entryVa);
  for (let i = 0; i < sorted.length; i++) {
    const target = sorted[i] as CallTarget;
    const contractOffsets = target.contract.allowed_entry_offsets;
    if (
      target.allowedOffsets.length > MAX_ENTRY_OFFSETS_PER_TARGET ||
      contractOffsets.length > MAX_ENTRY_OFFSETS_PER_TARGET
    ) {
      return {
        ok: false,
        code: "analysis-limit",
        message:
          `call target ${target.rangeId} declares more than ${String(MAX_ENTRY_OFFSETS_PER_TARGET)} entry offsets`,
      };
    }
    const contractOffsetSet = new Set<number>();
    for (let j = 0; j < contractOffsets.length; j++) {
      contractOffsetSet.add(contractOffsets[j] as number);
    }
    for (let k = 0; k < target.allowedOffsets.length; k++) {
      const off = target.allowedOffsets[k] as number;
      if (off >= 0 && off < target.contract.code_bytes && contractOffsetSet.has(off)) {
        const va = target.entryVa + off;
        if (!byAllowedVa.has(va)) {
          byAllowedVa.set(va, target);
        }
      }
    }
  }
  return { ok: true, index: { byAllowedVa, sorted } };
}

function resolveCallTargetIndexed(
  insn: DecodedInsn,
  ctx: CallContext | null,
  index: IndexedCallTargets | null,
  kind: "call" | "tail-call",
): { ok: true; target: CallTarget } | { ok: false; code: string; message: string; offset: number; bytesHex: string } {
  const label = kind === "tail-call" ? "tail call" : "call";
  if (insn.branchTarget === null) {
    return {
      ok: false,
      code: "edge-out-of-range",
      message: `${label} instruction has no direct relative target`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
    };
  }
  if (ctx === null || index === null) {
    return {
      ok: false,
      code: "edge-out-of-range",
      message: `direct ${label} requires a pinned call-target table; standalone leaves have no callees`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
    };
  }
  const targetVa = ctx.callerVa + insn.branchTarget;
  const hit = index.byAllowedVa.get(targetVa);
  if (hit !== undefined) {
    if (hit.rangeId === ctx.callerRangeId) {
      return {
        ok: false,
        code: "call-cycle",
        message: `direct recursive ${label} to ${hit.rangeId} is not allowed`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
      };
    }
    return { ok: true, target: hit };
  }
  // O(log T) binary search to distinguish interior entry vs. out-of-range target.
  const sorted = index.sorted;
  let lo = 0;
  let hi = sorted.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const t = sorted[mid] as CallTarget;
    const end = t.entryVa + t.contract.code_bytes;
    if (targetVa < t.entryVa) {
      hi = mid - 1;
    } else if (targetVa >= end) {
      lo = mid + 1;
    } else {
      return {
        ok: false,
        code: "entry-into-interior",
        message: `${label} target VA 0x${targetVa.toString(16)} enters ${t.rangeId} at disallowed offset +${String(targetVa - t.entryVa)}`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
      };
    }
  }
  return {
    ok: false,
    code: "edge-out-of-range",
    message: `${label} target VA 0x${targetVa.toString(16)} does not match any pinned range in the profile`,
    offset: insn.offset,
    bytesHex: insn.bytesHex,
  };
}

/**
 * Infers a routine contract from raw machine-code bytes + optional non-default overrides,
 * validates it against `zerolang-contract-v1`, and proves it fail-closed with `verifyLeaf`.
 */
export function inferContract(
  bytes: readonly number[],
  options: InferContractOptions = {},
): InferContractResult {
  const profile: LeafProfile = options.profile ?? LEAF_PROFILE;
  const arch: ArchDescriptor = archById(profile.target) ?? DEFAULT_ARCH;
  const callCtx = options.callCtx ?? null;
  const overrides = options.overrides ?? null;

  // 0. Enforce leaf size gate BEFORE decoding or call-target resolution.
  if (bytes.length === 0) {
    return {
      ok: false,
      code: "undecodable",
      message: "the leaf contains no instructions",
      offset: null,
      bytesHex: null,
    };
  }
  if (bytes.length > profile.maxLeafBytes) {
    const label = profile.id === "zerolang-leaf-v1" ? "the v1 maximum" : "profile " + profile.id + " maximum";
    return {
      ok: false,
      code: "capacity-overflow",
      message: "leaf is " + String(bytes.length) + " bytes; " + label + " is " + String(profile.maxLeafBytes),
      offset: null,
      bytesHex: null,
    };
  }

  // 1. Decode and enforce ISA profile allowlist first.
  const decoded = decodeForArch(arch, bytes);
  if (decoded.ok === false) {
    return {
      ok: false,
      code: decoded.code,
      message: decoded.message,
      offset: decoded.offset,
      bytesHex: decoded.bytesHex,
    };
  }
  const insns = decoded.insns;
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    const verdict = profileVerdictForArch(arch, profile.id, insn);
    if (verdict.ok === false) {
      return {
        ok: false,
        code: verdict.code,
        message: verdict.message,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
      };
    }
  }

  const indexOf = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    indexOf.set((insns[i] as DecodedInsn).offset, i);
  }

  // Lazily build the address-indexed call-target lookup ONLY when the routine actually contains
  // a direct call or cross-range tail call, so call-free routines pay zero indexing cost.
  let callIndex: IndexedCallTargets | null = null;
  const ensureCallIndex = ():
    | { ok: true; index: IndexedCallTargets | null }
    | { ok: false; code: string; message: string } => {
    if (callCtx === null) return { ok: true, index: null };
    if (callIndex !== null) return { ok: true, index: callIndex };
    const builtIdx = buildCallTargetIndex(callCtx);
    if (builtIdx.ok === false) return builtIdx;
    callIndex = builtIdx.index;
    return { ok: true, index: callIndex };
  };
  const callTargets = new Map<number, CallTarget>();
  const tailCallTargets = new Map<number, CallTarget>();
  const tailCallOffsets = new Set<number>();
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    if (insn.opClass === "call") {
      const idxRes = ensureCallIndex();
      if (idxRes.ok === false) {
        return {
          ok: false,
          code: idxRes.code,
          message: idxRes.message,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
        };
      }
      const resolved = resolveCallTargetIndexed(insn, callCtx, idxRes.index, "call");
      if (resolved.ok === false) {
        return {
          ok: false,
          code: resolved.code,
          message: resolved.message,
          offset: resolved.offset,
          bytesHex: resolved.bytesHex,
        };
      }
      callTargets.set(insn.offset, resolved.target);
    } else if (
      insn.opClass === "jmp" &&
      insn.branchTarget !== null &&
      (insn.branchTarget < 0 || insn.branchTarget >= bytes.length) &&
      callCtx !== null
    ) {
      const idxRes = ensureCallIndex();
      if (idxRes.ok === false) {
        return {
          ok: false,
          code: idxRes.code,
          message: idxRes.message,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
        };
      }
      const resolved = resolveCallTargetIndexed(insn, callCtx, idxRes.index, "tail-call");
      if (resolved.ok === false) {
        return {
          ok: false,
          code: resolved.code,
          message: resolved.message,
          offset: resolved.offset,
          bytesHex: resolved.bytesHex,
        };
      }
      tailCallTargets.set(insn.offset, resolved.target);
      tailCallOffsets.add(insn.offset);
    }
  }

  const built = buildCfg(insns, indexOf, bytes.length, tailCallOffsets.size > 0 ? tailCallOffsets : null);
  if (built.ok === false) {
    return {
      ok: false,
      code: built.violation.code,
      message: built.violation.message,
      offset: built.violation.offset,
      bytesHex: built.violation.bytesHex,
    };
  }
  const cfg = built.cfg;
  const MAX_INFERRED_LOOPS = 256;
  if (cfg.loops.length > MAX_INFERRED_LOOPS) {
    return {
      ok: false,
      code: "analysis-limit",
      message:
        "routine contains " +
        String(cfg.loops.length) +
        " natural loops, exceeding inference cap " +
        String(MAX_INFERRED_LOOPS),
      offset: null,
      bytesHex: null,
    };
  }

  // 2. Compute live-in ABI parameters and classify pointers vs. integers.
  const liveIn = computeLiveInGprs(arch, insns, cfg, callTargets, tailCallTargets);
  if (liveIn === null) {
    return {
      ok: false,
      code: "analysis-limit",
      message: "backward liveness analysis exceeded work cap",
      offset: null,
      bytesHex: null,
    };
  }
  const argRegs = argRegsFor(arch);
  const liveArgs: string[] = [];
  for (let i = 0; i < argRegs.length; i++) {
    const r = argRegs[i] as string;
    if (liveIn.has(r)) liveArgs.push(r);
  }
  const ptrUsage = analyzePtrUsage(arch, insns, cfg, liveArgs, callTargets, tailCallTargets);
  if (ptrUsage === null) {
    return {
      ok: false,
      code: "analysis-limit",
      message: "pointer provenance analysis exceeded work cap",
      offset: null,
      bytesHex: null,
    };
  }

  // Pair pointers with length registers following standard `(ptr, len)` / `(dst, src, len)` conventions.
  const ptrArgs: string[] = [];
  const intArgs: string[] = [];
  for (let i = 0; i < liveArgs.length; i++) {
    const r = liveArgs[i] as string;
    if (ptrUsage.has(r)) ptrArgs.push(r);
    else intArgs.push(r);
  }

  const lengthRegForPtr = new Map<string, string>();
  const usedAsLength = new Set<string>();
  if (ptrArgs.length === 1 && intArgs.length >= 1) {
    const pReg = ptrArgs[0] as string;
    const pu = ptrUsage.get(pReg)!;
    // If the pointer is indexed or walked, bind it to the first integer parameter (e.g. rsi/x1).
    if (pu.hasIndexed || pu.maxConstEnd === 0) {
      const lenReg = intArgs[0] as string;
      lengthRegForPtr.set(pReg, lenReg);
      usedAsLength.add(lenReg);
    }
  } else if (ptrArgs.length === 2 && intArgs.length >= 1) {
    const p0 = ptrArgs[0] as string;
    const p1 = ptrArgs[1] as string;
    const lenReg = intArgs[0] as string;
    if (ptrUsage.get(p0)!.hasIndexed || ptrUsage.get(p0)!.maxConstEnd === 0) {
      lengthRegForPtr.set(p0, lenReg);
      usedAsLength.add(lenReg);
    }
    if (ptrUsage.get(p1)!.hasIndexed || ptrUsage.get(p1)!.maxConstEnd === 0) {
      lengthRegForPtr.set(p1, lenReg);
      usedAsLength.add(lenReg);
    }
  }

  const rawParams: JsonObject[] = [];
  let hasMemWrite = false;
  const disjointPairs: [string, string][] = [];
  if (ptrArgs.length === 2) {
    const u0 = ptrUsage.get(ptrArgs[0] as string)!;
    const u1 = ptrUsage.get(ptrArgs[1] as string)!;
    if (u0.write || u1.write) {
      disjointPairs.push([ptrArgs[0] as string, ptrArgs[1] as string]);
    }
  }

  for (let i = 0; i < liveArgs.length; i++) {
    const r = liveArgs[i] as string;
    const pu = ptrUsage.get(r);
    if (pu !== undefined) {
      const access = pu.write ? (pu.read ? "readwrite" : "write") : "read";
      if (pu.write) hasMemWrite = true;
      const regions: RegionId[] = pu.write ? ["scratch", "arena"] : ["buf"];
      const lenReg = lengthRegForPtr.get(r);
      let span: SpanExpr;
      if (lenReg !== undefined) {
        span = { op: "param", reg: lenReg };
      } else if (pu.maxConstEnd > 0) {
        span = { op: "const", value: pu.maxConstEnd };
      } else {
        span = { op: "const", value: 1 };
      }
      const regItems: JsonValue[] = [];
      for (let ri = 0; ri < regions.length; ri++) regItems.push(jStr(regions[ri] as string));
      rawParams.push(
        jObj([
          ["reg", jStr(r)],
          ["name", jStr(pu.write ? "dst" : ptrArgs.length > 1 ? "src" : "buf")],
          ["kind", jStr("ptr")],
          ["access", jStr(access)],
          ["regions", jArr(regItems)],
          ["span_bytes", jSpanExpr(span)],
          ["align", jNum(1)],
          ["nullable", jBool(false)],
        ]),
      );
    } else {
      const isLen = usedAsLength.has(r);
      const maxLim: IntLimit = isLen ? "profile.max_input_bytes" : "profile.max_u64";
      rawParams.push(
        jObj([
          ["reg", jStr(r)],
          ["name", jStr(isLen ? "len" : "arg_" + r)],
          ["kind", jStr("int")],
          ["width", jNum(64)],
          ["signed", jBool(false)],
          ["min", jNum(0)],
          ["max", jIntLimit(maxLim)],
        ]),
      );
    }
  }

  const finalParams = mergeJsonOverrides(rawParams, overrides?.params);

  // 3. Determine exact register clobbers & preserves partition (accounting for balanced
  //    callee-saved push/pop AND every resolved callee's clobbers, returns, flags, and writes).
  const writtenGprs = new Set<string>();
  const pushedRegs = new Set<string>();
  const poppedRegs = new Set<string>();
  let modifiesFlags = false;
  let hasCall = false;
  let inferredSideEffect: SideEffectClass = hasMemWrite ? "mem_write" : "pure";
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    if (insn.flagEffect !== "none") modifiesFlags = true;
    for (let mi = 0; mi < insn.memAccess.length; mi++) {
      const m = insn.memAccess[mi]!;
      if (m.kind !== "read") {
        const bReg = m.base !== null ? archNormalizeReg(arch, m.base) : null;
        if (bReg !== arch.stackReg) {
          hasMemWrite = true;
          const joinedMem = joinSideEffect(inferredSideEffect, "mem_write");
          if (joinedMem === null) {
            return {
              ok: false,
              code: "contract-inference-failed",
              message:
                'cannot combine side_effect_class "' +
                inferredSideEffect +
                '" with direct memory write ("mem_write")',
              offset: insn.offset,
              bytesHex: insn.bytesHex,
            };
          }
          inferredSideEffect = joinedMem;
        }
      }
    }
    const callee = insn.opClass === "call"
      ? callTargets.get(insn.offset)
      : insn.opClass === "jmp"
        ? tailCallTargets.get(insn.offset)
        : undefined;
    if (insn.opClass === "call") hasCall = true;
    if (callee !== undefined) {
      const cWrites = callWritesRegs(callee.contract);
      for (let cw = 0; cw < cWrites.length; cw++) {
        const reg = archNormalizeReg(arch, cWrites[cw] as string);
        if (archGprIndex(arch, reg) >= 0) {
          writtenGprs.add(reg);
        }
      }
      if (callee.contract.abi.clobbers.indexOf("flags") >= 0) {
        modifiesFlags = true;
      }
      const calleeEffect = callee.contract.memory.side_effect_class;
      if (calleeEffect !== "pure") {
        hasMemWrite = true;
      }
      const joinedCallee = joinSideEffect(inferredSideEffect, calleeEffect);
      if (joinedCallee === null) {
        return {
          ok: false,
          code: "contract-inference-failed",
          message:
            'cannot combine incompatible callee side_effect_class "' +
            inferredSideEffect +
            '" and "' +
            calleeEffect +
            '"',
          offset: insn.offset,
          bytesHex: insn.bytesHex,
        };
      }
      inferredSideEffect = joinedCallee;
    }
    if (insn.opName === "push" && insn.srcReg !== null) {
      pushedRegs.add(archNormalizeReg(arch, insn.srcReg));
      continue;
    }
    if (insn.opName === "pop" && insn.dstReg !== null) {
      poppedRegs.add(archNormalizeReg(arch, insn.dstReg));
      continue;
    }
    for (let w = 0; w < insn.writesRegs.length; w++) {
      const reg = archNormalizeReg(arch, insn.writesRegs[w] as string);
      if (archGprIndex(arch, reg) >= 0) {
        writtenGprs.add(reg);
      }
    }
  }

  const clobbers: string[] = [];
  const preserves: string[] = [];
  for (let r = 0; r < arch.gpr64.length; r++) {
    const reg = arch.gpr64[r] as string;
    if (reg === arch.stackReg) {
      preserves.push(reg);
      continue;
    }
    const isSavedCallee = profile.calleeSaved.indexOf(reg) >= 0 && pushedRegs.has(reg) && poppedRegs.has(reg);
    if (!writtenGprs.has(reg) || isSavedCallee) {
      preserves.push(reg);
    } else {
      clobbers.push(reg);
    }
  }
  if (modifiesFlags) clobbers.push("flags");
  else preserves.push("flags");

  // 4. Infer return register (`rax` / `x0` if written on any path; else empty returns).
  const resultReg = profile.resultReg;
  const rawReturns: JsonObject[] = [];
  if (writtenGprs.has(resultReg) || liveIn.has(resultReg)) {
    rawReturns.push(
      jObj([
        ["reg", jStr(resultReg)],
        ["name", jStr("result")],
        ["kind", jStr("int")],
        ["width", jNum(64)],
        ["signed", jBool(false)],
        ["min", jNum(0)],
        ["max", jStr("profile.max_u64")],
      ]),
    );
  }
  const finalReturns = mergeJsonOverrides(rawReturns, overrides?.returns);
  for (let i = 0; i < finalReturns.length; i++) {
    const r = asString(objGet(finalReturns[i] as JsonObject, "reg"));
    if (r !== null) {
      const pIdx = preserves.indexOf(r);
      if (pIdx >= 0) preserves.splice(pIdx, 1);
      if (clobbers.indexOf(r) < 0) clobbers.push(r);
    }
  }

  // 5. Infer termination kind & stack parameters.
  //    Defer loop-nesting classification until after `structureStates` (`certifyLoops`) rejects
  //    invalid loops, then classify nesting in linear O(sum |body|) time with a hard work budget.
  let termKind: TerminationKind = cfg.loops.length > 0 ? "bounded_loop" : "straight_line";

  if (
    overrides?.side_effect_class !== undefined &&
    !sideEffectAdmits(overrides.side_effect_class, inferredSideEffect)
  ) {
    return {
      ok: false,
      code: "contract-inference-failed",
      message:
        'override declares side_effect_class "' +
        overrides.side_effect_class +
        '", which is weaker than inferred "' +
        inferredSideEffect +
        '"',
      offset: null,
      bytesHex: null,
    };
  }
  const sideEffect: SideEffectClass = overrides?.side_effect_class ?? inferredSideEffect;
  let hasAligned16StackAccess = false;
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    if (insn.opClass === "lea") continue;
    for (let j = 0; j < insn.memAccess.length; j++) {
      const access = insn.memAccess[j] as MemAccess;
      if (
        !access.ripRelative &&
        access.base !== null &&
        archNormalizeReg(arch, access.base) === arch.stackReg &&
        (access.requiredAlign ?? 1) >= 16
      ) {
        hasAligned16StackAccess = true;
        break;
      }
    }
    if (hasAligned16StackAccess) break;
  }
  const stackAlign: 8 | 16 = overrides?.stack_align ?? (hasCall || hasAligned16StackAccess ? 16 : 8);
  const finalDisjoint = overrides?.disjoint_pairs !== undefined ? overrides.disjoint_pairs : disjointPairs;

  // Helper to assemble + validate a candidate contract with a given stack_bytes, returns, and proven max_iterations.
  const buildCandidate = (
    stackBytes: number,
    retList: readonly JsonObject[],
    maxIterationsValue: number | null,
  ): RoutineContract | string => {
    const clobItems: JsonValue[] = [];
    for (let i = 0; i < clobbers.length; i++) clobItems.push(jStr(clobbers[i] as string));
    const presItems: JsonValue[] = [];
    for (let i = 0; i < preserves.length; i++) presItems.push(jStr(preserves[i] as string));
    const paramItems: JsonValue[] = [];
    for (let i = 0; i < finalParams.length; i++) paramItems.push(finalParams[i] as JsonObject);
    const retItems: JsonValue[] = [];
    for (let i = 0; i < retList.length; i++) retItems.push(retList[i] as JsonObject);
    const disjItems: JsonValue[] = [];
    for (let i = 0; i < finalDisjoint.length; i++) {
      const pair = finalDisjoint[i] as [string, string];
      disjItems.push(jArr([jStr(pair[0]), jStr(pair[1])]));
    }
    const termObj =
      termKind === "straight_line"
        ? jObj([["kind", jStr("straight_line")]])
        : jObj([
            ["kind", jStr(termKind)],
            ["max_iterations", jObj([["op", jStr("const")], ["value", jNum(maxIterationsValue ?? profile.maxInputBytes)]])],
          ]);

    const rawDoc = jObj([
      ["schema", jStr("zerolang-contract-v1")],
      ["id", jStr(overrides?.id ?? options.id ?? "inferred/routine")],
      ["version", jStr(overrides?.version ?? options.version ?? "0.0.0")],
      ["target", jStr(arch.id)],
      ["isa_profile", jStr(profile.id)],
      ["verification_mode", jStr("self_verified")],
      ["code_sha256", jStr(sha256Hex(bytes))],
      ["code_bytes", jNum(bytes.length)],
      ["rodata", jNull()],
      ["allowed_entry_offsets", jArr([jNum(0)])],
      [
        "abi",
        jObj([
          ["params", jArr(paramItems)],
          ["returns", jArr(retItems)],
          ["clobbers", jArr(clobItems)],
          ["preserves", jArr(presItems)],
          ["stack_bytes", jNum(stackBytes)],
          ["stack_align", jNum(stackAlign)],
        ]),
      ],
      [
        "memory",
        jObj([
          ["side_effect_class", jStr(sideEffect)],
          ["disjoint_pairs", jArr(disjItems)],
          ["writes_only_declared_params", jBool(true)],
        ]),
      ],
      ["termination", termObj],
    ]);
    const val = validateContract(rawDoc);
    if (val.ok === false) {
      const first = val.errors[0];
      return first === undefined ? "inferred contract failed schema validation" : `${first.path}: ${first.message}`;
    }
    return val.value;
  };

  // First pass: validate with profile.maxStackBytes so we can solve flow states, compute exact
  // transitive stack depth, prove exact loop iteration bounds, and tighten return `[lo, hi]`!
  const initialCandidate = buildCandidate(profile.maxStackBytes, finalReturns, profile.maxInputBytes);
  if (typeof initialCandidate === "string") {
    return {
      ok: false,
      code: "contract-inference-failed",
      message: initialCandidate,
      offset: null,
      bytesHex: null,
    };
  }

  const solved = structureStates(insns, bytes.length, profile, callCtx, initialCandidate);
  if (solved.ok === false) {
    return {
      ok: false,
      code: solved.code,
      message: solved.message,
      offset: solved.offset,
      bytesHex: solved.bytesHex,
    };
  }

  const initialVerify = verifyLeaf(
    bytes,
    profile,
    callCtx,
    initialCandidate,
    null,
    "bytes",
    null,
    options.jumpTableCtx ?? null,
    options.abiCtx ?? null,
  );
  if (initialVerify.ok === false || initialVerify.facts === null) {
    return {
      ok: false,
      code: initialVerify.code,
      message: initialVerify.message,
      offset: initialVerify.offset,
      bytesHex: initialVerify.bytesHex,
    };
  }

  // Full worst-case stack depth: verifier's full stackBytes (including return addresses and
  // transitive callees), checked against every local frame and call/tail-call site!
  let maxFullStack = initialVerify.facts.stackBytes;
  for (let i = 0; i < insns.length; i++) {
    const fb = (solved.states[i] as FlowState).frame.frameAlloc;
    if (fb > maxFullStack) maxFullStack = fb;
    const insn = insns[i] as DecodedInsn;
    if (insn.opClass === "call") {
      const target = callTargets.get(insn.offset);
      if (target !== undefined) {
        const callDepth = fb + arch.callReturnPushBytes + target.contract.abi.stack_bytes;
        if (callDepth > maxFullStack) maxFullStack = callDepth;
      }
    } else if (insn.opClass === "jmp") {
      const target = tailCallTargets.get(insn.offset);
      if (target !== undefined) {
        const tailDepth = fb + target.contract.abi.stack_bytes;
        if (tailDepth > maxFullStack) maxFullStack = tailDepth;
      }
    }
  }
  const exactStackBytes = Math.ceil(maxFullStack / 8) * 8;
  if (exactStackBytes > profile.maxStackBytes) {
    return {
      ok: false,
      code: "stack-imbalance",
      message:
        "inferred worst-case stack " +
        String(exactStackBytes) +
        " bytes exceeds profile limit " +
        String(profile.maxStackBytes),
      offset: null,
      bytesHex: null,
    };
  }

  // Prove a sound finite `max_iterations` upper bound for every loop directly from the
  // converged flow states; never emit an unproven `profile.maxInputBytes` claim!
  let provenMaxIterations: number | null = null;
  if (cfg.loops.length > 0) {
    const headerBodies = new Map<number, Set<number>>();
    const headerBacks = new Map<number, Set<number>>();
    const MAX_LOOP_SCAN_WORK = 65536;
    let loopScanWork = 0;
    for (let li = 0; li < cfg.loops.length; li++) {
      const loop = cfg.loops[li]!;
      let bSet = headerBodies.get(loop.header);
      if (bSet === undefined) {
        bSet = new Set<number>();
        headerBodies.set(loop.header, bSet);
      }
      for (let bi = 0; bi < loop.body.length; bi++) {
        loopScanWork += 1;
        if (loopScanWork > MAX_LOOP_SCAN_WORK) {
          return {
            ok: false,
            code: "analysis-limit",
            message: "loop body analysis exceeded work budget",
            offset: null,
            bytesHex: null,
          };
        }
        bSet.add(loop.body[bi] as number);
      }
      let bkSet = headerBacks.get(loop.header);
      if (bkSet === undefined) {
        bkSet = new Set<number>();
        headerBacks.set(loop.header, bkSet);
      }
      for (let bi = 0; bi < loop.backs.length; bi++) bkSet.add(loop.backs[bi] as number);
    }

    // Linear O(sum |bodySet|) nesting check using headerBodies membership (never quadratic in |loops|).
    let nested = false;
    for (const [header, bodySet] of headerBodies.entries()) {
      for (const node of bodySet) {
        loopScanWork += 1;
        if (loopScanWork > MAX_LOOP_SCAN_WORK) {
          return {
            ok: false,
            code: "analysis-limit",
            message: "loop nesting analysis exceeded work budget",
            offset: null,
            bytesHex: null,
          };
        }
        if (node !== header && headerBodies.has(node)) {
          nested = true;
          break;
        }
      }
      if (nested) break;
    }
    if (nested) {
      termKind = "nested_bounded_loop";
    }

    const headerBounds = new Map<number, number>();
    for (const [header, bodySet] of headerBodies.entries()) {
      const backs = headerBacks.get(header) as Set<number>;
      let bestBound: number | null = null;
      for (let r = 0; r < arch.gpr64.length; r++) {
        const reg = arch.gpr64[r] as string;
        if (reg === arch.stackReg) continue;
        let writes = 0;
        let writeIdx = -1;
        let stepSign = 0;
        let minLo = Number.POSITIVE_INFINITY;
        let maxHi = -1;
        let ok = true;
        for (const bIdx of bodySet) {
          const bInsn = insns[bIdx] as DecodedInsn;
          const bSt = solved.states[bIdx] as FlowState;
          const rv = bSt.regs[r] as RegVal;
          if (!isInt(rv) || rv.lo < 0 || rv.hi > MAX_TRACKED) {
            ok = false;
            break;
          }
          if (rv.lo < minLo) minLo = rv.lo;
          if (rv.hi > maxHi) maxHi = rv.hi;
          // Any call inside the loop body whose callee clobbers or returns in `reg` disqualifies
          // `reg` as a pure monotone induction counter!
          if (bInsn.opClass === "call") {
            const callee = callTargets.get(bInsn.offset);
            if (callee === undefined) {
              ok = false;
              break;
            }
            const cWrites = callWritesRegs(callee.contract);
            let clobbered = false;
            for (let cw = 0; cw < cWrites.length; cw++) {
              if (archNormalizeReg(arch, cWrites[cw] as string) === reg) {
                clobbered = true;
                break;
              }
            }
            if (clobbered) {
              ok = false;
              break;
            }
          }
          let writesThis = false;
          for (let w = 0; w < bInsn.writesRegs.length; w++) {
            if (archNormalizeReg(arch, bInsn.writesRegs[w] as string) === reg) {
              writesThis = true;
              break;
            }
          }
          if (!writesThis) continue;
          writes += 1;
          writeIdx = bIdx;
          const fullWidth =
            (bInsn.opWidth === 32 && bInsn.dstSubReg === "low32") ||
            (bInsn.opWidth === 64 && bInsn.dstSubReg === "full64");
          if (!fullWidth) {
            ok = false;
            break;
          }
          if (bInsn.opName === "inc" || (bInsn.opName === "add" && bInsn.srcReg === null && bInsn.immediate !== null && bInsn.immediate > 0)) {
            const imm = bInsn.opName === "inc" ? 1 : (bInsn.immediate as number);
            const widthCap = bInsn.opWidth === 32 ? 0xffffffff : MAX_TRACKED;
            if (rv.hi + imm > widthCap) {
              ok = false;
              break;
            }
            stepSign = 1;
          } else if (bInsn.opName === "dec" || (bInsn.opName === "sub" && bInsn.srcReg === null && bInsn.immediate !== null && bInsn.immediate > 0)) {
            const imm = bInsn.opName === "dec" ? 1 : (bInsn.immediate as number);
            if (rv.lo < imm) {
              ok = false;
              break;
            }
            stepSign = -1;
          } else {
            ok = false;
            break;
          }
        }
        if (ok && writes === 1 && stepSign !== 0 && writeIdx >= 0 && minLo <= maxHi) {
          let domAll = true;
          for (const bk of backs) {
            if (!dominates(cfg, writeIdx, bk)) {
              domAll = false;
              break;
            }
          }
          if (domAll) {
            // +1 for initial header execution + (maxHi - minLo + 1) distinct counter values.
            const trips = maxHi - minLo + 1;
            if (bestBound === null || trips < bestBound) {
              bestBound = trips;
            }
          }
        }
      }
      if (bestBound === null) {
        return {
          ok: false,
          code: "contract-inference-failed",
          message: "cannot prove a sound finite max_iterations bound for loop at offset " + String((insns[header] as DecodedInsn).offset),
          offset: (insns[header] as DecodedInsn).offset,
          bytesHex: (insns[header] as DecodedInsn).bytesHex,
        };
      }
      headerBounds.set(header, bestBound);
    }

    let totalIters = 1;
    for (const bound of headerBounds.values()) {
      if (totalIters * bound > MAX_TRACKED) {
        return {
          ok: false,
          code: "contract-inference-failed",
          message: "proven loop iteration product exceeds MAX_TRACKED",
          offset: null,
          bytesHex: null,
        };
      }
      totalIters *= bound;
    }
    provenMaxIterations = totalIters;
  }

  const tightenedReturns: JsonObject[] = [];
  for (let i = 0; i < finalReturns.length; i++) tightenedReturns.push(jCloneObj(finalReturns[i] as JsonObject));
  if (overrides?.returns === undefined && tightenedReturns.length === 1) {
    const retObj = tightenedReturns[0] as JsonObject;
    const regName = asString(objGet(retObj, "reg"));
    const rIdx = regName !== null ? archGprIndex(arch, regName) : -1;
    if (rIdx >= 0) {
      let minLo = Number.POSITIVE_INFINITY;
      let maxHi = -1;
      let allBounded = true;
      let sawRet = false;
      for (let i = 0; i < insns.length; i++) {
        if ((insns[i] as DecodedInsn).opClass !== "ret") continue;
        sawRet = true;
        const rv = (solved.states[i] as FlowState).regs[rIdx] as RegVal;
        if (isInt(rv) && rv.lo >= 0) {
          if (rv.lo < minLo) minLo = rv.lo;
          if (rv.hi > maxHi) maxHi = rv.hi;
        } else {
          allBounded = false;
          break;
        }
      }
      if (sawRet && allBounded && minLo <= maxHi) {
        jSetKey(retObj, "min", jNum(minLo));
        jSetKey(retObj, "max", jNum(maxHi));
      }
    }
  }

  const finalCandidate = buildCandidate(exactStackBytes, tightenedReturns, provenMaxIterations);
  if (typeof finalCandidate === "string") {
    return {
      ok: false,
      code: "contract-inference-failed",
      message: finalCandidate,
      offset: null,
      bytesHex: null,
    };
  }

  // 6. Fail-closed verification: run full `verifyLeaf` (including independent second decoder)
  //    against the final inferred contract!
  const verified = verifyLeaf(
    bytes,
    profile,
    callCtx,
    finalCandidate,
    null,
    "bytes",
    null,
    options.jumpTableCtx ?? null,
    options.abiCtx ?? null,
  );
  if (verified.ok === false || verified.facts === null) {
    return {
      ok: false,
      code: verified.code,
      message: verified.message,
      offset: verified.offset,
      bytesHex: verified.bytesHex,
    };
  }

  return {
    ok: true,
    code: "verified",
    message: "inferred contract verified against machine code",
    contract: finalCandidate,
    facts: verified.facts,
    oracle: verified.oracle,
  };
}
