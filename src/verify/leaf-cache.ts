/**
 * Authenticated `leaf-v1` verification cache helper for `verifyLeaf`.
 *
 * Two-tier soundness design:
 * - Step 1 (context-independent): inspects the already-decoded instructions (from PR 2A's
 *   `SpanDecodeMemo`). When a leaf has zero RIP-relative memory accesses, zero indirect jumps,
 *   zero `adr`/`adrp`/`br`, zero external calls or out-of-range tail jumps, and zero syscalls,
 *   its verification depends solely on `(verifier_fp, full_18_field_LeafProfile_digest, target,
 *   wordOrder, bytes_sha256)` — so unchanged sibling ranges in a multi-range ELF hit even
 *   when another range is edited.
 * - Step 2 (contextual): when a leaf uses calls, proved syscalls, or read-only data/jump tables
 *   (still requiring `waiverWindows === null`, `abiCtx === null`, `contract === null`), the key
 *   binds canonical tagged serializations of `CallContext`, `AllowedRangeSyscalls` (`Set`/`Map`),
 *   `codeVa`, `isPie`, and the payload records exact read-only byte slices `(va, len, sha256)`
 *   that are re-hashed and verified LIVE against `jumpTableCtx.roRegions` before accepting any hit.
 * - On every hit, `checkSourceTargets` still runs live when `source !== null`, and refusals
 *   or waived results (`waiverWindows !== null` or `waived.length > 0`) are never cached.
 */
import { createHash } from "node:crypto";

import type { ArchDescriptor } from "../arch/descriptor.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import { asArr, asObj, asSafeInt, asString, objGet, parseJson } from "../catalog/json.ts";
import type { LeafFacts } from "./bounds.ts";
import type { CallContext, CallTarget } from "./calls.ts";
import { computeVerifyCacheKey, type VerifyCacheCapability } from "./cache.ts";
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

/** Tagged canonical serialization of `CallContext` (length-prefixed so commas/delimiters never collide). */
export function serializeCallContext(callCtx: CallContext | null): string {
  if (callCtx === null) return "none";
  const targetParts: string[] = [];
  for (let i = 0; i < callCtx.targets.length; i++) {
    const t = callCtx.targets[i] as CallTarget;
    const cStr = sha256Text(JSON.stringify(t.contract));
    targetParts.push(
      "id=" +
        encodeStr(t.rangeId) +
        ";va=" +
        String(t.entryVa) +
        ";offs=" +
        encodeIntList(t.allowedOffsets) +
        ";callees=" +
        encodeStrList(t.callees) +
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
 * ineligible for caching (waivers, foreign ABI, explicit contract, or oversized RO regions).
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
): LeafCachePlan | null {
  const profDigest = computeLeafProfileDigest(profile);
  if (isContextIndependentLeaf(insns, byteLength)) {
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

  // Contextual leaf-v1: bind CallContext, AllowedRangeSyscalls, and JumpTableContext metadata,
  // and pin non-RX read-only slices for live validation on hit.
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
