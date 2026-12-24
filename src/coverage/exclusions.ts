/**
 * Hardened byte- and CFG-pinned coverage exclusions (`coverage-exclusions.json`,
 * schema `zerolang-coverage-exclusions-v1`).
 *
 * Modeled on `src/audit/exceptions.ts` with anti-tamper guards:
 * - Bounded `O_NOFOLLOW` regular-file read
 * - 64-byte per-span cap and `max_exclusions` count cap (<= 256)
 * - Exact decoded instruction boundary alignment (no mid-instruction slicing, no overlaps)
 * - Exact `bytes_sha256` and `block_context_sha256` binding surrounding basic-block control flow
 * - Optional external `--exclusions-policy <path>` outside candidate control pinning `exclusions_digest`
 * - Execution disproves exclusion (`cov-exclusion-executed`)
 */
import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync } from "node:fs";

import {
  MAX_JSON_CHARS,
  asArr,
  asObj,
  asSafeInt,
  asString,
  objGet,
  parseJson,
  type JsonObject,
} from "../catalog/json.ts";
import {
  saturatingAdd,
  type BranchArmSpec,
  type CoverageMap,
  type CovRawFile,
  type CovRawInsnCount,
  type MappedBranch,
  type MappedInsn,
  type MappedRoutine,
} from "./types.ts";

export const COVERAGE_EXCLUSIONS_SCHEMA = "zerolang-coverage-exclusions-v1";
export const COVERAGE_EXCLUSIONS_POLICY_SCHEMA = "zerolang-coverage-exclusions-policy-v1";
export const MAX_EXCLUSION_SPAN_BYTES = 64;
export const MAX_EXCLUSIONS = 256;

export type CoverageExclusionEntry = {
  range_id: string;
  offset: number;
  length: number;
  bytes_sha256: string;
  block_context_sha256: string;
  reason: string;
  reviewer: string;
};

export type ValidatedExclusions = {
  digest: string;
  entries: CoverageExclusionEntry[];
  excludedInsnOffsets: ReadonlySet<number>;
  excludedByteCount: number;
  policyMaxExcludedBp: number | null;
};

export type ExclusionsLoadResult =
  | { ok: true; exclusions: ValidatedExclusions }
  | { ok: false; code: string; message: string };

const FILE_ALLOWED_KEYS: readonly string[] = ["schema", "max_exclusions", "entries"];
const ENTRY_ALLOWED_KEYS: readonly string[] = [
  "range_id",
  "offset",
  "length",
  "bytes_sha256",
  "block_context_sha256",
  "reason",
  "reviewer",
];
const POLICY_ALLOWED_KEYS: readonly string[] = [
  "schema",
  "exclusions_digest",
  "max_exclusions",
  "max_excluded_pct",
];

const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const BASE_READ_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG;
const REGULAR_READ_FLAGS: number = BASE_READ_FLAGS | O_NOFOLLOW_FLAG;

function checkAllowedKeys(obj: JsonObject, allowed: readonly string[], label: string): string | null {
  for (let i = 0; i < obj.keys.length; i++) {
    const k = obj.keys[i] as string;
    let found = false;
    for (let j = 0; j < allowed.length; j++) {
      if (allowed[j] === k) {
        found = true;
        break;
      }
    }
    if (!found) return label + " has unknown field '" + k + "'";
  }
  return null;
}

function isSha256Ref(s: string): boolean {
  if (!s.startsWith("sha256:") || s.length !== 71) return false;
  for (let i = 7; i < 71; i++) {
    const c = s.charCodeAt(i);
    const hex = (c >= 48 && c <= 57) || (c >= 97 && c <= 102);
    if (!hex) return false;
  }
  return true;
}

export function readBoundedNoFollow(
  path: string,
  label: string,
  noFollowFlag: number = O_NOFOLLOW_FLAG,
): { ok: true; text: string } | { ok: false; code: string; message: string } {
  if (noFollowFlag === 0) {
    try {
      if (lstatSync(path).isSymbolicLink()) {
        return {
          ok: false,
          code: "cov-exclusions-invalid",
          message: label + " must not be a symbolic link: " + path,
        };
      }
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        code: "cov-exclusions-invalid",
        message: "cannot read " + label + " " + path + ": " + detail,
      };
    }
  }
  let fd = -1;
  const openFlags: number =
    noFollowFlag === O_NOFOLLOW_FLAG ? REGULAR_READ_FLAGS : BASE_READ_FLAGS | noFollowFlag;
  try {
    fd = openSync(path, openFlags);
  } catch (err) {
    return {
      ok: false,
      code: "cov-exclusions-invalid",
      message: "cannot read " + label + " " + path + ": " + (err as Error).message,
    };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, code: "cov-exclusions-invalid", message: label + " is not a regular file: " + path };
    }
    const size: number = Number(st.size);
    if (size > MAX_JSON_CHARS) {
      return { ok: false, code: "cov-exclusions-invalid", message: label + " exceeds size cap: " + path };
    }
    const buf = Buffer.alloc(size);
    let offset = 0;
    while (offset < size) {
      const n = readSync(fd, buf, offset, size - offset, null);
      if (n <= 0) break;
      offset += n;
    }
    return { ok: true, text: buf.subarray(0, offset).toString("utf8") };
  } catch (err) {
    return {
      ok: false,
      code: "cov-exclusions-invalid",
      message: "cannot read " + label + " " + path + ": " + (err as Error).message,
    };
  } finally {
    try {
      closeSync(fd);
    } catch {
      // ignore close failure
    }
  }
}

/**
 * Computes the canonical `bytes_sha256` and `block_context_sha256` for an instruction-aligned
 * span `[offset, offset + length)` inside `routine`. Returns `null` if the span does not
 * align cleanly to decoded instruction boundaries.
 */
export function computeExclusionDigests(
  routine: MappedRoutine,
  offset: number,
  length: number,
): { bytes_sha256: string; block_context_sha256: string; insnImageOffsets: number[] } | null {
  if (offset < 0 || length < 1 || length > MAX_EXCLUSION_SPAN_BYTES) return null;
  const end = offset + length;

  let startIdx = -1;
  let endIdx = -1;
  for (let i = 0; i < routine.insns.length; i++) {
    const insn = routine.insns[i] as MappedInsn;
    if (insn.offset === offset) startIdx = i;
    if (insn.offset + insn.length === end) endIdx = i;
  }
  if (startIdx < 0 || endIdx < startIdx) return null;

  const byteChunks: Buffer[] = [];
  const insnImageOffsets: number[] = [];
  let spanCheck = 0;
  for (let i = startIdx; i <= endIdx; i++) {
    const insn = routine.insns[i] as MappedInsn;
    byteChunks.push(Buffer.from(insn.bytes_hex, "hex"));
    insnImageOffsets.push(insn.image_offset);
    spanCheck += insn.length;
  }
  if (spanCheck !== length) return null;

  const bytesHash = createHash("sha256");
  for (let i = 0; i < byteChunks.length; i++) {
    bytesHash.update(byteChunks[i] as Buffer);
  }
  const bytes_sha256 = "sha256:" + bytesHash.digest("hex");

  // Bind surrounding control-flow context: routine identity/bounds, immediate predecessor and
  // successor instructions, every instruction in the span, and every branch in the routine
  // whose site or target touches [startIdx - 1, endIdx + 1].
  const ctxHash = createHash("sha256");
  ctxHash.update("zerolang-exclusion-ctx-v1\n");
  ctxHash.update(
    routine.range_id + ":" + String(routine.file_offset) + ":" + String(routine.used_length) + "\n",
  );
  const ctxLo = startIdx > 0 ? startIdx - 1 : 0;
  const ctxHi = endIdx + 1 < routine.insns.length ? endIdx + 1 : routine.insns.length - 1;
  for (let i = ctxLo; i <= ctxHi; i++) {
    const insn = routine.insns[i] as MappedInsn;
    const tag = i < startIdx ? "PRE" : i > endIdx ? "POST" : "SPAN";
    ctxHash.update(tag + ":" + String(insn.offset) + ":" + insn.bytes_hex + "\n");
  }
  for (let i = 0; i < routine.branches.length; i++) {
    const br = routine.branches[i] as MappedBranch;
    let touches = br.offset >= offset && br.offset < end;
    for (let k = 0; k < br.arms.length; k++) {
      const arm = br.arms[k] as BranchArmSpec;
      if (arm.target_offset !== null) {
        const local = arm.target_offset - routine.file_offset;
        if (local >= offset && local < end) touches = true;
      }
    }
    if (touches) {
      let armSpec = "";
      for (let k = 0; k < br.arms.length; k++) {
        const arm = br.arms[k] as BranchArmSpec;
        armSpec += (k > 0 ? "," : "") + String(arm.arm) + "=" + arm.kind + ":" + String(arm.target_offset ?? -1);
      }
      ctxHash.update("BR:" + String(br.offset) + ":" + armSpec + "\n");
    }
  }
  const block_context_sha256 = "sha256:" + ctxHash.digest("hex");

  return { bytes_sha256, block_context_sha256, insnImageOffsets };
}

/** Computes the canonical digest of a validated exclusions list. */
export function computeExclusionsDigest(entries: readonly CoverageExclusionEntry[]): string {
  const hash = createHash("sha256");
  hash.update(COVERAGE_EXCLUSIONS_SCHEMA + "\n");
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i] as CoverageExclusionEntry;
    hash.update(
      e.range_id +
        ":" +
        String(e.offset) +
        ":" +
        String(e.length) +
        ":" +
        e.bytes_sha256 +
        ":" +
        e.block_context_sha256 +
        ":" +
        e.reviewer +
        ":" +
        e.reason +
        "\n",
    );
  }
  return "sha256:" + hash.digest("hex");
}

function parsePctToBp(val: number): number | null {
  if (!Number.isFinite(val) || val < 0 || val > 100) return null;
  const bp = Math.round(val * 100);
  if (Math.abs(bp - val * 100) > 1e-6) return null;
  return bp;
}

/**
 * Loads, parses, and verifies `coverage-exclusions.json` against `map`, plus an optional
 * external `--exclusions-policy <path>` file outside candidate control.
 */
export function loadAndValidateExclusions(
  exclusionsPath: string,
  map: CoverageMap,
  options?: { policyPath?: string | null },
): ExclusionsLoadResult {
  const raw = readBoundedNoFollow(exclusionsPath, "exclusions file");
  if (raw.ok === false) return raw;

  const parsed = parseJson(raw.text);
  if (parsed.ok === false) {
    return { ok: false, code: "cov-exclusions-invalid", message: "invalid JSON in exclusions file: " + parsed.message };
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return { ok: false, code: "cov-exclusions-invalid", message: "exclusions root must be a JSON object" };
  }
  const rootKeyErr = checkAllowedKeys(root, FILE_ALLOWED_KEYS, "exclusions");
  if (rootKeyErr !== null) return { ok: false, code: "cov-exclusions-invalid", message: rootKeyErr };

  if (asString(objGet(root, "schema")) !== COVERAGE_EXCLUSIONS_SCHEMA) {
    return {
      ok: false,
      code: "cov-exclusions-invalid",
      message: "exclusions schema must be '" + COVERAGE_EXCLUSIONS_SCHEMA + "'",
    };
  }

  let effectiveCap = MAX_EXCLUSIONS;
  const capVal = objGet(root, "max_exclusions");
  if (capVal !== null) {
    const cap = asSafeInt(capVal);
    if (cap === null || cap < 0 || cap > MAX_EXCLUSIONS) {
      return {
        ok: false,
        code: "cov-exclusions-invalid",
        message: "max_exclusions must be an integer in 0.." + String(MAX_EXCLUSIONS),
      };
    }
    effectiveCap = cap;
  }

  const entriesArr = asArr(objGet(root, "entries"));
  if (entriesArr === null) {
    return { ok: false, code: "cov-exclusions-invalid", message: "exclusions entries must be an array" };
  }
  if (entriesArr.length > effectiveCap) {
    return {
      ok: false,
      code: "cov-exclusions-invalid",
      message: "exclusions count " + String(entriesArr.length) + " exceeds cap " + String(effectiveCap),
    };
  }

  const routinesById = new Map<string, MappedRoutine>();
  for (let i = 0; i < map.routines.length; i++) {
    const r = map.routines[i] as MappedRoutine;
    routinesById.set(r.range_id, r);
  }

  const entries: CoverageExclusionEntry[] = [];
  const excludedInsnOffsets = new Set<number>();
  let excludedByteCount = 0;

  for (let i = 0; i < entriesArr.length; i++) {
    const eo = asObj(entriesArr[i] ?? null);
    if (eo === null) {
      return { ok: false, code: "cov-exclusions-invalid", message: "entries[" + String(i) + "] must be an object" };
    }
    const eKeyErr = checkAllowedKeys(eo, ENTRY_ALLOWED_KEYS, "entries[" + String(i) + "]");
    if (eKeyErr !== null) return { ok: false, code: "cov-exclusions-invalid", message: eKeyErr };

    const range_id = asString(objGet(eo, "range_id"));
    const offset = asSafeInt(objGet(eo, "offset"));
    const length = asSafeInt(objGet(eo, "length"));
    const bytes_sha256 = asString(objGet(eo, "bytes_sha256"));
    const block_context_sha256 = asString(objGet(eo, "block_context_sha256"));
    const reason = asString(objGet(eo, "reason"));
    const reviewer = asString(objGet(eo, "reviewer"));

    if (
      range_id === null ||
      range_id.length === 0 ||
      offset === null ||
      offset < 0 ||
      length === null ||
      length < 1 ||
      length > MAX_EXCLUSION_SPAN_BYTES ||
      bytes_sha256 === null ||
      !isSha256Ref(bytes_sha256) ||
      block_context_sha256 === null ||
      !isSha256Ref(block_context_sha256) ||
      reason === null ||
      reason.trim().length === 0 ||
      reason.length > 512 ||
      reviewer === null ||
      reviewer.trim().length === 0 ||
      reviewer.length > 128
    ) {
      return {
        ok: false,
        code: "cov-exclusions-invalid",
        message: "entries[" + String(i) + "] has invalid or out-of-range fields (max span 64 bytes)",
      };
    }

    const routine = routinesById.get(range_id);
    if (routine === undefined) {
      return {
        ok: false,
        code: "cov-exclusion-drift",
        message: "entries[" + String(i) + "] references unknown range '" + range_id + "'",
      };
    }

    const expected = computeExclusionDigests(routine, offset, length);
    if (expected === null) {
      return {
        ok: false,
        code: "cov-exclusion-drift",
        message:
          "entries[" + String(i) + "] span [" + String(offset) + ", " + String(offset + length) +
          ") does not align to decoded instruction boundaries in " + range_id,
      };
    }
    if (expected.bytes_sha256 !== bytes_sha256) {
      return {
        ok: false,
        code: "cov-exclusion-drift",
        message: "entries[" + String(i) + "] bytes_sha256 does not match verified bytes in " + range_id,
      };
    }
    if (expected.block_context_sha256 !== block_context_sha256) {
      return {
        ok: false,
        code: "cov-exclusion-drift",
        message: "entries[" + String(i) + "] block_context_sha256 drifted from surrounding control flow in " + range_id,
      };
    }

    for (let j = 0; j < expected.insnImageOffsets.length; j++) {
      const imgOff = expected.insnImageOffsets[j] as number;
      if (excludedInsnOffsets.has(imgOff)) {
        return {
          ok: false,
          code: "cov-exclusions-invalid",
          message: "entries[" + String(i) + "] overlaps an earlier exclusion at image offset " + String(imgOff),
        };
      }
      excludedInsnOffsets.add(imgOff);
    }
    excludedByteCount += length;

    entries.push({
      range_id,
      offset,
      length,
      bytes_sha256,
      block_context_sha256,
      reason: reason.trim(),
      reviewer: reviewer.trim(),
    });
  }

  const digest = computeExclusionsDigest(entries);

  // Optional external policy check (outside candidate control).
  let policyMaxExcludedBp: number | null = null;
  const policyPath = options?.policyPath ?? null;
  if (policyPath !== null) {
    const rawPol = readBoundedNoFollow(policyPath, "exclusions policy");
    if (rawPol.ok === false) return rawPol;
    const parsedPol = parseJson(rawPol.text);
    if (parsedPol.ok === false) {
      return { ok: false, code: "cov-exclusions-invalid", message: "invalid JSON in exclusions policy: " + parsedPol.message };
    }
    const po = asObj(parsedPol.value);
    if (po === null) {
      return { ok: false, code: "cov-exclusions-invalid", message: "exclusions policy root must be an object" };
    }
    const pKeyErr = checkAllowedKeys(po, POLICY_ALLOWED_KEYS, "exclusions policy");
    if (pKeyErr !== null) return { ok: false, code: "cov-exclusions-invalid", message: pKeyErr };
    if (asString(objGet(po, "schema")) !== COVERAGE_EXCLUSIONS_POLICY_SCHEMA) {
      return {
        ok: false,
        code: "cov-exclusions-invalid",
        message: "exclusions policy schema must be '" + COVERAGE_EXCLUSIONS_POLICY_SCHEMA + "'",
      };
    }
    const pinnedDigest = asString(objGet(po, "exclusions_digest"));
    if (pinnedDigest === null || !isSha256Ref(pinnedDigest)) {
      return { ok: false, code: "cov-exclusions-invalid", message: "exclusions policy missing valid exclusions_digest" };
    }
    if (pinnedDigest !== digest) {
      return {
        ok: false,
        code: "cov-exclusion-policy-mismatch",
        message: "exclusions digest " + digest + " does not match policy pin " + pinnedDigest,
      };
    }
    const polCapVal = objGet(po, "max_exclusions");
    if (polCapVal !== null) {
      const polCap = asSafeInt(polCapVal);
      if (polCap === null || polCap < 0 || polCap > MAX_EXCLUSIONS) {
        return { ok: false, code: "cov-exclusions-invalid", message: "policy max_exclusions out of range" };
      }
      if (entries.length > polCap) {
        return {
          ok: false,
          code: "cov-exclusion-policy-mismatch",
          message: "exclusions count " + String(entries.length) + " exceeds policy cap " + String(polCap),
        };
      }
    }
    const polPctVal = objGet(po, "max_excluded_pct");
    if (polPctVal !== null) {
      if (polPctVal.kind !== "num") {
        return { ok: false, code: "cov-exclusions-invalid", message: "policy max_excluded_pct must be a number" };
      }
      const bp = parsePctToBp(polPctVal.value);
      if (bp === null) {
        return { ok: false, code: "cov-exclusions-invalid", message: "policy max_excluded_pct must be in 0..100" };
      }
      policyMaxExcludedBp = bp;
    }
  }

  return {
    ok: true,
    exclusions: {
      digest,
      entries,
      excludedInsnOffsets,
      excludedByteCount,
      policyMaxExcludedBp,
    },
  };
}

/**
 * Verifies that zero excluded instructions were dynamically executed by ANY evidence source
 * (passing tests or fuzzing), even when a gate only credits passing tests (`--gate-require-passing-tests`).
 * Any hit disproves a dead-code exclusion (`cov-exclusion-executed`); fuzz-only hits are reported
 * as a live-but-untested exclusion.
 */
export function checkExcludedNotExecuted(
  exclusions: ValidatedExclusions,
  counters: CovRawFile | null,
  _requirePassingTestsOnly: boolean,
): { ok: true } | { ok: false; code: string; message: string } {
  if (counters === null || exclusions.excludedInsnOffsets.size === 0) {
    return { ok: true };
  }
  for (let i = 0; i < counters.insns.length; i++) {
    const rec = counters.insns[i] as CovRawInsnCount;
    if (!exclusions.excludedInsnOffsets.has(rec.image_offset)) continue;
    const totalHits = saturatingAdd(rec.test_hits, rec.fuzz_hits).value;
    if (totalHits > 0) {
      if (rec.test_hits === 0 && rec.fuzz_hits > 0) {
        return {
          ok: false,
          code: "cov-exclusion-executed",
          message:
            "live-but-untested exclusion: excluded instruction at image offset " +
            String(rec.image_offset) +
            " was executed by fuzzing (" +
            String(rec.fuzz_hits) +
            " hit(s)) and cannot be excluded",
        };
      }
      return {
        ok: false,
        code: "cov-exclusion-executed",
        message:
          "excluded instruction at image offset " +
          String(rec.image_offset) +
          " executed " +
          String(totalHits) +
          " time(s), remove or update the stale exclusion",
      };
    }
  }
  for (let i = 0; i < counters.branches.length; i++) {
    const br = counters.branches[i]!;
    if (!exclusions.excludedInsnOffsets.has(br.image_offset)) continue;
    const totalBranchHits = saturatingAdd(br.test_hits, br.fuzz_hits).value;
    if (totalBranchHits > 0) {
      if (br.test_hits === 0 && br.fuzz_hits > 0) {
        return {
          ok: false,
          code: "cov-exclusion-executed",
          message:
            "live-but-untested exclusion: excluded branch at image offset " +
            String(br.image_offset) +
            " was executed by fuzzing (" +
            String(br.fuzz_hits) +
            " hit(s)) and cannot be excluded",
        };
      }
      return {
        ok: false,
        code: "cov-exclusion-executed",
        message:
          "excluded branch at image offset " +
          String(br.image_offset) +
          " executed " +
          String(totalBranchHits) +
          " time(s), remove or update the stale exclusion",
      };
    }
  }
  return { ok: true };
}
