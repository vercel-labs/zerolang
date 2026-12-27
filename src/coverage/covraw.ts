/**
 * Canonical serialization, deterministic content-derived `run_id`, evaluator HMAC
 * sealing, and closed RFC 8259 parsing for `zerolang-covraw-v1` counter files.
 *
 * Every counter file pins its full `subject`, preserves separate `test_hits` and
 * `fuzz_hits` per instruction and branch arm, carries checked sums, and seals with
 * the external evaluator key (`src/receipt/key.ts`) on `direct` runs.
 */
import { createHash, createHmac, timingSafeEqual } from "node:crypto";

import {
  asArr,
  asBool,
  asObj,
  asSafeInt,
  asString,
  objGet,
  parseJson,
  type JsonObject,
} from "../catalog/json.ts";
import {
  COVRAW_SCHEMA,
  MAX_SAFE_COUNTER,
  saturatingAdd,
  type CoverageMap,
  type CoverageProvenance,
  type CoverageSubject,
  type CovRawBranchCount,
  type CovRawCheckedSums,
  type CovRawEntryCount,
  type CovRawFile,
  type CovRawInsnCount,
  type CovRawManifest,
  type CovRawPayload,
  type CovRawSeal,
  type SelectorMode,
} from "./types.ts";

export type CovRawParseResult =
  | { ok: true; file: CovRawFile }
  | { ok: false; code: string; message: string };

export type CovRawSealCheck =
  | { ok: true; digest: string }
  | { ok: false; code: string; message: string };

const SHA256_RE = /^sha256:[0-9a-f]{64}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;

function q(value: string): string {
  return JSON.stringify(value);
}

function n(value: number): string {
  if (!Number.isFinite(value)) {
    throw new Error("covraw contains a non-finite number");
  }
  return String(Math.trunc(value));
}

function optStr(value: string | null): string {
  return value === null ? "null" : q(value);
}

function optInt(value: number | null): string {
  return value === null ? "null" : n(value);
}

export function isSha256Digest(value: string): boolean {
  return SHA256_RE.test(value);
}

export function computeCheckedSums(
  insns: readonly CovRawInsnCount[],
  branches: readonly CovRawBranchCount[],
): { sums: CovRawCheckedSums; saturated: boolean } {
  let testInsn = 0;
  let fuzzInsn = 0;
  let testBranch = 0;
  let fuzzBranch = 0;
  let sat = false;

  for (let i = 0; i < insns.length; i++) {
    const rec = insns[i] as CovRawInsnCount;
    const a = saturatingAdd(testInsn, rec.test_hits);
    testInsn = a.value;
    if (a.saturated) sat = true;
    const b = saturatingAdd(fuzzInsn, rec.fuzz_hits);
    fuzzInsn = b.value;
    if (b.saturated) sat = true;
  }

  for (let i = 0; i < branches.length; i++) {
    const rec = branches[i] as CovRawBranchCount;
    const a = saturatingAdd(testBranch, rec.test_hits);
    testBranch = a.value;
    if (a.saturated) sat = true;
    const b = saturatingAdd(fuzzBranch, rec.fuzz_hits);
    fuzzBranch = b.value;
    if (b.saturated) sat = true;
  }

  return {
    sums: {
      test_insn_sum: testInsn,
      fuzz_insn_sum: fuzzInsn,
      test_branch_sum: testBranch,
      fuzz_branch_sum: fuzzBranch,
    },
    saturated: sat,
  };
}

function serializeSubject(s: CoverageSubject): string {
  const subjDigest =
    s.verification_subject_digest !== undefined && s.verification_subject_digest !== null
      ? "," + q("verification_subject_digest") + ":" + q(s.verification_subject_digest)
      : "";
  return (
    "{" +
    q("target") + ":" + q(s.target) + "," +
    q("image_sha256") + ":" + q(s.image_sha256) + "," +
    q("slice_offset") + ":" + n(s.slice_offset) + "," +
    q("slice_length") + ":" + n(s.slice_length) + "," +
    q("wasm_func_index") + ":" + optInt(s.wasm_func_index) + "," +
    q("map_digest") + ":" + q(s.map_digest) + "," +
    q("selector_mode") + ":" + q(s.selector_mode) + "," +
    q("exclusions_digest") + ":" + optStr(s.exclusions_digest) +
    subjDigest +
    "}"
  );
}

function serializeManifest(m: CovRawManifest): string {
  const wholeRunField =
    m.whole_run_complete !== undefined
      ? "," + q("whole_run_complete") + ":" + (m.whole_run_complete ? "true" : "false")
      : "";
  return (
    "{" +
    q("tests_digest") + ":" + optStr(m.tests_digest) + "," +
    q("expected_cases") + ":" + n(m.expected_cases) + "," +
    q("completed_cases") + ":" + n(m.completed_cases) + "," +
    q("expected_shards") + ":" + n(m.expected_shards) + "," +
    q("completed_shards") + ":" + n(m.completed_shards) + "," +
    q("all_cases_passed") + ":" + (m.all_cases_passed ? "true" : "false") + "," +
    q("complete") + ":" + (m.complete ? "true" : "false") + "," +
    q("truncated") + ":" + (m.truncated ? "true" : "false") + "," +
    q("saturated") + ":" + (m.saturated ? "true" : "false") + "," +
    q("tool_version") + ":" + q(m.tool_version) + "," +
    q("backend") + ":" + q(m.backend) +
    wholeRunField +
    "}"
  );
}

function serializeEntries(entries: readonly CovRawEntryCount[]): string {
  const parts: string[] = [];
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i] as CovRawEntryCount;
    parts.push(
      "{" +
      q("range_id") + ":" + q(e.range_id) + "," +
      q("test_entries") + ":" + n(e.test_entries) + "," +
      q("fuzz_entries") + ":" + n(e.fuzz_entries) +
      "}",
    );
  }
  return "[" + parts.join(",") + "]";
}

function serializeInsns(insns: readonly CovRawInsnCount[]): string {
  const parts: string[] = [];
  for (let i = 0; i < insns.length; i++) {
    const rec = insns[i] as CovRawInsnCount;
    parts.push(
      "{" +
      q("image_offset") + ":" + n(rec.image_offset) + "," +
      q("test_hits") + ":" + n(rec.test_hits) + "," +
      q("fuzz_hits") + ":" + n(rec.fuzz_hits) +
      "}",
    );
  }
  return "[" + parts.join(",") + "]";
}

function serializeBranches(branches: readonly CovRawBranchCount[]): string {
  const parts: string[] = [];
  for (let i = 0; i < branches.length; i++) {
    const rec = branches[i] as CovRawBranchCount;
    parts.push(
      "{" +
      q("image_offset") + ":" + n(rec.image_offset) + "," +
      q("arm") + ":" + n(rec.arm) + "," +
      q("test_hits") + ":" + n(rec.test_hits) + "," +
      q("fuzz_hits") + ":" + n(rec.fuzz_hits) +
      "}",
    );
  }
  return "[" + parts.join(",") + "]";
}

function serializeCheckedSums(c: CovRawCheckedSums): string {
  return (
    "{" +
    q("test_insn_sum") + ":" + n(c.test_insn_sum) + "," +
    q("fuzz_insn_sum") + ":" + n(c.fuzz_insn_sum) + "," +
    q("test_branch_sum") + ":" + n(c.test_branch_sum) + "," +
    q("fuzz_branch_sum") + ":" + n(c.fuzz_branch_sum) +
    "}"
  );
}

function serializeStringArray(items: readonly string[]): string {
  const parts: string[] = [];
  for (let i = 0; i < items.length; i++) {
    parts.push(q(items[i] as string));
  }
  return "[" + parts.join(",") + "]";
}

/**
 * Canonical payload text excluding `run_id`, `constituent_run_ids`, and `seal`.
 * Used to derive deterministic content-addressed `run_id` values with zero randomness.
 */
export function canonicalCovRawContent(payload: {
  schema: string;
  provenance: CoverageProvenance;
  subject: CoverageSubject;
  manifest: CovRawManifest;
  entries: readonly CovRawEntryCount[];
  insns: readonly CovRawInsnCount[];
  branches: readonly CovRawBranchCount[];
  checked_sums: CovRawCheckedSums;
}): string {
  return (
    "{" +
    q("schema") + ":" + q(payload.schema) + "," +
    q("provenance") + ":" + q(payload.provenance) + "," +
    q("subject") + ":" + serializeSubject(payload.subject) + "," +
    q("manifest") + ":" + serializeManifest(payload.manifest) + "," +
    q("entries") + ":" + serializeEntries(payload.entries) + "," +
    q("insns") + ":" + serializeInsns(payload.insns) + "," +
    q("branches") + ":" + serializeBranches(payload.branches) + "," +
    q("checked_sums") + ":" + serializeCheckedSums(payload.checked_sums) +
    "}"
  );
}

/** Derives a deterministic SHA-256 `run_id` from canonical counter content. */
export function computeCovRawRunId(payload: {
  schema: string;
  provenance: CoverageProvenance;
  subject: CoverageSubject;
  manifest: CovRawManifest;
  entries: readonly CovRawEntryCount[];
  insns: readonly CovRawInsnCount[];
  branches: readonly CovRawBranchCount[];
  checked_sums: CovRawCheckedSums;
}): string {
  const canonical = canonicalCovRawContent(payload);
  return "sha256:" + createHash("sha256").update(canonical, "utf8").digest("hex");
}

/** Canonical payload text sealed by the evaluator HMAC key (includes `run_id` and lineage). */
export function serializeCovRawPayload(payload: CovRawPayload): string {
  return (
    "{" +
    q("schema") + ":" + q(payload.schema) + "," +
    q("provenance") + ":" + q(payload.provenance) + "," +
    q("subject") + ":" + serializeSubject(payload.subject) + "," +
    q("run_id") + ":" + q(payload.run_id) + "," +
    q("constituent_run_ids") + ":" + serializeStringArray(payload.constituent_run_ids) + "," +
    q("manifest") + ":" + serializeManifest(payload.manifest) + "," +
    q("entries") + ":" + serializeEntries(payload.entries) + "," +
    q("insns") + ":" + serializeInsns(payload.insns) + "," +
    q("branches") + ":" + serializeBranches(payload.branches) + "," +
    q("checked_sums") + ":" + serializeCheckedSums(payload.checked_sums) +
    "}"
  );
}

/** Serializes a complete `CovRawFile` (including optional `seal`) deterministically. */
export function serializeCovRawFile(file: CovRawFile): string {
  const payloadText = serializeCovRawPayload(file);
  const sealText =
    file.seal === null
      ? "null"
      : "{" +
        q("algorithm") + ":" + q(file.seal.algorithm) + "," +
        q("digest") + ":" + q(file.seal.digest) + "," +
        q("mac") + ":" + q(file.seal.mac) +
        "}";
  return payloadText.slice(0, payloadText.length - 1) + "," + q("seal") + ":" + sealText + "}";
}

function sortEntries(entries: readonly CovRawEntryCount[]): CovRawEntryCount[] {
  const out: CovRawEntryCount[] = [];
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i] as CovRawEntryCount;
    out.push({ range_id: e.range_id, test_entries: e.test_entries, fuzz_entries: e.fuzz_entries });
  }
  out.sort((a, b) => (a.range_id < b.range_id ? -1 : a.range_id > b.range_id ? 1 : 0));
  return out;
}

function sortInsns(insns: readonly CovRawInsnCount[]): CovRawInsnCount[] {
  const out: CovRawInsnCount[] = [];
  for (let i = 0; i < insns.length; i++) {
    const r = insns[i] as CovRawInsnCount;
    out.push({ image_offset: r.image_offset, test_hits: r.test_hits, fuzz_hits: r.fuzz_hits });
  }
  out.sort((a, b) => a.image_offset - b.image_offset);
  return out;
}

function sortBranches(branches: readonly CovRawBranchCount[]): CovRawBranchCount[] {
  const out: CovRawBranchCount[] = [];
  for (let i = 0; i < branches.length; i++) {
    const r = branches[i] as CovRawBranchCount;
    out.push({ image_offset: r.image_offset, arm: r.arm, test_hits: r.test_hits, fuzz_hits: r.fuzz_hits });
  }
  out.sort((a, b) => (a.image_offset !== b.image_offset ? a.image_offset - b.image_offset : a.arm - b.arm));
  return out;
}

/**
 * Builds a canonical leaf `CovRawFile` with sorted tables, checked sums,
 * deterministic content-derived `run_id`, and optional evaluator HMAC seal.
 */
export function buildCovRawFile(input: {
  provenance: CoverageProvenance;
  subject: CoverageSubject;
  manifest: CovRawManifest;
  entries: readonly CovRawEntryCount[];
  insns: readonly CovRawInsnCount[];
  branches: readonly CovRawBranchCount[];
  constituentRunIds?: readonly string[];
  evaluatorKey?: string | null;
}): CovRawFile {
  const entries = sortEntries(input.entries);
  const insns = sortInsns(input.insns);
  const branches = sortBranches(input.branches);
  const checked = computeCheckedSums(insns, branches);
  const manifest: CovRawManifest = {
    ...input.manifest,
    saturated: input.manifest.saturated || checked.saturated,
  };
  const run_id = computeCovRawRunId({
    schema: COVRAW_SCHEMA,
    provenance: input.provenance,
    subject: input.subject,
    manifest,
    entries,
    insns,
    branches,
    checked_sums: checked.sums,
  });
  const constituent_run_ids: string[] = [];
  if (input.constituentRunIds !== undefined && input.constituentRunIds.length > 0) {
    for (let i = 0; i < input.constituentRunIds.length; i++) {
      constituent_run_ids.push(input.constituentRunIds[i] as string);
    }
    constituent_run_ids.sort();
  } else {
    constituent_run_ids.push(run_id);
  }
  const payload: CovRawPayload = {
    schema: COVRAW_SCHEMA,
    provenance: input.provenance,
    subject: input.subject,
    run_id,
    constituent_run_ids,
    manifest,
    entries,
    insns,
    branches,
    checked_sums: checked.sums,
  };
  const seal =
    input.provenance === "direct" && input.evaluatorKey !== undefined && input.evaluatorKey !== null
      ? sealCovRawPayload(payload, input.evaluatorKey)
      : null;
  return { ...payload, seal };
}

/** Computes an evaluator HMAC-SHA256 seal over a canonical `CovRawPayload`. */
export function sealCovRawPayload(payload: CovRawPayload, key: string): CovRawSeal {
  const body = serializeCovRawPayload(payload);
  const digest = "sha256:" + createHash("sha256").update(body, "utf8").digest("hex");
  const mac = createHmac("sha256", key).update(body, "utf8").digest("hex");
  return { algorithm: "hmac-sha256", digest, mac };
}

/** Verifies the evaluator HMAC-SHA256 seal on a `CovRawFile`. */
export function verifyCovRawSeal(file: CovRawFile, key: string): CovRawSealCheck {
  if (file.seal === null) {
    return { ok: false, code: "cov-untrusted-evidence", message: "counter file has no evaluator seal" };
  }
  if (file.seal.algorithm !== "hmac-sha256") {
    return {
      ok: false,
      code: "cov-untrusted-evidence",
      message: "unsupported seal algorithm " + file.seal.algorithm,
    };
  }
  if (!isSha256Digest(file.seal.digest) || !HEX64_RE.test(file.seal.mac)) {
    return { ok: false, code: "cov-untrusted-evidence", message: "malformed seal digest or mac" };
  }
  const expected = sealCovRawPayload(file, key);
  if (file.seal.digest !== expected.digest) {
    return { ok: false, code: "cov-untrusted-evidence", message: "counter file digest does not match seal" };
  }
  const a = Buffer.from(file.seal.mac, "hex");
  const b = Buffer.from(expected.mac, "hex");
  if (a.length !== b.length || timingSafeEqual(a, b) === false) {
    return { ok: false, code: "cov-untrusted-evidence", message: "counter file HMAC seal is invalid" };
  }
  return { ok: true, digest: expected.digest };
}

const COVRAW_TOP_KEYS: readonly string[] = [
  "schema",
  "provenance",
  "subject",
  "run_id",
  "constituent_run_ids",
  "manifest",
  "entries",
  "insns",
  "branches",
  "checked_sums",
  "seal",
];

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
    if (!found) {
      return label + " contains unknown key " + k;
    }
  }
  return null;
}

function parseNonNegInt(obj: JsonObject, key: string): number | null {
  const val = asSafeInt(objGet(obj, key));
  if (val === null || val < 0 || val > MAX_SAFE_COUNTER) {
    return null;
  }
  return val;
}

function parseOptStr(obj: JsonObject, key: string): { ok: true; value: string | null } | { ok: false } {
  const raw = objGet(obj, key);
  if (raw === null) return { ok: false };
  if (raw.kind === "null") return { ok: true, value: null };
  const s = asString(raw);
  if (s === null) return { ok: false };
  return { ok: true, value: s };
}

function parseOptNonNegInt(obj: JsonObject, key: string): { ok: true; value: number | null } | { ok: false } {
  const raw = objGet(obj, key);
  if (raw === null) return { ok: false };
  if (raw.kind === "null") return { ok: true, value: null };
  const v = asSafeInt(raw);
  if (v === null || v < 0) return { ok: false };
  return { ok: true, value: v };
}

/**
 * Parses and validates a `zerolang-covraw-v1` JSON document with the closed RFC 8259
 * parser, checking structure, checked sums, content-derived `run_id` (on leaf runs),
 * and optionally verifying every offset and branch arm against a verified `CoverageMap`.
 */
export function parseCovRawJson(text: string, map: CoverageMap | null = null): CovRawParseResult {
  const parsed = parseJson(text);
  if (parsed.ok === false) {
    return { ok: false, code: "cov-raw-invalid", message: "invalid JSON: " + parsed.message };
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return { ok: false, code: "cov-raw-invalid", message: "counter file root must be an object" };
  }
  const topKeyErr = checkAllowedKeys(root, COVRAW_TOP_KEYS, "covraw");
  if (topKeyErr !== null) {
    return { ok: false, code: "cov-raw-invalid", message: topKeyErr };
  }

  const schema = asString(objGet(root, "schema"));
  if (schema !== COVRAW_SCHEMA) {
    return { ok: false, code: "cov-raw-invalid", message: "unsupported schema " + String(schema) };
  }
  const provRaw = asString(objGet(root, "provenance"));
  if (provRaw !== "direct" && provRaw !== "script") {
    return { ok: false, code: "cov-raw-invalid", message: "invalid provenance " + String(provRaw) };
  }
  const provenance: CoverageProvenance = provRaw;

  const run_id = asString(objGet(root, "run_id"));
  if (run_id === null || !isSha256Digest(run_id)) {
    return { ok: false, code: "cov-raw-invalid", message: "run_id must be a sha256 digest" };
  }

  const cidsRaw = asArr(objGet(root, "constituent_run_ids"));
  if (cidsRaw === null || cidsRaw.length === 0) {
    return { ok: false, code: "cov-raw-invalid", message: "constituent_run_ids must be a non-empty array" };
  }
  const constituent_run_ids: string[] = [];
  const seenCid = new Set<string>();
  for (let i = 0; i < cidsRaw.length; i++) {
    const cid = asString(cidsRaw[i]!);
    if (cid === null || !isSha256Digest(cid)) {
      return { ok: false, code: "cov-raw-invalid", message: "constituent_run_ids entries must be sha256 digests" };
    }
    if (seenCid.has(cid)) {
      return { ok: false, code: "cov-raw-invalid", message: "duplicate constituent_run_ids entry " + cid };
    }
    seenCid.add(cid);
    constituent_run_ids.push(cid);
  }

  const subjObj = asObj(objGet(root, "subject"));
  if (subjObj === null) {
    return { ok: false, code: "cov-raw-invalid", message: "subject must be an object" };
  }
  const target = asString(objGet(subjObj, "target"));
  const image_sha256 = asString(objGet(subjObj, "image_sha256"));
  const slice_offset = parseNonNegInt(subjObj, "slice_offset");
  const slice_length = parseNonNegInt(subjObj, "slice_length");
  const wasmFunc = parseOptNonNegInt(subjObj, "wasm_func_index");
  const map_digest = asString(objGet(subjObj, "map_digest"));
  const selectorRaw = asString(objGet(subjObj, "selector_mode"));
  const exclDigest = parseOptStr(subjObj, "exclusions_digest");
  if (
    target === null ||
    image_sha256 === null ||
    !isSha256Digest(image_sha256) ||
    slice_offset === null ||
    slice_length === null ||
    !wasmFunc.ok ||
    map_digest === null ||
    !isSha256Digest(map_digest) ||
    (selectorRaw !== "distinct-arcs" && selectorRaw !== "selector-arms") ||
    !exclDigest.ok ||
    (exclDigest.value !== null && !isSha256Digest(exclDigest.value))
  ) {
    return { ok: false, code: "cov-raw-invalid", message: "invalid subject fields" };
  }
  const rawSubjDigest = objGet(subjObj, "verification_subject_digest");
  let verification_subject_digest: string | undefined = undefined;
  if (rawSubjDigest !== null && rawSubjDigest.kind !== "null") {
    const s = asString(rawSubjDigest);
    if (s === null || !isSha256Digest(s)) {
      return { ok: false, code: "cov-raw-invalid", message: "invalid subject verification_subject_digest" };
    }
    verification_subject_digest = s;
  }
  const subject: CoverageSubject = {
    target,
    image_sha256,
    slice_offset,
    slice_length,
    wasm_func_index: wasmFunc.value,
    map_digest,
    selector_mode: selectorRaw as SelectorMode,
    exclusions_digest: exclDigest.value,
  };
  if (verification_subject_digest !== undefined) {
    subject.verification_subject_digest = verification_subject_digest;
  }

  const manObj = asObj(objGet(root, "manifest"));
  if (manObj === null) {
    return { ok: false, code: "cov-raw-invalid", message: "manifest must be an object" };
  }
  const testsDigest = parseOptStr(manObj, "tests_digest");
  const expected_cases = parseNonNegInt(manObj, "expected_cases");
  const completed_cases = parseNonNegInt(manObj, "completed_cases");
  const expected_shards = parseNonNegInt(manObj, "expected_shards");
  const completed_shards = parseNonNegInt(manObj, "completed_shards");
  const all_cases_passed = asBool(objGet(manObj, "all_cases_passed"));
  const complete = asBool(objGet(manObj, "complete"));
  const truncated = asBool(objGet(manObj, "truncated"));
  const saturated = asBool(objGet(manObj, "saturated"));
  const tool_version = asString(objGet(manObj, "tool_version"));
  const backend = asString(objGet(manObj, "backend"));
  if (
    !testsDigest.ok ||
    (testsDigest.value !== null && !isSha256Digest(testsDigest.value)) ||
    expected_cases === null ||
    completed_cases === null ||
    expected_shards === null ||
    completed_shards === null ||
    all_cases_passed === null ||
    complete === null ||
    truncated === null ||
    saturated === null ||
    tool_version === null ||
    backend === null
  ) {
    return { ok: false, code: "cov-raw-invalid", message: "invalid manifest fields" };
  }
  const rawWholeRunComplete = objGet(manObj, "whole_run_complete");
  let whole_run_complete: boolean | undefined = undefined;
  if (rawWholeRunComplete !== null) {
    const b = asBool(rawWholeRunComplete);
    if (b === null) {
      return { ok: false, code: "cov-raw-invalid", message: "invalid manifest whole_run_complete" };
    }
    whole_run_complete = b;
  }
  const manifest: CovRawManifest = {
    tests_digest: testsDigest.value,
    expected_cases,
    completed_cases,
    expected_shards,
    completed_shards,
    all_cases_passed,
    complete,
    truncated,
    saturated,
    tool_version,
    backend,
  };
  if (whole_run_complete !== undefined) {
    manifest.whole_run_complete = whole_run_complete;
  }

  const entriesArr = asArr(objGet(root, "entries"));
  const insnsArr = asArr(objGet(root, "insns"));
  const branchesArr = asArr(objGet(root, "branches"));
  if (entriesArr === null || insnsArr === null || branchesArr === null) {
    return { ok: false, code: "cov-raw-invalid", message: "entries, insns, and branches must be arrays" };
  }

  const entries: CovRawEntryCount[] = [];
  const seenRanges = new Set<string>();
  for (let i = 0; i < entriesArr.length; i++) {
    const obj = asObj(entriesArr[i]!);
    if (obj === null) return { ok: false, code: "cov-raw-invalid", message: "entry record must be an object" };
    const range_id = asString(objGet(obj, "range_id"));
    const test_entries = parseNonNegInt(obj, "test_entries");
    const fuzz_entries = parseNonNegInt(obj, "fuzz_entries");
    if (range_id === null || test_entries === null || fuzz_entries === null) {
      return { ok: false, code: "cov-raw-invalid", message: "invalid entry record" };
    }
    if (seenRanges.has(range_id)) {
      return { ok: false, code: "cov-raw-invalid", message: "duplicate entry record for range " + range_id };
    }
    seenRanges.add(range_id);
    entries.push({ range_id, test_entries, fuzz_entries });
  }

  const insns: CovRawInsnCount[] = [];
  const seenOffsets = new Set<number>();
  for (let i = 0; i < insnsArr.length; i++) {
    const obj = asObj(insnsArr[i]!);
    if (obj === null) return { ok: false, code: "cov-raw-invalid", message: "insn record must be an object" };
    const image_offset = parseNonNegInt(obj, "image_offset");
    const test_hits = parseNonNegInt(obj, "test_hits");
    const fuzz_hits = parseNonNegInt(obj, "fuzz_hits");
    if (image_offset === null || test_hits === null || fuzz_hits === null) {
      return { ok: false, code: "cov-raw-invalid", message: "invalid insn record" };
    }
    if (seenOffsets.has(image_offset)) {
      return { ok: false, code: "cov-raw-invalid", message: "duplicate insn offset " + String(image_offset) };
    }
    seenOffsets.add(image_offset);
    insns.push({ image_offset, test_hits, fuzz_hits });
  }

  const branches: CovRawBranchCount[] = [];
  const seenArms = new Set<string>();
  for (let i = 0; i < branchesArr.length; i++) {
    const obj = asObj(branchesArr[i]!);
    if (obj === null) return { ok: false, code: "cov-raw-invalid", message: "branch record must be an object" };
    const image_offset = parseNonNegInt(obj, "image_offset");
    const arm = parseNonNegInt(obj, "arm");
    const test_hits = parseNonNegInt(obj, "test_hits");
    const fuzz_hits = parseNonNegInt(obj, "fuzz_hits");
    if (image_offset === null || arm === null || test_hits === null || fuzz_hits === null) {
      return { ok: false, code: "cov-raw-invalid", message: "invalid branch record" };
    }
    const armKey = String(image_offset) + ":" + String(arm);
    if (seenArms.has(armKey)) {
      return { ok: false, code: "cov-raw-invalid", message: "duplicate branch arm " + armKey };
    }
    seenArms.add(armKey);
    branches.push({ image_offset, arm, test_hits, fuzz_hits });
  }

  const sumsObj = asObj(objGet(root, "checked_sums"));
  if (sumsObj === null) {
    return { ok: false, code: "cov-raw-invalid", message: "checked_sums must be an object" };
  }
  const test_insn_sum = parseNonNegInt(sumsObj, "test_insn_sum");
  const fuzz_insn_sum = parseNonNegInt(sumsObj, "fuzz_insn_sum");
  const test_branch_sum = parseNonNegInt(sumsObj, "test_branch_sum");
  const fuzz_branch_sum = parseNonNegInt(sumsObj, "fuzz_branch_sum");
  if (
    test_insn_sum === null ||
    fuzz_insn_sum === null ||
    test_branch_sum === null ||
    fuzz_branch_sum === null
  ) {
    return { ok: false, code: "cov-raw-invalid", message: "invalid checked_sums fields" };
  }
  const checked_sums: CovRawCheckedSums = {
    test_insn_sum,
    fuzz_insn_sum,
    test_branch_sum,
    fuzz_branch_sum,
  };

  const recomputed = computeCheckedSums(insns, branches);
  if (
    recomputed.sums.test_insn_sum !== checked_sums.test_insn_sum ||
    recomputed.sums.fuzz_insn_sum !== checked_sums.fuzz_insn_sum ||
    recomputed.sums.test_branch_sum !== checked_sums.test_branch_sum ||
    recomputed.sums.fuzz_branch_sum !== checked_sums.fuzz_branch_sum
  ) {
    return { ok: false, code: "cov-raw-invalid", message: "checked_sums do not match counter tables" };
  }

  const sortedEntries = sortEntries(entries);
  const sortedInsns = sortInsns(insns);
  const sortedBranches = sortBranches(branches);
  const expectedRunId = computeCovRawRunId({
    schema,
    provenance,
    subject,
    manifest,
    entries: sortedEntries,
    insns: sortedInsns,
    branches: sortedBranches,
    checked_sums,
  });
  if (run_id !== expectedRunId) {
    return {
      ok: false,
      code: "cov-merge-conflict",
      message: "run_id does not match canonical counter payload content",
    };
  }
  if (constituent_run_ids.length === 1 && constituent_run_ids[0] !== run_id) {
    return {
      ok: false,
      code: "cov-merge-conflict",
      message: "single-constituent counter file run_id does not match constituent_run_ids[0]",
    };
  }

  const sealRaw = objGet(root, "seal");
  let seal: CovRawSeal | null = null;
  if (sealRaw === null) {
    return { ok: false, code: "cov-raw-invalid", message: "seal field is required (object or null)" };
  }
  if (sealRaw.kind !== "null") {
    const sealObj = asObj(sealRaw);
    if (sealObj === null) {
      return { ok: false, code: "cov-raw-invalid", message: "seal must be an object or null" };
    }
    const algorithm = asString(objGet(sealObj, "algorithm"));
    const digest = asString(objGet(sealObj, "digest"));
    const mac = asString(objGet(sealObj, "mac"));
    if (algorithm === null || digest === null || mac === null) {
      return { ok: false, code: "cov-raw-invalid", message: "invalid seal object" };
    }
    seal = { algorithm, digest, mac };
  }

  if (map !== null) {
    if (
      subject.target !== map.target ||
      subject.image_sha256 !== map.image_sha256 ||
      subject.map_digest !== map.map_digest ||
      (subject.verification_subject_digest ?? null) !== (map.verification_subject_digest ?? null)
    ) {
      return { ok: false, code: "cov-raw-invalid", message: "counter subject does not match verified coverage map" };
    }
    if (subject.selector_mode !== map.selector_mode) {
      return { ok: false, code: "cov-raw-invalid", message: "counter selector_mode does not match coverage map" };
    }
    const validRanges = new Set<string>();
    for (let i = 0; i < map.routines.length; i++) {
      validRanges.add(map.routines[i]!.range_id);
    }
    for (let i = 0; i < sortedEntries.length; i++) {
      const rid = sortedEntries[i]!.range_id;
      if (!validRanges.has(rid)) {
        return { ok: false, code: "cov-raw-invalid", message: "counter entry names unknown range " + rid };
      }
    }
    for (let i = 0; i < sortedInsns.length; i++) {
      const off = sortedInsns[i]!.image_offset;
      if (!map.insn_by_offset.has(off)) {
        return { ok: false, code: "cov-raw-invalid", message: "counter offset " + String(off) + " is not a verified instruction start" };
      }
    }
    for (let i = 0; i < sortedBranches.length; i++) {
      const b = sortedBranches[i]!;
      const mapped = map.branch_by_offset.get(b.image_offset);
      if (mapped === undefined || b.arm >= mapped.arms.length) {
        return {
          ok: false,
          code: "cov-raw-invalid",
          message: "counter branch " + String(b.image_offset) + ":" + String(b.arm) + " is not in the verified coverage map",
        };
      }
    }
  }

  return {
    ok: true,
    file: {
      schema,
      provenance,
      subject,
      run_id,
      constituent_run_ids,
      manifest,
      entries: sortedEntries,
      insns: sortedInsns,
      branches: sortedBranches,
      checked_sums,
      seal,
    },
  };
}
