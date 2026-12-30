/**
 * Reviewed per-site safety exceptions (`exceptions.json`) and read-only inline `@unsafe`
 * hex-source markers.
 *
 * Every exception is bound to an exact range, byte offset, byte length (<= 64 bytes), and
 * SHA-256 digest of the covered machine-code bytes. Editing a single byte inside a covered
 * span invalidates the digest (`exception-stale`) and forces re-review.
 *
 * Inline `@unsafe(...)` / `@unsafe-begin(...)` / `@unsafe-end(...)` comments are strictly
 * read-only claims: they emit zero bytes and never alter decoding or instruction framing.
 */
import { createHash } from "node:crypto";
import { closeSync, constants, existsSync, fstatSync, lstatSync, openSync, readSync } from "node:fs";
import { join } from "node:path";

import {
  MAX_JSON_CHARS,
  asArr,
  asObj,
  asSafeInt,
  asString,
  objGet,
  parseJson,
  type JsonValue,
} from "../catalog/json.ts";
import { digestBytes, digestText } from "../receipt/receipt.ts";
import {
  REVIEWER_WAIVER_SCHEMA,
  verifyReviewerWaiver,
  type SignedReviewerWaiver,
} from "../receipt/signed-waivers.ts";
import { parseHexWithMap } from "../verify/source-map.ts";

export const EXCEPTIONS_SCHEMA = "zerolang-exceptions-v1";
export const MAX_EXCEPTION_SPAN_BYTES = 64;
export const MAX_EXCEPTIONS = 1024;

export type ExceptionKind =
  | "mem-bounds"
  | "indirect-cf"
  | "loop-termination"
  | "recursion"
  | "raw-syscall"
  | "opcode-ext"
  | "stack-frame";

export const EXCEPTION_KINDS: readonly ExceptionKind[] = [
  "mem-bounds",
  "indirect-cf",
  "loop-termination",
  "recursion",
  "raw-syscall",
  "opcode-ext",
  "stack-frame",
];

/**
 * Failure codes that no exception may ever waive. A binary that breaks any of these fails
 * closed regardless of `exceptions.json`.
 */
export const NON_OVERRIDABLE_CODES: readonly string[] = [
  "undecodable",
  "decoder-disagreement",
  "elf-wx",
  "elf-stack",
  "elf-cet",
  "elf-padding",
  "elf-coverage",
  "elf-interpreter",
  "elf-dynamic",
  "elf-relocation",
  "elf-malformed",
  "elf-type",
  "elf-machine",
  "elf-guard-gap",
  "elf-segment-overlap",
  "elf-segment-unaligned",
  "elf-inline-data",
  "elf-bti-pac",
  "memory-region-violation",
  "invalid-memory-region",
  "profile-verify-only",
  "decoder-missing-align",
  "unaligned-memory-access",
  "elf-isa-profile-violation",
  "elf-isa-note-missing",
  "elf-missing-cpu-gate",
  "cpu-feature-missing",
  "cpu-scan-undecodable",
];

export type ExceptionEntry = {
  id: string;
  range_id: string;
  offset: number;
  length: number;
  bytes_sha256: string;
  kind: ExceptionKind;
  invariant: string;
  mitigation: string;
  reviewed_by: string;
  reviewed_revision: string | null;
  /** Optional Ed25519 cryptographically reviewer-signed waiver (`zerolang-reviewer-waiver-v1`). */
  reviewer_waiver?: SignedReviewerWaiver | null;
};

export type ExceptionsLedger = {
  schema: "zerolang-exceptions-v1";
  max_exceptions: number;
  exceptions: ExceptionEntry[];
};

export type ParseExceptionsResult =
  | { ok: true; ledger: ExceptionsLedger }
  | { ok: false; code: string; message: string };

export type SourceUnsafeMarker = {
  id: string;
  kind: ExceptionKind;
  offset: number;
  length: number;
  line: number;
  bytes_sha256: string;
};

export type ParseMarkersResult =
  | { ok: true; markers: SourceUnsafeMarker[] }
  | { ok: false; code: string; message: string; line: number };

function isValidExceptionId(value: string): boolean {
  if (value.length === 0 || value.length > 64) return false;
  const first = value.charCodeAt(0);
  const firstOk = (first >= 97 && first <= 122) || (first >= 48 && first <= 57);
  if (!firstOk) return false;
  for (let i = 1; i < value.length; i++) {
    const c = value.charCodeAt(i);
    const ok =
      (c >= 97 && c <= 122) ||
      (c >= 48 && c <= 57) ||
      c === 46 || // '.'
      c === 95 || // '_'
      c === 45; // '-'
    if (!ok) return false;
  }
  return true;
}

function isSha256Digest(value: string): boolean {
  if (value.length !== 71 || !value.startsWith("sha256:")) return false;
  for (let i = 7; i < 71; i++) {
    const c = value.charCodeAt(i);
    const hex = (c >= 48 && c <= 57) || (c >= 97 && c <= 102);
    if (!hex) return false;
  }
  return true;
}

export function isExceptionKind(value: string): value is ExceptionKind {
  for (let i = 0; i < EXCEPTION_KINDS.length; i++) {
    if (EXCEPTION_KINDS[i] === value) return true;
  }
  return false;
}

export function isNonOverridableCode(code: string): boolean {
  for (let i = 0; i < NON_OVERRIDABLE_CODES.length; i++) {
    if (NON_OVERRIDABLE_CODES[i] === code) return true;
  }
  return false;
}

/**
 * Whether an approved exception of `kind` is permitted to waive a specific verifier failure
 * `code`. Non-overridable codes are always refused.
 */
export function exceptionKindWaivesCode(kind: ExceptionKind, code: string): boolean {
  if (isNonOverridableCode(code)) return false;
  if (kind === "mem-bounds") return code === "illegal-memory-access" || code === "missing-bound-guard";
  if (kind === "indirect-cf") return code === "edge-out-of-range" || code === "entry-into-interior";
  if (kind === "loop-termination") return code === "non-monotone-back-edge";
  if (kind === "recursion") return code === "call-cycle";
  if (kind === "raw-syscall") return code === "elf-syscall" || code === "opcode-not-allowed";
  if (kind === "opcode-ext") return code === "opcode-not-allowed";
  if (kind === "stack-frame") return code === "stack-imbalance";
  return false;
}

/**
 * Checks whether the failing instruction's raw bytes represent a permanently banned
 * non-overridable opcode (`ud2`, `hlt`, `int`/`int3`/`into`, `sysenter`, or `syscall`
 * when not under a `raw-syscall` exception).
 */
export function isBannedNonOverridableBytes(
  bytesHex: string | null | undefined,
  kind: ExceptionKind,
): boolean {
  if (bytesHex === undefined || bytesHex === null) return false;
  const norm = bytesHex.trim().toLowerCase();
  if (norm.length === 0) return false;
  if (
    norm === "0f 0b" ||
    norm.startsWith("0f 0b ") || // ud2
    norm === "0f 34" ||
    norm.startsWith("0f 34 ") || // sysenter
    norm === "f4" ||
    norm.startsWith("f4 ") || // hlt
    norm === "cc" ||
    norm.startsWith("cc ") || // int3
    norm === "cd" ||
    norm.startsWith("cd ") || // int imm8
    norm === "ce" ||
    norm.startsWith("ce ") // into
  ) {
    return true;
  }
  if (kind !== "raw-syscall" && (norm === "0f 05" || norm.startsWith("0f 05 "))) {
    return true;
  }
  return false;
}

/**
 * Reads `exceptions.json` from a project directory without following symlinks.
 * Returns `{ kind: "absent" }` when the file does not exist.
 */
const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const BASE_READ_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG;
const REGULAR_READ_FLAGS: number = BASE_READ_FLAGS | O_NOFOLLOW_FLAG;

export function readProjectExceptions(
  projectDir: string,
  noFollowFlag: number = O_NOFOLLOW_FLAG,
): { kind: "absent" } | { kind: "present"; text: string; sha256: string } | { kind: "error"; code: string; message: string } {
  const path = join(projectDir, "exceptions.json");
  if (!existsSync(path)) {
    try {
      if (lstatSync(path).isSymbolicLink()) {
        return { kind: "error", code: "exception-invalid", message: "exceptions.json must be a regular file, not a symlink" };
      }
    } catch {
      // absent
    }
    return { kind: "absent" };
  }
  if (noFollowFlag === 0) {
    try {
      if (lstatSync(path).isSymbolicLink()) {
        return { kind: "error", code: "exception-invalid", message: "exceptions.json must be a regular file, not a symlink" };
      }
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      return {
        kind: "error",
        code: "exception-invalid",
        message: "cannot open exceptions.json (must be a regular file, not a symlink): " + detail,
      };
    }
  }
  let fd = -1;
  const openFlags: number =
    noFollowFlag === O_NOFOLLOW_FLAG ? REGULAR_READ_FLAGS : BASE_READ_FLAGS | noFollowFlag;
  try {
    fd = openSync(path, openFlags);
  } catch (error) {
    return { kind: "error", code: "exception-invalid", message: "cannot open exceptions.json (must be a regular file, not a symlink): " + (error as Error).message };
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) {
      return { kind: "error", code: "exception-invalid", message: "exceptions.json must be a regular file, not a symlink" };
    }
    if (stat.size > MAX_JSON_CHARS) {
      return {
        kind: "error",
        code: "exception-invalid",
        message: "exceptions.json exceeds " + String(MAX_JSON_CHARS) + "-byte limit",
      };
    }
    const buf = Buffer.allocUnsafe(MAX_JSON_CHARS + 1);
    let total = 0;
    while (total <= MAX_JSON_CHARS) {
      const n = readSync(fd, buf, total, MAX_JSON_CHARS + 1 - total, null);
      if (n <= 0) break;
      total += n;
    }
    if (total > MAX_JSON_CHARS) {
      return {
        kind: "error",
        code: "exception-invalid",
        message: "exceptions.json exceeds " + String(MAX_JSON_CHARS) + "-byte limit",
      };
    }
    const text = buf.subarray(0, total).toString("utf8");
    return { kind: "present", text, sha256: digestText(text) };
  } catch (error) {
    return { kind: "error", code: "exception-invalid", message: "cannot read exceptions.json: " + (error as Error).message };
  } finally {
    closeSync(fd);
  }
}

/** Strictly parses and validates an `exceptions.json` document. */
export function parseExceptionsJson(text: string): ParseExceptionsResult {
  const parsed = parseJson(text);
  if (parsed.ok === false) {
    return { ok: false, code: "exception-invalid", message: "exceptions.json is not valid JSON: " + parsed.message };
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return { ok: false, code: "exception-invalid", message: "exceptions.json root must be a JSON object" };
  }
  const schema = asString(objGet(root, "schema"));
  if (schema !== EXCEPTIONS_SCHEMA) {
    return {
      ok: false,
      code: "exception-invalid",
      message: 'exceptions.json schema must be "' + EXCEPTIONS_SCHEMA + '"',
    };
  }
  const maxExceptions = asSafeInt(objGet(root, "max_exceptions"));
  if (maxExceptions === null || maxExceptions < 0 || maxExceptions > MAX_EXCEPTIONS) {
    return {
      ok: false,
      code: "exception-invalid",
      message: "exceptions.json max_exceptions must be an integer between 0 and " + String(MAX_EXCEPTIONS),
    };
  }
  const rawList = asArr(objGet(root, "exceptions"));
  if (rawList === null) {
    return { ok: false, code: "exception-invalid", message: "exceptions.json exceptions must be an array" };
  }
  if (rawList.length > MAX_EXCEPTIONS) {
    return {
      ok: false,
      code: "exception-budget-exceeded",
      message: "exceptions.json lists " + String(rawList.length) + " entries, above ceiling " + String(MAX_EXCEPTIONS),
    };
  }

  const entries: ExceptionEntry[] = [];
  const seenIds = new Set<string>();
  for (let i = 0; i < rawList.length; i++) {
    const item = asObj(rawList[i] as JsonValue);
    if (item === null) {
      return { ok: false, code: "exception-invalid", message: "exceptions[" + String(i) + "] must be an object" };
    }
    const id = asString(objGet(item, "id"));
    if (id === null || isValidExceptionId(id) === false) {
      return {
        ok: false,
        code: "exception-invalid",
        message: "exceptions[" + String(i) + "].id must match ^[a-z0-9][a-z0-9._-]{0,63}$",
      };
    }
    if (seenIds.has(id)) {
      return { ok: false, code: "exception-invalid", message: 'duplicate exception id "' + id + '"' };
    }
    seenIds.add(id);

    const rangeId = asString(objGet(item, "range_id"));
    if (rangeId === null || rangeId.length === 0) {
      return { ok: false, code: "exception-invalid", message: 'exception "' + id + '" must name a range_id' };
    }
    const offset = asSafeInt(objGet(item, "offset"));
    if (offset === null || offset < 0) {
      return { ok: false, code: "exception-invalid", message: 'exception "' + id + '" offset must be a non-negative integer' };
    }
    const length = asSafeInt(objGet(item, "length"));
    if (length === null || length <= 0) {
      return { ok: false, code: "exception-invalid", message: 'exception "' + id + '" length must be a positive integer' };
    }
    if (length > MAX_EXCEPTION_SPAN_BYTES) {
      return {
        ok: false,
        code: "exception-span-too-large",
        message:
          'exception "' + id + '" covers ' + String(length) + " bytes, past the " +
          String(MAX_EXCEPTION_SPAN_BYTES) + "-byte span cap",
      };
    }
    const bytesSha = asString(objGet(item, "bytes_sha256"));
    if (bytesSha === null || isSha256Digest(bytesSha) === false) {
      return {
        ok: false,
        code: "exception-invalid",
        message: 'exception "' + id + '" bytes_sha256 must be a sha256:<64 hex> digest',
      };
    }
    const kind = asString(objGet(item, "kind"));
    if (kind === null || isExceptionKind(kind) === false) {
      return {
        ok: false,
        code: "exception-invalid",
        message: 'exception "' + id + '" has unknown kind "' + String(kind) + '"',
      };
    }
    const invariant = asString(objGet(item, "invariant"));
    if (invariant === null || invariant.trim().length === 0) {
      return { ok: false, code: "exception-invalid", message: 'exception "' + id + '" must state a non-empty invariant' };
    }
    const mitigation = asString(objGet(item, "mitigation"));
    if (mitigation === null || mitigation.trim().length === 0) {
      return { ok: false, code: "exception-invalid", message: 'exception "' + id + '" must state a non-empty mitigation' };
    }
    const reviewedBy = asString(objGet(item, "reviewed_by"));
    if (reviewedBy === null || reviewedBy.trim().length === 0) {
      return { ok: false, code: "exception-invalid", message: 'exception "' + id + '" must state reviewed_by' };
    }
    const rawRev = objGet(item, "reviewed_revision");
    let reviewedRevision: string | null = null;
    if (rawRev !== null) {
      const revStr = asString(rawRev);
      if (revStr === null || revStr.trim().length === 0) {
        return {
          ok: false,
          code: "exception-invalid",
          message: 'exception "' + id + '" reviewed_revision must be a non-empty string when present',
        };
      }
      reviewedRevision = revStr;
    }

    const rawWaiver = objGet(item, "reviewer_waiver");
    let reviewerWaiver: SignedReviewerWaiver | null = null;
    if (rawWaiver !== null && rawWaiver.kind !== "null") {
      const wObj = asObj(rawWaiver);
      if (wObj === null) {
        return {
          ok: false,
          code: "exception-invalid",
          message: 'exception "' + id + '" reviewer_waiver must be an object when present',
        };
      }
      const wSchema = asString(objGet(wObj, "schema"));
      const wImg = asString(objGet(wObj, "image_sha256"));
      const wStmt = asString(objGet(wObj, "statement_id"));
      const wRange = asString(objGet(wObj, "range_id"));
      const wAxis = asString(objGet(wObj, "axis"));
      const wCode = asString(objGet(wObj, "code"));
      const wReason = asString(objGet(wObj, "reason"));
      const wKeyId = asString(objGet(wObj, "reviewer_key_id"));
      const wExp = asString(objGet(wObj, "expires_utc"));
      const wAlg = asString(objGet(wObj, "signature_alg"));
      const wSig = asString(objGet(wObj, "signature_base64"));
      if (
        wSchema !== REVIEWER_WAIVER_SCHEMA ||
        wImg === null ||
        wStmt === null ||
        wRange === null ||
        wAxis === null ||
        wCode === null ||
        wReason === null ||
        wKeyId === null ||
        wExp === null ||
        wAlg !== "ed25519" ||
        wSig === null
      ) {
        return {
          ok: false,
          code: "exception-invalid",
          message: 'exception "' + id + '" reviewer_waiver has missing or invalid fields',
        };
      }
      reviewerWaiver = {
        schema: REVIEWER_WAIVER_SCHEMA,
        image_sha256: wImg,
        statement_id: wStmt,
        range_id: wRange,
        axis: wAxis,
        code: wCode,
        reason: wReason,
        reviewer_key_id: wKeyId,
        expires_utc: wExp,
        signature_alg: "ed25519",
        signature_base64: wSig,
      };
    }

    entries.push({
      id,
      range_id: rangeId,
      offset,
      length,
      bytes_sha256: bytesSha,
      kind,
      invariant: invariant.trim(),
      mitigation: mitigation.trim(),
      reviewed_by: reviewedBy.trim(),
      reviewed_revision: reviewedRevision,
      ...(reviewerWaiver !== null ? { reviewer_waiver: reviewerWaiver } : {}),
    });
  }

  if (entries.length > maxExceptions) {
    return {
      ok: false,
      code: "exception-budget-exceeded",
      message:
        "exceptions.json lists " + String(entries.length) + " exception(s), above max_exceptions " +
        String(maxExceptions),
    };
  }

  return {
    ok: true,
    ledger: {
      schema: EXCEPTIONS_SCHEMA,
      max_exceptions: maxExceptions,
      exceptions: entries,
    },
  };
}

/** Maps each `ExceptionKind` to its canonical assurance axis (`cf`, `spatial`, `temporal`, `syscalls`). */
export function axisForExceptionKind(kind: ExceptionKind): string {
  if (kind === "mem-bounds" || kind === "stack-frame") return "spatial";
  if (kind === "loop-termination" || kind === "recursion") return "temporal";
  if (kind === "raw-syscall") return "syscalls";
  return "cf";
}

export const PROJECT_WAIVER_STATEMENT_SCHEMA = "zerolang-project-waiver-statement-v3";

/**
 * Computes the canonical 64-hex per-entry project waiver statement ID bound into Ed25519 reviewer
 * waivers (`zerolang-project-waiver-statement-v3`). Binds `(target, abi, image_sha256,
 * exception_id, range_id, range_file_offset, abs_file_offset, offset, length, bytes_sha256)` so a
 * signed waiver can never be widened, replayed onto another entry, or relocated via `project.json`
 * onto duplicate bytes elsewhere in the same image.
 */
export function computeProjectWaiverStatementId(input: {
  readonly target: string;
  readonly abi: string;
  readonly image_sha256: string;
  readonly exception_id: string;
  readonly range_id: string;
  readonly range_file_offset: number;
  readonly offset: number;
  readonly length: number;
  readonly bytes_sha256: string;
}): string {
  const absFileOffset = input.range_file_offset + input.offset;
  return createHash("sha256")
    .update(
      `${PROJECT_WAIVER_STATEMENT_SCHEMA}\n${input.target}\n${input.abi}\n${input.image_sha256}\n${input.exception_id}\n${input.range_id}\n${String(input.range_file_offset)}\n${String(absFileOffset)}\n${String(input.offset)}\n${String(input.length)}\n${input.bytes_sha256}\n`,
      "utf8",
    )
    .digest("hex");
}

export type ExceptionWaiversCheckResult =
  | { readonly ok: true; readonly verified_signed_waivers: number }
  | { readonly ok: false; readonly code: string; readonly message: string };

/**
 * Verifies Ed25519 reviewer-signed waivers (`zerolang-reviewer-waiver-v1`) attached to entries
 * in an `ExceptionsLedger`. Fails closed if `require_signed_waivers` is true and any entry lacks
 * a signature, or if any attached signature fails verification against `trusted_keys`, canonical
 * axis, or per-entry `(exception_id, range_id, range_file_offset, abs_file_offset, offset, length,
 * bytes_sha256)` `v3` statement binding.
 */
export function verifyExceptionReviewerWaivers(
  ledger: ExceptionsLedger,
  opts: {
    readonly target: string;
    readonly abi: string;
    readonly expected_image_sha256: string;
    readonly range_file_offsets: ReadonlyMap<string, number>;
    readonly trusted_keys: Readonly<Record<string, string>>;
    readonly now_utc: string;
    readonly require_signed_waivers: boolean;
  },
): ExceptionWaiversCheckResult {
  let verifiedCount = 0;
  for (let i = 0; i < ledger.exceptions.length; i++) {
    const entry = ledger.exceptions[i]!;
    const waiver = entry.reviewer_waiver ?? null;
    if (waiver === null) {
      if (opts.require_signed_waivers) {
        return {
          ok: false,
          code: "waiver-signature-required",
          message: `exception "${entry.id}" is missing a required Ed25519 reviewer_waiver signature`,
        };
      }
      continue;
    }
    const rangeFileOffset = opts.range_file_offsets.get(entry.range_id);
    if (
      rangeFileOffset === undefined ||
      !Number.isSafeInteger(rangeFileOffset) ||
      rangeFileOffset < 0 ||
      !Number.isSafeInteger(entry.offset) ||
      entry.offset < 0 ||
      !Number.isSafeInteger(rangeFileOffset + entry.offset)
    ) {
      return {
        ok: false,
        code: "waiver-binding-mismatch",
        message: `exception "${entry.id}" references range "${entry.range_id}" without a valid absolute file_offset`,
      };
    }
    const expectedStatementId = computeProjectWaiverStatementId({
      target: opts.target,
      abi: opts.abi,
      image_sha256: opts.expected_image_sha256,
      exception_id: entry.id,
      range_id: entry.range_id,
      range_file_offset: rangeFileOffset,
      offset: entry.offset,
      length: entry.length,
      bytes_sha256: entry.bytes_sha256,
    });
    const res = verifyReviewerWaiver(waiver, {
      expected_image_sha256: opts.expected_image_sha256,
      expected_statement_id: expectedStatementId,
      expected_range_id: entry.range_id,
      expected_axis: axisForExceptionKind(entry.kind),
      expected_code: entry.kind,
      trusted_keys: opts.trusted_keys,
      now_utc: opts.now_utc,
    });
    if (!res.ok) {
      return {
        ok: false,
        code: res.code,
        message: `exception "${entry.id}": ${res.message}`,
      };
    }
    verifiedCount += 1;
  }
  return { ok: true, verified_signed_waivers: verifiedCount };
}

type ParsedAttr = { id: string; kind: string | null };

function parseAttrList(inner: string): ParsedAttr | null {
  const parts = inner.split(",");
  let id: string | null = null;
  let kind: string | null = null;
  for (let i = 0; i < parts.length; i++) {
    const part = (parts[i] as string).trim();
    if (part.length === 0) continue;
    const eq = part.indexOf("=");
    if (eq <= 0) return null;
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    if (key === "id") {
      if (id !== null || isValidExceptionId(val) === false) return null;
      id = val;
    } else if (key === "kind") {
      if (kind !== null || val.length === 0) return null;
      kind = val;
    } else {
      return null;
    }
  }
  if (id === null) return null;
  return { id, kind };
}

function commentBodyOf(rawText: string): string {
  const semi = rawText.indexOf(";");
  const hash = rawText.indexOf("#");
  let cut = -1;
  if (semi >= 0 && hash >= 0) cut = semi < hash ? semi : hash;
  else if (semi >= 0) cut = semi;
  else if (hash >= 0) cut = hash;
  return cut < 0 ? "" : rawText.slice(cut + 1).trim();
}

/**
 * Extracts read-only `@unsafe(id=..., kind=...)`, `@unsafe-begin(id=..., kind=...)`, and
 * `@unsafe-end(id=...)` annotations from a hex source without altering parsed bytes.
 */
export function parseSourceUnsafeMarkers(text: string, sourceName: string = "source.hex"): ParseMarkersResult {
  const mapped = parseHexWithMap(text, sourceName);
  if (mapped.ok === false) {
    return { ok: false, code: mapped.error.code, message: mapped.error.message, line: mapped.error.line };
  }

  const markers: SourceUnsafeMarker[] = [];
  const seenIds = new Set<string>();
  let openSpan: { id: string; kind: ExceptionKind; startByte: number; endByte: number; line: number } | null = null;

  for (let i = 0; i < mapped.map.lines.length; i++) {
    const rec = mapped.map.lines[i]!;
    const comment = commentBodyOf(rec.rawText);
    const hasBytes = rec.endByte > rec.startByte;
    if (openSpan !== null && hasBytes) {
      openSpan.endByte = rec.endByte;
    }
    if (comment.indexOf("@unsafe") < 0) continue;

    const beginIdx = comment.indexOf("@unsafe-begin(");
    const endIdx = comment.indexOf("@unsafe-end(");
    const singleIdx = beginIdx < 0 && endIdx < 0 ? comment.indexOf("@unsafe(") : -1;

    if (beginIdx < 0 && endIdx < 0 && singleIdx < 0) {
      return {
        ok: false,
        code: "exception-invalid",
        message: "line " + String(rec.line) + ": malformed @unsafe directive; expected @unsafe(...), @unsafe-begin(...), or @unsafe-end(...)",
        line: rec.line,
      };
    }
    if ((beginIdx >= 0 && endIdx >= 0) || (beginIdx >= 0 && comment.indexOf("@unsafe-begin(", beginIdx + 14) >= 0) || (endIdx >= 0 && comment.indexOf("@unsafe-end(", endIdx + 12) >= 0) || (singleIdx >= 0 && comment.indexOf("@unsafe(", singleIdx + 8) >= 0)) {
      return {
        ok: false,
        code: "exception-invalid",
        message: "line " + String(rec.line) + ": at most one @unsafe directive is allowed per line",
        line: rec.line,
      };
    }

    if (beginIdx >= 0) {
      if (openSpan !== null) {
        return {
          ok: false,
          code: "exception-invalid",
          message: 'line ' + String(rec.line) + ': nested @unsafe-begin inside "' + openSpan.id + '"',
          line: rec.line,
        };
      }
      const close = comment.indexOf(")", beginIdx + 14);
      if (close < 0) {
        return { ok: false, code: "exception-invalid", message: "line " + String(rec.line) + ": unclosed @unsafe-begin(", line: rec.line };
      }
      const attrs = parseAttrList(comment.slice(beginIdx + 14, close));
      if (attrs === null || attrs.kind === null || isExceptionKind(attrs.kind) === false) {
        return {
          ok: false,
          code: "exception-invalid",
          message: "line " + String(rec.line) + ": @unsafe-begin requires valid id and kind",
          line: rec.line,
        };
      }
      if (seenIds.has(attrs.id)) {
        return {
          ok: false,
          code: "exception-invalid",
          message: 'line ' + String(rec.line) + ': duplicate @unsafe id "' + attrs.id + '"',
          line: rec.line,
        };
      }
      seenIds.add(attrs.id);
      openSpan = {
        id: attrs.id,
        kind: attrs.kind,
        startByte: rec.startByte,
        endByte: rec.endByte,
        line: rec.line,
      };
      continue;
    }

    if (endIdx >= 0) {
      const close = comment.indexOf(")", endIdx + 12);
      if (close < 0) {
        return { ok: false, code: "exception-invalid", message: "line " + String(rec.line) + ": unclosed @unsafe-end(", line: rec.line };
      }
      const attrs = parseAttrList(comment.slice(endIdx + 12, close));
      if (attrs === null || openSpan === null || attrs.id !== openSpan.id) {
        return {
          ok: false,
          code: "exception-invalid",
          message: "line " + String(rec.line) + ": @unsafe-end does not match an open @unsafe-begin",
          line: rec.line,
        };
      }
      const len = openSpan.endByte - openSpan.startByte;
      if (len <= 0) {
        return {
          ok: false,
          code: "exception-invalid",
          message: 'line ' + String(rec.line) + ': @unsafe-begin "' + openSpan.id + '" covers no bytes',
          line: rec.line,
        };
      }
      if (len > MAX_EXCEPTION_SPAN_BYTES) {
        return {
          ok: false,
          code: "exception-span-too-large",
          message:
            'line ' + String(rec.line) + ': @unsafe-begin "' + openSpan.id + '" covers ' + String(len) +
            " bytes, past the " + String(MAX_EXCEPTION_SPAN_BYTES) + "-byte span cap",
          line: rec.line,
        };
      }
      markers.push({
        id: openSpan.id,
        kind: openSpan.kind,
        offset: openSpan.startByte,
        length: len,
        line: openSpan.line,
        bytes_sha256: digestBytes(mapped.map.bytes.slice(openSpan.startByte, openSpan.endByte)),
      });
      openSpan = null;
      continue;
    }

    if (singleIdx >= 0) {
      if (openSpan !== null) {
        return {
          ok: false,
          code: "exception-invalid",
          message: 'line ' + String(rec.line) + ': @unsafe inside open @unsafe-begin "' + openSpan.id + '"',
          line: rec.line,
        };
      }
      const close = comment.indexOf(")", singleIdx + 8);
      if (close < 0) {
        return { ok: false, code: "exception-invalid", message: "line " + String(rec.line) + ": unclosed @unsafe(", line: rec.line };
      }
      const attrs = parseAttrList(comment.slice(singleIdx + 8, close));
      if (attrs === null || attrs.kind === null || isExceptionKind(attrs.kind) === false) {
        return {
          ok: false,
          code: "exception-invalid",
          message: "line " + String(rec.line) + ": @unsafe requires valid id and kind",
          line: rec.line,
        };
      }
      if (seenIds.has(attrs.id)) {
        return {
          ok: false,
          code: "exception-invalid",
          message: 'line ' + String(rec.line) + ': duplicate @unsafe id "' + attrs.id + '"',
          line: rec.line,
        };
      }
      const len = rec.endByte - rec.startByte;
      if (len <= 0) {
        return {
          ok: false,
          code: "exception-invalid",
          message: 'line ' + String(rec.line) + ': @unsafe "' + attrs.id + '" sits on a line with no bytes',
          line: rec.line,
        };
      }
      if (len > MAX_EXCEPTION_SPAN_BYTES) {
        return {
          ok: false,
          code: "exception-span-too-large",
          message:
            'line ' + String(rec.line) + ': @unsafe "' + attrs.id + '" covers ' + String(len) +
            " bytes, past the " + String(MAX_EXCEPTION_SPAN_BYTES) + "-byte span cap",
          line: rec.line,
        };
      }
      seenIds.add(attrs.id);
      markers.push({
        id: attrs.id,
        kind: attrs.kind,
        offset: rec.startByte,
        length: len,
        line: rec.line,
        bytes_sha256: digestBytes(mapped.map.bytes.slice(rec.startByte, rec.endByte)),
      });
      continue;
    }

    return {
      ok: false,
      code: "exception-invalid",
      message: "line " + String(rec.line) + ": malformed @unsafe annotation",
      line: rec.line,
    };
  }

  if (openSpan !== null) {
    return {
      ok: false,
      code: "exception-invalid",
      message: 'line ' + String(openSpan.line) + ': unclosed @unsafe-begin "' + openSpan.id + '"',
      line: openSpan.line,
    };
  }

  return { ok: true, markers };
}
