/**
 * Author-committed native patch manifest schema, strict parser, bounded reader, and
 * DWARF32 `.eh_frame` FDE inspector for Phase 1 same-slot in-place ELF64 leaf patching.
 *
 * Strictly zero code generation: a manifest pins every modified byte range (`expected_hex`
 * and `new_hex`) to the input binary's SHA-256 and `expected_output_sha256` so
 * `native-patch-apply` only validates, places committed bytes, re-derives byte-for-byte,
 * and can revert back to the exact original input binary.
 *
 * Pure erasable TypeScript with zero `BigInt` and zero imports from `src/experimental/`.
 */
import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";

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
import { sha256BytesHex, sha256TextHex, type ForeignTargetId } from "./subject.ts";

export const NATIVE_PATCH_MANIFEST_SCHEMA = "zerolang-native-patch-manifest-v1";
export const NATIVE_PATCH_CHECK_SCHEMA = "zerolang-native-patch-check-v1";
export const NATIVE_PATCH_RECEIPT_SCHEMA = "zerolang-native-patch-receipt-v1";

export const MAX_NATIVE_PATCH_MANIFEST_BYTES = 2_097_152;
export const MAX_NATIVE_PATCH_SPLICES = 256;
export const MAX_NATIVE_PATCH_APPEND_PAGES = 4;
export const MAX_NATIVE_PATCH_SPLICE_BYTES = 131_072;
export const MAX_NATIVE_PATCH_APPEND_BYTES = 262_144;
export const MAX_EH_FRAME_SCAN_RECORDS = 262_144;

export type NativePatchPlacement = "in-place" | "new-segment";
export type NativePatchAssuranceTier = "safety-only" | "differential-tested" | "proved-equivalent";
export type NativePatchSpliceKind = "code" | "eh_frame_cfa" | "elf_header" | "call_site";
export type NativePatchAppendPageKind = "pht_ro" | "code_rx";

export type NativePatchAppendPage = {
  label: string;
  kind: NativePatchAppendPageKind;
  file_offset: number;
  vaddr: string;
  flags: number;
  length: number;
  hex: string;
};
export type NativePatchBufferContractKind =
  | "buf-len-to-u64"
  | "bytes-slice-to-u64"
  | "string-to-u64"
  | "mut-buf-len-to-u64"
  | "two-buf-len-to-u64"
  | "copy-buf-len-to-u64"
  | "three-buf-len-to-u64";

export type NativePatchArgContract =
  | { kind: "opaque-ints" }
  | {
      kind: NativePatchBufferContractKind;
      justification: string;
    };

export type NativePatchClobberBasis =
  | "stb-global-sysv-c-abi"
  | "stb-global-aapcs64-c-abi"
  | "verified-callers-dead";

export type NativePatchClobberAssumption = {
  basis: NativePatchClobberBasis;
  extra_clobbers: string[];
  justification: string;
};

export type NativePatchStructBoundAccess = "read" | "read_write";
export type NativePatchStructAlign = 1 | 2 | 4 | 8 | 16 | 32 | 64;

export type NativePatchStructBoundParam = {
  reg: string;
  size: number;
  access: NativePatchStructBoundAccess;
  align?: NativePatchStructAlign;
};

export type NativePatchStructBounds = {
  params: NativePatchStructBoundParam[];
  justification: string;
};

export const MIN_CONTRACT_JUSTIFICATION_CHARS = 8;
export const MAX_CONTRACT_JUSTIFICATION_CHARS = 512;

export type NativePatchSplice = {
  label: string;
  kind: NativePatchSpliceKind;
  file_offset: number;
  vaddr: string;
  length: number;
  expected_hex: string;
  new_hex: string;
};

export type NativePatchManifest = {
  schema: "zerolang-native-patch-manifest-v1";
  target: ForeignTargetId;
  container: "elf64";
  placement: NativePatchPlacement;
  target_symbol: string;
  target_vaddr: string;
  fast_vaddr?: string;
  direct_callers_only?: boolean;
  profile: string;
  abi: string;
  arg_contract: NativePatchArgContract;
  clobber_assumption?: NativePatchClobberAssumption;
  struct_bounds?: NativePatchStructBounds;
  assurance_tier: NativePatchAssuranceTier;
  input_binary_sha256: string;
  input_binary_bytes: number;
  expected_output_sha256: string;
  expected_output_bytes: number;
  splices: NativePatchSplice[];
  append_pages?: NativePatchAppendPage[];
};

export type NativePatchManifestParseResult =
  | { ok: true; manifest: NativePatchManifest }
  | { ok: false; code: string; message: string };

export type ReadManifestFileResult =
  | { ok: true; text: string }
  | { ok: false; kind: "too-large" | "io"; size?: number; detail: string };

export type EhFrameFdeInspection =
  | { ok: true; found: false }
  | {
      ok: true;
      found: true;
      fdeFileOffset: number;
      fdeLength: number;
      pcBegin: number;
      pcRange: number;
      hasLsda: boolean;
      cfaFileOffset: number;
      cfaVaddr: number;
      cfaLength: number;
      cfaBytes: number[];
      allNop: boolean;
      cieCodeAlignFactor: number;
      cieDataAlignFactor: number;
      cieReturnAddressReg: number;
      cieInitialInstructions: number[];
    }
  | { ok: false; code: string; message: string };

const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const TEXT_READ_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG | O_NOFOLLOW_FLAG;

const HEX_LOWER_DIGITS = "0123456789abcdef";

/** Encodes a byte slice as lowercase hex with no spaces. */
export function bytesToHexLower(bytes: readonly number[] | Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    const b = (bytes[i] as number) & 0xff;
    out += HEX_LOWER_DIGITS.charAt((b >>> 4) & 0xf) + HEX_LOWER_DIGITS.charAt(b & 0xf);
  }
  return out;
}

/** Decodes a strict lowercase/uppercase hex string with no spaces into bytes, or returns null. */
export function hexToBytesStrict(hex: string): number[] | null {
  if (hex.length % 2 !== 0) return null;
  const out: number[] = [];
  for (let i = 0; i < hex.length; i += 2) {
    const hi = parseHexNibble(hex.charCodeAt(i));
    const lo = parseHexNibble(hex.charCodeAt(i + 1));
    if (hi < 0 || lo < 0) return null;
    out.push((hi << 4) | lo);
  }
  return out;
}

function parseHexNibble(c: number): number {
  if (c >= 0x30 && c <= 0x39) return c - 0x30;
  if (c >= 0x61 && c <= 0x66) return c - 0x61 + 10;
  if (c >= 0x41 && c <= 0x46) return c - 0x41 + 10;
  return -1;
}

function isSha256Prefixed(s: string): boolean {
  if (s.length !== 71 || !s.startsWith("sha256:")) return false;
  for (let i = 7; i < 71; i++) {
    const c = s.charCodeAt(i);
    const isDigit = c >= 0x30 && c <= 0x39;
    const isLowerHex = c >= 0x61 && c <= 0x66;
    if (!isDigit && !isLowerHex) return false;
  }
  return true;
}

/** Parses a `0x`-prefixed non-negative hex virtual address into a safe integer, or null. */
export function parseHexVa(raw: string): number | null {
  if (!raw.startsWith("0x") || raw.length < 3 || raw.length > 15) return null;
  let val = 0;
  for (let i = 2; i < raw.length; i++) {
    const nib = parseHexNibble(raw.charCodeAt(i));
    if (nib < 0) return null;
    val = val * 16 + nib;
    if (!Number.isSafeInteger(val)) return null;
  }
  return val;
}

/** Formats a safe non-negative integer as lowercase `0x...` hex. */
export function formatHexVa(va: number): string {
  return "0x" + va.toString(16);
}

/** Reads a regular non-symlink manifest JSON file up to `maxBytes`. */
export function readManifestFileBounded(
  path: string,
  maxBytes: number = MAX_NATIVE_PATCH_MANIFEST_BYTES,
): ReadManifestFileResult {
  let fd = -1;
  try {
    fd = openSync(path, TEXT_READ_FLAGS);
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, kind: "io", detail: `${path} is not a regular file` };
    }
    if (st.size > maxBytes) {
      return {
        ok: false,
        kind: "too-large",
        size: st.size,
        detail: `${path} is ${String(st.size)} bytes, past the ${String(maxBytes)}-byte manifest limit`,
      };
    }
    const buf = Buffer.alloc(st.size + 1);
    let total = 0;
    while (total < buf.length) {
      const n = readSync(fd, buf, total, buf.length - total, null);
      if (n <= 0) break;
      total += n;
      if (total > maxBytes) {
        return {
          ok: false,
          kind: "too-large",
          size: total,
          detail: `${path} exceeds the ${String(maxBytes)}-byte manifest limit`,
        };
      }
    }
    return { ok: true, text: buf.subarray(0, total).toString("utf8") };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, kind: "io", detail: `cannot read manifest ${path}: ${msg}` };
  } finally {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore close error
      }
    }
  }
}

function fail(code: string, message: string): NativePatchManifestParseResult {
  return { ok: false, code, message };
}

function hasOnlyAllowedKeys(obj: JsonObject, allowed: readonly string[]): string | null {
  for (let i = 0; i < obj.keys.length; i++) {
    const k = obj.keys[i] as string;
    if (allowed.indexOf(k) < 0) return k;
  }
  return null;
}

const MANIFEST_KEYS: readonly string[] = [
  "schema",
  "target",
  "container",
  "placement",
  "target_symbol",
  "target_vaddr",
  "fast_vaddr",
  "direct_callers_only",
  "profile",
  "abi",
  "arg_contract",
  "clobber_assumption",
  "struct_bounds",
  "assurance_tier",
  "input_binary_sha256",
  "input_binary_bytes",
  "expected_output_sha256",
  "expected_output_bytes",
  "splices",
  "append_pages",
];

const APPEND_PAGE_KEYS: readonly string[] = [
  "label",
  "kind",
  "file_offset",
  "vaddr",
  "flags",
  "length",
  "hex",
];

const ARG_CONTRACT_KEYS: readonly string[] = ["kind", "justification"];
const CLOBBER_ASSUMPTION_KEYS: readonly string[] = ["basis", "extra_clobbers", "justification"];
const STRUCT_BOUNDS_KEYS: readonly string[] = ["params", "justification"];
const STRUCT_BOUND_PARAM_KEYS: readonly string[] = ["reg", "size", "access", "align"];

export function isBufferContractKind(raw: string): raw is NativePatchBufferContractKind {
  return (
    raw === "buf-len-to-u64" ||
    raw === "bytes-slice-to-u64" ||
    raw === "string-to-u64" ||
    raw === "mut-buf-len-to-u64" ||
    raw === "two-buf-len-to-u64" ||
    raw === "copy-buf-len-to-u64" ||
    raw === "three-buf-len-to-u64"
  );
}

/** Validates an explicit CLI or manifest argument contract; buffer contracts require justification. */
export function validateArgContract(
  kind: string,
  justification: string | null,
): { ok: true; contract: NativePatchArgContract } | { ok: false; code: string; message: string } {
  if (kind === "opaque-ints") {
    if (justification !== null && justification.trim().length > 0) {
      return {
        ok: false,
        code: "manifest-invalid",
        message: 'arg_contract kind "opaque-ints" does not take a justification',
      };
    }
    return { ok: true, contract: { kind: "opaque-ints" } };
  }
  if (!isBufferContractKind(kind)) {
    return {
      ok: false,
      code: "unsupported-arg-contract",
      message: `unsupported arg_contract kind "${kind}" (expected "opaque-ints", "buf-len-to-u64", "bytes-slice-to-u64", "string-to-u64", "mut-buf-len-to-u64", "two-buf-len-to-u64", "copy-buf-len-to-u64", or "three-buf-len-to-u64")`,
    };
  }
  const trimmed = justification === null ? "" : justification.trim();
  if (trimmed.length < MIN_CONTRACT_JUSTIFICATION_CHARS || trimmed.length > MAX_CONTRACT_JUSTIFICATION_CHARS) {
    return {
      ok: false,
      code: "arg-contract-justification-required",
      message: `buffer arg_contract "${kind}" requires an explicit justification of ${String(MIN_CONTRACT_JUSTIFICATION_CHARS)}..${String(MAX_CONTRACT_JUSTIFICATION_CHARS)} characters`,
    };
  }
  return { ok: true, contract: { kind, justification: trimmed } };
}

/** Computes a deterministic SHA-256 digest of a `NativePatchArgContract` for subject binding. */
export function computeArgContractSha256(contract: NativePatchArgContract): string {
  return sha256TextHex("zerolang-native-patch-arg-contract-v1\n" + JSON.stringify(contract));
}

const SPLICE_KEYS: readonly string[] = [
  "label",
  "kind",
  "file_offset",
  "vaddr",
  "length",
  "expected_hex",
  "new_hex",
];

/** Strictly parses and validates an author-committed `zerolang-native-patch-manifest-v1` document. */
export function parseNativePatchManifestJson(text: string): NativePatchManifestParseResult {
  if (text.length > MAX_NATIVE_PATCH_MANIFEST_BYTES) {
    return fail("manifest-too-large", `manifest exceeds ${String(MAX_NATIVE_PATCH_MANIFEST_BYTES)} bytes`);
  }
  const parsed = parseJson(text);
  if (parsed.ok === false) {
    return fail("manifest-invalid-json", `invalid manifest JSON at offset ${String(parsed.offset)}: ${parsed.message}`);
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return fail("manifest-invalid", "manifest root must be a JSON object");
  }
  const extraKey = hasOnlyAllowedKeys(root, MANIFEST_KEYS);
  if (extraKey !== null) {
    return fail("manifest-invalid", `unexpected manifest field "${extraKey}"`);
  }

  const schema = asString(objGet(root, "schema"));
  if (schema !== NATIVE_PATCH_MANIFEST_SCHEMA) {
    return fail(
      "manifest-schema-unsupported",
      `manifest schema must be "${NATIVE_PATCH_MANIFEST_SCHEMA}" (got ${schema === null ? "missing" : `"${schema}"`})`,
    );
  }

  const targetRaw = asString(objGet(root, "target"));
  if (targetRaw !== "linux-x86_64" && targetRaw !== "linux-aarch64") {
    return fail("manifest-invalid", `manifest target must be "linux-x86_64" or "linux-aarch64"`);
  }
  const target: ForeignTargetId = targetRaw;

  const container = asString(objGet(root, "container"));
  if (container !== "elf64") {
    return fail("container-not-supported", `manifest container must be "elf64" in Phase 1`);
  }

  const placementRaw = asString(objGet(root, "placement"));
  if (placementRaw !== "in-place" && placementRaw !== "new-segment") {
    return fail(
      "placement-not-supported",
      `manifest placement must be "in-place" or "new-segment" (got ${placementRaw === null ? "missing" : `"${placementRaw}"`})`,
    );
  }
  const placement: NativePatchPlacement = placementRaw;

  const targetSymbol = asString(objGet(root, "target_symbol"));
  if (targetSymbol === null || targetSymbol.length === 0 || targetSymbol.length > 4096) {
    return fail("manifest-invalid", "target_symbol must be a non-empty string");
  }

  const targetVaddr = asString(objGet(root, "target_vaddr"));
  if (targetVaddr === null || parseHexVa(targetVaddr) === null) {
    return fail("manifest-invalid", "target_vaddr must be a 0x-prefixed hex address");
  }

  const profile = asString(objGet(root, "profile"));
  if (profile === null || profile.length === 0) {
    return fail("manifest-invalid", "profile must be a non-empty string");
  }

  const abi = asString(objGet(root, "abi"));
  if (abi === null || abi.length === 0) {
    return fail("manifest-invalid", "abi must be a non-empty string");
  }

  let argContract: NativePatchArgContract = { kind: "opaque-ints" };
  const rawArgContract = objGet(root, "arg_contract");
  if (rawArgContract !== null) {
    const acObj = asObj(rawArgContract);
    if (acObj === null) {
      return fail("manifest-invalid", "arg_contract must be an object");
    }
    const acExtra = hasOnlyAllowedKeys(acObj, ARG_CONTRACT_KEYS);
    if (acExtra !== null) {
      return fail("manifest-invalid", `unexpected arg_contract field "${acExtra}"`);
    }
    const acKind = asString(objGet(acObj, "kind"));
    if (acKind === null) {
      return fail("manifest-invalid", "arg_contract.kind must be a string");
    }
    const rawJust = objGet(acObj, "justification");
    let justStr: string | null = null;
    if (rawJust !== null) {
      const s = asString(rawJust);
      if (s === null) {
        return fail("manifest-invalid", "arg_contract.justification must be a string");
      }
      justStr = s;
    }
    const validated = validateArgContract(acKind, justStr);
    if (validated.ok === false) {
      return fail(validated.code, validated.message);
    }
    argContract = validated.contract;
  }

  let clobberAssumption: NativePatchClobberAssumption | undefined = undefined;
  const rawClobberAssumption = objGet(root, "clobber_assumption");
  if (rawClobberAssumption !== null) {
    const caObj = asObj(rawClobberAssumption);
    if (caObj === null) {
      return fail("clobber-assumption-invalid", "clobber_assumption must be an object");
    }
    const caExtra = hasOnlyAllowedKeys(caObj, CLOBBER_ASSUMPTION_KEYS);
    if (caExtra !== null) {
      return fail("clobber-assumption-invalid", `unexpected clobber_assumption field "${caExtra}"`);
    }
    const basisRaw = asString(objGet(caObj, "basis"));
    if (
      basisRaw !== "stb-global-sysv-c-abi" &&
      basisRaw !== "stb-global-aapcs64-c-abi" &&
      basisRaw !== "verified-callers-dead"
    ) {
      return fail(
        "clobber-assumption-invalid",
        `clobber_assumption.basis must be "stb-global-sysv-c-abi", "stb-global-aapcs64-c-abi", or "verified-callers-dead"`,
      );
    }
    const regsArr = asArr(objGet(caObj, "extra_clobbers"));
    if (regsArr === null || regsArr.length === 0 || regsArr.length > 64) {
      return fail(
        "clobber-assumption-invalid",
        "clobber_assumption.extra_clobbers must be an array of 1..64 register names",
      );
    }
    const regs: string[] = [];
    for (let i = 0; i < regsArr.length; i++) {
      const r = asString(regsArr[i] ?? null);
      if (r === null || r.trim().length === 0) {
        return fail(
          "clobber-assumption-invalid",
          `clobber_assumption.extra_clobbers[${String(i)}] must be a non-empty register string`,
        );
      }
      regs.push(r.trim().toLowerCase());
    }
    const caJust = asString(objGet(caObj, "justification"));
    if (caJust === null) {
      return fail(
        "clobber-assumption-justification-required",
        "clobber_assumption requires a justification string",
      );
    }
    clobberAssumption = {
      basis: basisRaw,
      extra_clobbers: regs,
      justification: caJust,
    };
  }

  let structBounds: NativePatchStructBounds | undefined = undefined;
  const rawStructBounds = objGet(root, "struct_bounds");
  if (rawStructBounds !== null) {
    const sbObj = asObj(rawStructBounds);
    if (sbObj === null) {
      return fail("struct-bounds-invalid", "struct_bounds must be an object");
    }
    const sbExtra = hasOnlyAllowedKeys(sbObj, STRUCT_BOUNDS_KEYS);
    if (sbExtra !== null) {
      return fail("struct-bounds-invalid", `unexpected struct_bounds field "${sbExtra}"`);
    }
    const sbJust = asString(objGet(sbObj, "justification"));
    if (sbJust === null) {
      return fail(
        "struct-bounds-justification-required",
        "struct_bounds requires a justification string",
      );
    }
    const paramsArr = asArr(objGet(sbObj, "params"));
    if (paramsArr === null || paramsArr.length === 0 || paramsArr.length > 8) {
      return fail("struct-bounds-invalid", "struct_bounds.params must be an array of 1..8 entries");
    }
    const params: NativePatchStructBoundParam[] = [];
    for (let i = 0; i < paramsArr.length; i++) {
      const pObj = asObj(paramsArr[i] ?? null);
      if (pObj === null) {
        return fail("struct-bounds-invalid", `struct_bounds.params[${String(i)}] must be an object`);
      }
      const pExtra = hasOnlyAllowedKeys(pObj, STRUCT_BOUND_PARAM_KEYS);
      if (pExtra !== null) {
        return fail("struct-bounds-invalid", `unexpected field "${pExtra}" in struct_bounds.params[${String(i)}]`);
      }
      const reg = asString(objGet(pObj, "reg"));
      const size = asSafeInt(objGet(pObj, "size"));
      const access = asString(objGet(pObj, "access"));
      const alignRaw = objGet(pObj, "align");
      if (reg === null || size === null || (access !== "read" && access !== "read_write")) {
        return fail(
          "struct-bounds-invalid",
          `struct_bounds.params[${String(i)}] requires valid reg, size, and access ("read" | "read_write")`,
        );
      }
      let align: NativePatchStructAlign = 1;
      if (alignRaw !== null) {
        const alignNum = asSafeInt(alignRaw);
        if (
          alignNum !== 1 &&
          alignNum !== 2 &&
          alignNum !== 4 &&
          alignNum !== 8 &&
          alignNum !== 16 &&
          alignNum !== 32 &&
          alignNum !== 64
        ) {
          return fail(
            "struct-bounds-invalid",
            `struct_bounds.params[${String(i)}].align must be 1, 2, 4, 8, 16, 32, or 64`,
          );
        }
        align = alignNum;
      }
      params.push({ reg: reg.trim().toLowerCase(), size, access, align });
    }
    structBounds = { params, justification: sbJust };
  }

  const tierRaw = asString(objGet(root, "assurance_tier"));
  if (
    tierRaw !== "safety-only" &&
    tierRaw !== "differential-tested" &&
    tierRaw !== "proved-equivalent"
  ) {
    return fail(
      "manifest-invalid",
      'assurance_tier must be "safety-only", "differential-tested", or "proved-equivalent"',
    );
  }
  const assuranceTier: NativePatchAssuranceTier = tierRaw;

  const inputSha = asString(objGet(root, "input_binary_sha256"));
  if (inputSha === null || !isSha256Prefixed(inputSha)) {
    return fail("manifest-invalid", "input_binary_sha256 must be sha256:<64 lowercase hex>");
  }

  const inputBytes = asSafeInt(objGet(root, "input_binary_bytes"));
  if (inputBytes === null || inputBytes < 64) {
    return fail("manifest-invalid", "input_binary_bytes must be a safe integer >= 64");
  }

  const outputSha = asString(objGet(root, "expected_output_sha256"));
  if (outputSha === null || !isSha256Prefixed(outputSha)) {
    return fail("manifest-invalid", "expected_output_sha256 must be sha256:<64 lowercase hex>");
  }

  const outputBytes = asSafeInt(objGet(root, "expected_output_bytes"));
  if (placement === "in-place") {
    if (outputBytes === null || outputBytes !== inputBytes) {
      return fail(
        "manifest-invalid",
        "in-place manifest requires expected_output_bytes === input_binary_bytes",
      );
    }
  } else {
    if (outputBytes === null || outputBytes <= inputBytes || outputBytes - inputBytes > 16 * 1024 * 1024) {
      return fail(
        "manifest-invalid",
        "new-segment manifest requires expected_output_bytes strictly greater than input_binary_bytes (at most +16 MiB)",
      );
    }
  }

  let fastVaddr: string | undefined = undefined;
  const rawFastVaddr = objGet(root, "fast_vaddr");
  if (placement === "in-place") {
    if (rawFastVaddr !== null) {
      return fail("manifest-invalid", 'in-place manifest must not specify "fast_vaddr"');
    }
  } else {
    const fv = asString(rawFastVaddr);
    if (fv === null || parseHexVa(fv) === null) {
      return fail("manifest-invalid", 'new-segment manifest requires a 0x-prefixed hex "fast_vaddr"');
    }
    fastVaddr = fv;
  }

  let directCallersOnly: boolean | undefined = undefined;
  const rawDirectOnly = objGet(root, "direct_callers_only");
  if (rawDirectOnly !== null) {
    if (placement === "in-place") {
      return fail("manifest-invalid", 'in-place manifest must not specify "direct_callers_only"');
    }
    const b = asBool(rawDirectOnly);
    if (b === null) {
      return fail("manifest-invalid", "direct_callers_only must be a boolean");
    }
    directCallersOnly = b;
  }

  const splicesArr = asArr(objGet(root, "splices"));
  if (
    splicesArr === null ||
    splicesArr.length === 0 ||
    splicesArr.length > MAX_NATIVE_PATCH_SPLICES
  ) {
    return fail(
      "manifest-invalid",
      `splices must be an array with 1..${String(MAX_NATIVE_PATCH_SPLICES)} entries`,
    );
  }

  const splices: NativePatchSplice[] = [];
  const seenLabels = new Set<string>();
  let codeCount = 0;
  let elfHeaderCount = 0;
  let callSiteCount = 0;

  for (let i = 0; i < splicesArr.length; i++) {
    const sObj = asObj(splicesArr[i] ?? null);
    if (sObj === null) {
      return fail("manifest-invalid", `splices[${String(i)}] must be an object`);
    }
    const sExtra = hasOnlyAllowedKeys(sObj, SPLICE_KEYS);
    if (sExtra !== null) {
      return fail("manifest-invalid", `unexpected field "${sExtra}" in splices[${String(i)}]`);
    }
    const label = asString(objGet(sObj, "label"));
    if (label === null || label.length === 0 || label.length > 128) {
      return fail("manifest-invalid", `splices[${String(i)}].label must be a non-empty string`);
    }
    if (seenLabels.has(label)) {
      return fail("manifest-invalid", `duplicate splice label "${label}"`);
    }
    seenLabels.add(label);

    const kindRaw = asString(objGet(sObj, "kind"));
    if (placement === "in-place") {
      if (kindRaw !== "code" && kindRaw !== "eh_frame_cfa") {
        return fail(
          "manifest-invalid",
          `in-place splices[${String(i)}].kind must be "code" or "eh_frame_cfa"`,
        );
      }
      if (kindRaw === "code") codeCount += 1;
    } else {
      if (kindRaw !== "elf_header" && kindRaw !== "call_site") {
        return fail(
          "manifest-invalid",
          `new-segment splices[${String(i)}].kind must be "elf_header" or "call_site"`,
        );
      }
      if (kindRaw === "elf_header") elfHeaderCount += 1;
      if (kindRaw === "call_site") callSiteCount += 1;
    }

    const fileOffset = asSafeInt(objGet(sObj, "file_offset"));
    const length = asSafeInt(objGet(sObj, "length"));
    if (
      fileOffset === null ||
      fileOffset < 0 ||
      length === null ||
      length <= 0 ||
      length > MAX_NATIVE_PATCH_SPLICE_BYTES ||
      fileOffset + length > inputBytes
    ) {
      return fail(
        "manifest-invalid",
        `splices[${String(i)}] file_offset/length out of bounds for input_binary_bytes`,
      );
    }

    const vaddr = asString(objGet(sObj, "vaddr"));
    if (vaddr === null || parseHexVa(vaddr) === null) {
      return fail("manifest-invalid", `splices[${String(i)}].vaddr must be a 0x-prefixed hex address`);
    }

    const expectedHex = asString(objGet(sObj, "expected_hex"));
    const newHex = asString(objGet(sObj, "new_hex"));
    if (expectedHex === null || newHex === null) {
      return fail("manifest-invalid", `splices[${String(i)}] requires expected_hex and new_hex`);
    }
    const expBytes = hexToBytesStrict(expectedHex);
    const newBytes = hexToBytesStrict(newHex);
    if (expBytes === null || expBytes.length !== length) {
      return fail(
        "manifest-invalid",
        `splices[${String(i)}].expected_hex must decode to exactly ${String(length)} bytes`,
      );
    }
    if (newBytes === null || newBytes.length !== length) {
      return fail(
        "manifest-invalid",
        `splices[${String(i)}].new_hex must decode to exactly ${String(length)} bytes`,
      );
    }

    splices.push({
      label,
      kind: kindRaw,
      file_offset: fileOffset,
      vaddr,
      length,
      expected_hex: bytesToHexLower(expBytes),
      new_hex: bytesToHexLower(newBytes),
    });
  }

  if (placement === "in-place") {
    if (codeCount !== 1) {
      return fail(
        "manifest-invalid",
        `in-place manifest requires exactly 1 "code" splice (got ${String(codeCount)})`,
      );
    }
  } else {
    if (elfHeaderCount !== 2) {
      return fail(
        "manifest-invalid",
        `new-segment manifest requires exactly 2 "elf_header" splices (e_phoff + e_phnum; got ${String(elfHeaderCount)})`,
      );
    }
    if (callSiteCount < 1) {
      return fail(
        "manifest-invalid",
        'new-segment manifest requires at least 1 "call_site" splice',
      );
    }
  }

  // Ensure splices are mutually disjoint in file space.
  const sorted = splices.slice().sort((a, b) => a.file_offset - b.file_offset);
  for (let i = 1; i < sorted.length; i++) {
    const prev = sorted[i - 1] as NativePatchSplice;
    const cur = sorted[i] as NativePatchSplice;
    if (prev.file_offset + prev.length > cur.file_offset) {
      return fail(
        "manifest-splice-overlap",
        `splices "${prev.label}" and "${cur.label}" overlap in file space`,
      );
    }
  }

  // Parse and strictly validate `append_pages` for `placement === "new-segment"`.
  let appendPages: NativePatchAppendPage[] | undefined = undefined;
  const rawAppendPages = objGet(root, "append_pages");
  if (placement === "in-place") {
    if (rawAppendPages !== null) {
      return fail("manifest-invalid", 'in-place manifest must not specify "append_pages"');
    }
  } else {
    const apArr = asArr(rawAppendPages);
    if (apArr === null || apArr.length === 0 || apArr.length > MAX_NATIVE_PATCH_APPEND_PAGES) {
      return fail(
        "manifest-invalid",
        `new-segment manifest requires append_pages with 1..${String(MAX_NATIVE_PATCH_APPEND_PAGES)} entries`,
      );
    }
    const pages: NativePatchAppendPage[] = [];
    const seenPageLabels = new Set<string>();
    let phtRoCount = 0;
    let codeRxCount = 0;
    let maxAppendEnd = 0;

    for (let i = 0; i < apArr.length; i++) {
      const pObj = asObj(apArr[i] ?? null);
      if (pObj === null) {
        return fail("manifest-invalid", `append_pages[${String(i)}] must be an object`);
      }
      const pExtra = hasOnlyAllowedKeys(pObj, APPEND_PAGE_KEYS);
      if (pExtra !== null) {
        return fail("manifest-invalid", `unexpected field "${pExtra}" in append_pages[${String(i)}]`);
      }
      const label = asString(objGet(pObj, "label"));
      if (label === null || label.length === 0 || label.length > 128) {
        return fail("manifest-invalid", `append_pages[${String(i)}].label must be a non-empty string`);
      }
      if (seenPageLabels.has(label)) {
        return fail("manifest-invalid", `duplicate append_pages label "${label}"`);
      }
      seenPageLabels.add(label);

      const kindRaw = asString(objGet(pObj, "kind"));
      if (kindRaw !== "pht_ro" && kindRaw !== "code_rx") {
        return fail("manifest-invalid", `append_pages[${String(i)}].kind must be "pht_ro" or "code_rx"`);
      }
      if (kindRaw === "pht_ro") phtRoCount += 1;
      if (kindRaw === "code_rx") codeRxCount += 1;

      const fileOffset = asSafeInt(objGet(pObj, "file_offset"));
      const length = asSafeInt(objGet(pObj, "length"));
      if (
        fileOffset === null ||
        fileOffset < inputBytes ||
        length === null ||
        length <= 0 ||
        length > MAX_NATIVE_PATCH_APPEND_BYTES ||
        fileOffset + length > outputBytes
      ) {
        return fail(
          "manifest-invalid",
          `append_pages[${String(i)}] file_offset/length out of bounds (must lie in [input_binary_bytes, expected_output_bytes])`,
        );
      }

      const vaddr = asString(objGet(pObj, "vaddr"));
      if (vaddr === null || parseHexVa(vaddr) === null) {
        return fail("manifest-invalid", `append_pages[${String(i)}].vaddr must be a 0x-prefixed hex address`);
      }

      const flags = asSafeInt(objGet(pObj, "flags"));
      const expectedFlags = kindRaw === "pht_ro" ? 4 : 5;
      if (flags === null || (flags & 2) !== 0 || flags !== expectedFlags) {
        return fail(
          "elf-relro-or-nx-violated",
          `append_pages[${String(i)}] "${label}" (${kindRaw}) must have W^X flags ${String(expectedFlags)} (got ${String(flags)})`,
        );
      }

      const hex = asString(objGet(pObj, "hex"));
      if (hex === null) {
        return fail("manifest-invalid", `append_pages[${String(i)}].hex must be a string`);
      }
      const decoded = hexToBytesStrict(hex);
      if (decoded === null || decoded.length !== length) {
        return fail(
          "manifest-invalid",
          `append_pages[${String(i)}].hex must decode to exactly ${String(length)} bytes`,
        );
      }

      if (fileOffset + length > maxAppendEnd) maxAppendEnd = fileOffset + length;
      pages.push({
        label,
        kind: kindRaw,
        file_offset: fileOffset,
        vaddr,
        flags,
        length,
        hex: bytesToHexLower(decoded),
      });
    }

    if (phtRoCount !== 1 || codeRxCount !== 1) {
      return fail(
        "manifest-invalid",
        `new-segment manifest requires exactly 1 "pht_ro" and 1 "code_rx" append_pages entry (got pht_ro=${String(phtRoCount)}, code_rx=${String(codeRxCount)})`,
      );
    }
    if (maxAppendEnd !== outputBytes) {
      return fail(
        "manifest-invalid",
        `expected_output_bytes (${String(outputBytes)}) must equal end of last append_pages entry (${String(maxAppendEnd)})`,
      );
    }

    const sortedPages = pages.slice().sort((a, b) => a.file_offset - b.file_offset);
    for (let i = 1; i < sortedPages.length; i++) {
      const prev = sortedPages[i - 1]!;
      const cur = sortedPages[i]!;
      if (prev.file_offset + prev.length > cur.file_offset) {
        return fail(
          "manifest-splice-overlap",
          `append_pages "${prev.label}" and "${cur.label}" overlap in file space`,
        );
      }
    }
    appendPages = pages;
  }

  const manifest: NativePatchManifest = {
    schema: NATIVE_PATCH_MANIFEST_SCHEMA,
    target,
    container: "elf64",
    placement,
    target_symbol: targetSymbol,
    target_vaddr: targetVaddr,
    profile,
    abi,
    arg_contract: argContract,
    assurance_tier: assuranceTier,
    input_binary_sha256: inputSha,
    input_binary_bytes: inputBytes,
    expected_output_sha256: outputSha,
    expected_output_bytes: outputBytes,
    splices,
  };
  if (fastVaddr !== undefined) manifest.fast_vaddr = fastVaddr;
  if (directCallersOnly !== undefined) manifest.direct_callers_only = directCallersOnly;
  if (clobberAssumption !== undefined) manifest.clobber_assumption = clobberAssumption;
  if (structBounds !== undefined) manifest.struct_bounds = structBounds;
  if (appendPages !== undefined) manifest.append_pages = appendPages;

  return {
    ok: true,
    manifest,
  };
}

/** Computes a deterministic domain-separated SHA-256 digest of optional clobber/struct-bounds contracts. */
export function computeExtraContractsSha256(
  clobberAssumption: NativePatchClobberAssumption | null,
  structBounds: NativePatchStructBounds | null,
): string {
  return sha256TextHex(
    "zerolang-native-patch-extra-contracts-v1\n" +
      JSON.stringify({ clobber_assumption: clobberAssumption, struct_bounds: structBounds }),
  );
}

/** Computes a deterministic domain-separated SHA-256 digest of a validated manifest. */
export function computeManifestSha256(manifest: NativePatchManifest): string {
  return sha256TextHex("zerolang-native-patch-manifest-v1\n" + JSON.stringify(manifest));
}

/** Computes SHA-256 of raw bytes as `sha256:<hex>`. */
export function hashBinaryBytes(bytes: Uint8Array): string {
  return sha256BytesHex(bytes);
}

/** Computes SHA-256 of a manifest after canonical splice + append_pages simulation in memory. */
export function computeExpectedOutputDigest(
  inputBytes: Uint8Array,
  splices: readonly NativePatchSplice[],
  appendPages?: readonly NativePatchAppendPage[],
): { ok: true; sha256: string; outputBytes: number } | { ok: false; message: string } {
  let outLen = inputBytes.length;
  if (appendPages !== undefined && appendPages.length > 0) {
    for (let i = 0; i < appendPages.length; i++) {
      const p = appendPages[i]!;
      if (p.file_offset < inputBytes.length || p.length <= 0) {
        return { ok: false, message: `invalid append_pages entry "${p.label}"` };
      }
      if (p.file_offset + p.length > outLen) outLen = p.file_offset + p.length;
    }
  }
  const copy = new Uint8Array(outLen);
  copy.set(inputBytes, 0);
  for (let i = 0; i < splices.length; i++) {
    const sp = splices[i] as NativePatchSplice;
    const nb = hexToBytesStrict(sp.new_hex);
    if (nb === null || sp.file_offset + sp.length > inputBytes.length) {
      return { ok: false, message: `invalid splice "${sp.label}"` };
    }
    for (let k = 0; k < nb.length; k++) {
      copy[sp.file_offset + k] = nb[k] as number;
    }
  }
  if (appendPages !== undefined && appendPages.length > 0) {
    for (let i = 0; i < appendPages.length; i++) {
      const p = appendPages[i]!;
      const pb = hexToBytesStrict(p.hex);
      if (pb === null || pb.length !== p.length || p.file_offset + p.length > copy.length) {
        return { ok: false, message: `invalid append_pages hex "${p.label}"` };
      }
      for (let k = 0; k < pb.length; k++) {
        copy[p.file_offset + k] = pb[k] as number;
      }
    }
  }
  return {
    ok: true,
    sha256: "sha256:" + createHash("sha256").update(copy).digest("hex"),
    outputBytes: outLen,
  };
}

// ---------------------------------------------------------------------------
// Bounded pure-TS ELF64 `.eh_frame` DWARF32 FDE inspector
// ---------------------------------------------------------------------------

function readU16LE(b: Uint8Array, off: number): number {
  return (b[off] as number) | ((b[off + 1] as number) << 8);
}

function readU32LE(b: Uint8Array, off: number): number {
  return (
    ((b[off] as number) |
      ((b[off + 1] as number) << 8) |
      ((b[off + 2] as number) << 16) |
      ((b[off + 3] as number) << 24)) >>>
    0
  );
}

function readI32LE(b: Uint8Array, off: number): number {
  return (
    (b[off] as number) |
    ((b[off + 1] as number) << 8) |
    ((b[off + 2] as number) << 16) |
    ((b[off + 3] as number) << 24)
  );
}

function readU64LE(b: Uint8Array, off: number): number | null {
  const lo = readU32LE(b, off);
  const hi = readU32LE(b, off + 4);
  if (hi > 0x001fffff) return null;
  return hi * 4294967296 + lo;
}

function readI64LE(b: Uint8Array, off: number): number | null {
  const lo = readU32LE(b, off);
  const hi = readI32LE(b, off + 4);
  if (hi > 0x001fffff || hi < -0x00200000) return null;
  return hi * 4294967296 + lo;
}

function readUleb128(b: Uint8Array, off: number, end: number): { value: number; next: number } | null {
  let result = 0;
  let mult = 1;
  let pos = off;
  for (let i = 0; i < 8; i++) {
    if (pos >= end) return null;
    const byte = b[pos] as number;
    pos += 1;
    result += (byte & 0x7f) * mult;
    if (!Number.isSafeInteger(result)) return null;
    if ((byte & 0x80) === 0) return { value: result, next: pos };
    mult *= 128;
  }
  return null;
}

function readSleb128(b: Uint8Array, off: number, end: number): { value: number; next: number } | null {
  let result = 0;
  let shift = 0;
  let pos = off;
  for (let i = 0; i < 8; i++) {
    if (pos >= end) return null;
    const byte = b[pos] as number;
    pos += 1;
    result += (byte & 0x7f) * Math.pow(2, shift);
    shift += 7;
    if ((byte & 0x80) === 0) {
      if ((byte & 0x40) !== 0) {
        result -= Math.pow(2, shift);
      }
      if (!Number.isSafeInteger(result)) return null;
      return { value: result, next: pos };
    }
  }
  return null;
}

const DW_EH_PE_OMIT = 0xff;
const DW_EH_PE_ABSPTR = 0x00;
const DW_EH_PE_ULEB128 = 0x01;
const DW_EH_PE_UDATA2 = 0x02;
const DW_EH_PE_UDATA4 = 0x03;
const DW_EH_PE_UDATA8 = 0x04;
const DW_EH_PE_SLEB128 = 0x09;
const DW_EH_PE_SDATA2 = 0x0a;
const DW_EH_PE_SDATA4 = 0x0b;
const DW_EH_PE_SDATA8 = 0x0c;
const DW_EH_PE_PCREL = 0x10;
const DW_EH_PE_INDIRECT = 0x80;

function readEncodedPointer(
  b: Uint8Array,
  off: number,
  end: number,
  encoding: number,
  fieldVa: number,
  applyRelative: boolean,
): { value: number; next: number } | null {
  if (encoding === DW_EH_PE_OMIT) return { value: 0, next: off };
  const fmt = encoding & 0x0f;
  const app = encoding & 0x70;
  let raw = 0;
  let next = off;

  if (fmt === DW_EH_PE_ABSPTR || fmt === DW_EH_PE_UDATA8) {
    if (off + 8 > end) return null;
    const v = readU64LE(b, off);
    if (v === null) return null;
    raw = v;
    next = off + 8;
  } else if (fmt === DW_EH_PE_SDATA8) {
    if (off + 8 > end) return null;
    const v = readI64LE(b, off);
    if (v === null) return null;
    raw = v;
    next = off + 8;
  } else if (fmt === DW_EH_PE_UDATA4) {
    if (off + 4 > end) return null;
    raw = readU32LE(b, off);
    next = off + 4;
  } else if (fmt === DW_EH_PE_SDATA4) {
    if (off + 4 > end) return null;
    raw = readI32LE(b, off);
    next = off + 4;
  } else if (fmt === DW_EH_PE_UDATA2) {
    if (off + 2 > end) return null;
    raw = readU16LE(b, off);
    next = off + 2;
  } else if (fmt === DW_EH_PE_SDATA2) {
    if (off + 2 > end) return null;
    const u = readU16LE(b, off);
    raw = u >= 0x8000 ? u - 0x10000 : u;
    next = off + 2;
  } else if (fmt === DW_EH_PE_ULEB128) {
    const r = readUleb128(b, off, end);
    if (r === null) return null;
    raw = r.value;
    next = r.next;
  } else if (fmt === DW_EH_PE_SLEB128) {
    const r = readSleb128(b, off, end);
    if (r === null) return null;
    raw = r.value;
    next = r.next;
  } else {
    return null;
  }

  if (!applyRelative) {
    return { value: raw, next };
  }
  if (app === 0) {
    return { value: raw, next };
  }
  if (app === DW_EH_PE_PCREL) {
    if ((encoding & DW_EH_PE_INDIRECT) !== 0) {
      return null;
    }
    return { value: fieldVa + raw, next };
  }
  return null;
}

type CieMeta = {
  fdeEncoding: number;
  lsdaEncoding: number;
  hasAugData: boolean;
  codeAlignFactor: number;
  dataAlignFactor: number;
  returnAddressReg: number;
  initialInstructions: number[];
};

type FindEhFrameResult =
  | { ok: true; found: false }
  | { ok: true; found: true; fileOffset: number; vaddr: number; size: number }
  | { ok: false; code: string; message: string };

function formatSegmentFlags(pFlags: number): string {
  let s = "";
  if ((pFlags & 4) !== 0) s += "R";
  if ((pFlags & 2) !== 0) s += "W";
  if ((pFlags & 1) !== 0) s += "X";
  return s.length > 0 ? s : "NONE";
}

function findEhFrameSection(elfBytes: Uint8Array): FindEhFrameResult {
  if (elfBytes.length < 64) return { ok: true, found: false };
  const shoff = readU64LE(elfBytes, 40);
  const shentsize = readU16LE(elfBytes, 58);
  const rawShnum = readU16LE(elfBytes, 60);
  const rawShstrndx = readU16LE(elfBytes, 62);
  if (shoff === null) {
    return {
      ok: false,
      code: "eh-frame-malformed",
      message: "ELF e_shoff exceeds safe integer range",
    };
  }
  if (shoff === 0) {
    return { ok: true, found: false };
  }
  if (shentsize !== 64) {
    return {
      ok: false,
      code: "eh-frame-malformed",
      message: `ELF e_shentsize is ${String(shentsize)}, expected 64`,
    };
  }

  // Resolve extended ELF64 section numbering (`e_shnum === 0` -> sh0.sh_size,
  // `e_shstrndx === SHN_XINDEX (0xffff)` -> sh0.sh_link) identically to `parseForeignElf`.
  let shnum = rawShnum;
  let shstrndx = rawShstrndx;
  if (shnum === 0 || shstrndx === 0xffff) {
    if (shoff + 64 > elfBytes.length) {
      return {
        ok: false,
        code: "eh-frame-malformed",
        message: "section header 0 extends past end of file",
      };
    }
    if (shnum === 0) {
      const extShnum = readU64LE(elfBytes, shoff + 32);
      if (extShnum === null || extShnum > 65536) {
        return {
          ok: false,
          code: "eh-frame-malformed",
          message: "extended section count exceeds 65536 cap",
        };
      }
      shnum = extShnum;
    }
    if (shstrndx === 0xffff) {
      shstrndx = readU32LE(elfBytes, shoff + 40);
    }
  }

  if (shnum === 0) {
    return { ok: true, found: false };
  }
  if (shnum > 65536 || shoff + shnum * 64 > elfBytes.length) {
    return {
      ok: false,
      code: "eh-frame-malformed",
      message: "section header table extends past end of file or exceeds 65536 cap",
    };
  }
  if (shstrndx === 0) {
    return { ok: true, found: false };
  }
  if (shstrndx >= shnum) {
    return {
      ok: false,
      code: "eh-frame-malformed",
      message: `section string-table index ${String(shstrndx)} is out of bounds for ${String(shnum)} sections`,
    };
  }

  const strSh = shoff + shstrndx * 64;
  const strOff = readU64LE(elfBytes, strSh + 24);
  const strSize = readU64LE(elfBytes, strSh + 32);
  if (strOff === null || strSize === null || strOff + strSize > elfBytes.length) {
    return {
      ok: false,
      code: "eh-frame-malformed",
      message: "section header string table extends past end of file",
    };
  }

  let matched: { fileOffset: number; vaddr: number; size: number } | null = null;
  for (let i = 0; i < shnum; i++) {
    const sh = shoff + i * 64;
    const nameOff = readU32LE(elfBytes, sh);
    if (nameOff >= strSize) continue;
    let nameEnd = strOff + nameOff;
    const maxEnd = Math.min(strOff + strSize, nameEnd + 32);
    while (nameEnd < maxEnd && elfBytes[nameEnd] !== 0) nameEnd += 1;
    let name = "";
    for (let k = strOff + nameOff; k < nameEnd; k++) {
      name += String.fromCharCode(elfBytes[k] as number);
    }
    if (name === ".eh_frame") {
      if (matched !== null) {
        return {
          ok: false,
          code: "eh-frame-duplicate",
          message: "ELF image contains multiple .eh_frame sections",
        };
      }
      const vaddr = readU64LE(elfBytes, sh + 16);
      const foff = readU64LE(elfBytes, sh + 24);
      const size = readU64LE(elfBytes, sh + 32);
      if (vaddr === null || foff === null || size === null || foff + size > elfBytes.length) {
        return {
          ok: false,
          code: "eh-frame-malformed",
          message: ".eh_frame section header has invalid or out-of-bounds offset/size",
        };
      }
      // Verify `.eh_frame` is strictly mapped inside a read-only (`PF_R`, non-writable,
      // non-executable) `PT_LOAD` segment. Fail closed if mapped RX, RW, RWX, or unmapped.
      const phoff = readU64LE(elfBytes, 32);
      const phentsize = readU16LE(elfBytes, 54);
      const phnum = readU16LE(elfBytes, 56);
      if (
        phoff === null ||
        phentsize !== 56 ||
        phnum === 0 ||
        phnum > 1024 ||
        phoff + phnum * 56 > elfBytes.length
      ) {
        return {
          ok: false,
          code: "eh-frame-malformed",
          message: "cannot verify .eh_frame PT_LOAD mapping due to invalid program headers",
        };
      }
      let badMappingFlags: string | null = null;
      let validRo = false;
      for (let p = 0; p < phnum; p++) {
        const ph = phoff + p * 56;
        const pType = readU32LE(elfBytes, ph);
        const pFlags = readU32LE(elfBytes, ph + 4);
        if (pType !== 1) continue; // PT_LOAD
        const pOff = readU64LE(elfBytes, ph + 8);
        const pVa = readU64LE(elfBytes, ph + 16);
        const pFsz = readU64LE(elfBytes, ph + 32);
        if (pOff === null || pVa === null || pFsz === null) continue;
        if (
          foff >= pOff &&
          foff + size <= pOff + pFsz &&
          vaddr === pVa + (foff - pOff)
        ) {
          if ((pFlags & 4) !== 0 && (pFlags & 2) === 0 && (pFlags & 1) === 0) {
            validRo = true;
            break;
          }
          badMappingFlags = formatSegmentFlags(pFlags);
          break;
        }
      }
      if (!validRo) {
        return {
          ok: false,
          code: "eh-frame-unexpected-mapping",
          message:
            badMappingFlags !== null
              ? `.eh_frame is mapped inside a ${badMappingFlags} PT_LOAD segment (expected strictly read-only PF_R)`
              : ".eh_frame section is not mapped inside a strictly read-only PF_R PT_LOAD segment",
        };
      }
      matched = { fileOffset: foff, vaddr, size };
    }
  }
  if (matched !== null) {
    return { ok: true, found: true, fileOffset: matched.fileOffset, vaddr: matched.vaddr, size: matched.size };
  }
  return { ok: true, found: false };
}

/**
 * Inspects `.eh_frame` (when present via ELF section headers) to locate any DWARF32 FDE
 * covering `[targetVa, targetVa + targetSize)`.
 *
 * Fails closed when `.eh_frame` is present but mapped outside a strictly read-only (`PF_R`)
 * `PT_LOAD` segment (such as RX or RW), detects non-null LSDA (EH landing pads), and returns
 * exact `DW_CFA_*` instruction byte spans so Phase 1 frameless leaf replacements can propose
 * exact in-place `DW_CFA_nop` splices.
 */
export function inspectEhFrameFdeForTarget(
  elfBytes: Uint8Array,
  targetVa: number,
  targetSize: number,
): EhFrameFdeInspection {
  const secRes = findEhFrameSection(elfBytes);
  if (secRes.ok === false) {
    return { ok: false, code: secRes.code, message: secRes.message };
  }
  if (!secRes.found || secRes.size === 0) {
    return { ok: true, found: false };
  }
  const sec = secRes;

  const secStart = sec.fileOffset;
  const secEnd = secStart + sec.size;
  const cieMap = new Map<number, CieMeta>();
  let pos = secStart;
  let records = 0;

  while (pos + 4 <= secEnd) {
    if (records >= MAX_EH_FRAME_SCAN_RECORDS) {
      return { ok: false, code: "eh-frame-limit", message: ".eh_frame record count exceeds scan cap" };
    }
    records += 1;

    const recStart = pos;
    const length = readU32LE(elfBytes, pos);
    if (length === 0) {
      // Zero-length terminator ends .eh_frame.
      break;
    }
    if (length === 0xffffffff) {
      return { ok: false, code: "eh-frame-unsupported", message: "DWARF64 .eh_frame records are not supported" };
    }
    const bodyStart = pos + 4;
    const recEnd = bodyStart + length;
    if (recEnd > secEnd || length < 4) {
      return { ok: false, code: "eh-frame-malformed", message: `truncated .eh_frame record at offset ${String(recStart)}` };
    }

    const cieId = readU32LE(elfBytes, bodyStart);
    if (cieId === 0) {
      // CIE record
      let cur = bodyStart + 4;
      if (cur >= recEnd) {
        return { ok: false, code: "eh-frame-malformed", message: `truncated CIE at offset ${String(recStart)}` };
      }
      const version = elfBytes[cur] as number;
      cur += 1;
      if (version !== 1 && version !== 3) {
        return { ok: false, code: "eh-frame-unsupported", message: `unsupported CIE version ${String(version)}` };
      }
      let aug = "";
      while (cur < recEnd && elfBytes[cur] !== 0) {
        aug += String.fromCharCode(elfBytes[cur] as number);
        cur += 1;
      }
      if (cur >= recEnd) {
        return { ok: false, code: "eh-frame-malformed", message: `unterminated CIE augmentation at offset ${String(recStart)}` };
      }
      cur += 1; // NUL
      const codeAlign = readUleb128(elfBytes, cur, recEnd);
      if (codeAlign === null) {
        return { ok: false, code: "eh-frame-malformed", message: `bad CIE code alignment at offset ${String(recStart)}` };
      }
      cur = codeAlign.next;
      const dataAlign = readSleb128(elfBytes, cur, recEnd);
      if (dataAlign === null) {
        return { ok: false, code: "eh-frame-malformed", message: `bad CIE data alignment at offset ${String(recStart)}` };
      }
      cur = dataAlign.next;
      let returnAddressReg = 0;
      if (version === 1) {
        if (cur >= recEnd) {
          return { ok: false, code: "eh-frame-malformed", message: `truncated CIE ret reg at offset ${String(recStart)}` };
        }
        returnAddressReg = elfBytes[cur] as number;
        cur += 1;
      } else {
        const retReg = readUleb128(elfBytes, cur, recEnd);
        if (retReg === null) {
          return { ok: false, code: "eh-frame-malformed", message: `bad CIE ret reg at offset ${String(recStart)}` };
        }
        returnAddressReg = retReg.value;
        cur = retReg.next;
      }

      let fdeEncoding = DW_EH_PE_ABSPTR;
      let lsdaEncoding = DW_EH_PE_OMIT;
      let hasAugData = false;
      if (aug.startsWith("z")) {
        hasAugData = true;
        const augLen = readUleb128(elfBytes, cur, recEnd);
        if (augLen === null || augLen.next + augLen.value > recEnd) {
          return { ok: false, code: "eh-frame-malformed", message: `bad CIE augmentation data at offset ${String(recStart)}` };
        }
        let aCur = augLen.next;
        const aEnd = aCur + augLen.value;
        for (let k = 1; k < aug.length; k++) {
          const ch = aug.charAt(k);
          if (ch === "R") {
            if (aCur >= aEnd) return { ok: false, code: "eh-frame-malformed", message: "missing R encoding in CIE" };
            fdeEncoding = elfBytes[aCur] as number;
            aCur += 1;
          } else if (ch === "L") {
            if (aCur >= aEnd) return { ok: false, code: "eh-frame-malformed", message: "missing L encoding in CIE" };
            lsdaEncoding = elfBytes[aCur] as number;
            aCur += 1;
          } else if (ch === "P") {
            if (aCur >= aEnd) return { ok: false, code: "eh-frame-malformed", message: "missing P encoding in CIE" };
            const pEnc = elfBytes[aCur] as number;
            aCur += 1;
            const pVa = sec.vaddr + (aCur - secStart);
            const pRead = readEncodedPointer(elfBytes, aCur, aEnd, pEnc & 0x7f, pVa, false);
            if (pRead === null) {
              return { ok: false, code: "eh-frame-unsupported", message: `unsupported CIE personality encoding 0x${pEnc.toString(16)}` };
            }
            aCur = pRead.next;
          } else if (ch === "S" || ch === "B") {
            // signal frame or B-key marker: no data bytes
          } else {
            return { ok: false, code: "eh-frame-unsupported", message: `unsupported CIE augmentation '${ch}'` };
          }
        }
        cur = aEnd;
      }
      const initialInstructions: number[] = [];
      for (let k = cur; k < recEnd; k++) {
        initialInstructions.push(elfBytes[k] as number);
      }
      cieMap.set(recStart, {
        fdeEncoding,
        lsdaEncoding,
        hasAugData,
        codeAlignFactor: codeAlign.value,
        dataAlignFactor: dataAlign.value,
        returnAddressReg,
        initialInstructions,
      });
    } else {
      // FDE record: cieId is offset backwards from `bodyStart` to the CIE start.
      const cieOffset = bodyStart - cieId;
      const cie = cieOffset >= secStart && cieOffset < recStart ? cieMap.get(cieOffset) : undefined;
      if (cie !== undefined) {
        let cur = bodyStart + 4;
        const locVa = sec.vaddr + (cur - secStart);
        const pcBeginRes = readEncodedPointer(elfBytes, cur, recEnd, cie.fdeEncoding, locVa, true);
        if (pcBeginRes !== null) {
          cur = pcBeginRes.next;
          const rngVa = sec.vaddr + (cur - secStart);
          const pcRangeRes = readEncodedPointer(elfBytes, cur, recEnd, cie.fdeEncoding & 0x0f, rngVa, false);
          if (pcRangeRes !== null) {
            cur = pcRangeRes.next;
            let hasLsda = false;
            if (cie.hasAugData) {
              const augLen = readUleb128(elfBytes, cur, recEnd);
              if (augLen === null || augLen.next + augLen.value > recEnd) {
                return { ok: false, code: "eh-frame-malformed", message: `bad FDE augmentation at offset ${String(recStart)}` };
              }
              if (cie.lsdaEncoding !== DW_EH_PE_OMIT && augLen.value > 0) {
                const lsdaVa = sec.vaddr + (augLen.next - secStart);
                const lsdaRead = readEncodedPointer(
                  elfBytes,
                  augLen.next,
                  augLen.next + augLen.value,
                  cie.lsdaEncoding,
                  lsdaVa,
                  false,
                );
                if (lsdaRead === null || lsdaRead.value !== 0) {
                  hasLsda = true;
                }
              }
              cur = augLen.next + augLen.value;
            }

            const pcBegin = pcBeginRes.value;
            const pcRange = pcRangeRes.value;
            const pcEnd = pcBegin + pcRange;
            const targetEnd = targetVa + targetSize;
            const overlaps = pcBegin < targetEnd && targetVa < pcEnd;
            if (overlaps) {
              if (pcBegin !== targetVa || pcRange !== targetSize) {
                return {
                  ok: false,
                  code: "eh-frame-range-mismatch",
                  message: `FDE range [0x${pcBegin.toString(16)}, 0x${pcEnd.toString(16)}) does not exactly match target [0x${targetVa.toString(16)}, 0x${targetEnd.toString(16)})`,
                };
              }
              const cfaLength = recEnd - cur;
              const cfaBytes: number[] = [];
              let allNop = true;
              for (let k = cur; k < recEnd; k++) {
                const bv = elfBytes[k] as number;
                cfaBytes.push(bv);
                if (bv !== 0) allNop = false;
              }
              return {
                ok: true,
                found: true,
                fdeFileOffset: recStart,
                fdeLength: length,
                pcBegin,
                pcRange,
                hasLsda,
                cfaFileOffset: cur,
                cfaVaddr: sec.vaddr + (cur - secStart),
                cfaLength,
                cfaBytes,
                allNop,
                cieCodeAlignFactor: cie.codeAlignFactor,
                cieDataAlignFactor: cie.dataAlignFactor,
                cieReturnAddressReg: cie.returnAddressReg,
                cieInitialInstructions: cie.initialInstructions,
              };
            }
          }
        }
      }
    }

    pos = recEnd;
  }

  return { ok: true, found: false };
}
