/**
 * Phase 13 portable catalog qualification (`verify-core` + `verified_subject_digest`).
 *
 * Qualifies eligible existing native `self_verified` catalog bundles in-place under
 * `verifyCore({ entryMode: "leaf", allowedHostSlots: [] })` and binds each qualified
 * bundle to its portable `verified_subject_digest` with zero `@0.0.1` bundle duplication.
 *
 * Non-native bundles (`wasm*`), syscall primitives (`audited_syscall_primitive`), and
 * bundles that fail `verify-core` fail closed with explicit classification codes.
 */
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

import { asObj, asSafeInt, asString, objGet, parseJson, type JsonValue } from "../catalog/json.ts";
import { isAreaArchDirName, resolveV3BundleContext } from "../catalog/layout.ts";
import { validateContract } from "../catalog/schema.ts";
import { verifyContractBytes } from "../catalog/verify.ts";
import { decodeLeaf } from "../verify/decode-x64.ts";
import { parseHexInput } from "../verify/parse-hex.ts";

import { computeHostAbiSummaryDigest } from "./host-abi.ts";
import {
  computeVerifiedSubjectDigest,
  type VerifiedSubjectInput,
} from "./receipt.ts";
import {
  MAX_PORTABLE_STACK_BYTES,
  type IsaId,
  type NativeXplatTargetId,
} from "./targets.ts";
import { verifyCore } from "./verify-core.ts";

export const QUALIFY_CATALOG_SCHEMA = "zerolang-xplat-catalog-qualification-v1";
export const QUALIFY_CATALOG_VERIFIER_VERSION = "verify-core-v1";
export const QUALIFY_CATALOG_RELATIVE_LAYOUT_ID = "portable-leaf-v1";

export type CatalogQualificationStatus = "qualified" | "unqualified" | "ineligible";

export type CatalogBundleQualification = {
  readonly id: string;
  readonly version: string;
  readonly bundle_dir: string;
  readonly legacy_target: string;
  readonly verification_mode: string;
  readonly status: CatalogQualificationStatus;
  readonly isa: IsaId | null;
  readonly portable_targets: readonly NativeXplatTargetId[];
  readonly code_bytes: number;
  readonly code_sha256: string | null;
  readonly rodata_bytes: number;
  readonly rodata_sha256: string | null;
  readonly verified_subject_digest: string | null;
  readonly max_stack_bytes: number | null;
  readonly reason_code: string | null;
  readonly reason_message: string | null;
};

export type CatalogQualificationReport = {
  readonly schema: typeof QUALIFY_CATALOG_SCHEMA;
  readonly ok: boolean;
  readonly catalog_dir: string;
  readonly total: number;
  readonly eligible: number;
  readonly qualified: number;
  readonly unqualified: number;
  readonly ineligible: number;
  readonly by_isa: {
    readonly x86_64: { readonly eligible: number; readonly qualified: number; readonly unqualified: number };
    readonly aarch64: { readonly eligible: number; readonly qualified: number; readonly unqualified: number };
  };
  readonly entries: readonly CatalogBundleQualification[];
};

const PORTABLE_TARGETS_X64: readonly NativeXplatTargetId[] = ["linux-x86_64", "win32-x86_64"];
const PORTABLE_TARGETS_ARM64: readonly NativeXplatTargetId[] = [
  "linux-aarch64",
  "darwin-aarch64",
  "win32-aarch64",
];

function sha256Prefixed(bytes: Uint8Array): string {
  return "sha256:" + createHash("sha256").update(bytes).digest("hex");
}

const EMPTY_RODATA_SHA256: string = sha256Prefixed(new Uint8Array(0));

type ParsedRodataSpec = {
  readonly sha256: string;
  readonly bytes: number;
};

type ParsedContract = {
  readonly id: string;
  readonly version: string;
  readonly target: string;
  readonly isa_profile: string;
  readonly verification_mode: string;
  readonly code_sha256: string;
  readonly rodata: ParsedRodataSpec | null;
  readonly rawJson: JsonValue;
};

type RawManifestJson = {
  readonly files?: Record<string, string>;
};

type PathCheckResult =
  | { readonly ok: true; readonly realPath: string }
  | { readonly ok: false; readonly code: "catalog-symlink-forbidden" | "catalog-path-escape" | "catalog-unreadable"; readonly message: string };

function isWithinRealRoot(candidateReal: string, rootReal: string): boolean {
  const rel = relative(rootReal, candidateReal);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

/**
 * Checks that `targetPath` and every path segment from `rootPath` down to `targetPath`
 * is free of symlinks (`lstatSync`) and resolves strictly inside `rootReal` (`realpathSync`).
 */
function checkConfinedPath(
  targetPath: string,
  rootPath: string,
  rootReal: string,
  expectDir: boolean,
): PathCheckResult {
  const absTarget = resolve(targetPath);
  const absRoot = resolve(rootPath);
  const rel = relative(absRoot, absTarget);
  if (rel.startsWith("..") || isAbsolute(rel)) {
    return {
      ok: false,
      code: "catalog-path-escape",
      message: "path escapes catalog root",
    };
  }
  const parts = rel.length === 0 ? [] : rel.split(sep);
  let cur = absRoot;
  for (let i = 0; i < parts.length; i++) {
    cur = join(cur, parts[i]!);
    try {
      const st = lstatSync(cur);
      if (st.isSymbolicLink()) {
        return {
          ok: false,
          code: "catalog-symlink-forbidden",
          message: "symbolic links are forbidden inside catalog bundles",
        };
      }
    } catch {
      return {
        ok: false,
        code: "catalog-unreadable",
        message: "catalog path is missing or unreadable",
      };
    }
  }
  try {
    const st = lstatSync(absTarget);
    if (st.isSymbolicLink()) {
      return {
        ok: false,
        code: "catalog-symlink-forbidden",
        message: "symbolic links are forbidden inside catalog bundles",
      };
    }
    if (expectDir ? !st.isDirectory() : !st.isFile()) {
      return {
        ok: false,
        code: "catalog-unreadable",
        message: expectDir ? "expected regular directory" : "expected regular file",
      };
    }
    const realTarget = realpathSync(absTarget);
    if (!isWithinRealRoot(realTarget, rootReal)) {
      return {
        ok: false,
        code: "catalog-path-escape",
        message: "resolved path escapes catalog root",
      };
    }
    return { ok: true, realPath: realTarget };
  } catch {
    return {
      ok: false,
      code: "catalog-unreadable",
      message: "catalog path is missing or unreadable",
    };
  }
}

function readConfinedUtf8(
  filePath: string,
  rootPath: string,
  rootReal: string,
): { readonly ok: true; readonly text: string } | { readonly ok: false; readonly code: string; readonly message: string } {
  const chk = checkConfinedPath(filePath, rootPath, rootReal, false);
  if (!chk.ok) return chk;
  try {
    return { ok: true, text: readFileSync(chk.realPath, "utf8") };
  } catch {
    return { ok: false, code: "catalog-unreadable", message: "failed to read catalog file" };
  }
}

function readContractFromBundleDir(bundleDir: string, rootPath: string, rootReal: string): ParsedContract | null {
  const v3Ctx = resolveV3BundleContext(bundleDir);
  let raw: ReturnType<typeof asObj> = null;
  let rawJson: JsonValue | null = null;
  if (v3Ctx !== null) {
    const file = readConfinedUtf8(v3Ctx.manifestPath, rootPath, rootReal);
    if (!file.ok) return null;
    const parsed = parseJson(file.text);
    if (!parsed.ok) return null;
    const mObj = asObj(parsed.value);
    const arches = mObj !== null ? asObj(objGet(mObj, "arches")) : null;
    const entry = arches !== null ? asObj(objGet(arches, v3Ctx.archKey)) : null;
    const cVal = entry !== null ? objGet(entry, "contract") : null;
    if (cVal === null) return null;
    raw = asObj(cVal);
    rawJson = cVal;
  } else {
    const file = readConfinedUtf8(join(bundleDir, "contract.json"), rootPath, rootReal);
    if (!file.ok) return null;
    const parsed = parseJson(file.text);
    if (!parsed.ok) return null;
    raw = asObj(parsed.value);
    rawJson = parsed.value;
  }
  if (raw === null || rawJson === null) return null;
  const id = asString(objGet(raw, "id")) ?? "";
  const version = asString(objGet(raw, "version")) ?? "";
  const target = asString(objGet(raw, "target")) ?? "";
  const verification_mode = asString(objGet(raw, "verification_mode")) ?? "";
  const code_sha256 = asString(objGet(raw, "code_sha256")) ?? "";
  if (id.length === 0 || target.length === 0) return null;

  let rodata: ParsedRodataSpec | null = null;
  const rawRodata = asObj(objGet(raw, "rodata"));
  if (rawRodata !== null) {
    const rSha = asString(objGet(rawRodata, "sha256")) ?? "";
    const rBytes = asSafeInt(objGet(rawRodata, "bytes")) ?? -1;
    rodata = { sha256: rSha, bytes: rBytes };
  }

  const isa_profile = asString(objGet(raw, "isa_profile")) ?? "";
  return {
    id,
    version,
    target,
    isa_profile,
    verification_mode,
    code_sha256,
    rodata,
    rawJson,
  };
}

function findHexRelativePath(bundleDir: string, isa: IsaId, rootPath: string, rootReal: string): string | null {
  const manifestPath = join(bundleDir, "manifest.json");
  const mFile = readConfinedUtf8(manifestPath, rootPath, rootReal);
  if (mFile.ok) {
    try {
      const m = JSON.parse(mFile.text) as RawManifestJson;
      const files = m.files;
      if (files !== undefined && files !== null && typeof files === "object" && !Array.isArray(files)) {
        const keys = Object.keys(files).sort();
        for (let i = 0; i < keys.length; i++) {
          const k = keys[i]!;
          if (k.endsWith(".hex") && !k.endsWith("rodata.hex")) {
            return k;
          }
        }
      }
    } catch {
      // Fall through to well-known layout fallback.
    }
  }
  const archHex = join(isa, "code.hex");
  if (existsSync(join(bundleDir, archHex))) return archHex;
  if (existsSync(join(bundleDir, "code.hex"))) return "code.hex";
  return null;
}

function findRodataRelativePath(bundleDir: string, isa: IsaId, rootPath: string, rootReal: string): string | null {
  const manifestPath = join(bundleDir, "manifest.json");
  const mFile = readConfinedUtf8(manifestPath, rootPath, rootReal);
  if (mFile.ok) {
    try {
      const m = JSON.parse(mFile.text) as RawManifestJson;
      const files = m.files;
      if (files !== undefined && files !== null && typeof files === "object" && !Array.isArray(files)) {
        const keys = Object.keys(files).sort();
        for (let i = 0; i < keys.length; i++) {
          const k = keys[i]!;
          if (k.endsWith("rodata.hex")) {
            return k;
          }
        }
      }
    } catch {
      // Fall through to well-known layout fallback.
    }
  }
  const archRodata = join(isa, "rodata.hex");
  if (existsSync(join(bundleDir, archRodata))) return archRodata;
  if (existsSync(join(bundleDir, "rodata.hex"))) return "rodata.hex";
  return null;
}

function parseBundleHexBytes(raw: string, isa: IsaId): { ok: true; bytes: number[] } | { ok: false; message: string } {
  const parsed = parseHexInput(raw);
  if (!parsed.ok) {
    // Never echo raw file content in error messages; report only sanitized error code & line.
    return {
      ok: false,
      message: `invalid hex syntax (${parsed.error.code} at line ${String(parsed.error.line)})`,
    };
  }
  const bytes = parsed.bytes;
  if (isa === "aarch64" && /;\s*word-order:\s*le32\b/i.test(raw)) {
    if (bytes.length % 4 !== 0) {
      return { ok: false, message: `le32 AArch64 hex length ${String(bytes.length)} is not a multiple of 4` };
    }
    const swapped: number[] = [];
    for (let i = 0; i < bytes.length; i += 4) {
      swapped.push(bytes[i + 3]!, bytes[i + 2]!, bytes[i + 1]!, bytes[i]!);
    }
    return { ok: true, bytes: swapped };
  }
  return { ok: true, bytes: bytes.slice() };
}

function collectBundleDirs(dir: string, out: string[]): void {
  if (!existsSync(dir)) return;
  const entries = readdirSync(dir).sort();
  for (let i = 0; i < entries.length; i++) {
    const name = entries[i]!;
    const full = join(dir, name);
    let isDir = false;
    try {
      const st = lstatSync(full);
      if (st.isSymbolicLink()) continue;
      isDir = st.isDirectory();
    } catch {
      continue;
    }
    if (!isDir) continue;
    if (existsSync(join(full, "contract.json"))) {
      out.push(full);
    } else if (existsSync(join(full, "manifest.json"))) {
      // Unified v3 bundle root: collect each arch subdirectory inside it.
      let subs: string[] = [];
      try {
        subs = readdirSync(full).sort();
      } catch {
        subs = [];
      }
      for (let si = 0; si < subs.length; si++) {
        const sub = subs[si]!;
        if (!isAreaArchDirName(sub)) continue;
        const archFull = join(full, sub);
        try {
          const ast = lstatSync(archFull);
          if (!ast.isSymbolicLink() && ast.isDirectory()) {
            out.push(archFull);
          }
        } catch {
          continue;
        }
      }
    } else {
      collectBundleDirs(full, out);
    }
  }
}

/** Qualifies one catalog bundle directory under `verify-core` (`entryMode: "leaf"`). */
function proveNonStackStoreOffsetsViaContract(
  contract: ParsedContract,
  bytes: readonly number[],
  bundleDir: string,
  rootReal: string,
): ReadonlySet<number> | null {
  const validated = validateContract(contract.rawJson);
  if (!validated.ok || !validated.value.memory.writes_only_declared_params) {
    return null;
  }
  const decoded = decodeLeaf(bytes);
  if (!decoded.ok) {
    return null;
  }
  const storeOffsets = new Set<number>();
  for (let i = 0; i < decoded.insns.length; i++) {
    const insn = decoded.insns[i]!;
    const readsRspAsValue =
      insn.memAccess.length === 0 &&
      insn.readsRegs.some((r) => r === "rsp" || r === "esp" || r === "sp" || r === "spl");
    const writesNonRsp = insn.writesRegs.some((w) => w !== "rsp" && w !== "esp" && w !== "sp" && w !== "spl");
    if (readsRspAsValue && writesNonRsp) {
      return null;
    }
    const leaReadsRsp =
      insn.opName === "lea" &&
      insn.memAccess.some(
        (m) => m.base === "rsp" || m.base === "esp" || m.index === "rsp" || m.index === "esp",
      );
    if (leaReadsRsp) {
      return null;
    }
    for (let m = 0; m < insn.memAccess.length; m++) {
      const ma = insn.memAccess[m]!;
      if ((ma.kind === "write" || ma.kind === "readwrite") && ma.base !== "rsp") {
        storeOffsets.add(insn.offset);
      }
    }
  }
  if (storeOffsets.size === 0) {
    return null;
  }
  const report = verifyContractBytes(validated.value, bytes, bundleDir, null, rootReal);
  if (!report.ok) {
    return null;
  }
  return storeOffsets;
}

export function qualifyCatalogBundle(bundleDir: string, catalogRoot?: string): CatalogBundleQualification {
  const rootPath = resolve(catalogRoot ?? dirname(bundleDir));
  let rootReal = rootPath;
  try {
    rootReal = realpathSync(rootPath);
  } catch {
    return {
      id: bundleDir,
      version: "",
      bundle_dir: bundleDir,
      legacy_target: "",
      verification_mode: "",
      status: "unqualified",
      isa: null,
      portable_targets: [],
      code_bytes: 0,
      code_sha256: null,
      rodata_bytes: 0,
      rodata_sha256: null,
      verified_subject_digest: null,
      max_stack_bytes: null,
      reason_code: "catalog-unreadable",
      reason_message: "catalog root does not exist",
    };
  }
  const relDir =
    catalogRoot !== undefined ? relative(catalogRoot, bundleDir).split(sep).join("/") : bundleDir;
  const bundleCheck = checkConfinedPath(bundleDir, rootPath, rootReal, true);
  if (!bundleCheck.ok) {
    return {
      id: relDir,
      version: "",
      bundle_dir: relDir,
      legacy_target: "",
      verification_mode: "",
      status: "unqualified",
      isa: null,
      portable_targets: [],
      code_bytes: 0,
      code_sha256: null,
      rodata_bytes: 0,
      rodata_sha256: null,
      verified_subject_digest: null,
      max_stack_bytes: null,
      reason_code: bundleCheck.code,
      reason_message: bundleCheck.message,
    };
  }
  const contract = readContractFromBundleDir(bundleDir, rootPath, rootReal);
  if (contract === null) {
    return {
      id: relDir,
      version: "",
      bundle_dir: relDir,
      legacy_target: "",
      verification_mode: "",
      status: "unqualified",
      isa: null,
      portable_targets: [],
      code_bytes: 0,
      code_sha256: null,
      rodata_bytes: 0,
      rodata_sha256: null,
      verified_subject_digest: null,
      max_stack_bytes: null,
      reason_code: "catalog-invalid-contract",
      reason_message: "missing or malformed contract.json",
    };
  }

  if (contract.verification_mode !== "self_verified") {
    return {
      id: contract.id,
      version: contract.version,
      bundle_dir: relDir,
      legacy_target: contract.target,
      verification_mode: contract.verification_mode,
      status: "ineligible",
      isa: null,
      portable_targets: [],
      code_bytes: 0,
      code_sha256: contract.code_sha256.length > 0 ? contract.code_sha256 : null,
      rodata_bytes: 0,
      rodata_sha256: null,
      verified_subject_digest: null,
      max_stack_bytes: null,
      reason_code: "catalog-syscall-primitive",
      reason_message: `verification_mode '${contract.verification_mode}' is OS-bound and excluded from portable qualification`,
    };
  }

  if (contract.isa_profile.includes("+atomic")) {
    return {
      id: contract.id,
      version: contract.version,
      bundle_dir: relDir,
      legacy_target: contract.target,
      verification_mode: contract.verification_mode,
      status: "ineligible",
      isa: null,
      portable_targets: [],
      code_bytes: 0,
      code_sha256: contract.code_sha256.length > 0 ? contract.code_sha256 : null,
      rodata_bytes: 0,
      rodata_sha256: null,
      verified_subject_digest: null,
      max_stack_bytes: null,
      reason_code: "catalog-atomic-profile",
      reason_message: `isa_profile '${contract.isa_profile}' uses concurrent atomics outside single-threaded portable verify-core-v1`,
    };
  }

  let isa: IsaId | null = null;
  if (contract.target === "linux-x86_64") isa = "x86_64";
  else if (contract.target === "linux-aarch64") isa = "aarch64";

  if (isa === null) {
    return {
      id: contract.id,
      version: contract.version,
      bundle_dir: relDir,
      legacy_target: contract.target,
      verification_mode: contract.verification_mode,
      status: "ineligible",
      isa: null,
      portable_targets: [],
      code_bytes: 0,
      code_sha256: contract.code_sha256.length > 0 ? contract.code_sha256 : null,
      rodata_bytes: 0,
      rodata_sha256: null,
      verified_subject_digest: null,
      max_stack_bytes: null,
      reason_code: "catalog-non-native-target",
      reason_message: `target '${contract.target}' is non-native and outside native verify-core qualification`,
    };
  }

  const hexRel = findHexRelativePath(bundleDir, isa, rootPath, rootReal);
  if (hexRel === null) {
    return {
      id: contract.id,
      version: contract.version,
      bundle_dir: relDir,
      legacy_target: contract.target,
      verification_mode: contract.verification_mode,
      status: "unqualified",
      isa,
      portable_targets: [],
      code_bytes: 0,
      code_sha256: null,
      rodata_bytes: 0,
      rodata_sha256: null,
      verified_subject_digest: null,
      max_stack_bytes: null,
      reason_code: "catalog-missing-hex",
      reason_message: "bundle does not contain a readable .hex code file",
    };
  }

  const rawHexRes = readConfinedUtf8(join(bundleDir, hexRel), rootPath, rootReal);
  if (!rawHexRes.ok) {
    return {
      id: contract.id,
      version: contract.version,
      bundle_dir: relDir,
      legacy_target: contract.target,
      verification_mode: contract.verification_mode,
      status: "unqualified",
      isa,
      portable_targets: [],
      code_bytes: 0,
      code_sha256: null,
      rodata_bytes: 0,
      rodata_sha256: null,
      verified_subject_digest: null,
      max_stack_bytes: null,
      reason_code: rawHexRes.code,
      reason_message: rawHexRes.message,
    };
  }
  const parsed = parseBundleHexBytes(rawHexRes.text, isa);
  if (!parsed.ok) {
    return {
      id: contract.id,
      version: contract.version,
      bundle_dir: relDir,
      legacy_target: contract.target,
      verification_mode: contract.verification_mode,
      status: "unqualified",
      isa,
      portable_targets: [],
      code_bytes: 0,
      code_sha256: null,
      rodata_bytes: 0,
      rodata_sha256: null,
      verified_subject_digest: null,
      max_stack_bytes: null,
      reason_code: "catalog-invalid-hex",
      reason_message: parsed.message,
    };
  }

  const bytes = parsed.bytes;
  const actualSha = sha256Prefixed(Uint8Array.from(bytes));
  if (contract.code_sha256.length > 0 && actualSha !== contract.code_sha256) {
    return {
      id: contract.id,
      version: contract.version,
      bundle_dir: relDir,
      legacy_target: contract.target,
      verification_mode: contract.verification_mode,
      status: "unqualified",
      isa,
      portable_targets: [],
      code_bytes: bytes.length,
      code_sha256: actualSha,
      rodata_bytes: 0,
      rodata_sha256: null,
      verified_subject_digest: null,
      max_stack_bytes: null,
      reason_code: "catalog-code-digest-mismatch",
      reason_message: `code sha256 ${actualSha} does not match contract.json ${contract.code_sha256}`,
    };
  }

  let rodataBytesLen = 0;
  let rodataSha = EMPTY_RODATA_SHA256;
  if (contract.rodata !== null) {
    const rodataRel = findRodataRelativePath(bundleDir, isa, rootPath, rootReal);
    if (rodataRel === null) {
      return {
        id: contract.id,
        version: contract.version,
        bundle_dir: relDir,
        legacy_target: contract.target,
        verification_mode: contract.verification_mode,
        status: "unqualified",
        isa,
        portable_targets: [],
        code_bytes: bytes.length,
        code_sha256: actualSha,
        rodata_bytes: 0,
        rodata_sha256: null,
        verified_subject_digest: null,
        max_stack_bytes: null,
        reason_code: "catalog-missing-rodata",
        reason_message: "contract.json declares rodata but no rodata.hex file was found",
      };
    }
    const rodataFileRes = readConfinedUtf8(join(bundleDir, rodataRel), rootPath, rootReal);
    if (!rodataFileRes.ok) {
      return {
        id: contract.id,
        version: contract.version,
        bundle_dir: relDir,
        legacy_target: contract.target,
        verification_mode: contract.verification_mode,
        status: "unqualified",
        isa,
        portable_targets: [],
        code_bytes: bytes.length,
        code_sha256: actualSha,
        rodata_bytes: 0,
        rodata_sha256: null,
        verified_subject_digest: null,
        max_stack_bytes: null,
        reason_code:
          rodataFileRes.code === "catalog-unreadable" ? "catalog-missing-rodata" : rodataFileRes.code,
        reason_message: rodataFileRes.message,
      };
    }
    const parsedRodata = parseHexInput(rodataFileRes.text);
    if (!parsedRodata.ok) {
      return {
        id: contract.id,
        version: contract.version,
        bundle_dir: relDir,
        legacy_target: contract.target,
        verification_mode: contract.verification_mode,
        status: "unqualified",
        isa,
        portable_targets: [],
        code_bytes: bytes.length,
        code_sha256: actualSha,
        rodata_bytes: 0,
        rodata_sha256: null,
        verified_subject_digest: null,
        max_stack_bytes: null,
        reason_code: "catalog-invalid-rodata",
        reason_message: `invalid rodata hex syntax (${parsedRodata.error.code} at line ${String(parsedRodata.error.line)})`,
      };
    }
    rodataBytesLen = parsedRodata.bytes.length;
    rodataSha = sha256Prefixed(Uint8Array.from(parsedRodata.bytes));
    if (
      (contract.rodata.bytes >= 0 && rodataBytesLen !== contract.rodata.bytes) ||
      (contract.rodata.sha256.length > 0 && rodataSha !== contract.rodata.sha256)
    ) {
      return {
        id: contract.id,
        version: contract.version,
        bundle_dir: relDir,
        legacy_target: contract.target,
        verification_mode: contract.verification_mode,
        status: "unqualified",
        isa,
        portable_targets: [],
        code_bytes: bytes.length,
        code_sha256: actualSha,
        rodata_bytes: rodataBytesLen,
        rodata_sha256: rodataSha,
        verified_subject_digest: null,
        max_stack_bytes: null,
        reason_code: "catalog-rodata-digest-mismatch",
        reason_message: `rodata (${String(rodataBytesLen)} B, ${rodataSha}) does not match contract.json (${String(contract.rodata.bytes)} B, ${contract.rodata.sha256})`,
      };
    }
  }

  let coreRes = verifyCore({
    isa,
    bytes,
    allowedHostSlots: [],
    entryMode: "leaf",
  });
  if (!coreRes.ok && isa === "x86_64" && coreRes.code === "core-callee-saved-clobbered") {
    const provedOffsets = proveNonStackStoreOffsetsViaContract(contract, bytes, bundleDir, bundleCheck.realPath);
    if (provedOffsets !== null) {
      coreRes = verifyCore({
        isa,
        bytes,
        allowedHostSlots: [],
        entryMode: "leaf",
        provedNonStackStoreOffsets: provedOffsets,
      });
    }
  }
  if (!coreRes.ok) {
    return {
      id: contract.id,
      version: contract.version,
      bundle_dir: relDir,
      legacy_target: contract.target,
      verification_mode: contract.verification_mode,
      status: "unqualified",
      isa,
      portable_targets: [],
      code_bytes: bytes.length,
      code_sha256: actualSha,
      rodata_bytes: rodataBytesLen,
      rodata_sha256: rodataSha,
      verified_subject_digest: null,
      max_stack_bytes: null,
      reason_code: coreRes.code,
      reason_message: coreRes.message,
    };
  }

  const subjectInput: VerifiedSubjectInput = {
    isa,
    cpu_level: isa === "x86_64" ? "x86-64-v1" : "armv8.0-a",
    entry_mode: "leaf",
    core_sha256: actualSha,
    rodata_sha256: rodataSha,
    relative_layout_id: QUALIFY_CATALOG_RELATIVE_LAYOUT_ID,
    allowed_host_slots: [],
    max_stack_bytes: MAX_PORTABLE_STACK_BYTES,
    host_abi_summary_digest: computeHostAbiSummaryDigest(),
    verifier_version: QUALIFY_CATALOG_VERIFIER_VERSION,
  };
  const digest = computeVerifiedSubjectDigest(subjectInput);

  return {
    id: contract.id,
    version: contract.version,
    bundle_dir: relDir,
    legacy_target: contract.target,
    verification_mode: contract.verification_mode,
    status: "qualified",
    isa,
    portable_targets: isa === "x86_64" ? PORTABLE_TARGETS_X64 : PORTABLE_TARGETS_ARM64,
    code_bytes: bytes.length,
    code_sha256: actualSha,
    rodata_bytes: rodataBytesLen,
    rodata_sha256: rodataSha,
    verified_subject_digest: digest,
    max_stack_bytes: coreRes.maxStackBytes,
    reason_code: null,
    reason_message: null,
  };
}

/** Qualifies every bundle under `catalogDir` deterministically. */
export function qualifyCatalog(catalogDir: string): CatalogQualificationReport {
  const dirs: string[] = [];
  collectBundleDirs(catalogDir, dirs);
  dirs.sort();

  const entries: CatalogBundleQualification[] = [];
  let eligible = 0;
  let qualified = 0;
  let unqualified = 0;
  let ineligible = 0;
  let x64Eligible = 0;
  let x64Qualified = 0;
  let x64Unqualified = 0;
  let arm64Eligible = 0;
  let arm64Qualified = 0;
  let arm64Unqualified = 0;

  for (let i = 0; i < dirs.length; i++) {
    const entry = qualifyCatalogBundle(dirs[i]!, catalogDir);
    entries.push(entry);
    if (entry.status === "ineligible") {
      ineligible += 1;
      continue;
    }
    eligible += 1;
    if (entry.status === "qualified") {
      qualified += 1;
      if (entry.isa === "x86_64") {
        x64Eligible += 1;
        x64Qualified += 1;
      } else if (entry.isa === "aarch64") {
        arm64Eligible += 1;
        arm64Qualified += 1;
      }
    } else {
      unqualified += 1;
      if (entry.isa === "x86_64") {
        x64Eligible += 1;
        x64Unqualified += 1;
      } else if (entry.isa === "aarch64") {
        arm64Eligible += 1;
        arm64Unqualified += 1;
      }
    }
  }

  return {
    schema: QUALIFY_CATALOG_SCHEMA,
    ok: entries.length > 0 && unqualified === 0,
    catalog_dir: catalogDir,
    total: entries.length,
    eligible,
    qualified,
    unqualified,
    ineligible,
    by_isa: {
      x86_64: { eligible: x64Eligible, qualified: x64Qualified, unqualified: x64Unqualified },
      aarch64: { eligible: arm64Eligible, qualified: arm64Qualified, unqualified: arm64Unqualified },
    },
    entries,
  };
}
