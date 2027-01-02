/**
 * On-disk validator for catalog contracts and content-addressed catalog bundles.
 *
 * Checks schema conformance (`contract.json` + `manifest.json`), cross-file identity,
 * SHA-256 digests of every listed bundle file, exact `x86_64/code.bin` / `x86_64/rodata.bin` byte
 * lengths and digests against `contract.json`, and the canonical `bundle_digest`.
 */
import { createHash } from "node:crypto";
import { closeSync, constants, existsSync, fstatSync, lstatSync, openSync, readdirSync, readFileSync, readSync, realpathSync } from "node:fs";
import { join, sep } from "node:path";

import { DEFAULT_ARCH, archById, type ArchDescriptor } from "../arch/descriptor.ts";
import { parseHexInput } from "../verify/parse-hex.ts";
import { CLOSURE_FILENAME, MAX_CLOSURE_BYTES, validateClosureManifest, type ClosureManifest } from "./closure-schema.ts";
import { DATA_PACK_FILENAME, validateDataPack, type DataPackManifest } from "./data-pack.ts";
import { validateDepsManifest } from "./deps.ts";
import { asObj, asString, canonicalJsonValue, objGet, parseJson, type JsonObject, type JsonValue } from "./json.ts";
import { bundleSharedDir, isAreaArchDirName, isShareableBundleRelPath, resolveV3BundleContext } from "./layout.ts";
const MAX_BUNDLE_FILE_BYTES = 16 * 1024 * 1024;

import {
  MANIFEST_SCHEMA_V2,
  MANIFEST_SCHEMA_V3,
  listV3ManifestArches,
  manifestCodeHexRelPath,
  validateContract,
  validateManifest,
  validateV3ArchManifest,
  type BundleManifest,
  type CatalogItemKind,
  type ManifestFileEntry,
  type RoutineContract,
  type SchemaIssue,
} from "./schema.ts";
import {
  findSealedWasmCodeHex,
  isWasmContractJson,
  validateWasmContract,
  wasmAnatomyArchDir,
  type WasmRoutineContract,
} from "./wasm-contract.ts";

export type CatalogValidationReport = {
  ok: boolean;
  code: string;
  message: string;
  id: string | null;
  version: string | null;
  kind?: CatalogItemKind;
  bundleDigest: string | null;
  codeSha256: string | null;
  codeBytes: number | null;
  checkedFiles: number;
  errors: SchemaIssue[];
};

export function sha256Buffer(data: Buffer): string {
  return "sha256:" + createHash("sha256").update(data).digest("hex");
}

/** Test fixtures are sealed separately: they never change a bundle's artifact digest. */
export const TESTS_PREFIX = "tests/";

function canonicalLines(files: readonly ManifestFileEntry[], kind: CatalogItemKind | undefined): string {
  const sorted = files.slice().sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const lines: string[] = [];
  if (kind !== undefined) {
    lines.push("kind " + kind + "\n");
  }
  for (const entry of sorted) {
    lines.push(entry.path + " " + entry.sha256 + "\n");
  }
  return lines.join("");
}

/**
 * Canonical artifact digest over every sealed file. `tests/` entries are excluded: the seal
 * binds code, rodata, contract, and intent, while test fixtures carry their own recorded
 * digest (`tests_digest`) so migrating a case file never rewrites the artifact digest.
 *   - `zerolang-manifest-v1`: SHA-256 of `<path> <sha256>\n` lines sorted by relative path.
 *   - `zerolang-manifest-v2`: prepends `kind <value>\n` before the sorted lines so mutating
 *     `kind` always changes `bundle_digest`.
 */
export function computeBundleDigest(
  files: readonly ManifestFileEntry[],
  kind?: CatalogItemKind,
): string {
  const sealed = files.filter((entry) => !entry.path.startsWith(TESTS_PREFIX));
  return sha256Buffer(Buffer.from(canonicalLines(sealed, kind), "utf8"));
}

/** Canonical digest of the bundle's test fixtures, the value `tests_digest` records. */
export function computeTestsDigest(files: readonly ManifestFileEntry[]): string | null {
  const tests = files.filter((entry) => entry.path.startsWith(TESTS_PREFIX));
  if (tests.length === 0) return null;
  return sha256Buffer(Buffer.from(canonicalLines(tests, undefined), "utf8"));
}

export function isV3TestRelPath(path: string): boolean {
  return path.startsWith(TESTS_PREFIX) || path.indexOf("/tests/") >= 0;
}

/**
 * Canonical artifact digest for one architecture section of a `zerolang-manifest-v3` bundle.
 * Binds `kind`, the canonical JSON of `contract` (and optional `deps`), and every non-test file
 * in `files`, while excluding `tests/` entries (which are sealed separately by `computeV3TestsDigest`).
 */
export function computeV3BundleDigest(
  kind: CatalogItemKind,
  contractRaw: JsonObject,
  depsRaw: JsonObject | null,
  files: readonly ManifestFileEntry[],
): string {
  const headerLines: string[] = [
    `schema ${MANIFEST_SCHEMA_V3}\n`,
    `kind ${kind}\n`,
    `contract ${sha256Buffer(Buffer.from(canonicalJsonValue(contractRaw), "utf8"))}\n`,
  ];
  if (depsRaw !== null) {
    headerLines.push(`deps ${sha256Buffer(Buffer.from(canonicalJsonValue(depsRaw), "utf8"))}\n`);
  }
  const sealed = files.filter((entry) => !isV3TestRelPath(entry.path));
  headerLines.push(canonicalLines(sealed, undefined));
  return sha256Buffer(Buffer.from(headerLines.join(""), "utf8"));
}

/** Canonical digest of the test fixtures for one architecture section of a `zerolang-manifest-v3` bundle. */
export function computeV3TestsDigest(files: readonly ManifestFileEntry[]): string | null {
  const tests = files.filter((entry) => isV3TestRelPath(entry.path));
  if (tests.length === 0) return null;
  return sha256Buffer(Buffer.from(canonicalLines(tests, undefined), "utf8"));
}


/**
 * Reads one file a bundle names, and nothing else.
 *
 * A bundle is untrusted input: a manifest entry may not be a symlink, a directory, an
 * oversized file, or a path whose resolution leaves the bundle directory, so the bytes a
 * digest is checked against are the bytes of the file the bundle actually ships.
 */
const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const CONTAINED_READ_FLAGS: number = constants.O_RDONLY | O_NOFOLLOW_FLAG | O_NONBLOCK_FLAG;

export function readContainedRegularFile(
  rootReal: string,
  fullPath: string,
  maxBytes: number = MAX_BUNDLE_FILE_BYTES,
): { ok: true; data: Buffer } | { ok: false; message: string } {
  const cap = maxBytes < MAX_BUNDLE_FILE_BYTES ? maxBytes : MAX_BUNDLE_FILE_BYTES;
  let st;
  try {
    st = lstatSync(fullPath);
  } catch (error) {
    if ((error as Error).message.indexOf("ENOENT") >= 0) {
      return { ok: false, message: "file listed in manifest is missing on disk" };
    }
    return { ok: false, message: (error as Error).message };
  }
  if (st.isSymbolicLink()) {
    return { ok: false, message: "symlinks are not allowed inside a catalog bundle" };
  }
  if (!st.isFile()) {
    return { ok: false, message: "bundle entry must be a regular file" };
  }
  if (process.platform !== "win32" && typeof process.getuid === "function") {
    const myUid = process.getuid();
    if (st.uid !== myUid && st.uid !== 0) {
      return {
        ok: false,
        message: `bundle file is owned by uid ${String(st.uid)} (expected current user ${String(myUid)} or root)`,
      };
    }
    if ((st.mode & 0o022) !== 0) {
      return {
        ok: false,
        message: `bundle file is group- or world-writable (mode 0${(st.mode & 0o7777).toString(8)})`,
      };
    }
  }
  if (st.size > cap) {
    return { ok: false, message: `bundle file exceeds maximum size (${String(cap)} bytes)` };
  }
  let resolved: string;
  try {
    resolved = realpathSync(fullPath);
  } catch (error) {
    return { ok: false, message: (error as Error).message };
  }
  const prefix = rootReal.endsWith(sep) ? rootReal : rootReal + sep;
  if (!resolved.startsWith(prefix)) {
    return { ok: false, message: "resolved path escapes the catalog bundle directory" };
  }
  let fd = -1;
  try {
    fd = openSync(resolved, CONTAINED_READ_FLAGS);
    const fst = fstatSync(fd);
    if (!fst.isFile()) {
      return { ok: false, message: "bundle entry must be a regular file" };
    }
    if (fst.size > cap) {
      return { ok: false, message: `bundle file exceeds maximum size (${String(cap)} bytes)` };
    }
    const chunks: Buffer[] = [];
    const scratch = Buffer.allocUnsafe(65536);
    let total = 0;
    while (true) {
      const n = readSync(fd, scratch, 0, scratch.length, null);
      if (n <= 0) break;
      total += n;
      if (total > cap) {
        return { ok: false, message: `bundle file exceeds maximum size (${String(cap)} bytes)` };
      }
      chunks.push(Buffer.from(scratch.subarray(0, n)));
    }
    return { ok: true, data: Buffer.concat(chunks, total) };
  } catch (error) {
    return { ok: false, message: (error as Error).message };
  } finally {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore close failure
      }
    }
  }
}

function checkTrustedIntermediateDir(dirPath: string): string | null {
  let st: ReturnType<typeof lstatSync>;
  try {
    st = lstatSync(dirPath);
  } catch (error) {
    if ((error as Error).message.indexOf("ENOENT") >= 0) {
      return "ENOENT";
    }
    return (error as Error).message;
  }
  if (st.isSymbolicLink()) {
    return "symlinks are not allowed inside a catalog bundle";
  }
  if (!st.isDirectory()) {
    return "bundle parent path must be a directory";
  }
  if (process.platform !== "win32" && typeof process.getuid === "function") {
    const myUid = process.getuid();
    if (st.uid !== myUid && st.uid !== 0) {
      return `bundle directory is owned by uid ${String(st.uid)} (expected current user ${String(myUid)} or root)`;
    }
    if ((st.mode & 0o022) !== 0) {
      return `bundle directory is group- or world-writable (mode 0${(st.mode & 0o7777).toString(8)})`;
    }
  }
  return null;
}

/**
 * Reads one sealed relative file for a catalog bundle, checking `dirPath/<relPath>` first
 * and falling back to the companion area shared directory `catalog/<area>/<name>@<ver>/<relPath>`
 * only when the local path is ENOENT and `relPath` is an arch-neutral shareable path.
 * Both local and shared paths enforce symlink refusal, POSIX ownership/mode checks,
 * size caps, and realpath confinement.
 */
export function readBundleSealedFile(
  dirPath: string,
  rootReal: string,
  relPath: string,
): { ok: true; data: Buffer } | { ok: false; message: string } {
  const parts = relPath.split("/");
  let curLocal = dirPath;
  let localParentMissing = false;
  for (let i = 0; i < parts.length - 1; i++) {
    curLocal = join(curLocal, parts[i]!);
    try {
      const pst = lstatSync(curLocal);
      if (pst.isSymbolicLink()) {
        return { ok: false, message: "symlinks are not allowed inside a catalog bundle" };
      }
      if (!pst.isDirectory()) {
        return { ok: false, message: "bundle parent path must be a directory" };
      }
    } catch (error) {
      if ((error as Error).message.indexOf("ENOENT") >= 0) {
        localParentMissing = true;
        break;
      }
      return { ok: false, message: (error as Error).message };
    }
  }

  const localFull = join(dirPath, relPath);
  if (!localParentMissing) {
    let localExists = false;
    try {
      lstatSync(localFull);
      localExists = true;
    } catch (error) {
      if ((error as Error).message.indexOf("ENOENT") < 0) {
        return { ok: false, message: (error as Error).message };
      }
    }
    if (localExists) {
      return readContainedRegularFile(rootReal, localFull);
    }
  }

  if (isShareableBundleRelPath(relPath)) {
    let bundleReal: string | null = null;
    try {
      bundleReal = realpathSync(dirPath);
    } catch {
      bundleReal = null;
    }
    const sharedDir = bundleReal !== null ? bundleSharedDir(bundleReal) : bundleSharedDir(rootReal);
    if (sharedDir !== null) {
      const sharedErr = checkTrustedIntermediateDir(sharedDir);
      if (sharedErr === null) {
        let sharedReal: string;
        try {
          sharedReal = realpathSync(sharedDir);
        } catch (error) {
          return { ok: false, message: (error as Error).message };
        }
        let curShared = sharedReal;
        let sharedParentMissing = false;
        for (let i = 0; i < parts.length - 1; i++) {
          curShared = join(curShared, parts[i]!);
          const pErr = checkTrustedIntermediateDir(curShared);
          if (pErr === "ENOENT") {
            sharedParentMissing = true;
            break;
          }
          if (pErr !== null) {
            return { ok: false, message: pErr };
          }
        }
        if (!sharedParentMissing) {
          return readContainedRegularFile(sharedReal, join(sharedReal, relPath));
        }
      } else if (sharedErr !== "ENOENT") {
        return { ok: false, message: sharedErr };
      }
    }
  }

  return readContainedRegularFile(rootReal, localFull);
}

function parseJsonFile(filePath: string): { ok: true; value: JsonValue } | { ok: false; message: string } {
  let st;
  try {
    st = lstatSync(filePath);
  } catch (error) {
    return { ok: false, message: `cannot read ${filePath}: ${(error as Error).message}` };
  }
  if (st.isSymbolicLink()) {
    return { ok: false, message: `refusing symlink at ${filePath}` };
  }
  if (!st.isFile()) {
    return { ok: false, message: `${filePath} is not a regular file` };
  }
  if (st.size > MAX_BUNDLE_FILE_BYTES) {
    return { ok: false, message: `${filePath} exceeds maximum size (${String(MAX_BUNDLE_FILE_BYTES)} bytes)` };
  }
  let rawText: string;
  try {
    rawText = readFileSync(filePath, "utf8");
  } catch (error) {
    return { ok: false, message: `cannot read ${filePath}: ${(error as Error).message}` };
  }
  const parsed = parseJson(rawText);
  if (parsed.ok === false) {
    return { ok: false, message: `invalid JSON in ${filePath} at offset ${String(parsed.offset)}: ${parsed.message}` };
  }
  return { ok: true, value: parsed.value };
}

export function validateContractFile(filePath: string): CatalogValidationReport {
  const parsed = readBundleContractJson(filePath);
  if (parsed.ok === false) {
    return {
      ok: false,
      code: "contract-violation",
      message: parsed.message,
      id: null,
      version: null,
      kind: undefined,
      bundleDigest: null,
      codeSha256: null,
      codeBytes: null,
      checkedFiles: 0,
      errors: [{ path: "", message: parsed.message }],
    };
  }
  if (isWasmContractJson(parsed.value)) {
    const checkedWasm = validateWasmContract(parsed.value);
    if (checkedWasm.ok === false) {
      return {
        ok: false,
        code: "contract-violation",
        message: `contract validation failed with ${String(checkedWasm.errors.length)} error(s)`,
        id: null,
        version: null,
        kind: undefined,
        bundleDigest: null,
        codeSha256: null,
        codeBytes: null,
        checkedFiles: 1,
        errors: checkedWasm.errors,
      };
    }
    const wc: WasmRoutineContract = checkedWasm.value;
    return {
      ok: true,
      code: "valid",
      message: "catalog contract valid",
      id: wc.id,
      version: wc.version,
      kind: undefined,
      bundleDigest: null,
      codeSha256: wc.code_sha256,
      codeBytes: wc.code_bytes,
      checkedFiles: 1,
      errors: [],
    };
  }
  const checked = validateContract(parsed.value);
  if (checked.ok === false) {
    return {
      ok: false,
      code: "contract-violation",
      message: `contract validation failed with ${String(checked.errors.length)} error(s)`,
      id: null,
      version: null,
      kind: undefined,
      bundleDigest: null,
      codeSha256: null,
      codeBytes: null,
      checkedFiles: 1,
      errors: checked.errors,
    };
  }
  const contract: RoutineContract = checked.value;
  return {
    ok: true,
    code: "valid",
    message: "catalog contract valid",
    id: contract.id,
    version: contract.version,
    kind: undefined,
    bundleDigest: null,
    codeSha256: contract.code_sha256,
    codeBytes: contract.code_bytes,
    checkedFiles: 1,
    errors: [],
  };
}

function validateV3ArchBundleDir(
  bundleRoot: string,
  archKey: string,
  manifestVal: JsonValue | null,
): CatalogValidationReport {
  const base: CatalogValidationReport = {
    ok: false,
    code: "contract-violation",
    message: "",
    id: null,
    version: null,
    kind: undefined,
    bundleDigest: null,
    codeSha256: null,
    codeBytes: null,
    checkedFiles: 0,
    errors: [],
  };

  const rootDirErr = checkTrustedIntermediateDir(bundleRoot);
  if (rootDirErr !== null) {
    return {
      ...base,
      message: rootDirErr,
      errors: [{ path: "manifest.json", message: rootDirErr }],
    };
  }
  let rootReal: string;
  try {
    rootReal = realpathSync(bundleRoot);
  } catch (error) {
    const msg = (error as Error).message;
    return { ...base, message: msg, errors: [{ path: "manifest.json", message: msg }] };
  }

  let parsedManifest: JsonValue;
  if (manifestVal !== null) {
    parsedManifest = manifestVal;
  } else {
    const mLoaded = readContainedRegularFile(rootReal, join(bundleRoot, "manifest.json"), 1_048_576);
    if (mLoaded.ok === false) {
      return {
        ...base,
        message: mLoaded.message,
        errors: [{ path: "manifest.json", message: mLoaded.message }],
      };
    }
    const mParsed = parseJson(mLoaded.data.toString("utf8"));
    if (mParsed.ok === false) {
      return {
        ...base,
        message: mParsed.message,
        errors: [{ path: "manifest.json", message: mParsed.message }],
      };
    }
    parsedManifest = mParsed.value;
  }

  const archRes = validateV3ArchManifest(parsedManifest, archKey);
  if (archRes.ok === false) {
    return {
      ...base,
      message: `manifest.json failed v3 schema validation (${String(archRes.errors.length)} error(s))`,
      errors: archRes.errors,
    };
  }
  const { manifest, contractRaw, depsRaw } = archRes.value;
  const issues: SchemaIssue[] = [];

  let contract: RoutineContract | null = null;
  let wasmContract: WasmRoutineContract | null = null;
  if (isWasmContractJson(contractRaw)) {
    const checkedWasm = validateWasmContract(contractRaw);
    if (checkedWasm.ok === false) {
      for (const err of checkedWasm.errors) {
        issues.push({ path: `arches.${archKey}.contract.${err.path}`, message: err.message });
      }
    } else {
      wasmContract = checkedWasm.value;
      if (manifest.id !== wasmContract.id) {
        issues.push({
          path: `arches.${archKey}.id`,
          message: `manifest id (${manifest.id}) disagrees with contract id (${wasmContract.id})`,
        });
      }
      if (manifest.version !== wasmContract.version) {
        issues.push({
          path: "manifest.version",
          message: `manifest version (${manifest.version}) disagrees with contract version (${wasmContract.version})`,
        });
      }
    }
  } else {
    const checked = validateContract(contractRaw);
    if (checked.ok === false) {
      for (const err of checked.errors) {
        issues.push({ path: `arches.${archKey}.contract.${err.path}`, message: err.message });
      }
    } else {
      contract = checked.value;
      if (manifest.id !== contract.id) {
        issues.push({
          path: `arches.${archKey}.id`,
          message: `manifest id (${manifest.id}) disagrees with contract id (${contract.id})`,
        });
      }
      if (manifest.version !== contract.version) {
        issues.push({
          path: "manifest.version",
          message: `manifest version (${manifest.version}) disagrees with contract version (${contract.version})`,
        });
      }
    }
  }

  if (depsRaw !== null) {
    const dCheck = validateDepsManifest(depsRaw, manifest.id);
    if (!dCheck.ok) {
      for (const err of dCheck.errors) {
        issues.push({
          path: `arches.${archKey}.deps` + (err.path.length > 0 ? "." + err.path : ""),
          message: err.message,
        });
      }
    }
  }

  const codeRel = `${archKey}/code.hex`;
  const rodataRel = `${archKey}/rodata.hex`;
  let checkedFiles = 0;
  let hasRodataInManifest = false;

  for (let i = 0; i < manifest.files.length; i++) {
    const entry = manifest.files[i]!;
    if (entry.path === rodataRel) {
      hasRodataInManifest = true;
    }
    let interErr: string | null = null;
    const relParts = entry.path.split("/");
    let curInter = bundleRoot;
    for (let pi = 0; pi < relParts.length - 1; pi++) {
      curInter = join(curInter, relParts[pi] as string);
      interErr = checkTrustedIntermediateDir(curInter);
      if (interErr !== null) break;
    }
    if (interErr !== null) {
      issues.push({ path: "files." + entry.path, message: interErr });
      continue;
    }
    const loaded = readContainedRegularFile(rootReal, join(bundleRoot, entry.path));
    if (loaded.ok === false) {
      issues.push({ path: "files." + entry.path, message: loaded.message });
      continue;
    }
    const data = loaded.data;
    checkedFiles += 1;
    const actual = sha256Buffer(data);
    if (actual !== entry.sha256) {
      issues.push({
        path: "files." + entry.path,
        message: `digest mismatch: expected ${entry.sha256}, got ${actual}`,
      });
    }
    if (entry.path === codeRel) {
      const parsedHex = parseHexInput(data.toString("utf8"));
      if (parsedHex.ok === false) {
        issues.push({ path: "files." + codeRel, message: `${codeRel} parse failed: ${parsedHex.error.message}` });
      } else {
        const rawBuf = Buffer.from(parsedHex.bytes);
        const codeDigest = sha256Buffer(rawBuf);
        const expBytes = wasmContract !== null ? wasmContract.code_bytes : contract !== null ? contract.code_bytes : null;
        const expSha = wasmContract !== null ? wasmContract.code_sha256 : contract !== null ? contract.code_sha256 : null;
        if (expBytes !== null && rawBuf.length !== expBytes) {
          issues.push({
            path: "contract.code_bytes",
            message: `${codeRel} decodes to ${String(rawBuf.length)} bytes, contract declares ${String(expBytes)}`,
          });
        }
        if (expSha !== null && codeDigest !== expSha) {
          issues.push({
            path: "contract.code_sha256",
            message: `${codeRel} decoded digest (${codeDigest}) disagrees with contract.code_sha256 (${expSha})`,
          });
        }
      }
    }
    if (contract !== null && entry.path === rodataRel) {
      if (contract.rodata === null) {
        issues.push({ path: "contract.rodata", message: `manifest lists ${rodataRel}, but contract.rodata is null` });
      } else {
        const parsedHex = parseHexInput(data.toString("utf8"));
        if (parsedHex.ok === false) {
          issues.push({ path: "files." + rodataRel, message: `${rodataRel} parse failed: ${parsedHex.error.message}` });
        } else {
          const rawBuf = Buffer.from(parsedHex.bytes);
          const rdDigest = sha256Buffer(rawBuf);
          if (rawBuf.length !== contract.rodata.bytes) {
            issues.push({
              path: "contract.rodata.bytes",
              message: `${rodataRel} decodes to ${String(rawBuf.length)} bytes, contract declares ${String(contract.rodata.bytes)}`,
            });
          }
          if (rdDigest !== contract.rodata.sha256) {
            issues.push({
              path: "contract.rodata.sha256",
              message: `${rodataRel} decoded digest (${rdDigest}) disagrees with contract.rodata.sha256 (${contract.rodata.sha256})`,
            });
          }
        }
      }
    }
  }

  if (contract !== null && contract.rodata !== null && !hasRodataInManifest) {
    issues.push({ path: "files." + rodataRel, message: `contract declares rodata, but manifest does not list ${rodataRel}` });
  }

  // Fail closed on any unsealed file, symlink, or unexpected directory inside `<bundleRoot>/<archKey>/`
  // so an unsealed arch-local override (e.g. `<arch>/spec.json` or `<arch>/tests/public.json`)
  // can never exist alongside a valid v3 manifest.
  const sealedPathSet = new Set<string>();
  const sealedDirPrefixes = new Set<string>();
  for (let i = 0; i < manifest.files.length; i++) {
    const p = manifest.files[i]!.path;
    sealedPathSet.add(p);
    let slashIdx = p.indexOf("/");
    while (slashIdx > 0) {
      sealedDirPrefixes.add(p.slice(0, slashIdx));
      slashIdx = p.indexOf("/", slashIdx + 1);
    }
  }
  const archDirAbs = join(bundleRoot, archKey);
  const archDirErr = checkTrustedIntermediateDir(archDirAbs);
  if (archDirErr !== null) {
    issues.push({ path: "files." + archKey, message: archDirErr });
  } else {
    const MAX_ARCH_SCAN_ENTRIES = 4096;
    let scannedEntries = 0;
    const stack: { abs: string; rel: string }[] = [{ abs: archDirAbs, rel: archKey }];
    while (stack.length > 0) {
      const cur = stack.pop()!;
      let names: string[];
      try {
        names = readdirSync(cur.abs).sort();
      } catch (err) {
        issues.push({ path: "files." + cur.rel, message: (err as Error).message });
        continue;
      }
      for (let ni = 0; ni < names.length; ni++) {
        scannedEntries += 1;
        if (scannedEntries > MAX_ARCH_SCAN_ENTRIES) {
          issues.push({
            path: "files." + cur.rel,
            message: `arch directory exceeds maximum entry limit (${String(MAX_ARCH_SCAN_ENTRIES)})`,
          });
          stack.length = 0;
          break;
        }
        const childName = names[ni]!;
        const childAbs = join(cur.abs, childName);
        const childRel = `${cur.rel}/${childName}`;
        let cst: ReturnType<typeof lstatSync>;
        try {
          cst = lstatSync(childAbs);
        } catch (err) {
          issues.push({ path: "files." + childRel, message: (err as Error).message });
          continue;
        }
        if (cst.isSymbolicLink()) {
          issues.push({ path: "files." + childRel, message: "symlinks are not allowed inside a catalog bundle" });
          continue;
        }
        if (cst.isDirectory()) {
          if (!sealedDirPrefixes.has(childRel)) {
            issues.push({
              path: "files." + childRel,
              message: `unsealed directory '${childRel}' inside catalog bundle arch directory is forbidden`,
            });
            continue;
          }
          const dirTrust = checkTrustedIntermediateDir(childAbs);
          if (dirTrust !== null) {
            issues.push({ path: "files." + childRel, message: dirTrust });
            continue;
          }
          stack.push({ abs: childAbs, rel: childRel });
          continue;
        }
        if (!cst.isFile()) {
          issues.push({ path: "files." + childRel, message: "bundle entry must be a regular file" });
          continue;
        }
        if (!sealedPathSet.has(childRel)) {
          issues.push({
            path: "files." + childRel,
            message: `unsealed file '${childRel}' inside catalog bundle arch directory is forbidden`,
          });
        }
      }
    }
  }

  const expectedBundleDigest = computeV3BundleDigest(manifest.kind, contractRaw, depsRaw, manifest.files);
  if (expectedBundleDigest !== manifest.bundle_digest) {
    issues.push({
      path: `arches.${archKey}.bundle_digest`,
      message: `bundle_digest mismatch: expected ${manifest.bundle_digest}, computed ${expectedBundleDigest}`,
    });
  }
  const expectedTestsDigest = computeV3TestsDigest(manifest.files);
  if (expectedTestsDigest !== null) {
    if (manifest.tests_digest === null) {
      issues.push({
        path: `arches.${archKey}.tests_digest`,
        message: `manifest lists tests/ entries, so tests_digest is required (expected ${expectedTestsDigest})`,
      });
    } else if (expectedTestsDigest !== manifest.tests_digest) {
      issues.push({
        path: `arches.${archKey}.tests_digest`,
        message: `tests_digest mismatch: expected ${manifest.tests_digest}, computed ${expectedTestsDigest}`,
      });
    }
  } else if (manifest.tests_digest !== null) {
    issues.push({
      path: `arches.${archKey}.tests_digest`,
      message: "manifest records tests_digest but lists no tests/ entries",
    });
  }

  if (issues.length > 0) {
    const hasDigestMismatch = issues.some((e) => e.message.indexOf("digest") >= 0);
    return {
      ok: false,
      code: hasDigestMismatch ? "catalog-digest-mismatch" : "contract-violation",
      message: `bundle validation failed with ${String(issues.length)} error(s)`,
      id: manifest.id,
      version: manifest.version,
      kind: manifest.kind,
      bundleDigest: manifest.bundle_digest,
      codeSha256: wasmContract !== null ? wasmContract.code_sha256 : contract !== null ? contract.code_sha256 : null,
      codeBytes: wasmContract !== null ? wasmContract.code_bytes : contract !== null ? contract.code_bytes : null,
      checkedFiles,
      errors: issues,
    };
  }

  return {
    ok: true,
    code: "valid",
    message: "catalog bundle valid",
    id: manifest.id,
    version: manifest.version,
    kind: manifest.kind,
    bundleDigest: manifest.bundle_digest,
    codeSha256: wasmContract !== null ? wasmContract.code_sha256 : contract !== null ? contract.code_sha256 : null,
    codeBytes: wasmContract !== null ? wasmContract.code_bytes : contract !== null ? contract.code_bytes : null,
    checkedFiles,
    errors: [],
  };
}

export function validateBundleDir(dirPath: string): CatalogValidationReport {
  const base: CatalogValidationReport = {
    ok: false,
    code: "contract-violation",
    message: "",
    id: null,
    version: null,
    kind: undefined,
    bundleDigest: null,
    codeSha256: null,
    codeBytes: null,
    checkedFiles: 0,
    errors: [],
  };

  // Unified v3 arch subfolder: catalog/<area>/<name>@<ver>/<arch>
  const v3Ctx = resolveV3BundleContext(dirPath);
  if (v3Ctx !== null) {
    return validateV3ArchBundleDir(v3Ctx.bundleRoot, v3Ctx.archKey, null);
  }

  const manifestPath = join(dirPath, "manifest.json");
  const contractPath = join(dirPath, "contract.json");

  const manifestJson = parseJsonFile(manifestPath);
  if (manifestJson.ok === false) {
    return {
      ...base,
      message: manifestJson.message,
      errors: [{ path: "manifest.json", message: manifestJson.message }],
    };
  }

  // Unified v3 bundle root passed directly: validate all arches (or sole arch).
  const v3Arches = listV3ManifestArches(manifestJson.value);
  if (v3Arches !== null) {
    if (v3Arches.length === 0) {
      return {
        ...base,
        message: "zerolang-manifest-v3 manifest declares no architectures",
        errors: [{ path: "arches", message: "arches must be non-empty" }],
      };
    }
    if (v3Arches.length === 1) {
      return validateV3ArchBundleDir(dirPath, v3Arches[0]!, manifestJson.value);
    }
    let totalChecked = 0;
    const allErrors: SchemaIssue[] = [];
    let firstOk: CatalogValidationReport | null = null;
    for (let i = 0; i < v3Arches.length; i++) {
      const rep = validateV3ArchBundleDir(dirPath, v3Arches[i]!, manifestJson.value);
      totalChecked += rep.checkedFiles;
      if (!rep.ok) {
        for (const err of rep.errors) allErrors.push(err);
      } else if (firstOk === null) {
        firstOk = rep;
      }
    }
    if (allErrors.length > 0) {
      const hasDigestMismatch = allErrors.some((e) => e.message.indexOf("digest") >= 0);
      return {
        ...base,
        code: hasDigestMismatch ? "catalog-digest-mismatch" : "contract-violation",
        message: `multi-arch bundle validation failed with ${String(allErrors.length)} error(s)`,
        checkedFiles: totalChecked,
        errors: allErrors,
      };
    }
    return {
      ...(firstOk ?? base),
      ok: true,
      code: "valid",
      message: `catalog bundle valid (${String(v3Arches.length)} architectures)`,
      checkedFiles: totalChecked,
      errors: [],
    };
  }
  const contractJson = parseJsonFile(contractPath);
  let manifestArch: ArchDescriptor = DEFAULT_ARCH;
  if (contractJson.ok) {
    const contractRoot = asObj(contractJson.value);
    const targetStr = contractRoot === null ? null : asString(objGet(contractRoot, "target"));
    const resolved = targetStr === null ? null : archById(targetStr);
    if (resolved !== null) {
      manifestArch = resolved;
    }
  }
  const manifestRes = validateManifest(manifestJson.value, manifestArch);
  if (manifestRes.ok === false) {
    return {
      ...base,
      message: `manifest.json failed schema validation (${String(manifestRes.errors.length)} error(s))`,
      errors: manifestRes.errors,
    };
  }
  const manifest: BundleManifest = manifestRes.value;
  const isV2 = manifest.schema === MANIFEST_SCHEMA_V2;
  const hasRootContract = manifest.files.some((f) => f.path === "contract.json");

  // Security Review Finding 3: a v2 bundle must never carry an unsealed root `contract.json`
  // on disk outside `manifest.files`, because placement/verify readers trust root `contract.json`.
  if (isV2 && !hasRootContract) {
    let unsealedContractExists = false;
    try {
      lstatSync(contractPath);
      unsealedContractExists = true;
    } catch {
      unsealedContractExists = false;
    }
    if (unsealedContractExists) {
      return {
        ...base,
        id: manifest.id,
        version: manifest.version,
        kind: manifest.kind,
        message: "root contract.json exists in bundle directory but is not sealed in manifest.files",
        errors: [{ path: "files.contract.json", message: "root contract.json exists on disk but is missing from manifest.files" }],
      };
    }
  }

  let contract: RoutineContract | null = null;
  let wasmContract: WasmRoutineContract | null = null;
  if (!isV2 || hasRootContract) {
    if (contractJson.ok === false) {
      return {
        ...base,
        id: manifest.id,
        version: manifest.version,
        kind: manifest.kind,
        message: contractJson.message,
        errors: [{ path: "contract.json", message: contractJson.message }],
      };
    }
    if (isWasmContractJson(contractJson.value)) {
      const wasmRes = validateWasmContract(contractJson.value);
      if (wasmRes.ok === false) {
        return {
          ...base,
          id: manifest.id,
          version: manifest.version,
          kind: manifest.kind,
          message: `contract.json failed schema validation (${String(wasmRes.errors.length)} error(s))`,
          errors: wasmRes.errors,
        };
      }
      wasmContract = wasmRes.value;
    } else {
      const contractRes = validateContract(contractJson.value);
      if (contractRes.ok === false) {
        return {
          ...base,
          id: manifest.id,
          version: manifest.version,
          kind: manifest.kind,
          message: `contract.json failed schema validation (${String(contractRes.errors.length)} error(s))`,
          errors: contractRes.errors,
        };
      }
      contract = contractRes.value;
    }
  }
  const arch = contract !== null ? (archById(contract.target) ?? DEFAULT_ARCH) : manifestArch;

  const issues: SchemaIssue[] = [];
  if (contract !== null) {
    if (manifest.id !== contract.id) {
      issues.push({ path: "manifest.id", message: `manifest id (${manifest.id}) disagrees with contract id (${contract.id})` });
    }
    if (manifest.version !== contract.version) {
      issues.push({
        path: "manifest.version",
        message: `manifest version (${manifest.version}) disagrees with contract version (${contract.version})`,
      });
    }
  }
  let wasmCodeRelPath: string | null = null;
  if (wasmContract !== null) {
    if (manifest.id !== wasmContract.id) {
      issues.push({ path: "manifest.id", message: `manifest id (${manifest.id}) disagrees with contract id (${wasmContract.id})` });
    }
    if (manifest.version !== wasmContract.version) {
      issues.push({
        path: "manifest.version",
        message: `manifest version (${manifest.version}) disagrees with contract version (${wasmContract.version})`,
      });
    }
    const sealedNames = manifest.files.map((f) => f.path);
    wasmCodeRelPath = findSealedWasmCodeHex(sealedNames, wasmAnatomyArchDir(wasmContract.target));
    if (wasmCodeRelPath === null) {
      issues.push({
        path: "files.src",
        message: `wasm routine manifest must seal a unique src/${wasmAnatomyArchDir(wasmContract.target)}/*.hex`,
      });
    }
  }

  let rootReal: string;
  try {
    rootReal = realpathSync(dirPath);
  } catch (error) {
    const msg = `cannot resolve bundle directory ${dirPath}: ${(error as Error).message}`;
    return { ...base, id: manifest.id, version: manifest.version, kind: manifest.kind, message: msg, errors: [{ path: "", message: msg }] };
  }

  let checkedFiles = 0;
  let hasRodataInManifest = false;
  let decodedCodeHex: Buffer | null = null;
  let loadedCodeBin: Buffer | null = null;
  let decodedRodataHex: Buffer | null = null;
  let loadedRodataBin: Buffer | null = null;
  let validatedClosure: ClosureManifest | null = null;
  const sealedPathSet = new Set<string>();
  let validatedDataPack: DataPackManifest | null = null;
  const sealedFileSizes = new Map<string, number>();
  const sealedFileDigests = new Map<string, string>();
  for (const entry of manifest.files) {
    if (entry.path === "rodata.hex" || entry.path === arch.rodataHex || entry.path === arch.rodataBin) {
      hasRodataInManifest = true;
    }
    const loaded = readBundleSealedFile(dirPath, rootReal, entry.path);
    if (loaded.ok === false) {
      issues.push({ path: "files." + entry.path, message: loaded.message });
      continue;
    }
    const data = loaded.data;
    checkedFiles += 1;
    sealedPathSet.add(entry.path);
    const actual = sha256Buffer(data);
    sealedFileSizes.set(entry.path, data.length);
    sealedFileDigests.set(entry.path, actual);
    if (actual !== entry.sha256) {
      issues.push({
        path: "files." + entry.path,
        message: `digest mismatch: expected ${entry.sha256}, got ${actual}`,
      });
    }
    if (entry.path === CLOSURE_FILENAME) {
      if (!isV2 || manifest.kind !== "set") {
        issues.push({
          path: "files.closure.json",
          message: 'closure.json is only valid inside a zerolang-manifest-v2 bundle with kind "set"',
        });
      } else if (data.length > MAX_CLOSURE_BYTES) {
        issues.push({
          path: "files.closure.json",
          message: `closure.json (${String(data.length)} B) exceeds ${String(MAX_CLOSURE_BYTES)} B cap`,
        });
      } else {
        const clParsed = parseJson(data.toString("utf8"));
        if (!clParsed.ok) {
          issues.push({ path: "files.closure.json", message: `invalid JSON: ${clParsed.message}` });
        } else {
          const clCheck = validateClosureManifest(clParsed.value);
          if (!clCheck.ok) {
            for (const err of clCheck.errors) {
              issues.push({
                path: "files.closure.json" + (err.path.length > 0 ? "." + err.path : ""),
                message: err.message,
              });
            }
          } else {
            validatedClosure = clCheck.value;
            if (clCheck.value.id !== manifest.id) {
              issues.push({
                path: "files.closure.json.id",
                message: `closure id (${clCheck.value.id}) disagrees with manifest id (${manifest.id})`,
              });
            }
            if (clCheck.value.version !== manifest.version) {
              issues.push({
                path: "files.closure.json.version",
                message: `closure version (${clCheck.value.version}) disagrees with manifest version (${manifest.version})`,
              });
            }
          }
        }
      }
    }
    if (entry.path === DATA_PACK_FILENAME) {
      if (!isV2 || manifest.kind !== "data") {
        issues.push({
          path: "files.data-pack.json",
          message: 'data-pack.json is only valid inside a zerolang-manifest-v2 bundle with kind "data"',
        });
      } else {
        const dpParsed = parseJson(data.toString("utf8"));
        if (!dpParsed.ok) {
          issues.push({ path: "files.data-pack.json", message: `invalid JSON: ${dpParsed.message}` });
        } else {
          const dpCheck = validateDataPack(dpParsed.value);
          if (!dpCheck.ok) {
            for (const err of dpCheck.errors) {
              issues.push({
                path: "files.data-pack.json" + (err.path.length > 0 ? "." + err.path : ""),
                message: err.message,
              });
            }
          } else {
            validatedDataPack = dpCheck.value;
            if (dpCheck.value.id !== manifest.id) {
              issues.push({
                path: "files.data-pack.json.id",
                message: `data-pack id (${dpCheck.value.id}) disagrees with manifest id (${manifest.id})`,
              });
            }
            if (dpCheck.value.version !== manifest.version) {
              issues.push({
                path: "files.data-pack.json.version",
                message: `data-pack version (${dpCheck.value.version}) disagrees with manifest version (${manifest.version})`,
              });
            }
          }
        }
      }
    }
    if (entry.path === "deps.json") {
      const dParsed = parseJson(data.toString("utf8"));
      if (!dParsed.ok) {
        issues.push({ path: "files.deps.json", message: `invalid JSON: ${dParsed.message}` });
      } else {
        const dCheck = validateDepsManifest(dParsed.value, manifest.id, manifest.version);
        if (!dCheck.ok) {
          for (const err of dCheck.errors) {
            issues.push({
              path: "files.deps.json" + (err.path.length > 0 ? "." + err.path : ""),
              message: err.message,
            });
          }
        }
      }
    }
    if (isV2 && entry.path.startsWith("contracts/") && entry.path.endsWith(".json")) {
      const cParsed = parseJson(data.toString("utf8"));
      if (!cParsed.ok) {
        issues.push({ path: "files." + entry.path, message: `invalid JSON: ${cParsed.message}` });
      } else {
        const cCheck = validateContract(cParsed.value);
        if (!cCheck.ok) {
          for (const err of cCheck.errors) {
            issues.push({ path: "files." + entry.path + (err.path ? "." + err.path : ""), message: err.message });
          }
        } else if (manifest.kind === "routine") {
          if (manifest.id !== cCheck.value.id) {
            issues.push({
              path: "manifest.id",
              message: `manifest id (${manifest.id}) disagrees with ${entry.path} id (${cCheck.value.id})`,
            });
          }
          if (manifest.version !== cCheck.value.version) {
            issues.push({
              path: "manifest.version",
              message: `manifest version (${manifest.version}) disagrees with ${entry.path} version (${cCheck.value.version})`,
            });
          }
        }
      }
    }
    if (wasmContract !== null && wasmCodeRelPath !== null && entry.path === wasmCodeRelPath) {
      const parsedHex = parseHexInput(data.toString("utf8"));
      if (parsedHex.ok === false) {
        issues.push({
          path: "files." + wasmCodeRelPath,
          message: `${wasmCodeRelPath} parse failed: ${parsedHex.error.message}`,
        });
      } else {
        const rawBuf = Buffer.from(parsedHex.bytes);
        const codeDigest = sha256Buffer(rawBuf);
        if (rawBuf.length !== wasmContract.code_bytes) {
          issues.push({
            path: "contract.code_bytes",
            message: `${wasmCodeRelPath} decodes to ${String(rawBuf.length)} bytes, contract declares ${String(wasmContract.code_bytes)}`,
          });
        }
        if (codeDigest !== wasmContract.code_sha256) {
          issues.push({
            path: "contract.code_sha256",
            message: `${wasmCodeRelPath} decoded digest (${codeDigest}) disagrees with contract.code_sha256 (${wasmContract.code_sha256})`,
          });
        }
      }
    }
    if (contract !== null && (entry.path === "code.hex" || entry.path === arch.codeHexFile)) {
      const codePathLabel = entry.path;
      const parsedHex = parseHexInput(data.toString("utf8"));
      if (parsedHex.ok === false) {
        issues.push({
          path: "files." + codePathLabel,
          message: `${codePathLabel} parse failed: ${parsedHex.error.message}`,
        });
      } else {
        const rawBuf = Buffer.from(parsedHex.bytes);
        decodedCodeHex = rawBuf;
        const codeDigest = sha256Buffer(rawBuf);
        if (rawBuf.length !== contract.code_bytes) {
          issues.push({
            path: "contract.code_bytes",
            message: `${codePathLabel} decodes to ${String(rawBuf.length)} bytes, contract declares ${String(contract.code_bytes)}`,
          });
        }
        if (codeDigest !== contract.code_sha256) {
          issues.push({
            path: "contract.code_sha256",
            message: `${codePathLabel} decoded digest (${codeDigest}) disagrees with contract.code_sha256 (${contract.code_sha256})`,
          });
        }
      }
    }
    if (contract !== null && entry.path === arch.codeBinFile) {
      loadedCodeBin = data;
      if (data.length !== contract.code_bytes) {
        issues.push({
          path: "contract.code_bytes",
          message: `${arch.codeBinFile} is ${String(data.length)} bytes, contract declares ${String(contract.code_bytes)}`,
        });
      }
      if (actual !== contract.code_sha256) {
        issues.push({
          path: "contract.code_sha256",
          message: `${arch.codeBinFile} digest (${actual}) disagrees with contract.code_sha256 (${contract.code_sha256})`,
        });
      }
    }
    if (contract !== null && (entry.path === "rodata.hex" || entry.path === arch.rodataHex)) {
      const roPathLabel = entry.path;
      if (contract.rodata === null) {
        issues.push({ path: "contract.rodata", message: `manifest lists ${roPathLabel}, but contract.rodata is null` });
      } else {
        const parsedHex = parseHexInput(data.toString("utf8"));
        if (parsedHex.ok === false) {
          issues.push({
            path: "files." + roPathLabel,
            message: `${roPathLabel} parse failed: ${parsedHex.error.message}`,
          });
        } else {
          const rawBuf = Buffer.from(parsedHex.bytes);
          decodedRodataHex = rawBuf;
          const rdDigest = sha256Buffer(rawBuf);
          if (rawBuf.length !== contract.rodata.bytes) {
            issues.push({
              path: "contract.rodata.bytes",
              message: `${roPathLabel} decodes to ${String(rawBuf.length)} bytes, contract declares ${String(contract.rodata.bytes)}`,
            });
          }
          if (rdDigest !== contract.rodata.sha256) {
            issues.push({
              path: "contract.rodata.sha256",
              message: `${roPathLabel} decoded digest (${rdDigest}) disagrees with contract.rodata.sha256 (${contract.rodata.sha256})`,
            });
          }
        }
      }
    }
    if (contract !== null && entry.path === arch.rodataBin) {
      loadedRodataBin = data;
      if (contract.rodata === null) {
        issues.push({ path: "contract.rodata", message: `manifest lists ${arch.rodataBin}, but contract.rodata is null` });
      } else {
        if (data.length !== contract.rodata.bytes) {
          issues.push({
            path: "contract.rodata.bytes",
            message: `${arch.rodataBin} is ${String(data.length)} bytes, contract declares ${String(contract.rodata.bytes)}`,
          });
        }
        if (actual !== contract.rodata.sha256) {
          issues.push({
            path: "contract.rodata.sha256",
            message: `${arch.rodataBin} digest (${actual}) disagrees with contract.rodata.sha256 (${contract.rodata.sha256})`,
          });
        }
      }
    }
  }

  // Legacy bundles that still carry `code.bin` or `rodata.bin` (whether manifested or on disk)
  // must match the decoded hex byte-for-byte, else fail closed.
  if (decodedCodeHex !== null && loadedCodeBin === null) {
    const diskBin = join(dirPath, arch.codeBinFile);
    if (existsSync(diskBin)) {
      const loaded = readContainedRegularFile(rootReal, diskBin);
      if (loaded.ok === false) {
        issues.push({ path: "files." + arch.codeBinFile, message: loaded.message });
      } else {
        loadedCodeBin = loaded.data;
      }
    }
  }
  if (validatedClosure !== null) {
    for (let si = 0; si < validatedClosure.slots.length; si++) {
      const slot = validatedClosure.slots[si]!;
      if (!sealedPathSet.has(slot.code_hex)) {
        issues.push({
          path: `files.closure.json.slots[${String(si)}].code_hex`,
          message: `slot ${slot.slot_id} code_hex (${slot.code_hex}) is not sealed in manifest.json`,
        });
      }
      if (!sealedPathSet.has(slot.contract)) {
        issues.push({
          path: `files.closure.json.slots[${String(si)}].contract`,
          message: `slot ${slot.slot_id} contract (${slot.contract}) is not sealed in manifest.json`,
        });
      }
    }
  } else if (!sealedPathSet.has(CLOSURE_FILENAME)) {
    let unsealedClosure = false;
    try {
      lstatSync(join(dirPath, CLOSURE_FILENAME));
      unsealedClosure = true;
    } catch {
      unsealedClosure = false;
    }
    if (unsealedClosure) {
      issues.push({
        path: "files.closure.json",
        message: "closure.json exists on disk but is not sealed in manifest.json",
      });
    }
  }
  if (validatedDataPack !== null) {
    for (let ti = 0; ti < validatedDataPack.tables.length; ti++) {
      const tbl = validatedDataPack.tables[ti]!;
      const sealedSize = sealedFileSizes.get(tbl.path);
      const sealedSha = sealedFileDigests.get(tbl.path);
      if (sealedSize === undefined || sealedSha === undefined) {
        issues.push({
          path: `files.data-pack.json.tables[${String(ti)}].path`,
          message: `table ${tbl.name} (${tbl.path}) is not sealed in manifest.json`,
        });
      } else {
        if (sealedSize !== tbl.bytes) {
          issues.push({
            path: `files.data-pack.json.tables[${String(ti)}].bytes`,
            message: `${tbl.path} is ${String(sealedSize)} bytes, data-pack declares ${String(tbl.bytes)}`,
          });
        }
        if (sealedSha !== tbl.sha256) {
          issues.push({
            path: `files.data-pack.json.tables[${String(ti)}].sha256`,
            message: `${tbl.path} digest (${sealedSha}) disagrees with data-pack (${tbl.sha256})`,
          });
        }
      }
    }
  } else {
    let unsealedPack = false;
    try {
      lstatSync(join(dirPath, DATA_PACK_FILENAME));
      unsealedPack = true;
    } catch {
      unsealedPack = false;
    }
    if (unsealedPack) {
      issues.push({
        path: "files.data-pack.json",
        message: "data-pack.json exists on disk but is not sealed in manifest.json",
      });
    }
  }
  let hasSealedDeps = false;
  for (let i = 0; i < manifest.files.length; i++) {
    if (manifest.files[i]!.path === "deps.json") {
      hasSealedDeps = true;
      break;
    }
  }
  if (!hasSealedDeps) {
    let unsealedDeps = false;
    try {
      lstatSync(join(dirPath, "deps.json"));
      unsealedDeps = true;
    } catch {
      unsealedDeps = false;
    }
    if (unsealedDeps) {
      issues.push({
        path: "files.deps.json",
        message: "deps.json exists in bundle directory but is not sealed in manifest.json",
      });
    }
  }
  if (decodedCodeHex !== null && loadedCodeBin !== null) {
    let same = decodedCodeHex.length === loadedCodeBin.length;
    if (same) {
      for (let i = 0; i < decodedCodeHex.length; i++) {
        if (decodedCodeHex[i] !== loadedCodeBin[i]) {
          same = false;
          break;
        }
      }
    }
    if (!same) {
      issues.push({
        path: "files." + arch.codeBinFile,
        message: `digest mismatch: ${arch.codeBinFile} disagrees with decoded ${arch.codeHexFile}`,
      });
    }
  }
  if (decodedRodataHex !== null && loadedRodataBin === null) {
    const diskRodataBin = join(dirPath, arch.rodataBin);
    if (existsSync(diskRodataBin)) {
      const loaded = readContainedRegularFile(rootReal, diskRodataBin);
      if (loaded.ok === false) {
        issues.push({ path: "files." + arch.rodataBin, message: loaded.message });
      } else {
        loadedRodataBin = loaded.data;
      }
    }
  }
  if (decodedRodataHex !== null && loadedRodataBin !== null) {
    let same = decodedRodataHex.length === loadedRodataBin.length;
    if (same) {
      for (let i = 0; i < decodedRodataHex.length; i++) {
        if (decodedRodataHex[i] !== loadedRodataBin[i]) {
          same = false;
          break;
        }
      }
    }
    if (!same) {
      issues.push({
        path: "files." + arch.rodataBin,
        message: `digest mismatch: ${arch.rodataBin} disagrees with decoded ${arch.rodataHex}`,
      });
    }
  }

  if (contract !== null && contract.rodata !== null && !hasRodataInManifest) {
    issues.push({ path: "files." + arch.rodataHex, message: `contract declares rodata, but manifest does not list ${arch.rodataHex}` });
  }

  const expectedBundleDigest = isV2
    ? computeBundleDigest(manifest.files, manifest.kind)
    : computeBundleDigest(manifest.files);
  if (expectedBundleDigest !== manifest.bundle_digest) {
    issues.push({
      path: "manifest.bundle_digest",
      message: `bundle_digest mismatch: expected ${manifest.bundle_digest}, computed ${expectedBundleDigest}`,
    });
  }
  const expectedTestsDigest = computeTestsDigest(manifest.files);
  if (expectedTestsDigest !== null) {
    if (manifest.tests_digest === null) {
      issues.push({ path: "manifest.tests_digest", message: "bundle lists test fixtures but records no tests_digest" });
    } else if (manifest.tests_digest !== expectedTestsDigest) {
      issues.push({
        path: "manifest.tests_digest",
        message: `tests_digest mismatch: expected ${manifest.tests_digest}, computed ${expectedTestsDigest}`,
      });
    }
  } else if (manifest.tests_digest !== null) {
    issues.push({ path: "manifest.tests_digest", message: "tests_digest is recorded but the bundle lists no test fixtures" });
  }

  if (issues.length > 0) {
    const isDigestIssue = issues.some(
      (x) => x.message.indexOf("digest mismatch") >= 0 || x.message.indexOf("disagrees with contract.code_sha256") >= 0,
    );
    return {
      ok: false,
      code: isDigestIssue ? "catalog-digest-mismatch" : "contract-violation",
      message: `bundle validation failed with ${String(issues.length)} error(s)`,
      id: manifest.id,
      version: manifest.version,
      kind: manifest.kind,
      bundleDigest: manifest.bundle_digest,
      codeSha256: contract !== null ? contract.code_sha256 : wasmContract !== null ? wasmContract.code_sha256 : null,
      codeBytes: contract !== null ? contract.code_bytes : wasmContract !== null ? wasmContract.code_bytes : null,
      checkedFiles,
      errors: issues,
    };
  }

  return {
    ok: true,
    code: "valid",
    message: isV2 ? `catalog ${manifest.kind} bundle valid` : "catalog bundle valid",
    id: manifest.id,
    version: manifest.version,
    kind: manifest.kind,
    bundleDigest: manifest.bundle_digest,
    codeSha256: contract !== null ? contract.code_sha256 : wasmContract !== null ? wasmContract.code_sha256 : null,
    codeBytes: contract !== null ? contract.code_bytes : wasmContract !== null ? wasmContract.code_bytes : null,
    checkedFiles,
    errors: [],
  };
}

export type SealedRoutineResolution =
  | {
      ok: true;
      rootReal: string;
      bundleDigest: string | null;
      contract: RoutineContract;
      contractRelPath: string;
      contractSha256: string;
      codeHexRelPath: string;
      codeHexSha256: string;
      codeHexData: Buffer;
      rodataHexData: Buffer | null;
      rodataSha256: string;
      intentSummary: string;
      sealedFiles: ReadonlySet<string>;
    }
  | { ok: false; code: string; message: string };

/**
 * Extracts a single-line summary (first non-heading line, capped at 180 chars)
 * from already-verified `intent.md` bytes.
 */
export function extractIntentSummaryText(data: Buffer): string {
  const lines = data.toString("utf8").split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = (lines[i] as string).trim();
    if (line.length === 0 || line.startsWith("#")) continue;
    return line.length > 180 ? line.slice(0, 177) + "..." : line;
  }
  return "";
}

/**
 * Reads `intent.md` strictly as a contained regular file inside `rootReal` and verifies
 * its SHA-256 digest against the sealed manifest entry before extracting a summary.
 */
export function readSealedIntentSummary(
  dirPath: string,
  rootReal: string,
  expectedSha256: string,
): { ok: true; summary: string } | { ok: false; code: string; message: string } {
  const loaded = readBundleSealedFile(dirPath, rootReal, "intent.md");
  if (loaded.ok === false) {
    return { ok: false, code: "contract-violation", message: loaded.message };
  }
  if (sha256Buffer(loaded.data) !== expectedSha256) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message: "intent.md digest disagrees with manifest.files",
    };
  }
  return { ok: true, summary: extractIntentSummaryText(loaded.data) };
}

/**
 * Resolves the sealed contract and `.hex` source for a single-routine bundle directory
 * (supporting both v1 `contract.json` + `<arch>/code.hex` and v2 `kind: "routine"` bundles
 * using `contracts/<name>.json` + `src/<arch>/<name>.hex`), always verifying that both paths
 * are explicitly sealed in `manifest.files` so unpinned files on disk are never trusted.
 */
export function resolveSealedRoutinePaths(dirPath: string): SealedRoutineResolution {
  const v3Ctx = resolveV3BundleContext(dirPath);
  if (v3Ctx !== null) {
    let rootReal: string;
    try {
      rootReal = realpathSync(v3Ctx.bundleRoot);
    } catch (error) {
      return {
        ok: false,
        code: "contract-violation",
        message: `cannot resolve bundle directory ${v3Ctx.bundleRoot}: ${(error as Error).message}`,
      };
    }
    const mLoaded = readContainedRegularFile(rootReal, v3Ctx.manifestPath, 1_048_576);
    if (mLoaded.ok === false) {
      return { ok: false, code: "contract-violation", message: mLoaded.message };
    }
    const mParsed = parseJson(mLoaded.data.toString("utf8"));
    if (mParsed.ok === false) {
      return { ok: false, code: "contract-violation", message: `invalid manifest.json in ${v3Ctx.bundleRoot}` };
    }
    const archRes = validateV3ArchManifest(mParsed.value, v3Ctx.archKey);
    if (archRes.ok === false) {
      const first = archRes.errors[0];
      return {
        ok: false,
        code: "contract-violation",
        message: first !== undefined ? `${first.path}: ${first.message}` : `invalid v3 manifest in ${v3Ctx.bundleRoot}`,
      };
    }
    const { manifest, contractRaw, depsRaw } = archRes.value;
    if (isWasmContractJson(contractRaw)) {
      return { ok: false, code: "contract-violation", message: "wasm contract is not a native routine contract" };
    }
    const contractChecked = validateContract(contractRaw);
    if (contractChecked.ok === false) {
      const first = contractChecked.errors[0];
      const detail = first === undefined ? "invalid contract" : `${first.path}: ${first.message}`;
      return { ok: false, code: "contract-violation", message: `manifest.arches.${v3Ctx.archKey}.contract invalid (${detail})` };
    }
    const contract = contractChecked.value;
    const contractSha256 = sha256Buffer(Buffer.from(canonicalJsonValue(contractRaw), "utf8"));
    const codeRel = `${v3Ctx.archKey}/code.hex`;
    const codeEntry = manifest.files.find((f) => f.path === codeRel);
    if (codeEntry === undefined) {
      return { ok: false, code: "contract-violation", message: `bundle ${dirPath} does not seal ${codeRel}` };
    }
    const hLoaded = readContainedRegularFile(rootReal, join(v3Ctx.bundleRoot, codeRel));
    if (hLoaded.ok === false) {
      return { ok: false, code: "contract-violation", message: hLoaded.message };
    }
    const actualCodeSha = sha256Buffer(hLoaded.data);
    if (actualCodeSha !== codeEntry.sha256) {
      return { ok: false, code: "catalog-digest-mismatch", message: `${codeRel} digest disagrees with manifest.files` };
    }
    let intentSummary = "";
    const intentEntry =
      manifest.files.find((f) => f.path === `${v3Ctx.archKey}/intent.md`) ??
      manifest.files.find((f) => f.path === "intent.md");
    if (intentEntry !== undefined) {
      const iLoaded = readContainedRegularFile(rootReal, join(v3Ctx.bundleRoot, intentEntry.path));
      if (iLoaded.ok === false) {
        return { ok: false, code: "contract-violation", message: iLoaded.message };
      }
      if (sha256Buffer(iLoaded.data) !== intentEntry.sha256) {
        return { ok: false, code: "catalog-digest-mismatch", message: `${intentEntry.path} digest disagrees with manifest.files` };
      }
      intentSummary = extractIntentSummaryText(iLoaded.data);
    }
    const roEntry = manifest.files.find((f) => f.path === `${v3Ctx.archKey}/rodata.hex`);
    let rodataSha256 = "none";
    let rodataHexData: Buffer | null = null;
    if (roEntry !== undefined) {
      const rLoaded = readContainedRegularFile(rootReal, join(v3Ctx.bundleRoot, roEntry.path));
      if (rLoaded.ok === false) {
        return { ok: false, code: "contract-violation", message: rLoaded.message };
      }
      const actualRoSha = sha256Buffer(rLoaded.data);
      if (actualRoSha !== roEntry.sha256) {
        return { ok: false, code: "catalog-digest-mismatch", message: `${roEntry.path} digest disagrees with manifest.files` };
      }
      rodataHexData = rLoaded.data;
      rodataSha256 = sha256Buffer(Buffer.from(roEntry.path + ":" + actualRoSha, "utf8"));
    }
    const expectedDigest = computeV3BundleDigest(manifest.kind, contractRaw, depsRaw, manifest.files);
    if (expectedDigest !== manifest.bundle_digest) {
      return {
        ok: false,
        code: "catalog-digest-mismatch",
        message: `bundle_digest mismatch: expected ${manifest.bundle_digest}, computed ${expectedDigest}`,
      };
    }
    const sealedSet = new Set<string>();
    const archPrefix = v3Ctx.archKey + "/";
    for (let i = 0; i < manifest.files.length; i++) {
      const fp = manifest.files[i]!.path;
      sealedSet.add(fp);
      if (fp.startsWith(archPrefix)) {
        sealedSet.add(fp.slice(archPrefix.length));
      }
    }
    return {
      ok: true,
      rootReal,
      bundleDigest: manifest.bundle_digest,
      contract,
      contractRelPath: "../manifest.json",
      contractSha256,
      codeHexRelPath: "code.hex",
      codeHexSha256: codeEntry.sha256,
      codeHexData: hLoaded.data,
      rodataHexData,
      rodataSha256,
      intentSummary,
      sealedFiles: sealedSet,
    };
  }

  let rootReal: string;
  try {
    rootReal = realpathSync(dirPath);
  } catch (error) {
    return { ok: false, code: "contract-violation", message: `cannot resolve bundle directory ${dirPath}: ${(error as Error).message}` };
  }
  const mLoaded = readContainedRegularFile(rootReal, join(dirPath, "manifest.json"));
  if (mLoaded.ok === false) {
    return { ok: false, code: "contract-violation", message: mLoaded.message };
  }
  const manifestRaw = parseJson(mLoaded.data.toString("utf8"));
  if (manifestRaw.ok === false || manifestRaw.value.kind !== "obj") {
    return { ok: false, code: "contract-violation", message: `invalid manifest.json in ${dirPath}` };
  }
  const mObj = manifestRaw.value;
  const schemaIdx = mObj.keys.indexOf("schema");
  const schemaVal = schemaIdx >= 0 ? mObj.values[schemaIdx] : undefined;
  const isV2 = schemaVal !== undefined && schemaVal.kind === "str" && schemaVal.value === MANIFEST_SCHEMA_V2;
  const kindIdx = mObj.keys.indexOf("kind");
  const kindVal = kindIdx >= 0 ? mObj.values[kindIdx] : undefined;
  const kind = kindVal !== undefined && kindVal.kind === "str" ? kindVal.value : "routine";

  const filesIdx = mObj.keys.indexOf("files");
  const filesVal = filesIdx >= 0 ? mObj.values[filesIdx] : undefined;
  if (filesVal === undefined || filesVal.kind !== "obj") {
    return { ok: false, code: "contract-violation", message: `manifest.json in ${dirPath} is missing files table` };
  }
  const sealedPaths = filesVal.keys;

  let contractRelPath: string | null = null;
  if (sealedPaths.indexOf("contract.json") >= 0) {
    contractRelPath = "contract.json";
  } else if (isV2 && kind === "routine") {
    const nested: string[] = [];
    for (let i = 0; i < sealedPaths.length; i++) {
      const p = sealedPaths[i] as string;
      if (p.startsWith("contracts/") && p.endsWith(".json")) nested.push(p);
    }
    if (nested.length === 1) {
      contractRelPath = nested[0] as string;
    } else {
      return {
        ok: false,
        code: "contract-violation",
        message: `v2 routine bundle ${dirPath} must seal exactly one contract in manifest.files (found ${String(nested.length)})`,
      };
    }
  } else {
    return {
      ok: false,
      code: "contract-violation",
      message: `bundle ${dirPath} (kind=${kind}) does not seal a single routine contract in manifest.files`,
    };
  }

  const cLoaded = readContainedRegularFile(rootReal, join(dirPath, contractRelPath));
  if (cLoaded.ok === false) {
    return { ok: false, code: "contract-violation", message: cLoaded.message };
  }
  const contractFileIdx = filesVal.keys.indexOf(contractRelPath);
  const contractFileVal = contractFileIdx >= 0 ? filesVal.values[contractFileIdx] : undefined;
  const expectedContractFileSha =
    contractFileVal !== undefined && contractFileVal.kind === "str" ? contractFileVal.value : null;
  const contractSha256 = sha256Buffer(cLoaded.data);
  if (expectedContractFileSha === null || contractSha256 !== expectedContractFileSha) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message: `${contractRelPath} digest disagrees with manifest.files`,
    };
  }
  const contractParsed = parseJson(cLoaded.data.toString("utf8"));
  if (contractParsed.ok === false) {
    return { ok: false, code: "contract-violation", message: contractParsed.message };
  }
  const contractChecked = validateContract(contractParsed.value);
  if (contractChecked.ok === false) {
    const first = contractChecked.errors[0];
    const detail = first === undefined ? "invalid contract" : `${first.path}: ${first.message}`;
    return { ok: false, code: "contract-violation", message: `${contractRelPath} invalid (${detail})` };
  }
  const contract = contractChecked.value;
  const arch = archById(contract.target) ?? DEFAULT_ARCH;

  const codeHexRelPath =
    isV2 || sealedPaths.indexOf("code.hex") >= 0 || sealedPaths.indexOf(arch.codeHexFile) >= 0
      ? manifestCodeHexRelPath(sealedPaths, arch)
      : null;
  if (codeHexRelPath === null) {
    return {
      ok: false,
      code: "contract-violation",
      message: `bundle ${dirPath} does not seal ${arch.codeHexFile} or a unique src/<arch>/*.hex in manifest.files`,
    };
  }
  const hLoaded = readContainedRegularFile(rootReal, join(dirPath, codeHexRelPath));
  if (hLoaded.ok === false) {
    return { ok: false, code: "contract-violation", message: hLoaded.message };
  }
  const codeFileIdx = filesVal.keys.indexOf(codeHexRelPath);
  const codeFileVal = codeFileIdx >= 0 ? filesVal.values[codeFileIdx] : undefined;
  const expectedCodeFileSha = codeFileVal !== undefined && codeFileVal.kind === "str" ? codeFileVal.value : null;
  if (expectedCodeFileSha === null || sha256Buffer(hLoaded.data) !== expectedCodeFileSha) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message: `${codeHexRelPath} digest disagrees with manifest.files`,
    };
  }

  let intentSummary = "";
  const intentIdx = filesVal.keys.indexOf("intent.md");
  if (intentIdx >= 0) {
    const intentVal = filesVal.values[intentIdx];
    const expectedIntentSha = intentVal !== undefined && intentVal.kind === "str" ? intentVal.value : null;
    if (expectedIntentSha === null) {
      return {
        ok: false,
        code: "catalog-digest-mismatch",
        message: "intent.md digest entry in manifest.files is invalid",
      };
    }
    const summaryRes = readSealedIntentSummary(dirPath, rootReal, expectedIntentSha);
    if (summaryRes.ok === false) {
      return summaryRes;
    }
    intentSummary = summaryRes.summary;
  }

  const codeHexSha256 = expectedCodeFileSha;

  // Bind any sealed rodata file digests in sorted path order (or "none" when absent).
  const rodataPaths: string[] = [];
  for (let i = 0; i < sealedPaths.length; i++) {
    const p = sealedPaths[i] as string;
    if (p.indexOf("rodata") >= 0) {
      rodataPaths.push(p);
    }
  }
  let rodataSha256 = "none";
  let rodataHexData: Buffer | null = null;
  if (rodataPaths.length > 0) {
    rodataPaths.sort();
    const roParts: string[] = [];
    for (let i = 0; i < rodataPaths.length; i++) {
      const rp = rodataPaths[i] as string;
      const rLoaded = readContainedRegularFile(rootReal, join(dirPath, rp));
      if (rLoaded.ok === false) {
        return { ok: false, code: "contract-violation", message: rLoaded.message };
      }
      const rIdx = filesVal.keys.indexOf(rp);
      const rVal = rIdx >= 0 ? filesVal.values[rIdx] : undefined;
      const expectedRoSha = rVal !== undefined && rVal.kind === "str" ? rVal.value : null;
      const actualRoSha = sha256Buffer(rLoaded.data);
      if (expectedRoSha === null || actualRoSha !== expectedRoSha) {
        return {
          ok: false,
          code: "catalog-digest-mismatch",
          message: `${rp} digest disagrees with manifest.files`,
        };
      }
      if (rp === "rodata.hex" || rp === arch.rodataHex || rp.endsWith(".rodata.hex")) {
        rodataHexData = rLoaded.data;
      }
      roParts.push(rp + ":" + actualRoSha);
    }
    rodataSha256 = sha256Buffer(Buffer.from(roParts.join("\0"), "utf8"));
  }

  const digestIdx = mObj.keys.indexOf("bundle_digest");
  const digestVal = digestIdx >= 0 ? mObj.values[digestIdx] : undefined;
  const manifestBundleDigest = digestVal !== undefined && digestVal.kind === "str" ? digestVal.value : null;
  if (manifestBundleDigest !== null) {
    const manifestEntries: ManifestFileEntry[] = [];
    for (let i = 0; i < filesVal.keys.length; i++) {
      const k = filesVal.keys[i] as string;
      const v = filesVal.values[i];
      if (v === undefined || v.kind !== "str") {
        return { ok: false, code: "contract-violation", message: `invalid manifest.files entry for ${k}` };
      }
      manifestEntries.push({ path: k, sha256: v.value });
    }
    const recomputedBundleDigest = isV2
      ? computeBundleDigest(manifestEntries, kind === "program" ? "program" : "routine")
      : computeBundleDigest(manifestEntries);
    if (recomputedBundleDigest !== manifestBundleDigest) {
      return {
        ok: false,
        code: "catalog-digest-mismatch",
        message: `manifest.bundle_digest (${manifestBundleDigest}) disagrees with manifest.files (${recomputedBundleDigest})`,
      };
    }
  }

  return {
    ok: true,
    rootReal,
    bundleDigest: manifestBundleDigest,
    contract,
    contractRelPath,
    contractSha256,
    codeHexRelPath,
    codeHexSha256,
    codeHexData: hLoaded.data,
    rodataHexData,
    rodataSha256,
    intentSummary,
    sealedFiles: new Set<string>(sealedPaths),
  };
}

export type SealedWasmRoutineResolution =
  | {
      ok: true;
      rootReal: string;
      contract: WasmRoutineContract;
      contractRelPath: string;
      codeHexRelPath: string;
      codeHexData: Buffer;
      sealedFiles: ReadonlySet<string>;
    }
  | { ok: false; notWasm: boolean; code: string; message: string };

/**
 * Resolves a sealed `zerolang-wasm-contract-v1` catalog routine bundle.
 * Returns `{ ok: false, notWasm: true }` when the bundle uses a native contract instead.
 */
export function resolveSealedWasmRoutinePaths(dirPath: string): SealedWasmRoutineResolution {
  const v3Ctx = resolveV3BundleContext(dirPath);
  if (v3Ctx !== null) {
    let rootReal: string;
    try {
      rootReal = realpathSync(v3Ctx.bundleRoot);
    } catch (error) {
      return {
        ok: false,
        notWasm: false,
        code: "contract-violation",
        message: `cannot resolve bundle directory ${v3Ctx.bundleRoot}: ${(error as Error).message}`,
      };
    }
    const mLoaded = readContainedRegularFile(rootReal, v3Ctx.manifestPath, 1_048_576);
    if (mLoaded.ok === false) {
      return { ok: false, notWasm: false, code: "contract-violation", message: mLoaded.message };
    }
    const mParsed = parseJson(mLoaded.data.toString("utf8"));
    if (mParsed.ok === false) {
      return { ok: false, notWasm: false, code: "contract-violation", message: `invalid manifest.json in ${v3Ctx.bundleRoot}` };
    }
    const archRes = validateV3ArchManifest(mParsed.value, v3Ctx.archKey);
    if (archRes.ok === false) {
      return { ok: false, notWasm: false, code: "contract-violation", message: `invalid v3 manifest in ${v3Ctx.bundleRoot}` };
    }
    const { manifest, contractRaw } = archRes.value;
    if (!isWasmContractJson(contractRaw)) {
      return { ok: false, notWasm: true, code: "not-wasm", message: "not a wasm contract" };
    }
    const checked = validateWasmContract(contractRaw);
    if (checked.ok === false) {
      const first = checked.errors[0];
      const detail = first === undefined ? "invalid wasm contract" : `${first.path}: ${first.message}`;
      return { ok: false, notWasm: false, code: "contract-violation", message: `contract invalid (${detail})` };
    }
    const codeRel = `${v3Ctx.archKey}/code.hex`;
    const codeEntry = manifest.files.find((f) => f.path === codeRel);
    if (codeEntry === undefined) {
      return { ok: false, notWasm: false, code: "contract-violation", message: `bundle ${dirPath} does not seal ${codeRel}` };
    }
    const hLoaded = readContainedRegularFile(rootReal, join(v3Ctx.bundleRoot, codeRel));
    if (hLoaded.ok === false) {
      return { ok: false, notWasm: false, code: "contract-violation", message: hLoaded.message };
    }
    if (sha256Buffer(hLoaded.data) !== codeEntry.sha256) {
      return { ok: false, notWasm: false, code: "catalog-digest-mismatch", message: `${codeRel} digest disagrees with manifest.files` };
    }
    const sealedSet = new Set<string>();
    const archPrefix = v3Ctx.archKey + "/";
    for (let i = 0; i < manifest.files.length; i++) {
      const fp = manifest.files[i]!.path;
      sealedSet.add(fp);
      if (fp.startsWith(archPrefix)) sealedSet.add(fp.slice(archPrefix.length));
    }
    return {
      ok: true,
      rootReal,
      contract: checked.value,
      contractRelPath: "../manifest.json",
      codeHexRelPath: "code.hex",
      codeHexData: hLoaded.data,
      sealedFiles: sealedSet,
    };
  }

  let rootReal: string;
  try {
    rootReal = realpathSync(dirPath);
  } catch (error) {
    return {
      ok: false,
      notWasm: false,
      code: "contract-violation",
      message: `cannot resolve bundle directory ${dirPath}: ${(error as Error).message}`,
    };
  }
  const mLoaded = readContainedRegularFile(rootReal, join(dirPath, "manifest.json"));
  if (mLoaded.ok === false) {
    return { ok: false, notWasm: false, code: "contract-violation", message: mLoaded.message };
  }
  const manifestRaw = parseJson(mLoaded.data.toString("utf8"));
  if (manifestRaw.ok === false || manifestRaw.value.kind !== "obj") {
    return { ok: false, notWasm: false, code: "contract-violation", message: `invalid manifest.json in ${dirPath}` };
  }
  const mObj = manifestRaw.value;
  const filesIdx = mObj.keys.indexOf("files");
  const filesVal = filesIdx >= 0 ? mObj.values[filesIdx] : undefined;
  if (filesVal === undefined || filesVal.kind !== "obj") {
    return { ok: false, notWasm: false, code: "contract-violation", message: `manifest.json in ${dirPath} is missing files table` };
  }
  const sealedPaths = filesVal.keys;
  if (sealedPaths.indexOf("contract.json") < 0) {
    return { ok: false, notWasm: true, code: "not-wasm", message: "no root contract.json" };
  }
  const cLoaded = readContainedRegularFile(rootReal, join(dirPath, "contract.json"));
  if (cLoaded.ok === false) {
    return { ok: false, notWasm: false, code: "contract-violation", message: cLoaded.message };
  }
  const contractParsed = parseJson(cLoaded.data.toString("utf8"));
  if (contractParsed.ok === false) {
    return { ok: false, notWasm: false, code: "contract-violation", message: contractParsed.message };
  }
  if (!isWasmContractJson(contractParsed.value)) {
    return { ok: false, notWasm: true, code: "not-wasm", message: "not a wasm contract" };
  }
  const checked = validateWasmContract(contractParsed.value);
  if (checked.ok === false) {
    const first = checked.errors[0];
    const detail = first === undefined ? "invalid wasm contract" : `${first.path}: ${first.message}`;
    return { ok: false, notWasm: false, code: "contract-violation", message: `contract.json invalid (${detail})` };
  }
  const contract = checked.value;
  const archDir = wasmAnatomyArchDir(contract.target);
  const codeHexRelPath = findSealedWasmCodeHex(sealedPaths, archDir);
  if (codeHexRelPath === null) {
    return {
      ok: false,
      notWasm: false,
      code: "contract-violation",
      message: `bundle ${dirPath} does not seal a unique src/${archDir}/*.hex in manifest.files`,
    };
  }
  const hLoaded = readContainedRegularFile(rootReal, join(dirPath, codeHexRelPath));
  if (hLoaded.ok === false) {
    return { ok: false, notWasm: false, code: "contract-violation", message: hLoaded.message };
  }
  const codeFileIdx = filesVal.keys.indexOf(codeHexRelPath);
  const codeFileVal = codeFileIdx >= 0 ? filesVal.values[codeFileIdx] : undefined;
  const expectedCodeFileSha = codeFileVal !== undefined && codeFileVal.kind === "str" ? codeFileVal.value : null;
  if (expectedCodeFileSha === null || sha256Buffer(hLoaded.data) !== expectedCodeFileSha) {
    return {
      ok: false,
      notWasm: false,
      code: "catalog-digest-mismatch",
      message: `${codeHexRelPath} digest disagrees with manifest.files`,
    };
  }
  return {
    ok: true,
    rootReal,
    contract,
    contractRelPath: "contract.json",
    codeHexRelPath,
    codeHexData: hLoaded.data,
    sealedFiles: new Set<string>(sealedPaths),
  };
}

function targetHintToV3ArchKey(targetHint?: string | null): string | null {
  if (targetHint === undefined || targetHint === null || targetHint.length === 0) return null;
  if (isAreaArchDirName(targetHint)) return targetHint;
  if (targetHint === "linux-x86_64" || targetHint === "x64") return "x86_64";
  if (targetHint === "linux-aarch64" || targetHint === "aarch64") return "arm64";
  if (targetHint.startsWith("wasm64")) return "wasm64";
  if (targetHint.startsWith("wasm32") || targetHint === "wasm") return "wasm32";
  return null;
}

/**
 * Reads the contract `JsonValue` for either:
 *   - a standalone `contract.json` file,
 *   - a `zerolang-manifest-v3` `manifest.json` file (selecting `arches[arch]` via `targetHint` or sole arch),
 *   - a v3 arch directory (`.../<name>@<ver>/<arch>`), or
 *   - a legacy bundle directory holding `contract.json`.
 */
export function readBundleContractJson(
  pathOrDir: string,
  targetHint?: string | null,
): { ok: true; value: JsonValue } | { ok: false; message: string } {
  const v3Ctx = resolveV3BundleContext(pathOrDir);
  if (v3Ctx !== null) {
    const parsed = parseJsonFile(v3Ctx.manifestPath);
    if (parsed.ok === false) return parsed;
    const root = asObj(parsed.value);
    const arches = root !== null ? asObj(objGet(root, "arches")) : null;
    const entry = arches !== null ? asObj(objGet(arches, v3Ctx.archKey)) : null;
    const contract = entry !== null ? objGet(entry, "contract") : null;
    if (contract === null) {
      return { ok: false, message: `manifest.json missing arches.${v3Ctx.archKey}.contract` };
    }
    return { ok: true, value: contract };
  }

  let isDir = false;
  try {
    isDir = lstatSync(pathOrDir).isDirectory();
  } catch {
    isDir = false;
  }
  const candidateFile = isDir
    ? existsSync(join(pathOrDir, "contract.json"))
      ? join(pathOrDir, "contract.json")
      : join(pathOrDir, "manifest.json")
    : pathOrDir;

  const parsed = parseJsonFile(candidateFile);
  if (parsed.ok === false) return parsed;
  const root = asObj(parsed.value);
  if (root !== null && asString(objGet(root, "schema")) === MANIFEST_SCHEMA_V3) {
    const arches = asObj(objGet(root, "arches"));
    if (arches === null || arches.keys.length === 0) {
      return { ok: false, message: "zerolang-manifest-v3 has no architectures" };
    }
    const wantArch = targetHintToV3ArchKey(targetHint);
    const key =
      wantArch !== null && objGet(arches, wantArch) !== null
        ? wantArch
        : arches.keys.length === 1
          ? (arches.keys[0] as string)
          : objGet(arches, "x86_64") !== null
            ? "x86_64"
            : (arches.keys[0] as string);
    const entry = asObj(objGet(arches, key));
    const contract = entry !== null ? objGet(entry, "contract") : null;
    if (contract === null) {
      return { ok: false, message: `manifest.json missing arches.${key}.contract` };
    }
    return { ok: true, value: contract };
  }
  return parsed;
}

/** Reads `deps` from a v3 bundle's `manifest.json` (`arches[arch].deps`) or legacy `deps.json`, or `null` if absent. */
export function readBundleDepsJson(
  dirPath: string,
): { ok: true; value: JsonObject | null } | { ok: false; message: string } {
  const v3Ctx = resolveV3BundleContext(dirPath);
  if (v3Ctx !== null) {
    const parsed = parseJsonFile(v3Ctx.manifestPath);
    if (parsed.ok === false) return parsed;
    const root = asObj(parsed.value);
    const arches = root !== null ? asObj(objGet(root, "arches")) : null;
    const entry = arches !== null ? asObj(objGet(arches, v3Ctx.archKey)) : null;
    const depsVal = entry !== null ? objGet(entry, "deps") : null;
    if (depsVal === null) return { ok: true, value: null };
    const depsObj = asObj(depsVal);
    if (depsObj === null) return { ok: false, message: `arches.${v3Ctx.archKey}.deps must be an object` };
    return { ok: true, value: depsObj };
  }
  const depsPath = join(dirPath, "deps.json");
  if (!existsSync(depsPath)) return { ok: true, value: null };
  const parsed = parseJsonFile(depsPath);
  if (parsed.ok === false) return parsed;
  const obj = asObj(parsed.value);
  if (obj === null) return { ok: false, message: "deps.json must be an object" };
  return { ok: true, value: obj };
}
