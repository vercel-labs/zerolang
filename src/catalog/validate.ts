/**
 * On-disk validator for catalog contracts and content-addressed catalog bundles.
 *
 * Checks schema conformance (`contract.json` + `manifest.json`), cross-file identity,
 * SHA-256 digests of every listed bundle file, exact `x86_64/code.bin` / `x86_64/rodata.bin` byte
 * lengths and digests against `contract.json`, and the canonical `bundle_digest`.
 */
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import { join, sep } from "node:path";

import { DEFAULT_ARCH, archById, type ArchDescriptor } from "../arch/descriptor.ts";
import { parseHexInput } from "../verify/parse-hex.ts";
import { asObj, asString, objGet, parseJson, type JsonValue } from "./json.ts";
const MAX_BUNDLE_FILE_BYTES = 16 * 1024 * 1024;

import {
  validateContract,
  validateManifest,
  type BundleManifest,
  type ManifestFileEntry,
  type RoutineContract,
  type SchemaIssue,
} from "./schema.ts";

export type CatalogValidationReport = {
  ok: boolean;
  code: string;
  message: string;
  id: string | null;
  version: string | null;
  bundleDigest: string | null;
  codeSha256: string | null;
  codeBytes: number | null;
  checkedFiles: number;
  errors: SchemaIssue[];
};

export function sha256Buffer(data: Buffer): string {
  return "sha256:" + createHash("sha256").update(data).digest("hex");
}

/**
 * Canonical bundle digest: SHA-256 of `<path> <sha256>\n` lines sorted by relative path.
 * Sorting makes the seal independent of JSON key order on disk.
 */
export function computeBundleDigest(files: readonly ManifestFileEntry[]): string {
  const sorted = files.slice().sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const lines: string[] = [];
  for (const entry of sorted) {
    lines.push(entry.path + " " + entry.sha256 + "\n");
  }
  return sha256Buffer(Buffer.from(lines.join(""), "utf8"));
}


/**
 * Reads one file a bundle names, and nothing else.
 *
 * A bundle is untrusted input: a manifest entry may not be a symlink, a directory, an
 * oversized file, or a path whose resolution leaves the bundle directory, so the bytes a
 * digest is checked against are the bytes of the file the bundle actually ships.
 */
function readContainedRegularFile(
  rootReal: string,
  fullPath: string,
): { ok: true; data: Buffer } | { ok: false; message: string } {
  if (!existsSync(fullPath)) {
    return { ok: false, message: "file listed in manifest is missing on disk" };
  }
  let st;
  try {
    st = lstatSync(fullPath);
  } catch (error) {
    return { ok: false, message: (error as Error).message };
  }
  if (st.isSymbolicLink()) {
    return { ok: false, message: "symlinks are not allowed inside a catalog bundle" };
  }
  if (!st.isFile()) {
    return { ok: false, message: "bundle entry must be a regular file" };
  }
  if (st.size > MAX_BUNDLE_FILE_BYTES) {
    return { ok: false, message: `bundle file exceeds maximum size (${String(MAX_BUNDLE_FILE_BYTES)} bytes)` };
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
  try {
    return { ok: true, data: readFileSync(resolved) };
  } catch (error) {
    return { ok: false, message: (error as Error).message };
  }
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
  const parsed = parseJsonFile(filePath);
  if (parsed.ok === false) {
    return {
      ok: false,
      code: "contract-violation",
      message: parsed.message,
      id: null,
      version: null,
      bundleDigest: null,
      codeSha256: null,
      codeBytes: null,
      checkedFiles: 0,
      errors: [{ path: "", message: parsed.message }],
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
    bundleDigest: null,
    codeSha256: contract.code_sha256,
    codeBytes: contract.code_bytes,
    checkedFiles: 1,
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
    bundleDigest: null,
    codeSha256: null,
    codeBytes: null,
    checkedFiles: 0,
    errors: [],
  };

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

  if (contractJson.ok === false) {
    return {
      ...base,
      id: manifest.id,
      version: manifest.version,
      message: contractJson.message,
      errors: [{ path: "contract.json", message: contractJson.message }],
    };
  }
  const contractRes = validateContract(contractJson.value);
  if (contractRes.ok === false) {
    return {
      ...base,
      id: manifest.id,
      version: manifest.version,
      message: `contract.json failed schema validation (${String(contractRes.errors.length)} error(s))`,
      errors: contractRes.errors,
    };
  }
  const contract: RoutineContract = contractRes.value;
  const arch = archById(contract.target) ?? DEFAULT_ARCH;

  const issues: SchemaIssue[] = [];
  if (manifest.id !== contract.id) {
    issues.push({ path: "manifest.id", message: `manifest id (${manifest.id}) disagrees with contract id (${contract.id})` });
  }
  if (manifest.version !== contract.version) {
    issues.push({
      path: "manifest.version",
      message: `manifest version (${manifest.version}) disagrees with contract version (${contract.version})`,
    });
  }

  let rootReal: string;
  try {
    rootReal = realpathSync(dirPath);
  } catch (error) {
    const msg = `cannot resolve bundle directory ${dirPath}: ${(error as Error).message}`;
    return { ...base, message: msg, errors: [{ path: "", message: msg }] };
  }

  let checkedFiles = 0;
  let hasRodataInManifest = false;
  let decodedCodeHex: Buffer | null = null;
  let loadedCodeBin: Buffer | null = null;
  let decodedRodataHex: Buffer | null = null;
  let loadedRodataBin: Buffer | null = null;
  for (const entry of manifest.files) {
    if (entry.path === arch.rodataHex || entry.path === arch.rodataBin) {
      hasRodataInManifest = true;
    }
    const full = join(dirPath, entry.path);
    const loaded = readContainedRegularFile(rootReal, full);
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
    if (entry.path === arch.codeHexFile) {
      const parsedHex = parseHexInput(data.toString("utf8"));
      if (parsedHex.ok === false) {
        issues.push({
          path: "files." + arch.codeHexFile,
          message: `${arch.codeHexFile} parse failed: ${parsedHex.error.message}`,
        });
      } else {
        const rawBuf = Buffer.from(parsedHex.bytes);
        decodedCodeHex = rawBuf;
        const codeDigest = sha256Buffer(rawBuf);
        if (rawBuf.length !== contract.code_bytes) {
          issues.push({
            path: "contract.code_bytes",
            message: `${arch.codeHexFile} decodes to ${String(rawBuf.length)} bytes, contract declares ${String(contract.code_bytes)}`,
          });
        }
        if (codeDigest !== contract.code_sha256) {
          issues.push({
            path: "contract.code_sha256",
            message: `${arch.codeHexFile} decoded digest (${codeDigest}) disagrees with contract.code_sha256 (${contract.code_sha256})`,
          });
        }
      }
    }
    if (entry.path === arch.codeBinFile) {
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
    if (entry.path === arch.rodataHex) {
      if (contract.rodata === null) {
        issues.push({ path: "contract.rodata", message: `manifest lists ${arch.rodataHex}, but contract.rodata is null` });
      } else {
        const parsedHex = parseHexInput(data.toString("utf8"));
        if (parsedHex.ok === false) {
          issues.push({
            path: "files." + arch.rodataHex,
            message: `${arch.rodataHex} parse failed: ${parsedHex.error.message}`,
          });
        } else {
          const rawBuf = Buffer.from(parsedHex.bytes);
          decodedRodataHex = rawBuf;
          const rdDigest = sha256Buffer(rawBuf);
          if (rawBuf.length !== contract.rodata.bytes) {
            issues.push({
              path: "contract.rodata.bytes",
              message: `${arch.rodataHex} decodes to ${String(rawBuf.length)} bytes, contract declares ${String(contract.rodata.bytes)}`,
            });
          }
          if (rdDigest !== contract.rodata.sha256) {
            issues.push({
              path: "contract.rodata.sha256",
              message: `${arch.rodataHex} decoded digest (${rdDigest}) disagrees with contract.rodata.sha256 (${contract.rodata.sha256})`,
            });
          }
        }
      }
    }
    if (entry.path === arch.rodataBin) {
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

  if (contract.rodata !== null && !hasRodataInManifest) {
    issues.push({ path: "files." + arch.rodataHex, message: `contract declares rodata, but manifest does not list ${arch.rodataHex}` });
  }

  const expectedBundleDigest = computeBundleDigest(manifest.files);
  if (expectedBundleDigest !== manifest.bundle_digest) {
    issues.push({
      path: "manifest.bundle_digest",
      message: `bundle_digest mismatch: expected ${manifest.bundle_digest}, computed ${expectedBundleDigest}`,
    });
  }

  if (issues.length > 0) {
    const isDigestIssue = issues.some(
      (x) => x.message.indexOf("digest mismatch") >= 0 || x.message.indexOf("disagrees with contract.code_sha256") >= 0,
    );
    return {
      ok: false,
      code: isDigestIssue ? "catalog-digest-mismatch" : "contract-violation",
      message: `bundle validation failed with ${String(issues.length)} error(s)`,
      id: contract.id,
      version: contract.version,
      bundleDigest: manifest.bundle_digest,
      codeSha256: contract.code_sha256,
      codeBytes: contract.code_bytes,
      checkedFiles,
      errors: issues,
    };
  }

  return {
    ok: true,
    code: "valid",
    message: "catalog bundle valid",
    id: contract.id,
    version: contract.version,
    bundleDigest: manifest.bundle_digest,
    codeSha256: contract.code_sha256,
    codeBytes: contract.code_bytes,
    checkedFiles,
    errors: [],
  };
}
