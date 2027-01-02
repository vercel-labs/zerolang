/**
 * Catalog placements: a bundle's bytes pinned into a project range.
 *
 * A placement is the one way a project holds bytes the author did not write. The bundle is
 * validated, statically verified, and copied verbatim; the project records its id, version,
 * and bundle digest, and every later command resolves that bundle from the catalog and
 * checks the pin again. A project file is untrusted input, so nothing it says about a
 * bundle's contract is trusted: the contract comes from the catalog entry the digest names.
 */
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readdirSync, readFileSync, readlinkSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import { parseHexInput } from "../verify/parse-hex.ts";
import { computeVerifyCacheKey, type VerifyCacheCapability } from "../verify/cache.ts";
import { asObj, asSafeInt, asString, objGet, parseJson } from "./json.ts";

import {
  DEFAULT_ARCH,
  archById,
  firstNonTrapOffset,
  trapByteAt,
  type ArchId,
} from "../arch/descriptor.ts";
import type { CatalogRecord, RangeSpec } from "../project/project.ts";
import { decodeForArch, profileByIdForArch } from "../arch/dispatch.ts";
import { limitValue } from "../verify/contract-check.ts";
import type { CallTarget } from "../verify/calls.ts";
import { resolveProjectRangeVa, resolveProjectRoDataSlice, type CatalogRange } from "../verify/elf.ts";
import type { LeafProfile } from "../verify/isa-profile.ts";
import { digestBytes } from "../receipt/receipt.ts";
import {
  MAX_BUNDLE_DEPS,
  MAX_BUNDLE_DEP_DEPTH,
  validateDepsManifest,
  type CatalogDepEntry,
} from "./deps.ts";
import { ARCH_CODE_BIN, type RoutineContract } from "./schema.ts";
import {
  bundleSharedDir,
  isAreaArchDirName,
  resolveBundleFileOnDisk,
  resolveCatalogBundleDir,
  resolveV3BundleContext,
} from "./layout.ts";
import { readContainedRegularFile, resolveSealedRoutinePaths, sha256Buffer, validateBundleDir } from "./validate.ts";
import { verifyAuditedBundlePin } from "./audited-pins.ts";
import { verifyContractBytes } from "./verify.ts";
import { formatYankedRefusal, loadYankedRegistry } from "./yanked.ts";

/** The region the leaf ABI's input pointer points into: the case's input bytes. */
const LEAF_INPUT_REGION = "buf";

export type PlacementProblem = { ok: false; code: string; message: string; offset?: number | null };

export type CatalogBundle = {
  ok: true;
  dir: string;
  id: string;
  version: string;
  bundle_digest: string;
  summary: string;
  contract: RoutineContract;
  bytes: number[];
};

/* The module's own URL, fixed at build time, the same way the guest helper finds its build
 * directory. A checkout's catalog sits beside `src`, three levels above this module. */
const MODULE_URL: string = import.meta.url;

/**
 * The repository root that holds the module at `url`, three directories down.
 * `fileURLToPath` decodes `%20` and normalizes Windows drive prefixes.
 */
export function catalogModuleRoot(url: string): string {
  return dirname(dirname(dirname(fileURLToPath(url))));
}

function catalogBuildRoot(url: string): string | null {
  try {
    return catalogModuleRoot(url);
  } catch {
    /* A cross-built binary embeds the build host's URL, which another OS cannot turn into
     * a path. Treat that candidate as absent rather than fatal. */
    return null;
  }
}

function realDirOf(execPath: string): string | null {
  try {
    return dirname(realpathSync(execPath));
  } catch {
    return null;
  }
}

function isExistingDir(dir: string): boolean {
  try {
    return statSync(dir).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Returns true when `dir` looks like a zerolang catalog root: either it contains
 * `exceptions.json`, or it contains at least one `<domain>/<name>@<ver>/manifest.json` bundle.
 */
export function isCatalogRootDir(dir: string): boolean {
  if (!isExistingDir(dir)) return false;
  try {
    if (lstatSync(join(dir, "exceptions.json")).isFile()) return true;
  } catch {
    /* fall through to bundle check */
  }
  let domains: string[];
  try {
    domains = readdirSync(dir);
  } catch {
    return false;
  }
  for (let i = 0; i < domains.length; i++) {
    const dom = domains[i] as string;
    if (dom.startsWith(".")) continue;
    const domPath = join(dir, dom);
    try {
      if (!lstatSync(domPath).isDirectory()) continue;
    } catch {
      continue;
    }
    let entries: string[];
    try {
      entries = readdirSync(domPath);
    } catch {
      continue;
    }
    for (let j = 0; j < entries.length; j++) {
      const name = entries[j] as string;
      if (name.indexOf("@") <= 0) continue;
      const bPath = join(domPath, name);
      try {
        if (lstatSync(join(bPath, "manifest.json")).isFile()) {
          return true;
        }
      } catch {
        // check nested arch subdirs below
      }
      let subEntries: string[];
      try {
        if (!lstatSync(bPath).isDirectory()) continue;
        subEntries = readdirSync(bPath);
      } catch {
        continue;
      }
      for (let k = 0; k < subEntries.length; k++) {
        const sub = subEntries[k] as string;
        if (!isAreaArchDirName(sub)) continue;
        try {
          if (lstatSync(join(bPath, sub, "manifest.json")).isFile()) {
            return true;
          }
        } catch {
          continue;
        }
      }
    }
  }
  return false;
}

export type PosixCatalogTrustResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly path: string; readonly reason: string };

const MAX_POSIX_SYMLINK_HOPS = 40;
const MAX_POSIX_TREE_DEPTH = 32;
const MAX_POSIX_TREE_ENTRIES = 2048;

/**
 * On POSIX, verifies via `lstatSync` (without following symlinks) that `entryPath` has the
 * expected type (`"dir"` or `"file"`), is owned by the current user or root (uid 0), and is
 * neither group- nor world-writable (`mode & 0o022 === 0`).
 */
export function checkTrustedPosixEntry(
  entryPath: string,
  expectedKind: "dir" | "file",
  platform: string = process.platform,
): PosixCatalogTrustResult {
  let lst: ReturnType<typeof lstatSync>;
  try {
    lst = lstatSync(entryPath);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, path: entryPath, reason: "cannot stat entry: " + msg };
  }
  if (lst.isSymbolicLink()) {
    return { ok: false, path: entryPath, reason: "is a symbolic link (refused inside catalog)" };
  }
  if (expectedKind === "dir" && !lst.isDirectory()) {
    return { ok: false, path: entryPath, reason: "is not a directory" };
  }
  if (expectedKind === "file" && !lst.isFile()) {
    return { ok: false, path: entryPath, reason: "is not a regular file" };
  }
  if (platform === "win32" || typeof process.getuid !== "function") {
    return { ok: true };
  }
  const myUid = process.getuid();
  if (lst.uid !== myUid && lst.uid !== 0) {
    return {
      ok: false,
      path: entryPath,
      reason: `owned by uid ${String(lst.uid)} (expected current user ${String(myUid)} or root)`,
    };
  }
  if ((lst.mode & 0o022) !== 0) {
    return {
      ok: false,
      path: entryPath,
      reason: `is group- or world-writable (mode 0${(lst.mode & 0o7777).toString(8)})`,
    };
  }
  return { ok: true };
}

/**
 * Recursively verifies every directory between `rootDir` (if provided) and `bundleDir`
 * plus every subdirectory and regular file inside `bundleDir` via `lstatSync` (no symlinks;
 * on POSIX also owned by current user or root and neither group- nor world-writable).
 */
export function checkTrustedPosixCatalogTree(
  bundleDir: string,
  rootDir?: string,
  platform: string = process.platform,
): PosixCatalogTrustResult {
  const absBundle = resolve(bundleDir);
  if (rootDir !== undefined) {
    const absRoot = resolve(rootDir);
    let cur = absBundle;
    for (let up = 0; up < MAX_POSIX_TREE_DEPTH; up++) {
      if (cur === absRoot) break;
      const res = checkTrustedPosixEntry(cur, "dir", platform);
      if (res.ok === false) return res;
      const parent = dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }
  } else {
    const selfRes = checkTrustedPosixEntry(absBundle, "dir", platform);
    if (selfRes.ok === false) return selfRes;
  }

  const checkPosixPerms = platform !== "win32" && typeof process.getuid === "function";
  const myUid = platform !== "win32" && typeof process.getuid === "function" ? process.getuid() : -1;
  let visited = 0;
  const stack: { readonly dir: string; readonly depth: number }[] = [{ dir: absBundle, depth: 0 }];
  const sharedDir = bundleSharedDir(absBundle);
  if (sharedDir !== null) {
    let sharedExists = false;
    try {
      lstatSync(sharedDir);
      sharedExists = true;
    } catch {
      sharedExists = false;
    }
    if (sharedExists) {
      const sharedRes = checkTrustedPosixEntry(sharedDir, "dir", platform);
      if (sharedRes.ok === false) return sharedRes;
      stack.push({ dir: sharedDir, depth: 0 });
    }
  }
  while (stack.length > 0) {
    const frame = stack.pop()!;
    if (frame.depth > MAX_POSIX_TREE_DEPTH) {
      return { ok: false, path: frame.dir, reason: "exceeded maximum catalog directory depth" };
    }
    let names: string[];
    try {
      names = readdirSync(frame.dir);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { ok: false, path: frame.dir, reason: "cannot read directory: " + msg };
    }
    for (let i = 0; i < names.length; i++) {
      const entryName = names[i] as string;
      // When scanning the parent shared bundle directory (`catalog/<area>/<name>@<ver>/`),
      // skip arch subdirectories (`x86_64`, `arm64`, `wasm32`, `wasm64`) so we only trust-check
      // shared files/dirs; the active arch bundle dir is already scanned via its own stack frame.
      if (sharedDir !== null && frame.dir === sharedDir && frame.depth === 0 && isAreaArchDirName(entryName)) {
        continue;
      }
      visited += 1;
      if (visited > MAX_POSIX_TREE_ENTRIES) {
        return { ok: false, path: frame.dir, reason: "exceeded maximum catalog bundle entry count" };
      }
      const child = join(frame.dir, entryName);
      let lst: ReturnType<typeof lstatSync>;
      try {
        lst = lstatSync(child);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { ok: false, path: child, reason: "cannot stat entry: " + msg };
      }
      if (lst.isSymbolicLink()) {
        return { ok: false, path: child, reason: "is a symbolic link (refused inside catalog)" };
      }
      if (checkPosixPerms) {
        if (lst.uid !== myUid && lst.uid !== 0) {
          return {
            ok: false,
            path: child,
            reason: `owned by uid ${String(lst.uid)} (expected current user ${String(myUid)} or root)`,
          };
        }
        if ((lst.mode & 0o022) !== 0) {
          return {
            ok: false,
            path: child,
            reason: `is group- or world-writable (mode 0${(lst.mode & 0o7777).toString(8)})`,
          };
        }
      }
      if (lst.isDirectory()) {
        stack.push({ dir: child, depth: frame.depth + 1 });
      }
      // Unmanifested special files (e.g. FIFOs) are never opened by `readContainedRegularFile`;
      // if one is listed in `manifest.files`, `readContainedRegularFile` rejects it fail-closed.
    }
  }
  return { ok: true };
}

/**
 * On POSIX, walks `dirPath` left-to-right from `/` using `lstatSync` and `readlinkSync`,
 * verifying that EVERY directory and EVERY intermediate symlink hop (and every ancestor
 * traversed by every symlink target) is owned by the current user or root (uid 0) and that
 * every traversed directory is neither group- nor world-writable (`mode & 0o022 === 0`).
 * On Windows (`win32`) or platforms without `process.getuid`, fails closed so unverified
 * executable-adjacent or ambient catalogs are never auto-trusted.
 */
export function checkTrustedPosixCatalogDir(
  dirPath: string,
  platform: string = process.platform,
): PosixCatalogTrustResult {
  if (platform === "win32" || typeof process.getuid !== "function") {
    return {
      ok: false,
      path: dirPath,
      reason:
        "automatic catalog ownership/permission verification is unsupported on Windows; pass --catalog-dir or set ZERO_CATALOG_DIR explicitly",
    };
  }
  const myUid = process.getuid();

  // Verify filesystem root `/` first.
  let rootStat: ReturnType<typeof lstatSync>;
  try {
    rootStat = lstatSync("/");
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, path: "/", reason: "cannot stat directory: " + msg };
  }
  if (!rootStat.isDirectory()) {
    return { ok: false, path: "/", reason: "is not a directory" };
  }
  if (rootStat.uid !== myUid && rootStat.uid !== 0) {
    return {
      ok: false,
      path: "/",
      reason: `owned by uid ${String(rootStat.uid)} (expected current user ${String(myUid)} or root)`,
    };
  }
  if ((rootStat.mode & 0o022) !== 0) {
    return {
      ok: false,
      path: "/",
      reason: `is group- or world-writable (mode 0${(rootStat.mode & 0o7777).toString(8)})`,
    };
  }

  const abs = resolve(dirPath);
  const pending: string[] = abs.split("/");
  let cur = "/";
  let hops = 0;
  let steps = 0;

  while (pending.length > 0) {
    steps += 1;
    if (steps > 4096) {
      return { ok: false, path: cur, reason: "path traversal exceeded maximum component budget" };
    }
    const seg = pending.shift() as string;
    if (seg.length === 0 || seg === ".") continue;
    if (seg === "..") {
      cur = dirname(cur);
      continue;
    }
    const next = cur === "/" ? "/" + seg : cur + "/" + seg;
    let lst: ReturnType<typeof lstatSync>;
    try {
      lst = lstatSync(next);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { ok: false, path: next, reason: "cannot stat directory: " + msg };
    }
    if (lst.uid !== myUid && lst.uid !== 0) {
      return {
        ok: false,
        path: next,
        reason: `owned by uid ${String(lst.uid)} (expected current user ${String(myUid)} or root)`,
      };
    }
    if (lst.isSymbolicLink()) {
      hops += 1;
      if (hops > MAX_POSIX_SYMLINK_HOPS) {
        return { ok: false, path: next, reason: "too many symbolic links" };
      }
      let linkTarget: string;
      try {
        linkTarget = readlinkSync(next);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { ok: false, path: next, reason: "cannot read symlink: " + msg };
      }
      if (linkTarget.length === 0) {
        return { ok: false, path: next, reason: "empty symlink target" };
      }
      const targetSegs = linkTarget.startsWith("/") ? linkTarget.slice(1).split("/") : linkTarget.split("/");
      if (linkTarget.startsWith("/")) {
        cur = "/";
      }
      for (let ti = targetSegs.length - 1; ti >= 0; ti--) {
        pending.unshift(targetSegs[ti] as string);
      }
      continue;
    }
    if (!lst.isDirectory()) {
      return { ok: false, path: next, reason: "is not a directory" };
    }
    if ((lst.mode & 0o022) !== 0) {
      return {
        ok: false,
        path: next,
        reason: `is group- or world-writable (mode 0${(lst.mode & 0o7777).toString(8)})`,
      };
    }
    cur = next;
  }

  return { ok: true };
}

export type ResolveCatalogRootOptions = {
  readonly execPath?: string;
  readonly moduleUrl?: string;
  readonly envDir?: string | null;
  /** Optional platform override (defaults to `process.platform`), used to enforce Windows fail-closed rules in tests. */
  readonly platform?: string;
  /** Optional callback receiving clear warning messages when an untrusted executable-adjacent catalog is ignored. */
  readonly onWarning?: (message: string) => void;
  /** Suppress default stderr warnings for ignored untrusted executable-adjacent candidates. */
  readonly quiet?: boolean;
};

type CatalogCandidateKind = "env" | "exec-adjacent" | "build-root" | "home";

type TaggedCatalogCandidate = {
  readonly path: string;
  readonly kind: CatalogCandidateKind;
};

function canonicalRealPathKey(dirPath: string): string {
  const abs = resolve(dirPath);
  try {
    return realpathSync(abs);
  } catch {
    return abs;
  }
}

function taggedCatalogDirCandidates(opts?: ResolveCatalogRootOptions): TaggedCatalogCandidate[] {
  const envDir =
    opts !== undefined && opts.envDir !== undefined
      ? opts.envDir
      : (process.env["ZERO_CATALOG_DIR"] ?? null);
  if (envDir !== null && envDir.trim().length > 0) {
    return [{ path: resolve(envDir.trim()), kind: "env" }];
  }

  const platform = opts !== undefined && opts.platform !== undefined ? opts.platform : process.platform;
  // On Windows, automatic catalog discovery is disabled because POSIX ownership/permission trust
  // checks are unavailable; callers must select a catalog explicitly via --catalog-dir or ZERO_CATALOG_DIR.
  if (platform === "win32") {
    return [];
  }
  const raw: TaggedCatalogCandidate[] = [];
  const execPath = opts !== undefined && opts.execPath !== undefined ? opts.execPath : process.execPath;
  if (execPath.length > 0) {
    const binDir = dirname(execPath);
    const parentDir = dirname(binDir);
    raw.push({ path: join(binDir, "catalog"), kind: "exec-adjacent" });
    raw.push({ path: join(parentDir, "catalog"), kind: "exec-adjacent" });
    raw.push({ path: join(parentDir, "share", "zerolang", "catalog"), kind: "exec-adjacent" });
    const realBin = realDirOf(execPath);
    if (realBin !== null && realBin !== binDir) {
      const realParent = dirname(realBin);
      raw.push({ path: join(realBin, "catalog"), kind: "exec-adjacent" });
      raw.push({ path: join(realParent, "catalog"), kind: "exec-adjacent" });
      raw.push({ path: join(realParent, "share", "zerolang", "catalog"), kind: "exec-adjacent" });
    }
  }

  const modUrl = opts !== undefined && opts.moduleUrl !== undefined ? opts.moduleUrl : MODULE_URL;
  const root = catalogBuildRoot(modUrl);
  if (root !== null) {
    raw.push({ path: join(root, "catalog"), kind: "build-root" });
  }

  raw.push({ path: join(homedir(), ".zerolang", "catalog"), kind: "home" });

  const unique: TaggedCatalogCandidate[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < raw.length; i++) {
    const entry = raw[i]!;
    const p = resolve(entry.path);
    if (!seen.has(p)) {
      seen.add(p);
      unique.push({ path: p, kind: entry.kind });
    }
  }
  return unique;
}

/**
 * Anchored catalog root candidates, nearest first (never searches `process.cwd()`, because
 * a project under evaluation is untrusted input):
 *   1. `ZERO_CATALOG_DIR` environment variable (replaces the list and fails closed if empty)
 *   2. Executable-anchored locations (`<binDir>/catalog`, `<binDir>/../catalog`,
 *      `<binDir>/../share/zerolang/catalog`), plus realpath equivalents when invoked via symlink
 *      (on POSIX, trusted only if the directory and all ancestor directories are owned by the
 *      current user or root and are not group- or world-writable)
 *   3. Source-checkout path derived from `import.meta.url` (subject to the same POSIX trust check)
 *   4. Default install prefix (`~/.zerolang/catalog`, subject to the same POSIX trust check)
 */
export function catalogDirCandidates(opts?: ResolveCatalogRootOptions): string[] {
  const tagged = taggedCatalogDirCandidates(opts);
  const out: string[] = [];
  for (let i = 0; i < tagged.length; i++) {
    out.push(tagged[i]!.path);
  }
  return out;
}

/**
 * Locates the routine catalog root directory when `--catalog-dir` is not explicitly given.
 * Honors `ZERO_CATALOG_DIR` exclusively (fail-closed) when set; otherwise picks the first
 * trusted anchored candidate holding catalog bundles without ever consulting `process.cwd()`.
 * Any directory rejected as untrusted on POSIX is remembered by resolved and real path so
 * no later candidate or fallback can ever return it; if every discovered catalog was rejected
 * and nothing trusted remains, throws an error with a clear message.
 */
export function resolveCatalogRoot(opts?: ResolveCatalogRootOptions): string {
  const envDir =
    opts !== undefined && opts.envDir !== undefined
      ? opts.envDir
      : (process.env["ZERO_CATALOG_DIR"] ?? null);
  if (envDir !== null && envDir.trim().length > 0) {
    const abs = resolve(envDir.trim());
    const wsEnvVars = ["ZERO_MCP_WORKSPACE_DIR", "ZEROLANG_MCP_WORKSPACE_DIR"];
    for (let wi = 0; wi < wsEnvVars.length; wi++) {
      const mcpWsRaw = process.env[wsEnvVars[wi] as string] ?? null;
      if (mcpWsRaw !== null && mcpWsRaw.trim().length > 0) {
        const wsAbs = resolve(mcpWsRaw.trim());
        const wsReal = canonicalRealPathKey(wsAbs);
        const absReal = canonicalRealPathKey(abs);
        if (
          abs === wsAbs ||
          abs.startsWith(wsAbs + sep) ||
          absReal === wsReal ||
          absReal.startsWith(wsReal + sep)
        ) {
          throw new Error(
            `refusing untrusted ZERO_CATALOG_DIR inside workspace directory: ${abs}`,
          );
        }
      }
    }
    try {
      const lst = lstatSync(abs);
      if (lst.isSymbolicLink()) {
        throw new Error(`refusing symlinked ZERO_CATALOG_DIR: ${abs}`);
      }
      const effPlatform =
        opts !== undefined && opts.platform !== undefined ? opts.platform : process.platform;
      if (effPlatform !== "win32" && typeof process.getuid === "function") {
        const myUid = process.getuid();
        if (lst.uid !== myUid && lst.uid !== 0) {
          throw new Error(
            `refusing untrusted ZERO_CATALOG_DIR owned by uid ${String(lst.uid)}: ${abs}`,
          );
        }
        if ((lst.mode & 0o022) !== 0) {
          throw new Error(
            `refusing group- or world-writable ZERO_CATALOG_DIR (mode 0${(lst.mode & 0o7777).toString(8)}): ${abs}`,
          );
        }
      }
    } catch (err) {
      if (err instanceof Error && err.message.startsWith("refusing ")) {
        throw err;
      }
      // Non-existent ZERO_CATALOG_DIR still returns `abs` so callers fail closed downstream with empty/missing catalog.
    }
    return abs;
  }

  const emitWarning = (msg: string): void => {
    if (opts !== undefined && opts.onWarning !== undefined) {
      opts.onWarning(msg);
    } else if (opts === undefined || opts.quiet !== true) {
      process.stderr.write(msg + "\n");
    }
  };

  const rejectedKeys = new Set<string>();
  const rejectedSummaries: string[] = [];
  const isRejected = (p: string): boolean => {
    const abs = resolve(p);
    return rejectedKeys.has(abs) || rejectedKeys.has(canonicalRealPathKey(abs));
  };
  const markRejected = (p: string, kindLabel: string, badPath: string, reason: string): void => {
    const abs = resolve(p);
    const real = canonicalRealPathKey(abs);
    if (!rejectedKeys.has(abs) && !rejectedKeys.has(real)) {
      const msg =
        `warning: ignoring untrusted ${kindLabel} catalog "${abs}" ` +
        `(${badPath} ${reason}); pass --catalog-dir or ZERO_CATALOG_DIR to select a catalog explicitly`;
      emitWarning(msg);
      rejectedSummaries.push(`${abs}: ${badPath} ${reason}`);
    }
    rejectedKeys.add(abs);
    rejectedKeys.add(real);
  };

  const platform = opts !== undefined && opts.platform !== undefined ? opts.platform : process.platform;
  if (platform === "win32") {
    throw new Error(
      "automatic catalog discovery is disabled on Windows because POSIX ownership/permission checks are unavailable; pass --catalog-dir or set ZERO_CATALOG_DIR to select a catalog explicitly",
    );
  }

  const tagged = taggedCatalogDirCandidates(opts);
  for (let i = 0; i < tagged.length; i++) {
    const candidate = tagged[i]!;
    if (isRejected(candidate.path)) continue;
    if (!isCatalogRootDir(candidate.path)) continue;
    const trust = checkTrustedPosixCatalogDir(candidate.path, platform);
    if (trust.ok === false) {
      const label =
        candidate.kind === "exec-adjacent"
          ? "executable-adjacent"
          : candidate.kind === "build-root"
            ? "build-root"
            : "default";
      markRejected(candidate.path, label, trust.path, trust.reason);
      continue;
    }
    return candidate.path;
  }

  // Fallback when no existing trusted catalog was found: never return any rejected realpath,
  // and verify POSIX trust on the build-root fallback as well.
  const modUrl = opts !== undefined && opts.moduleUrl !== undefined ? opts.moduleUrl : MODULE_URL;
  const root = catalogBuildRoot(modUrl);
  if (root !== null) {
    const buildCat = resolve(join(root, "catalog"));
    if (!isRejected(buildCat)) {
      if (existsSync(buildCat)) {
        const trust = checkTrustedPosixCatalogDir(buildCat, platform);
        if (trust.ok === false) {
          markRejected(buildCat, "build-root", trust.path, trust.reason);
        } else {
          return buildCat;
        }
      } else if (rejectedKeys.size === 0) {
        return buildCat;
      }
    }
  }

  if (rejectedKeys.size > 0) {
    throw new Error(
      "no trusted routine catalog found: all discovered catalog directories were rejected as untrusted on POSIX (" +
        rejectedSummaries.join("; ") +
        "); pass --catalog-dir or ZERO_CATALOG_DIR to select a catalog explicitly",
    );
  }

  return resolve(join(homedir(), ".zerolang", "catalog"));
}

/** The catalog root for this process (`ZERO_CATALOG_DIR`, beside binary, checkout root, or `~/.zerolang/catalog`). */
export function catalogRoot(): string {
  return resolveCatalogRoot();
}

/**
 * `resolveCatalogRoot` as a value instead of a throw: a root that cannot be used (Windows with no
 * explicit catalog, a refused `ZERO_CATALOG_DIR`, or discovery that found only untrusted
 * directories) comes back as the `catalog-unavailable` refusal a command prints, so a caller
 * reports it in its own JSON rather than crashing with a stack trace. Trust rules are unchanged:
 * this is the same `resolveCatalogRoot` call, wrapped.
 */
export type CatalogRootOutcome =
  | { readonly ok: true; readonly root: string }
  | { readonly ok: false; readonly code: "catalog-unavailable"; readonly message: string };

export function catalogRootOutcome(opts?: ResolveCatalogRootOptions): CatalogRootOutcome {
  try {
    return { ok: true, root: resolveCatalogRoot(opts) };
  } catch (err) {
    const message = err instanceof Error ? err.message : "the routine catalog root is unavailable";
    return { ok: false, code: "catalog-unavailable", message };
  }
}

function sha256Utf8(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function catalogCacheHitMatches(
  payload: string,
  bundleDigest: string,
  codeSha256: string,
  codeBytes: number,
  verificationMode: string,
): boolean {
  const parsed = parseJson(payload);
  if (!parsed.ok) return false;
  const obj = asObj(parsed.value);
  if (obj === null) return false;
  const okVal = objGet(obj, "ok");
  if (okVal === null || okVal.kind !== "bool" || okVal.value !== true) return false;
  const bdVal = objGet(obj, "bundle_digest");
  const csVal = objGet(obj, "code_sha256");
  const cbVal = objGet(obj, "code_bytes");
  const vmVal = objGet(obj, "verification_mode");
  if (
    bdVal === null || asString(bdVal) !== bundleDigest ||
    csVal === null || asString(csVal) !== codeSha256 ||
    cbVal === null || asSafeInt(cbVal) !== codeBytes ||
    vmVal === null || asString(vmVal) !== verificationMode
  ) {
    return false;
  }
  return true;
}

/**
 * Reads one bundle directory, validates its manifest and digests, and statically verifies
 * its bytes against its contract. When `runCases` is true, the bundle's public cases also
 * run in the isolated guest.
 *
 * When a `VerifyCacheCapability` is passed (allowlisted read-only `verify` / `verify-elf`
 * commands only) and `runCases === false`, `validateBundleDir`, `resolveSealedRoutinePaths`,
 * hex parsing, and legacy `code.bin` checks still run fresh every time; only `verifyCatalogBundle`
 * may be satisfied from an HMAC-authenticated `catalog-v1` entry.
 */
function readBundleDir(
  dir: string,
  runCases: boolean,
  verifyCache: VerifyCacheCapability | null = null,
): CatalogBundle | PlacementProblem {
  // Explicit bundle paths (such as `resolveBundleAtDir(linkDir, ...)`) may themselves be
  // user/root-owned symlinks pointing to a bundle directory; resolve the top-level bundle
  // path first, then verify the resolved bundle directory and every descendant entry without
  // allowing any symlinks or group/world-writable paths inside the bundle.
  let targetDir = dir;
  if (process.platform !== "win32" && typeof process.getuid === "function") {
    try {
      const lst = lstatSync(dir);
      if (lst.isSymbolicLink()) {
        const myUid = process.getuid();
        if (lst.uid !== myUid && lst.uid !== 0) {
          const msg =
            `warning: refusing untrusted catalog bundle "${dir}" ` +
            `(${dir} owned by uid ${String(lst.uid)}, expected current user ${String(myUid)} or root)`;
          process.stderr.write(msg + "\n");
          return { ok: false, code: "untrusted-catalog-entry", message: msg };
        }
        targetDir = realpathSync(dir);
      }
    } catch {
      // Fall through so validateBundleDir / checkTrustedPosixCatalogTree reports the error.
    }
  }
  const treeTrust = checkTrustedPosixCatalogTree(targetDir);
  if (treeTrust.ok === false) {
    const msg =
      `warning: refusing untrusted catalog bundle "${dir}" ` +
      `(${treeTrust.path} ${treeTrust.reason})`;
    process.stderr.write(msg + "\n");
    return { ok: false, code: "untrusted-catalog-entry", message: msg };
  }
  const validated = validateBundleDir(dir);
  if (validated.ok === false) {
    return { ok: false, code: validated.code, message: validated.message };
  }
  const resolved = resolveSealedRoutinePaths(dir);
  if (resolved.ok === false) {
    return { ok: false, code: resolved.code, message: resolved.message };
  }
  const contract = resolved.contract;
  const arch = archById(contract.target) ?? DEFAULT_ARCH;
  const parsedHex = parseHexInput(resolved.codeHexData.toString("utf8"));
  if (parsedHex.ok === false) {
    return { ok: false, code: "bad-hex", message: `${dir}/${resolved.codeHexRelPath} parse failed: ${parsedHex.error.message}` };
  }
  const bytes: number[] = parsedHex.bytes;
  // Security Review Finding 2: read legacy `code.bin` ONLY if sealed in `manifest.files` via contained regular read.
  if (resolved.sealedFiles.has(arch.codeBinFile)) {
    const legacyLoaded = readContainedRegularFile(resolved.rootReal, join(dir, arch.codeBinFile));
    if (legacyLoaded.ok === false) {
      return { ok: false, code: "contract-violation", message: legacyLoaded.message };
    }
    const legacyBin = legacyLoaded.data;
    if (legacyBin.length !== bytes.length) {
      return { ok: false, code: "catalog-digest-mismatch", message: `${dir}/${arch.codeBinFile} disagrees with ${resolved.codeHexRelPath}` };
    }
    for (let i = 0; i < bytes.length; i++) {
      if ((legacyBin[i] as number) !== bytes[i]) {
        return { ok: false, code: "catalog-digest-mismatch", message: `${dir}/${arch.codeBinFile} disagrees with ${resolved.codeHexRelPath} at byte ${String(i)}` };
      }
    }
  }
  if (validated.bundleDigest === null) {
    return { ok: false, code: "contract-violation", message: `manifest.json in ${dir} has no bundle digest` };
  }
  // Fail closed if the bundle directory was concurrently swapped between validateBundleDir
  // and resolveSealedRoutinePaths so the snapshot digest and verified bytes always match.
  if (resolved.bundleDigest !== validated.bundleDigest) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message: `bundle ${dir} changed during read (expected ${validated.bundleDigest}, saw ${resolved.bundleDigest ?? "null"})`,
    };
  }
  if (validated.codeSha256 !== null && validated.codeSha256 !== contract.code_sha256) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message: `bundle ${dir} code_sha256 changed during read`,
    };
  }
  if (contract.verification_mode === "audited_syscall_primitive") {
    const pinCheck = verifyAuditedBundlePin({
      id: contract.id,
      version: contract.version,
      target: contract.target,
      bytes,
    });
    if (pinCheck.ok === false) {
      return { ok: false, code: pinCheck.code, message: pinCheck.message };
    }
  }

  let verifiedFromCache = false;
  let cacheKey: string | null = null;
  if (!runCases && verifyCache !== null) {
    const optionsDigest = sha256Utf8(
      "catalog-v1\0id:" +
        contract.id +
        "\0ver:" +
        contract.version +
        "\0digest:" +
        validated.bundleDigest +
        "\0mode:" +
        contract.verification_mode,
    );
    const inputDigest = sha256Utf8(
      "code_hex:" +
        resolved.codeHexSha256 +
        "\0contract:" +
        resolved.contractSha256 +
        "\0rodata:" +
        resolved.rodataSha256,
    );
    cacheKey = computeVerifyCacheKey({
      verifierFp: verifyCache.verifierFp,
      unit: "catalog-v1",
      toolVersion: verifyCache.toolVersion,
      target: contract.target,
      optionsDigest,
      inputDigest,
    });
    const hitPayload = verifyCache.get(cacheKey, "catalog-v1");
    if (
      hitPayload !== null &&
      catalogCacheHitMatches(
        hitPayload,
        validated.bundleDigest,
        contract.code_sha256,
        contract.code_bytes,
        contract.verification_mode,
      )
    ) {
      verifiedFromCache = true;
    }
  }

  let rodataBytes: number[] | null = null;
  if (contract.rodata !== null && resolved.rodataHexData !== null) {
    const parsedRo = parseHexInput(resolved.rodataHexData.toString("utf8"));
    if (parsedRo.ok === false) {
      return { ok: false, code: "bad-hex", message: `${dir} rodata.hex parse failed: ${parsedRo.error.message}` };
    }
    rodataBytes = parsedRo.bytes;
  }

  if (!verifiedFromCache) {
    // Verify strictly the exact in-memory `(contract, bytes, rodataBytes)` snapshot that produced
    // `cacheKey` (zero directory re-read when `runCases === false`), eliminating bundle-swap TOCTOU.
    const verified = verifyContractBytes(
      contract,
      bytes,
      runCases ? dir : null,
      resolved.sealedFiles,
      resolved.rootReal,
      rodataBytes,
    );
    if (verified.ok === false) {
      return { ok: false, code: verified.code, message: verified.message, offset: verified.offset };
    }
    if (!runCases && verifyCache !== null && cacheKey !== null) {
      const payload = JSON.stringify({
        ok: true,
        bundle_digest: validated.bundleDigest,
        code_sha256: contract.code_sha256,
        code_bytes: contract.code_bytes,
        verification_mode: contract.verification_mode,
      });
      verifyCache.set(cacheKey, "catalog-v1", payload);
    }
  }

  return {
    ok: true,
    dir,
    id: contract.id,
    version: contract.version,
    bundle_digest: validated.bundleDigest,
    summary: resolved.intentSummary,
    contract,
    bytes,
  };
}

/** One verified audited syscall primitive from the local catalog, keyed by its code digest. */
export type AuditedSyscallEntry = {
  readonly id: string;
  readonly version: string;
  readonly target: ArchId;
  readonly bundle_digest: string;
  readonly code_sha256: string;
  readonly code_bytes: number;
  readonly side_effect_class: string;
};

function collectBundleDirs(
  root: string,
  out: string[],
  depth: number = 0,
  onWarning?: (msg: string) => void,
): void {
  if (depth > MAX_POSIX_TREE_DEPTH) return;
  let walkRoot = root;
  if (depth === 0) {
    let rootLst: ReturnType<typeof lstatSync>;
    try {
      rootLst = lstatSync(root);
    } catch {
      return;
    }
    if (rootLst.isSymbolicLink()) {
      // A trusted symlink may be used as the catalog root itself; validate all symlink hops
      // via `checkTrustedPosixCatalogDir` before resolving and walking descendants.
      const rootTrust = checkTrustedPosixCatalogDir(root);
      if (rootTrust.ok === false) {
        const msg =
          `warning: skipping untrusted catalog root "${root}" ` +
          `(${rootTrust.path} ${rootTrust.reason})`;
        if (onWarning !== undefined) onWarning(msg);
        else process.stderr.write(msg + "\n");
        return;
      }
      try {
        walkRoot = realpathSync(root);
      } catch {
        return;
      }
    } else {
      const dirTrust = checkTrustedPosixEntry(root, "dir");
      if (dirTrust.ok === false) {
        const msg =
          `warning: skipping untrusted catalog root "${root}" ` +
          `(${dirTrust.path} ${dirTrust.reason})`;
        if (onWarning !== undefined) onWarning(msg);
        else process.stderr.write(msg + "\n");
        return;
      }
    }
  } else {
    const dirTrust = checkTrustedPosixEntry(root, "dir");
    if (dirTrust.ok === false) {
      const msg =
        `warning: skipping untrusted catalog directory "${root}" ` +
        `(${dirTrust.path} ${dirTrust.reason})`;
      if (onWarning !== undefined) onWarning(msg);
      else process.stderr.write(msg + "\n");
      return;
    }
  }
  const manifestPath = join(walkRoot, "manifest.json");
  let hasManifest = false;
  try {
    const mStat = lstatSync(manifestPath);
    hasManifest = mStat.isFile() && !mStat.isSymbolicLink();
    if (mStat.isSymbolicLink()) {
      const msg = `warning: skipping untrusted catalog bundle "${walkRoot}" (${manifestPath} is a symbolic link)`;
      if (onWarning !== undefined) onWarning(msg);
      else process.stderr.write(msg + "\n");
      return;
    }
  } catch {
    hasManifest = false;
  }
  if (hasManifest) {
    // Check if this is a unified v3 bundle root (`manifest.json` with `arches`), in which case
    // each arch subdirectory is a distinct catalog bundle target.
    let v3Arches: string[] | null = null;
    try {
      const rReal = realpathSync(walkRoot);
      const mLoaded = readContainedRegularFile(rReal, manifestPath);
      if (mLoaded.ok) {
        const mp = parseJson(mLoaded.data.toString("utf8"));
        const mo = mp.ok ? asObj(mp.value) : null;
        if (mo !== null && asString(objGet(mo, "schema")) === "zerolang-manifest-v3") {
          const aObj = asObj(objGet(mo, "arches"));
          if (aObj !== null) v3Arches = aObj.keys.slice().sort();
        }
      }
    } catch {
      v3Arches = null;
    }
    if (v3Arches !== null) {
      for (let ai = 0; ai < v3Arches.length; ai++) {
        const sub = v3Arches[ai] as string;
        if (!isAreaArchDirName(sub)) continue;
        const archDir = join(walkRoot, sub);
        try {
          const aSt = lstatSync(archDir);
          if (aSt.isSymbolicLink() || !aSt.isDirectory()) continue;
        } catch {
          continue;
        }
        const treeTrust = checkTrustedPosixCatalogTree(archDir);
        if (treeTrust.ok === false) {
          const msg =
            `warning: skipping untrusted catalog bundle "${archDir}" ` +
            `(${treeTrust.path} ${treeTrust.reason})`;
          if (onWarning !== undefined) onWarning(msg);
          else process.stderr.write(msg + "\n");
          continue;
        }
        out.push(archDir);
      }
      return;
    }
    const treeTrust = checkTrustedPosixCatalogTree(walkRoot);
    if (treeTrust.ok === false) {
      const msg =
        `warning: skipping untrusted catalog bundle "${walkRoot}" ` +
        `(${treeTrust.path} ${treeTrust.reason})`;
      if (onWarning !== undefined) onWarning(msg);
      else process.stderr.write(msg + "\n");
      return;
    }
    out.push(walkRoot);
    return;
  }
  let entries: string[];
  try {
    entries = readdirSync(walkRoot);
  } catch {
    return;
  }
  for (const name of entries) {
    const child = join(walkRoot, name);
    let lst: ReturnType<typeof lstatSync>;
    try {
      lst = lstatSync(child);
    } catch {
      continue;
    }
    if (lst.isSymbolicLink()) {
      const msg = `warning: skipping untrusted catalog symlink "${child}" (symlinks refused inside catalog)`;
      if (onWarning !== undefined) onWarning(msg);
      else process.stderr.write(msg + "\n");
      continue;
    }
    if (lst.isDirectory()) {
      collectBundleDirs(child, out, depth + 1, onWarning);
    }
  }
}

/**
 * Every verified `audited_syscall_primitive` bundle in the checkout's catalog, indexed by
 * its verified `code_sha256`. Bundles that fail validation or verification are excluded so
 * syscall exceptions are tied strictly to verified catalog digests.
 *
 * When a per-invocation `CatalogSnapshotRegistry` is supplied, the immutable snapshot map is
 * built lazily at most once per invocation; no module-global cache is retained across calls.
 */
export function auditedSyscallPrimitives(
  registry?: CatalogSnapshotRegistry,
): ReadonlyMap<string, AuditedSyscallEntry> {
  if (registry !== undefined && registry.auditedPrimitives !== null) {
    return registry.auditedPrimitives;
  }
  const map = new Map<string, AuditedSyscallEntry>();
  const dirs: string[] = [];
  /* No root means no audited primitive is known, which is what the syscall policy reads: an
   * unaudited span is refused as `elf-syscall`, never trusted. */
  const rootOutcome = registry !== undefined ? catalogRegistryRoot(registry) : catalogRootOutcome();
  if (rootOutcome.ok === false) {
    return map;
  }
  collectBundleDirs(rootOutcome.root, dirs);
  for (const dir of dirs) {
    const v3Ctx = resolveV3BundleContext(dir);
    const contractPath = v3Ctx !== null ? v3Ctx.manifestPath : join(dir, "contract.json");
    const contractTrust = checkTrustedPosixEntry(contractPath, "file");
    if (contractTrust.ok === false) {
      process.stderr.write(
        `warning: skipping untrusted catalog contract "${contractPath}" (${contractTrust.path} ${contractTrust.reason})\n`,
      );
      continue;
    }
    let contractText: string;
    try {
      contractText = readFileSync(contractPath, "utf8");
    } catch {
      continue;
    }
    if (contractText.indexOf("audited_syscall_primitive") < 0) {
      continue;
    }
    const bundle = readBundleDir(dir, false, registry !== undefined ? registry.verifyCache : null);
    if (bundle.ok === false) {
      continue;
    }
    if (
      bundle.contract.verification_mode !== "audited_syscall_primitive" ||
      bundle.contract.memory.side_effect_class.startsWith("syscall:") === false
    ) {
      continue;
    }
    const pinCheck = verifyAuditedBundlePin({
      id: bundle.id,
      version: bundle.version,
      target: bundle.contract.target,
      bytes: bundle.bytes,
    });
    if (pinCheck.ok === false) {
      continue;
    }
    map.set(bundle.contract.code_sha256, {
      id: bundle.id,
      version: bundle.version,
      target: bundle.contract.target,
      bundle_digest: bundle.bundle_digest,
      code_sha256: bundle.contract.code_sha256,
      code_bytes: bundle.contract.code_bytes,
      side_effect_class: bundle.contract.memory.side_effect_class,
    });
  }
  if (registry !== undefined) {
    registry.auditedPrimitives = map;
  }
  return map;
}

/** The bundle a `--bundle` directory names, validated, statically verified, and tested against public cases. */
export function readBundle(dir: string): CatalogBundle | PlacementProblem {
  return readBundleDir(dir, true);
}

type SealedFileStat = {
  readonly path: string;
  readonly ino: number;
  readonly size: number;
  readonly mtimeMs: number;
  readonly ctimeMs: number;
};

type ResolvedBundleCacheEntry = {
  readonly bundle: CatalogBundle;
  readonly sealedStats: readonly SealedFileStat[];
  readonly absentPaths: readonly string[];
};

const MAX_RESOLVED_BUNDLE_CACHE = 512;

export type CatalogSnapshotStats = {
  readonly hits: number;
  readonly misses: number;
  readonly size: number;
  readonly auditedPrimitivesLoaded: boolean;
  readonly auditedPrimitivesSize: number;
};

/**
 * Per-invocation catalog snapshot registry replacing module-global bundle and audited-primitive
 * caches. Repeated resolutions within one verification invocation share verified bundle entries
 * (still validating non-symlink `lstat` metadata and digest pins fail-closed) and an immutable
 * `auditedPrimitives` map without leaking state across separate invocations or tests.
 */
export type CatalogSnapshotRegistry = {
  /**
   * The root bundles are resolved from, or `null` until the registry first needs one. A registry
   * created without a root resolves it on the first bundle lookup, so a run that places nothing
   * from the catalog never needs a catalog root at all. Read it through `catalogRegistryRoot`.
   */
  rootDir: string | null;
  readonly verifyCache: VerifyCacheCapability | null;
  readonly bundles: Map<string, ResolvedBundleCacheEntry>;
  auditedPrimitives: ReadonlyMap<string, AuditedSyscallEntry> | null;
  hits: number;
  misses: number;
};

/**
 * Creates a fresh per-invocation catalog snapshot registry. Without `rootDir` the registry holds
 * no root yet: `catalogRegistryRoot` resolves the process root the first time a bundle lookup
 * needs one, so verification that places nothing from the catalog never resolves a root, and a
 * root that cannot be used is reported once, as `catalog-unavailable`.
 */
export function createCatalogSnapshotRegistry(
  rootDir: string | null = null,
  verifyCache: VerifyCacheCapability | null = null,
): CatalogSnapshotRegistry {
  return {
    rootDir,
    verifyCache,
    bundles: new Map<string, ResolvedBundleCacheEntry>(),
    auditedPrimitives: null,
    hits: 0,
    misses: 0,
  };
}

/** The root a registry reads bundles from, resolved on first use and remembered afterwards. */
export function catalogRegistryRoot(registry: CatalogSnapshotRegistry): CatalogRootOutcome {
  if (registry.rootDir !== null) {
    return { ok: true, root: registry.rootDir };
  }
  const outcome = catalogRootOutcome();
  if (outcome.ok) {
    registry.rootDir = outcome.root;
  }
  return outcome;
}

/** Snapshot of one per-invocation `CatalogSnapshotRegistry`'s hit/miss and entry statistics. */
export function catalogSnapshotStats(registry: CatalogSnapshotRegistry): CatalogSnapshotStats {
  return {
    hits: registry.hits,
    misses: registry.misses,
    size: registry.bundles.size,
    auditedPrimitivesLoaded: registry.auditedPrimitives !== null,
    auditedPrimitivesSize: registry.auditedPrimitives === null ? 0 : registry.auditedPrimitives.size,
  };
}

function statRegularNoSymlink(filePath: string): SealedFileStat | null {
  try {
    const st = lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile()) {
      return null;
    }
    return {
      path: filePath,
      ino: st.ino,
      size: st.size,
      mtimeMs: st.mtimeMs,
      ctimeMs: st.ctimeMs,
    };
  } catch {
    return null;
  }
}

function pathAbsentOnDisk(filePath: string): boolean {
  try {
    lstatSync(filePath);
    return false;
  } catch {
    return true;
  }
}

function captureBundleCacheSnapshot(
  dir: string,
  arch: { codeBinFile: string; rodataBin: string },
): { sealedStats: SealedFileStat[]; absentPaths: string[] } | null {
  const resolved = resolveSealedRoutinePaths(dir);
  if (resolved.ok === false) {
    return null;
  }
  const v3Ctx = resolveV3BundleContext(dir);
  const manifestStat = statRegularNoSymlink(join(resolved.rootReal, "manifest.json"));
  if (manifestStat === null) {
    return null;
  }
  const sealedStats: SealedFileStat[] = [manifestStat];
  const absentPaths: string[] = [];
  const tracked = new Set<string>(["manifest.json"]);
  if (v3Ctx !== null) {
    const archPrefix = v3Ctx.archKey + "/";
    for (const rel of resolved.sealedFiles) {
      // Skip stripped short aliases (`code.hex`) when full v3 path (`x86_64/code.hex`) is also in the set.
      if (!rel.startsWith(archPrefix) && resolved.sealedFiles.has(archPrefix + rel)) {
        continue;
      }
      const entryStat = statRegularNoSymlink(join(resolved.rootReal, rel));
      if (entryStat === null) {
        return null;
      }
      sealedStats.push(entryStat);
      tracked.add(rel);
    }
    return { sealedStats, absentPaths };
  }
  for (const rel of resolved.sealedFiles) {
    const resolvedFile = resolveBundleFileOnDisk(resolved.rootReal, rel);
    if (resolvedFile === null) {
      return null;
    }
    const entryStat = statRegularNoSymlink(resolvedFile.path);
    if (entryStat === null) {
      return null;
    }
    sealedStats.push(entryStat);
    if (resolvedFile.shared) {
      absentPaths.push(join(resolved.rootReal, rel));
    }
    tracked.add(rel);
  }
  const legacyCandidates: readonly string[] = [arch.codeBinFile, arch.rodataBin, "contract.json"];
  for (let i = 0; i < legacyCandidates.length; i++) {
    const rel = legacyCandidates[i] as string;
    if (tracked.has(rel)) {
      continue;
    }
    const full = join(resolved.rootReal, rel);
    if (pathAbsentOnDisk(full)) {
      absentPaths.push(full);
    } else {
      const legacyStat = statRegularNoSymlink(full);
      if (legacyStat === null) {
        return null;
      }
      sealedStats.push(legacyStat);
    }
  }
  return { sealedStats, absentPaths };
}

function snapshotUnchanged(entry: ResolvedBundleCacheEntry): boolean {
  for (let i = 0; i < entry.sealedStats.length; i++) {
    const prev = entry.sealedStats[i] as SealedFileStat;
    const cur = statRegularNoSymlink(prev.path);
    if (
      cur === null ||
      cur.ino !== prev.ino ||
      cur.size !== prev.size ||
      cur.mtimeMs !== prev.mtimeMs ||
      cur.ctimeMs !== prev.ctimeMs
    ) {
      return false;
    }
  }
  for (let i = 0; i < entry.absentPaths.length; i++) {
    if (!pathAbsentOnDisk(entry.absentPaths[i] as string)) {
      return false;
    }
  }
  return true;
}

/**
 * Resolves and verifies one bundle directory against `record`, memoizing verified hits
 * in-process only while `manifest.json`, every sealed bundle file, and any legacy binary
 * paths (`code.bin`, `rodata.bin`) keep identical non-symlink `lstat` metadata (`ino`,
 * `size`, `mtimeMs`, `ctimeMs`) or remain absent. Any mutation or newly introduced legacy
 * binary evicts the entry and re-runs full validation and verification fail-closed.
 */
export function resolveBundleAtDir(
  dir: string,
  record: CatalogRecord,
  registry?: CatalogSnapshotRegistry,
): CatalogBundle | PlacementProblem {
  const manifestPath = join(dir, "manifest.json");
  if (existsSync(manifestPath) === false && resolveV3BundleContext(dir) === null) {
    return {
      ok: false,
      code: "bundle-unknown",
      message: `the catalog holds no ${record.id}@${record.version}`,
    };
  }
  if (registry === undefined) {
    return readBundleDir(dir, false);
  }
  let dirReal: string;
  try {
    dirReal = realpathSync(dir);
  } catch {
    return readBundleDir(dir, false);
  }
  const cacheKey = dirReal + "\0" + record.id + "\0" + record.version + "\0" + record.bundle_digest;
  const cached = registry.bundles.get(cacheKey);
  if (cached !== undefined) {
    if (
      cached.bundle.bundle_digest === record.bundle_digest &&
      snapshotUnchanged(cached)
    ) {
      registry.hits += 1;
      return cached.bundle;
    }
    registry.bundles.delete(cacheKey);
  }
  registry.misses += 1;
  const resolved = readBundleDir(dir, false, registry.verifyCache);
  if (resolved.ok === true && resolved.bundle_digest === record.bundle_digest) {
    const arch = archById(resolved.contract.target) ?? DEFAULT_ARCH;
    const snap = captureBundleCacheSnapshot(dirReal, arch);
    if (snap !== null) {
      if (registry.bundles.size >= MAX_RESOLVED_BUNDLE_CACHE) {
        registry.bundles.clear();
      }
      registry.bundles.set(cacheKey, {
        bundle: resolved,
        sealedStats: snap.sealedStats,
        absentPaths: snap.absentPaths,
      });
    }
  }
  return resolved;
}

/**
 * Checks `<catalogDir>/yanked.json` and returns a fail-closed refusal if the registry is
 * malformed/untrusted (`catalog-yanked-invalid`) or if `bundleDigest` is yanked
 * (`catalog-bundle-yanked`). Returns `null` when allowed.
 */
export function checkBundleNotYanked(
  catalogDir: string,
  bundleDigest: string,
): PlacementProblem | null {
  const reg = loadYankedRegistry(catalogDir);
  if (reg.ok === false) {
    return reg;
  }
  const hit = reg.byDigest.get(bundleDigest);
  if (hit !== undefined) {
    return formatYankedRefusal(hit);
  }
  return null;
}

/** The bundle a placement record names, re-digested and statically verified, or a refusal. */
export function resolveBundle(
  record: CatalogRecord,
  registry?: CatalogSnapshotRegistry,
): CatalogBundle | PlacementProblem {
  const rootOutcome = registry !== undefined ? catalogRegistryRoot(registry) : catalogRootOutcome();
  if (rootOutcome.ok === false) {
    return { ok: false, code: rootOutcome.code, message: rootOutcome.message };
  }
  const root = rootOutcome.root;
  let realRoot = root;
  try {
    if (lstatSync(root).isSymbolicLink()) {
      const rootTrust = checkTrustedPosixCatalogDir(root);
      if (rootTrust.ok === false) {
        const msg =
          `warning: refusing untrusted catalog root "${root}" ` +
          `(${rootTrust.path} ${rootTrust.reason})`;
        process.stderr.write(msg + "\n");
        return { ok: false, code: "untrusted-catalog-entry", message: msg };
      }
      realRoot = realpathSync(root);
    }
  } catch {
    // Missing root falls through to bundle-unknown below.
  }
  const dir = resolveCatalogBundleDir(realRoot, record.id, record.version);
  if (dir === null) {
    return {
      ok: false,
      code: "bundle-unknown",
      message: `the catalog holds no ${record.id}@${record.version}`,
    };
  }
  const treeTrust = checkTrustedPosixCatalogTree(dir, realRoot);
  if (treeTrust.ok === false) {
    const msg =
      `warning: refusing untrusted catalog bundle "${dir}" ` +
      `(${treeTrust.path} ${treeTrust.reason})`;
    process.stderr.write(msg + "\n");
    return { ok: false, code: "untrusted-catalog-entry", message: msg };
  }
  const resolved = resolveBundleAtDir(dir, record, registry);
  if (resolved.ok === false) return resolved;
  const yankedProblem = checkBundleNotYanked(realRoot, resolved.bundle_digest);
  if (yankedProblem !== null) return yankedProblem;
  return resolved;
}

/** The record a project range keeps for the bundle placed into it. */
export function recordOf(bundle: CatalogBundle): CatalogRecord {
  return { id: bundle.id, version: bundle.version, bundle_digest: bundle.bundle_digest };
}

/**
 * Verifies that any bundle declaring sealed fixed-offset PC-relative `rodata`
 * (`contract.rodata.pc_rel_offset`) has its exact SHA-256-sealed read-only bytes present at
 * `codeVa + pc_rel_offset` in a non-writable, non-executable (`PF_R`) segment with required
 * alignment (and 4 KiB code page alignment whenever an AArch64 bundle uses `adrp`).
 */
export function placedRodataProblem(
  app: readonly number[],
  range: RangeSpec,
  bundle: CatalogBundle,
): PlacementProblem | null {
  const ro = bundle.contract.rodata;
  if (ro === null || ro.pc_rel_offset === undefined) {
    return null;
  }
  const vaRes = resolveProjectRangeVa(app, range.file_offset, bundle.contract.code_bytes);
  if (vaRes.ok === false) {
    return { ok: false, code: vaRes.code, message: `${range.range_id}: ${vaRes.message}` };
  }
  const codeVa = vaRes.vaddr;
  const expectedRoVa = codeVa + ro.pc_rel_offset;
  if (expectedRoVa < 0 || expectedRoVa % ro.align !== 0) {
    return {
      ok: false,
      code: "catalog-rodata-mismatch",
      message:
        `range ${range.range_id} places ${bundle.id}@${bundle.version} at VA 0x${codeVa.toString(16)}, ` +
        `putting PC-relative rodata at 0x${expectedRoVa.toString(16)}, which violates ${String(ro.align)}-byte alignment`,
    };
  }
  const arch = archById(bundle.contract.target) ?? DEFAULT_ARCH;
  if (arch.id === "linux-aarch64") {
    const dec = decodeForArch(arch, bundle.bytes);
    if (dec.ok === false) {
      return { ok: false, code: dec.code, message: `${range.range_id}: ${dec.message}` };
    }
    let usesAdrp = false;
    for (let i = 0; i < dec.insns.length; i++) {
      const insn = dec.insns[i]!;
      if (insn.opClass === "adr" && insn.opName === "adrp") {
        usesAdrp = true;
        break;
      }
    }
    if (usesAdrp && codeVa % 4096 !== 0) {
      return {
        ok: false,
        code: "catalog-rodata-mismatch",
        message:
          `range ${range.range_id} places AArch64 adrp bundle ${bundle.id}@${bundle.version} at VA 0x${codeVa.toString(16)}, ` +
          `which is not 4096-byte page-aligned`,
      };
    }
  }
  const roSlice = resolveProjectRoDataSlice(app, expectedRoVa, ro.bytes);
  if (roSlice.ok === false) {
    return {
      ok: false,
      code: roSlice.code,
      message: `range ${range.range_id} (${bundle.id}@${bundle.version}): ${roSlice.message}`,
    };
  }
  const actualRoDigest = digestBytes(roSlice.bytes);
  if (actualRoDigest !== ro.sha256) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message:
        `range ${range.range_id} (${bundle.id}@${bundle.version}) PC-relative rodata at 0x${expectedRoVa.toString(16)} ` +
        `digests to ${actualRoDigest}, contract declares ${ro.sha256}`,
    };
  }
  return null;
}

/**
 * Checks one placed range against the bundle it names: the pin, the declared length, and
 * the bytes in the image in hand. Any disagreement is a refusal, never a warning.
 */
export function placedRangeProblem(
  app: readonly number[],
  range: RangeSpec,
  bundle: CatalogBundle,
): PlacementProblem | null {
  const record = range.catalog as CatalogRecord;
  const name = range.range_id;
  if (bundle.id !== record.id || bundle.version !== record.version) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message: `range ${name} records ${record.id}@${record.version}, the catalog returned ${bundle.id}@${bundle.version}`,
    };
  }
  if (bundle.bundle_digest !== record.bundle_digest) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message:
        `range ${name} records bundle digest ${record.bundle_digest}, ` +
        `${bundle.id}@${bundle.version} digests to ${bundle.bundle_digest}`,
    };
  }
  if (range.used_length !== bundle.contract.code_bytes) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message:
        `range ${name} holds ${String(range.used_length)} bytes, ` +
        `${bundle.id}@${bundle.version} declares ${String(bundle.contract.code_bytes)}`,
    };
  }
  const used: number[] = [];
  for (let i = range.file_offset; i < range.file_offset + range.used_length && i < app.length; i++) {
    used.push(app[i] as number);
  }
  const digest = digestBytes(used);
  if (digest !== bundle.contract.code_sha256) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message:
        `range ${name} digests to ${digest}, ` +
        `${bundle.id}@${bundle.version} declares ${bundle.contract.code_sha256}`,
    };
  }
  return placedRodataProblem(app, range, bundle);
}

/** Maximum number of catalog placements checked in a single project image. */
export const MAX_CATALOG_PLACEMENTS = 4096;

export type CallTargetOverlap = {
  readonly prevRangeId: string;
  readonly rangeId: string;
  readonly vaddr: number;
};

/**
 * Checks a list of resolved call targets for virtual-address overlaps in `O(n log n)` time via
 * a single sorted interval sweep (never quadratic pairwise comparison).
 */
export function findOverlappingCallTargets(
  targets: readonly CallTarget[],
): { readonly firstOverlap: CallTargetOverlap | null; readonly overlappingIndices: Set<number> } {
  const overlappingIndices = new Set<number>();
  if (targets.length < 2) {
    return { firstOverlap: null, overlappingIndices };
  }
  const spans: { idx: number; rangeId: string; start: number; end: number }[] = [];
  for (let i = 0; i < targets.length; i++) {
    const t = targets[i]!;
    spans.push({
      idx: i,
      rangeId: t.rangeId,
      start: t.entryVa,
      end: t.entryVa + t.contract.code_bytes,
    });
  }
  spans.sort((a, b) => (a.start !== b.start ? a.start - b.start : a.end - b.end));
  let firstOverlap: CallTargetOverlap | null = null;
  let active = spans[0]!;
  for (let i = 1; i < spans.length; i++) {
    const cur = spans[i]!;
    if (cur.start < active.end) {
      overlappingIndices.add(cur.idx);
      if (firstOverlap === null) {
        firstOverlap = { prevRangeId: active.rangeId, rangeId: cur.rangeId, vaddr: cur.start };
      }
      if (cur.end > active.end) {
        active = cur;
      }
    } else {
      active = cur;
    }
  }
  return { firstOverlap, overlappingIndices };
}

/**
 * The call targets every placement in the image in hand names, checked against that image.
 * A caller resolves a `call rel32` against these, so a placement whose bytes moved, whose
 * length changed, or whose bundle no longer matches its pin is refused before any leaf is
 * verified.
 */
export function placementTargets(
  app: readonly number[],
  ranges: readonly RangeSpec[],
  registry?: CatalogSnapshotRegistry,
): { ok: true; targets: CallTarget[] } | PlacementProblem {
  let catalogCount = 0;
  for (let i = 0; i < ranges.length; i++) {
    if (ranges[i]!.catalog !== undefined) {
      catalogCount += 1;
      if (catalogCount > MAX_CATALOG_PLACEMENTS) {
        return {
          ok: false,
          code: "capacity-overflow",
          message: `project declares more than the maximum of ${String(MAX_CATALOG_PLACEMENTS)} catalog placements`,
        };
      }
    }
  }
  const reg = registry ?? createCatalogSnapshotRegistry();
  const targets: CallTarget[] = [];
  const resolvedByRangeId = new Map<string, CatalogBundle>();
  const placedRangeByKey = new Map<string, { readonly rangeId: string; readonly digest: string }>();
  for (const range of ranges) {
    if (range.catalog === undefined) {
      continue;
    }
    const resolved = resolveBundle(range.catalog, reg);
    if (resolved.ok === false) {
      return resolved;
    }
    const problem = placedRangeProblem(app, range, resolved);
    if (problem !== null) {
      return problem;
    }
    const allowedOffsets: number[] = [];
    for (const offset of resolved.contract.allowed_entry_offsets) {
      allowedOffsets.push(offset);
    }
    const vaRes = resolveProjectRangeVa(app, range.file_offset, resolved.bytes.length);
    if (vaRes.ok === false) {
      return { ok: false, code: vaRes.code, message: `${range.range_id}: ${vaRes.message}` };
    }
    resolvedByRangeId.set(range.range_id, resolved);
    placedRangeByKey.set(resolved.id + "@" + resolved.version, {
      rangeId: range.range_id,
      digest: resolved.bundle_digest,
    });
    targets.push({
      rangeId: range.range_id,
      entryVa: vaRes.vaddr,
      allowedOffsets,
      contract: resolved.contract,
      callees: [],
    });
  }
  // Enforce declared bundle dependencies (`deps.json`) and populate inter-range `callees` for DAG verification.
  for (let i = 0; i < targets.length; i++) {
    const t = targets[i]!;
    const resolved = resolvedByRangeId.get(t.rangeId)!;
    const depsRes = readBundleDeps(resolved.dir, resolved.id, resolved.version);
    if (depsRes.ok === false) {
      return depsRes;
    }
    if (depsRes.deps.length === 0) continue;
    const callees: string[] = [];
    for (let di = 0; di < depsRes.deps.length; di++) {
      const dep = depsRes.deps[di]!;
      const depKey = dep.id + "@" + dep.version;
      const placedDep = placedRangeByKey.get(depKey);
      if (placedDep === undefined) {
        return {
          ok: false,
          code: "catalog-dep-missing",
          message: `range ${t.rangeId} (${resolved.id}@${resolved.version}) requires dependency ${depKey} (${dep.bundle_digest}), which is not placed in this project`,
        };
      }
      if (placedDep.digest !== dep.bundle_digest) {
        return {
          ok: false,
          code: "catalog-digest-mismatch",
          message: `range ${t.rangeId} (${resolved.id}@${resolved.version}) pins ${depKey} to ${dep.bundle_digest}, but range ${placedDep.rangeId} holds ${placedDep.digest}`,
        };
      }
      if (callees.indexOf(placedDep.rangeId) < 0) {
        callees.push(placedDep.rangeId);
      }
    }
    targets[i] = {
      rangeId: t.rangeId,
      entryVa: t.entryVa,
      allowedOffsets: t.allowedOffsets,
      contract: t.contract,
      callees,
    };
  }
  const overlap = findOverlappingCallTargets(targets);
  if (overlap.firstOverlap !== null) {
    return {
      ok: false,
      code: "elf-range-ambiguous",
      message: `catalog targets ${overlap.firstOverlap.prevRangeId} and ${overlap.firstOverlap.rangeId} overlap at virtual address 0x${overlap.firstOverlap.vaddr.toString(16)}`,
    };
  }
  return { ok: true, targets };
}

/**
 * The `catalog_ranges` list a project carries for `verify-elf`: one record per placement,
 * with the contract fields the syscall policy reads. A project with no placements has no
 * list, and the field stays absent.
 */
export function catalogRangesFor(
  ranges: readonly RangeSpec[],
  registry?: CatalogSnapshotRegistry,
): { ok: true; list: CatalogRange[] } | PlacementProblem {
  const reg = registry ?? createCatalogSnapshotRegistry();
  const list: CatalogRange[] = [];
  for (const range of ranges) {
    if (range.catalog === undefined) {
      continue;
    }
    const resolved = resolveBundle(range.catalog, reg);
    if (resolved.ok === false) {
      return resolved;
    }
    list.push({
      range_id: range.range_id,
      file_offset: range.file_offset,
      capacity: range.capacity,
      used_length: range.used_length,
      verification_mode: resolved.contract.verification_mode,
      side_effect_class: resolved.contract.memory.side_effect_class,
    });
  }
  return { ok: true, list };
}

/**
 * Why the leaf ABI cannot enter a routine with this contract, or null when it can.
 *
 * The leaf ABI hands a routine one read-only input buffer in the profile's pointer register
 * and that buffer's length in the length register, and it reads the result from the result
 * register. No other register is established: one holds whatever the caller left there. A
 * routine that asks for more than that cannot stand where the leaf ABI enters it, and
 * matching the bytes of a bundle proves only that the bundle was copied, never that the
 * entry establishes what the routine's contract requires.
 */
/** Offset from the start of a pinned startup envelope to the leaf entry point it calls. */
export const ENVELOPE_LEAF_OFFSET = 0x100;

export function leafAbiProblem(contract: RoutineContract, profile: LeafProfile): string | null {
  if (contract.verification_mode === "audited_syscall_primitive") {
    return "an audited syscall primitive cannot stand directly at the leaf ABI entry";
  }
  if (contract.abi.stack_bytes > profile.maxStackBytes) {
    return `it requires ${String(contract.abi.stack_bytes)} stack bytes, past the leaf ABI's ${String(profile.maxStackBytes)}-byte cap`;
  }
  for (const param of contract.abi.params) {
    if (param.reg === profile.inputPointerReg) {
      if (param.kind !== "ptr") {
        return `it names ${param.reg} as a ${param.kind}, and the leaf ABI hands ${param.reg} a pointer to the input`;
      }
      if (param.access !== "read") {
        return `it writes through ${param.reg}, and the leaf ABI hands ${param.reg} a read-only input buffer`;
      }
      if (param.regions.indexOf(LEAF_INPUT_REGION) < 0) {
        return `it does not declare the leaf ABI's ${LEAF_INPUT_REGION} region for ${param.reg}`;
      }
      if (param.span_bytes.op !== "param" || param.span_bytes.reg !== profile.inputLengthReg) {
        return `it measures ${param.reg} by something other than ${profile.inputLengthReg}, which holds the input length`;
      }
      continue;
    }
    if (param.reg === profile.inputLengthReg) {
      if (param.kind !== "int") {
        return `it names ${param.reg} as a ${param.kind}, and the leaf ABI hands ${param.reg} the input length`;
      }
      if (param.signed) {
        return `it declares ${param.reg} signed, and the leaf ABI hands ${param.reg} an unsigned length`;
      }
      if (param.min !== 0) {
        return `it requires at least ${String(param.min)} input bytes, and the leaf ABI may hand it none`;
      }
      const contractArch = archById(contract.target);
      const contractProfile =
        contractArch !== null ? profileByIdForArch(contractArch, contract.isa_profile) : null;
      if (contractProfile === null) {
        return `it declares unknown ISA profile ${contract.isa_profile} for ${contract.target}`;
      }
      const declaredMax = limitValue(param.max, contractProfile);
      if (declaredMax < profile.maxInputBytes) {
        return `it accepts at most ${String(declaredMax)} input bytes, and the leaf ABI may hand it up to ${String(profile.maxInputBytes)}`;
      }
      continue;
    }
    return `it takes a parameter in ${param.reg}, which the leaf ABI proves nothing about`;
  }
  return null;
}

/**
 * Checks whether a placed catalog bundle covering a pinned startup envelope's leaf entry
 * satisfies the leaf ABI preconditions and exposes that entry offset.
 */
export function envelopeEntryPlacementProblem(
  envelopeFileOffset: number | null,
  range: RangeSpec,
  bundle: CatalogBundle,
  profile: LeafProfile,
): PlacementProblem | null {
  if (envelopeFileOffset === null) {
    return null;
  }
  const leafEntryOffset = envelopeFileOffset + ENVELOPE_LEAF_OFFSET;
  if (leafEntryOffset < range.file_offset || leafEntryOffset >= range.file_offset + range.capacity) {
    return null;
  }
  const entryDelta = leafEntryOffset - range.file_offset;
  if (bundle.contract.allowed_entry_offsets.indexOf(entryDelta) < 0) {
    return {
      ok: false,
      code: "entry-into-interior",
      message:
        `range ${range.range_id} places ${bundle.id}@${bundle.version} across the pinned envelope entry (offset ${String(entryDelta)}), which is not an allowed entry offset`,
      offset: entryDelta,
    };
  }
  const unfit = leafAbiProblem(bundle.contract, profile);
  if (unfit !== null) {
    return {
      ok: false,
      code: "contract-precondition-failed",
      message:
        `range ${range.range_id} places ${bundle.id}@${bundle.version} at the pinned envelope entry, and ${unfit}`,
      offset: entryDelta,
    };
  }
  return null;
}

/**
 * The image and range table a placement produces: the bundle's bytes verbatim at the
 * range's offset, `0xCC` to the range's capacity, the range's length set to the bundle's
 * code, and the bundle's record on the range.
 */
export function placeInto(
  app: readonly number[],
  range: RangeSpec,
  bundle: CatalogBundle,
): { ok: true; app: number[]; range: RangeSpec } | PlacementProblem {
  if (bundle.bytes.length > range.capacity) {
    return {
      ok: false,
      code: "capacity-overflow",
      message:
        `the bundle is ${String(bundle.bytes.length)} bytes, past the range's capacity of ` +
        String(range.capacity),
    };
  }
  const end = range.file_offset + range.capacity;
  if (app.length < end) {
    return {
      ok: false,
      code: "capacity-overflow",
      message: `the image is ${String(app.length)} bytes, shorter than the range end at ${String(end)}`,
    };
  }
  // A placement fills a slot that holds nothing: a range with bytes in it is the author's,
  // and overwriting them would drop a leaf the receipt already covers.
  if (range.used_length !== 0) {
    return {
      ok: false,
      code: "range-occupied",
      message: `range ${range.range_id} already holds ${String(range.used_length)} bytes`,
    };
  }
  const arch = archById(bundle.contract.target) ?? DEFAULT_ARCH;
  const badOffset = firstNonTrapOffset(arch, app, range.file_offset, end);
  if (badOffset >= 0) {
    return {
      ok: false,
      code: "range-occupied",
      message: `range ${range.range_id} holds a byte at offset ${String(badOffset - range.file_offset)} that is not 0x${arch.trapPatternHex} padding`,
    };
  }
  const roProblem = placedRodataProblem(app, range, bundle);
  if (roProblem !== null) {
    return roProblem;
  }
  const nextApp = app.slice();
  for (let i = 0; i < range.capacity; i++) {
    nextApp[range.file_offset + i] =
      i < bundle.bytes.length ? (bundle.bytes[i] as number) : trapByteAt(arch, i - bundle.bytes.length);
  }
  const placed: RangeSpec = {
    range_id: range.range_id,
    file_offset: range.file_offset,
    capacity: range.capacity,
    used_length: bundle.bytes.length,
    allowed_edges: range.allowed_edges.slice(),
    catalog: recordOf(bundle),
    ...(range.secret_interface !== undefined ? { secret_interface: range.secret_interface } : {}),
  };
  return { ok: true, app: nextApp, range: placed };
}

/**
 * Reads and validates optional `deps.json` (`zerolang-deps-v1`) from a confined bundle directory.
 * Returns an empty dependency list when `deps.json` is absent.
 */
export function readBundleDeps(
  bundleDir: string,
  selfId?: string,
  selfVersion?: string,
): { ok: true; deps: readonly CatalogDepEntry[] } | PlacementProblem {
  const absDir = resolve(bundleDir);
  const v3Ctx = resolveV3BundleContext(absDir);
  if (v3Ctx !== null) {
    let realRoot = v3Ctx.bundleRoot;
    try {
      realRoot = realpathSync(v3Ctx.bundleRoot);
    } catch {
      return { ok: false, code: "bundle-invalid", message: `cannot resolve bundle directory ${v3Ctx.bundleRoot}` };
    }
    const manifestLoaded = readContainedRegularFile(realRoot, v3Ctx.manifestPath);
    if (manifestLoaded.ok === false) {
      return { ok: false, code: "bundle-invalid", message: `manifest.json: ${manifestLoaded.message}` };
    }
    const manifestParsed = parseJson(manifestLoaded.data.toString("utf8"));
    const mObj = manifestParsed.ok ? asObj(manifestParsed.value) : null;
    const archesObj = mObj !== null ? asObj(objGet(mObj, "arches")) : null;
    const archEntry = archesObj !== null ? asObj(objGet(archesObj, v3Ctx.archKey)) : null;
    const depsVal = archEntry !== null ? objGet(archEntry, "deps") : null;
    if (depsVal === null) {
      return { ok: true, deps: [] };
    }
    const checked = validateDepsManifest(depsVal, selfId, selfVersion);
    if (checked.ok === false) {
      const first = checked.errors[0]!;
      return {
        ok: false,
        code: "bundle-invalid",
        message: `manifest.arches.${v3Ctx.archKey}.deps${first.path.length > 0 ? "." + first.path : ""}: ${first.message}`,
      };
    }
    return { ok: true, deps: checked.value.deps };
  }
  let realDir = absDir;
  try {
    realDir = realpathSync(absDir);
  } catch {
    return { ok: false, code: "bundle-invalid", message: `cannot resolve bundle directory ${absDir}` };
  }
  const depsPath = join(absDir, "deps.json");
  let exists = false;
  try {
    lstatSync(depsPath);
    exists = true;
  } catch {
    exists = false;
  }
  if (!exists) {
    return { ok: true, deps: [] };
  }
  const loaded = readContainedRegularFile(realDir, depsPath);
  if (loaded.ok === false) {
    return { ok: false, code: "bundle-invalid", message: `deps.json: ${loaded.message}` };
  }
  // Verify `deps.json` is sealed in `manifest.json` with a matching SHA-256 digest.
  const manifestLoaded = readContainedRegularFile(realDir, join(absDir, "manifest.json"));
  if (manifestLoaded.ok === false) {
    return { ok: false, code: "bundle-invalid", message: `manifest.json: ${manifestLoaded.message}` };
  }
  const manifestParsed = parseJson(manifestLoaded.data.toString("utf8"));
  const manifestObj = manifestParsed.ok ? asObj(manifestParsed.value) : null;
  const manifestFiles = manifestObj !== null ? asObj(objGet(manifestObj, "files")) : null;
  const expectedDepsSha = manifestFiles !== null ? asString(objGet(manifestFiles, "deps.json")) : null;
  if (expectedDepsSha === null) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message: "deps.json exists on disk but is not sealed in manifest.json",
    };
  }
  const actualDepsSha = sha256Buffer(loaded.data);
  if (actualDepsSha !== expectedDepsSha) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message: `deps.json digest (${actualDepsSha}) disagrees with manifest.json (${expectedDepsSha})`,
    };
  }
  const parsed = parseJson(loaded.data.toString("utf8"));
  if (parsed.ok === false) {
    return { ok: false, code: "bundle-invalid", message: `deps.json: invalid JSON: ${parsed.message}` };
  }
  const checked = validateDepsManifest(parsed.value, selfId, selfVersion);
  if (checked.ok === false) {
    const first = checked.errors[0]!;
    return {
      ok: false,
      code: "bundle-invalid",
      message: `deps.json${first.path.length > 0 ? "." + first.path : ""}: ${first.message}`,
    };
  }
  return { ok: true, deps: checked.value.deps };
}

export type ResolvedDepGraph = {
  readonly ok: true;
  /** Dependencies first in deterministic topological order, ending with `rootBundle`. */
  readonly order: readonly CatalogBundle[];
  /** Direct dependencies declared by `rootBundle`. */
  readonly directDeps: readonly CatalogDepEntry[];
};

/**
 * Resolves the full transitive dependency DAG of `rootBundle` in deterministic topological
 * order (leaves first, `rootBundle` last). Fails closed on cycles, depth/count overflow,
 * missing bundles, pinned digest mismatches, target mismatches, or conflicting digests.
 */
export function resolveBundleDepGraph(
  rootBundle: CatalogBundle,
  opts?: { readonly catalogDir?: string | null; readonly registry?: CatalogSnapshotRegistry },
): ResolvedDepGraph | PlacementProblem {
  const reg =
    opts?.registry ??
    (opts?.catalogDir !== undefined && opts.catalogDir !== null && opts.catalogDir.length > 0
      ? createCatalogSnapshotRegistry(resolve(opts.catalogDir))
      : createCatalogSnapshotRegistry());

  const rootDepsRes = readBundleDeps(rootBundle.dir, rootBundle.id, rootBundle.version);
  if (rootDepsRes.ok === false) return rootDepsRes;

  const color = new Map<string, number>();
  const pinnedDigestByKey = new Map<string, string>();
  const order: CatalogBundle[] = [];

  const rootKey = rootBundle.id + "@" + rootBundle.version;
  pinnedDigestByKey.set(rootKey, rootBundle.bundle_digest);

  const visit = (bundle: CatalogBundle, depth: number): PlacementProblem | null => {
    if (depth > MAX_BUNDLE_DEP_DEPTH) {
      return {
        ok: false,
        code: "catalog-dep-limit",
        message: `dependency graph exceeds maximum depth of ${String(MAX_BUNDLE_DEP_DEPTH)} at ${bundle.id}@${bundle.version}`,
      };
    }
    const key = bundle.id + "@" + bundle.version;
    const state = color.get(key) ?? 0;
    if (state === 1) {
      return {
        ok: false,
        code: "catalog-dep-cycle",
        message: `cyclic catalog dependency involving ${key}`,
      };
    }
    if (state === 2) {
      return null;
    }
    color.set(key, 1);

    const depsRes =
      depth === 0 ? rootDepsRes : readBundleDeps(bundle.dir, bundle.id, bundle.version);
    if (depsRes.ok === false) return depsRes;

    for (let i = 0; i < depsRes.deps.length; i++) {
      const dep = depsRes.deps[i]!;
      const depKey = dep.id + "@" + dep.version;
      const prevDigest = pinnedDigestByKey.get(depKey);
      if (prevDigest !== undefined && prevDigest !== dep.bundle_digest) {
        return {
          ok: false,
          code: "catalog-dep-conflict",
          message: `dependency ${depKey} pinned to conflicting digests (${prevDigest} vs ${dep.bundle_digest})`,
        };
      }
      if ((color.get(depKey) ?? 0) === 1) {
        return {
          ok: false,
          code: "catalog-dep-cycle",
          message: `cyclic catalog dependency: ${key} -> ${depKey}`,
        };
      }
      pinnedDigestByKey.set(depKey, dep.bundle_digest);
      const resolved = resolveBundle(
        { id: dep.id, version: dep.version, bundle_digest: dep.bundle_digest },
        reg,
      );
      if (resolved.ok === false) return resolved;
      if (resolved.bundle_digest !== dep.bundle_digest) {
        return {
          ok: false,
          code: "catalog-digest-mismatch",
          message: `dependency ${depKey} pinned to ${dep.bundle_digest}, but catalog bundle digests to ${resolved.bundle_digest}`,
        };
      }
      if (resolved.contract.target !== rootBundle.contract.target) {
        return {
          ok: false,
          code: "catalog-dep-target-mismatch",
          message: `dependency ${depKey} targets ${resolved.contract.target}, expected ${rootBundle.contract.target}`,
        };
      }
      const err = visit(resolved, depth + 1);
      if (err !== null) return err;
    }

    color.set(key, 2);
    order.push(bundle);
    if (order.length > MAX_BUNDLE_DEPS + 1) {
      return {
        ok: false,
        code: "catalog-dep-limit",
        message: `transitive dependency graph exceeds maximum of ${String(MAX_BUNDLE_DEPS)} dependencies`,
      };
    }
    return null;
  };

  const err = visit(rootBundle, 0);
  if (err !== null) return err;
  return { ok: true, order, directDeps: rootDepsRes.deps };
}

export type PlannedDepPlacement = {
  readonly bundle: CatalogBundle;
  readonly range: RangeSpec;
  readonly reused: boolean;
};

/**
 * Plans range assignments for every transitive dependency (all entries in `depsOrder` except
 * the trailing `rootBundle`). Reuses ranges that already hold the exact pinned bundle, honors
 * explicit `--dep-range <id>=<range_id>` mappings, and assigns remaining empty non-data ranges
 * with sufficient capacity. Fails closed without mutating any project state.
 */
export function planDepPlacements(
  projectRanges: readonly RangeSpec[],
  rootRangeId: string,
  depsOrder: readonly CatalogBundle[],
  explicitDepRanges: ReadonlyMap<string, string>,
): { ok: true; plan: readonly PlannedDepPlacement[] } | PlacementProblem {
  const depsOnly: CatalogBundle[] = [];
  for (let i = 0; i + 1 < depsOrder.length; i++) {
    depsOnly.push(depsOrder[i]!);
  }
  const depIds = new Set<string>();
  for (let i = 0; i < depsOnly.length; i++) {
    depIds.add(depsOnly[i]!.id);
  }
  const reservedExplicitRanges = new Set<string>();
  for (const [depId, targetRangeId] of explicitDepRanges) {
    if (!depIds.has(depId)) {
      return {
        ok: false,
        code: "bundle-unknown",
        message: `--dep-range names ${depId}, which is not in the transitive dependency graph`,
      };
    }
    if (targetRangeId === rootRangeId) {
      return {
        ok: false,
        code: "range-occupied",
        message: `--dep-range cannot map ${depId} onto root placement range ${rootRangeId}`,
      };
    }
    if (reservedExplicitRanges.has(targetRangeId)) {
      return {
        ok: false,
        code: "range-occupied",
        message: `multiple --dep-range flags map onto the same range ${targetRangeId}`,
      };
    }
    reservedExplicitRanges.add(targetRangeId);
  }

  const claimedRangeIds = new Set<string>([rootRangeId]);
  const plan: PlannedDepPlacement[] = [];

  for (let i = 0; i < depsOnly.length; i++) {
    const dep = depsOnly[i]!;
    let existingMatch: RangeSpec | null = null;
    for (let ri = 0; ri < projectRanges.length; ri++) {
      const r = projectRanges[ri]!;
      if (r.catalog === undefined) continue;
      if (r.catalog.id === dep.id && r.catalog.version === dep.version) {
        if (r.catalog.bundle_digest !== dep.bundle_digest) {
          return {
            ok: false,
            code: "catalog-dep-conflict",
            message:
              `range ${r.range_id} already places ${dep.id}@${dep.version} with digest ` +
              `${r.catalog.bundle_digest}, conflicting with required ${dep.bundle_digest}`,
          };
        }
        existingMatch = r;
        break;
      }
    }
    if (existingMatch !== null) {
      plan.push({ bundle: dep, range: existingMatch, reused: true });
      continue;
    }

    const explicitId = explicitDepRanges.get(dep.id);
    if (explicitId !== undefined) {
      let chosen: RangeSpec | null = null;
      for (let ri = 0; ri < projectRanges.length; ri++) {
        if (projectRanges[ri]!.range_id === explicitId) {
          chosen = projectRanges[ri]!;
          break;
        }
      }
      if (chosen === null) {
        return {
          ok: false,
          code: "range-unknown",
          message: `--dep-range for ${dep.id} names unknown range ${explicitId}`,
        };
      }
      if (chosen.kind === "data") {
        return {
          ok: false,
          code: "project-invalid",
          message: `cannot place dependency ${dep.id}@${dep.version} into data range ${chosen.range_id}`,
        };
      }
      if (claimedRangeIds.has(chosen.range_id) || chosen.used_length !== 0 || chosen.catalog !== undefined) {
        return {
          ok: false,
          code: "range-occupied",
          message: `range ${chosen.range_id} is already occupied or claimed by another placement`,
        };
      }
      if (dep.bytes.length > chosen.capacity) {
        return {
          ok: false,
          code: "capacity-overflow",
          message: `dependency ${dep.id}@${dep.version} (${String(dep.bytes.length)} B) exceeds range ${chosen.range_id} capacity (${String(chosen.capacity)} B)`,
        };
      }
      claimedRangeIds.add(chosen.range_id);
      plan.push({ bundle: dep, range: chosen, reused: false });
      continue;
    }

    let autoChosen: RangeSpec | null = null;
    for (let ri = 0; ri < projectRanges.length; ri++) {
      const r = projectRanges[ri]!;
      if (
        claimedRangeIds.has(r.range_id) ||
        reservedExplicitRanges.has(r.range_id) ||
        r.kind === "data" ||
        r.catalog !== undefined ||
        r.used_length !== 0 ||
        r.capacity < dep.bytes.length
      ) {
        continue;
      }
      autoChosen = r;
      break;
    }
    if (autoChosen === null) {
      return {
        ok: false,
        code: "capacity-overflow",
        message:
          `no empty code range with capacity >= ${String(dep.bytes.length)} B is available for dependency ` +
          `${dep.id}@${dep.version}; add a range with 'zero project-range' or map one with --dep-range`,
      };
    }
    claimedRangeIds.add(autoChosen.range_id);
    plan.push({ bundle: dep, range: autoChosen, reused: false });
  }

  return { ok: true, plan };
}
