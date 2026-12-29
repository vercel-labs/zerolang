/**
 * Catalog area-layout helpers:
 *   - Area folder layout: `catalog/<area>/<arch>/<name>@<version>/` where `<arch>` is one of
 *     `x86_64`, `arm64`, `wasm32`, or `wasm64`, with optional byte-identical shared files under
 *     `catalog/<area>/<name>@<version>/` (`intent.md`, `tests/*`, `spec.json`, `specs/*`).
 *   - Legacy flat fallback: `catalog/<domain>/<name>@<version>/` for custom/external fixtures.
 *   - Top-level arch-suffix guard: forbids new top-level `catalog/*-arm64` or `catalog/*-wasm` folders.
 *
 * Uses closed `JsonValue` parsing so everything stays in the `scriptc --strict` static subset.
 */
import { closeSync, constants, existsSync, fstatSync, lstatSync, openSync, readdirSync, readSync, realpathSync } from "node:fs";
import { basename, dirname, join, resolve, sep } from "node:path";

import { MAX_JSON_CHARS, asObj, asString, objGet, parseJson } from "./json.ts";

const LAYOUT_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const LAYOUT_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const LAYOUT_READ_FLAGS: number = constants.O_RDONLY | LAYOUT_NOFOLLOW_FLAG | LAYOUT_NONBLOCK_FLAG;

export const CATALOG_AREA_ARCH_DIRS: readonly string[] = [
  "x86_64",
  "arm64",
  "wasm32",
  "wasm64",
];

export type CatalogBundleCandidateKind = "primary" | "cross_arch" | "legacy";

export type CatalogBundleCandidate = {
  readonly path: string;
  readonly kind: CatalogBundleCandidateKind;
};

export type DiscoveredBundleDir = {
  readonly area: string;
  readonly archDir: string | null;
  readonly bundleName: string;
  readonly relDir: string;
  readonly absDir: string;
};

export function isAreaArchDirName(name: string): boolean {
  return (
    name === "x86_64" ||
    name === "arm64" ||
    name === "wasm32" ||
    name === "wasm64"
  );
}

/**
 * Returns true if a top-level `catalog/` folder name uses a forbidden legacy arch suffix
 * such as `-arm64` or `-wasm`.
 */
export function isForbiddenCatalogArchTopDir(name: string): boolean {
  return (
    name.endsWith("-arm64") ||
    name.endsWith("-wasm") ||
    name.endsWith("-wasm32") ||
    name.endsWith("-wasm64") ||
    name.endsWith("-x86_64") ||
    name.endsWith("-aarch64")
  );
}

/**
 * Lists any forbidden top-level architecture-suffixed folders (e.g. `audio-arm64`, `buf-wasm`)
 * directly under `catalogDir`, sorted deterministically.
 */
export function findForbiddenCatalogTopDirs(catalogDir: string): string[] {
  const abs = resolve(catalogDir);
  if (!existsSync(abs)) return [];
  let entries: string[];
  try {
    entries = readdirSync(abs).sort();
  } catch {
    return [];
  }
  const forbidden: string[] = [];
  for (let i = 0; i < entries.length; i++) {
    const name = entries[i]!;
    if (name.startsWith(".")) continue;
    const full = join(abs, name);
    let isDir = false;
    try {
      const st = lstatSync(full);
      isDir = st.isDirectory();
    } catch {
      continue;
    }
    if (isDir && isForbiddenCatalogArchTopDir(name)) {
      forbidden.push(name);
    }
  }
  return forbidden;
}

/**
 * If `bundleDir` follows the area-arch layout `.../<area>/<arch>/<name>@<version>`,
 * returns the companion shared directory `.../<area>/<name>@<version>`. Otherwise `null`.
 */
export function bundleSharedDir(bundleDir: string): string | null {
  const abs = resolve(bundleDir);
  const bundleName = basename(abs);
  if (bundleName.indexOf("@") <= 0) return null;
  const archParent = dirname(abs);
  const archName = basename(archParent);
  if (!isAreaArchDirName(archName)) return null;
  const areaDir = dirname(archParent);
  if (areaDir === archParent) return null;
  return join(areaDir, bundleName);
}

/**
 * Relative bundle paths permitted to fall back from `catalog/<area>/<arch>/<name>@<ver>/`
 * to the companion shared directory `catalog/<area>/<name>@<ver>/`.
 *
 * Strictly limited to arch-neutral intent, specs, and tests; never allows per-arch manifests,
 * contracts, deps, machine code, rodata, or proof hints to resolve from the shared directory.
 */
export function isShareableBundleRelPath(relPath: string): boolean {
  if (
    relPath.length === 0 ||
    relPath.startsWith("/") ||
    relPath.indexOf("..") >= 0 ||
    relPath.indexOf("\\") >= 0
  ) {
    return false;
  }
  return (
    relPath === "intent.md" ||
    relPath === "spec.json" ||
    relPath.startsWith("specs/") ||
    relPath.startsWith("tests/")
  );
}

/**
 * Resolves the on-disk path of a bundle relative file, checking `bundleDir` first and
 * falling back to `bundleSharedDir(bundleDir)` only when `bundleDir/<relPath>` is ENOENT
 * and `relPath` is a shareable path.
 */
export function resolveBundleFileOnDisk(
  bundleDir: string,
  relPath: string,
): { readonly path: string; readonly shared: boolean } | null {
  const localPath = join(bundleDir, relPath);
  try {
    lstatSync(localPath);
    return { path: localPath, shared: false };
  } catch (err) {
    if ((err as Error).message.indexOf("ENOENT") < 0) {
      return { path: localPath, shared: false };
    }
  }
  if (!isShareableBundleRelPath(relPath)) {
    return null;
  }
  const sharedDir = bundleSharedDir(bundleDir);
  if (sharedDir === null) return null;
  const sharedPath = join(sharedDir, relPath);
  try {
    lstatSync(sharedPath);
    return { path: sharedPath, shared: true };
  } catch {
    return null;
  }
}

/**
 * Returns ordered candidate on-disk directories for a catalog bundle `(id, version)`.
 * Preserves existing bundle IDs (`<area>/<name>`, `<area>-arm64/<name>`, `<area>-wasm/<name>`)
 * under the area-arch layout while retaining legacy flat lookup as a final fallback.
 */
export function catalogBundleDirCandidates(
  catalogDir: string,
  id: string,
  version: string,
): CatalogBundleCandidate[] {
  const slash = id.indexOf("/");
  if (slash <= 0 || slash === id.length - 1) {
    return [{ path: join(catalogDir, `${id}@${version}`), kind: "legacy" }];
  }
  const dom = id.slice(0, slash);
  const name = id.slice(slash + 1);
  const bundleName = `${name}@${version}`;
  if (dom.endsWith("-arm64") && dom.length > 6) {
    const area = dom.slice(0, dom.length - 6);
    return [
      { path: join(catalogDir, area, "arm64", bundleName), kind: "primary" },
      { path: join(catalogDir, dom, bundleName), kind: "legacy" },
    ];
  }
  if (dom.endsWith("-wasm") && dom.length > 5) {
    const area = dom.slice(0, dom.length - 5);
    return [
      { path: join(catalogDir, area, "wasm32", bundleName), kind: "primary" },
      { path: join(catalogDir, area, "wasm64", bundleName), kind: "cross_arch" },
      { path: join(catalogDir, dom, bundleName), kind: "legacy" },
    ];
  }
  if (dom === "wasm") {
    return [
      { path: join(catalogDir, "wasm", "wasm32", bundleName), kind: "primary" },
      { path: join(catalogDir, "wasm", "wasm64", bundleName), kind: "cross_arch" },
      { path: join(catalogDir, "wasm", "x86_64", bundleName), kind: "cross_arch" },
      { path: join(catalogDir, "wasm", "arm64", bundleName), kind: "cross_arch" },
      { path: join(catalogDir, "wasm", bundleName), kind: "legacy" },
    ];
  }
  return [
    { path: join(catalogDir, dom, "x86_64", bundleName), kind: "primary" },
    { path: join(catalogDir, dom, "arm64", bundleName), kind: "cross_arch" },
    { path: join(catalogDir, dom, "wasm32", bundleName), kind: "cross_arch" },
    { path: join(catalogDir, dom, "wasm64", bundleName), kind: "cross_arch" },
    { path: join(catalogDir, dom, bundleName), kind: "legacy" },
  ];
}

function areaHasArchSubdir(areaPath: string): boolean {
  for (let i = 0; i < CATALOG_AREA_ARCH_DIRS.length; i++) {
    const sub = join(areaPath, CATALOG_AREA_ARCH_DIRS[i]!);
    try {
      if (lstatSync(sub).isDirectory()) return true;
    } catch {
      continue;
    }
  }
  return false;
}

function hasManifestEntry(bundleDir: string): boolean {
  try {
    lstatSync(join(bundleDir, "manifest.json"));
    return true;
  } catch {
    return false;
  }
}

function readManifestIdSafely(bundleDir: string): string | null {
  const mPath = join(bundleDir, "manifest.json");
  let fd = -1;
  try {
    const dirSt = lstatSync(bundleDir);
    if (dirSt.isSymbolicLink() || !dirSt.isDirectory()) return null;
    const rootReal = realpathSync(bundleDir);
    const st = lstatSync(mPath);
    if (st.isSymbolicLink() || !st.isFile() || st.size > MAX_JSON_CHARS) return null;
    const resolved = realpathSync(mPath);
    const prefix = rootReal.endsWith(sep) ? rootReal : rootReal + sep;
    if (!resolved.startsWith(prefix)) return null;
    fd = openSync(resolved, LAYOUT_READ_FLAGS);
    const fst = fstatSync(fd);
    if (!fst.isFile() || fst.size > MAX_JSON_CHARS) return null;
    const chunks: Buffer[] = [];
    const scratch = Buffer.allocUnsafe(65536);
    let total = 0;
    while (true) {
      const n = readSync(fd, scratch, 0, scratch.length, null);
      if (n <= 0) break;
      total += n;
      if (total > MAX_JSON_CHARS) return null;
      chunks.push(Buffer.from(scratch.subarray(0, n)));
    }
    const parsed = parseJson(Buffer.concat(chunks, total).toString("utf8"));
    if (!parsed.ok) return null;
    const obj = asObj(parsed.value);
    if (obj === null) return null;
    return asString(objGet(obj, "id"));
  } catch {
    return null;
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

/**
 * Resolves the on-disk bundle directory for `(id, version)` under `catalogDir`.
 * Avoids confusing a shared-files-only directory (`catalog/<area>/<name>@<ver>/` without
 * `manifest.json`) with a legacy flat bundle directory.
 */
export function resolveCatalogBundleDir(
  catalogDir: string,
  id: string,
  version: string,
): string | null {
  const candidates = catalogBundleDirCandidates(catalogDir, id, version);
  const slash = id.indexOf("/");
  const dom = slash > 0 ? id.slice(0, slash) : "";

  for (let i = 0; i < candidates.length; i++) {
    const cand = candidates[i]!;
    let st: ReturnType<typeof lstatSync>;
    try {
      st = lstatSync(cand.path);
    } catch {
      continue;
    }
    if (st.isSymbolicLink()) {
      // Return symlink candidates so downstream trust checks refuse them fail-closed.
      return cand.path;
    }
    if (!st.isDirectory()) continue;

    if (cand.kind === "primary") {
      return cand.path;
    }
    if (cand.kind === "cross_arch") {
      const mId = readManifestIdSafely(cand.path);
      if (mId === id) {
        return cand.path;
      }
      continue;
    }
    // Legacy flat candidate: accept if it holds a manifest.json or if the parent area has no
    // arch subdirectories (so legacy broken-bundle fixtures still surface their validation error).
    try {
      lstatSync(join(cand.path, "manifest.json"));
      return cand.path;
    } catch {
      if (dom.length > 0 && !areaHasArchSubdir(join(catalogDir, dom))) {
        return cand.path;
      }
    }
  }
  return null;
}

/**
 * Enumerates every sealed bundle directory under `catalogDir` in deterministic order,
 * supporting both `catalog/<area>/<arch>/<name>@<ver>/manifest.json` and legacy
 * `catalog/<domain>/<name>@<ver>/manifest.json`.
 */
export function discoverCatalogBundleDirs(catalogDir: string): DiscoveredBundleDir[] {
  const absCat = resolve(catalogDir);
  if (!existsSync(absCat)) return [];
  let areas: string[];
  try {
    areas = readdirSync(absCat).sort();
  } catch {
    return [];
  }
  const out: DiscoveredBundleDir[] = [];
  for (let ai = 0; ai < areas.length; ai++) {
    const area = areas[ai]!;
    if (area.startsWith(".")) continue;
    const areaPath = join(absCat, area);
    let areaSt: ReturnType<typeof lstatSync>;
    try {
      areaSt = lstatSync(areaPath);
    } catch {
      continue;
    }
    if (areaSt.isSymbolicLink() || !areaSt.isDirectory()) continue;

    let children: string[];
    try {
      children = readdirSync(areaPath).sort();
    } catch {
      continue;
    }
    for (let ci = 0; ci < children.length; ci++) {
      const child = children[ci]!;
      if (child.startsWith(".")) continue;
      const childPath = join(areaPath, child);
      let childSt: ReturnType<typeof lstatSync>;
      try {
        childSt = lstatSync(childPath);
      } catch {
        continue;
      }
      if (childSt.isSymbolicLink() || !childSt.isDirectory()) continue;

      if (isAreaArchDirName(child)) {
        let bundles: string[];
        try {
          bundles = readdirSync(childPath).sort();
        } catch {
          continue;
        }
        for (let bi = 0; bi < bundles.length; bi++) {
          const bname = bundles[bi]!;
          if (bname.indexOf("@") <= 0) continue;
          const bdir = join(childPath, bname);
          let bSt: ReturnType<typeof lstatSync>;
          try {
            bSt = lstatSync(bdir);
          } catch {
            continue;
          }
          if (bSt.isSymbolicLink() || !bSt.isDirectory()) continue;
          if (!hasManifestEntry(bdir)) continue;
          out.push({
            area,
            archDir: child,
            bundleName: bname,
            relDir: `${area}/${child}/${bname}`,
            absDir: bdir,
          });
        }
      } else if (child.indexOf("@") > 0) {
        if (!hasManifestEntry(childPath)) continue;
        out.push({
          area,
          archDir: null,
          bundleName: child,
          relDir: `${area}/${child}`,
          absDir: childPath,
        });
      }
    }
  }
  out.sort((a, b) => (a.relDir < b.relDir ? -1 : a.relDir > b.relDir ? 1 : 0));
  return out;
}
