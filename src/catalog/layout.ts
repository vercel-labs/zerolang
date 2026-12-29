/**
 * Catalog area-layout helpers:
 *   - Nested bundle-arch layout: `catalog/<area>/<name>@<version>/<arch>/` where `<arch>` is one of
 *     `x86_64`, `arm64`, `wasm32`, or `wasm64`, with arch-neutral shared files directly under the
 *     bundle folder `catalog/<area>/<name>@<version>/` (`intent.md`, `tests/*`, `spec.json`, `specs/*`, `docs/*`).
 *   - Legacy flat fallback: `catalog/<domain>/<name>@<version>/` for custom/external fixtures.
 *   - Layout guards: forbids top-level `catalog/*-arm64` / `catalog/*-wasm` folders AND forbids
 *     architecture folders directly under an area (`catalog/<area>/{x86_64,arm64,wasm32,wasm64}/`).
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
 * Lists any forbidden architecture folders placed directly under an area directory
 * (e.g. `core/x86_64`, `sys/arm64`, `wasm/wasm32`), sorted deterministically.
 * Arch folders must live inside each bundle (`catalog/<area>/<bundle>@<ver>/<arch>/`).
 */
export function findForbiddenCatalogAreaArchDirs(catalogDir: string): string[] {
  const abs = resolve(catalogDir);
  if (!existsSync(abs)) return [];
  let areas: string[];
  try {
    areas = readdirSync(abs).sort();
  } catch {
    return [];
  }
  const forbidden: string[] = [];
  for (let i = 0; i < areas.length; i++) {
    const area = areas[i]!;
    if (area.startsWith(".")) continue;
    const areaPath = join(abs, area);
    let areaIsDir = false;
    try {
      const st = lstatSync(areaPath);
      areaIsDir = !st.isSymbolicLink() && st.isDirectory();
    } catch {
      continue;
    }
    if (!areaIsDir) continue;
    let children: string[];
    try {
      children = readdirSync(areaPath).sort();
    } catch {
      continue;
    }
    for (let j = 0; j < children.length; j++) {
      const child = children[j]!;
      if (!isAreaArchDirName(child)) continue;
      const childPath = join(areaPath, child);
      let childIsDir = false;
      try {
        const cst = lstatSync(childPath);
        childIsDir = cst.isDirectory();
      } catch {
        continue;
      }
      if (childIsDir) {
        forbidden.push(`${area}/${child}`);
      }
    }
  }
  return forbidden;
}

/**
 * Lists any forbidden `aarch64` directory names anywhere under `catalogDir` (the catalog uses
 * `arm64` uniformly for folder names, never `aarch64`), sorted deterministically.
 */
export function findForbiddenCatalogAarch64Dirs(catalogDir: string): string[] {
  const abs = resolve(catalogDir);
  if (!existsSync(abs)) return [];
  const forbidden: string[] = [];
  const stack: { readonly dir: string; readonly rel: string }[] = [{ dir: abs, rel: "" }];
  while (stack.length > 0) {
    const frame = stack.pop()!;
    let entries: string[];
    try {
      entries = readdirSync(frame.dir).sort();
    } catch {
      continue;
    }
    for (let i = 0; i < entries.length; i++) {
      const name = entries[i]!;
      if (name.startsWith(".")) continue;
      const full = join(frame.dir, name);
      let isDir = false;
      try {
        const st = lstatSync(full);
        isDir = !st.isSymbolicLink() && st.isDirectory();
      } catch {
        continue;
      }
      if (!isDir) continue;
      const rel = frame.rel.length > 0 ? `${frame.rel}/${name}` : name;
      if (name === "aarch64") {
        forbidden.push(rel);
      } else {
        stack.push({ dir: full, rel });
      }
    }
  }
  forbidden.sort();
  return forbidden;
}

export type V3BundleContext = {
  readonly bundleRoot: string;
  readonly archKey: string;
  readonly manifestPath: string;
};

/**
 * If `dirPath` points to an arch subfolder (`.../<name>@<ver>/<arch>`) of a unified
 * `zerolang-manifest-v3` bundle whose `manifest.json` lives at the bundle root
 * (`.../<name>@<ver>/manifest.json`), returns that context. Otherwise `null`.
 */
export function resolveV3BundleContext(dirPath: string): V3BundleContext | null {
  const abs = resolve(dirPath);
  const archKey = basename(abs);
  if (!isAreaArchDirName(archKey)) return null;
  if (!existsSync(abs)) return null;
  const bundleRoot = dirname(abs);
  if (bundleRoot === abs) return null;
  if (basename(bundleRoot).indexOf("@") <= 0) return null;
  if (hasManifestEntry(abs)) return null;
  const rootManifest = join(bundleRoot, "manifest.json");
  try {
    lstatSync(rootManifest);
  } catch {
    return null;
  }
  // Confirm parent manifest is a v3 multi-arch manifest (not a legacy flat v1/v2 bundle with x86_64/code.hex).
  const parsed = readManifestJsonObjectSafely(bundleRoot);
  if (parsed === null) {
    // Still return v3 context if parent manifest exists and is hostile (e.g. symlink/FIFO/oversized)
    // and this subdir does not look like a legacy flat `x86_64/code.hex` without v3 structure.
    if (existsSync(join(bundleRoot, "contract.json"))) return null;
    return { bundleRoot, archKey, manifestPath: rootManifest };
  }
  if (asString(objGet(parsed, "schema")) !== "zerolang-manifest-v3") {
    return null;
  }
  return { bundleRoot, archKey, manifestPath: rootManifest };
}

/**
 * If `bundleDir` follows the nested bundle-arch layout `.../<area>/<name>@<version>/<arch>`,
 * returns its parent shared bundle directory `.../<area>/<name>@<version>`. Otherwise `null`.
 */
export function bundleSharedDir(bundleDir: string): string | null {
  const abs = resolve(bundleDir);
  const archName = basename(abs);
  if (!isAreaArchDirName(archName)) return null;
  const parentDir = dirname(abs);
  if (parentDir === abs) return null;
  const bundleName = basename(parentDir);
  if (bundleName.indexOf("@") <= 0) return null;
  return parentDir;
}

/**
 * Relative bundle paths permitted to fall back from `catalog/<area>/<name>@<ver>/<arch>/`
 * to the parent shared bundle directory `catalog/<area>/<name>@<ver>/`.
 *
 * Strictly limited to arch-neutral intent, specs, tests, and docs; never allows per-arch manifests,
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
    relPath.startsWith("tests/") ||
    relPath.startsWith("docs/")
  );
}

function readV3ManifestArchFileSetSafely(bundleRoot: string, archKey: string): Set<string> | null {
  const obj = readManifestJsonObjectSafely(bundleRoot);
  if (obj === null) return null;
  if (asString(objGet(obj, "schema")) !== "zerolang-manifest-v3") return null;
  const archesObj = asObj(objGet(obj, "arches"));
  if (archesObj === null) return null;
  const archEntry = asObj(objGet(archesObj, archKey));
  if (archEntry === null) return null;
  const filesObj = asObj(objGet(archEntry, "files"));
  if (filesObj === null) return null;
  const out = new Set<string>();
  for (let i = 0; i < filesObj.keys.length; i++) {
    out.add(filesObj.keys[i]!);
  }
  return out;
}

/**
 * Resolves the on-disk path of a bundle relative file using one canonical rule shared by
 * validators and readers:
 * - For unified `zerolang-manifest-v3` bundles (`<area>/<name>@<ver>/<arch>`), a file
 *   resolves ONLY if its exact path is listed in `arches.<arch>.files` (rejecting any
 *   unsealed arch-local override or unsealed bundle-root file fail-closed).
 * - For legacy v1/v2 bundles, checks `bundleDir/<relPath>` first and falls back to
 *   `bundleSharedDir(bundleDir)` only when `bundleDir/<relPath>` is ENOENT and `relPath`
 *   is shareable.
 */
export function resolveBundleFileOnDisk(
  bundleDir: string,
  relPath: string,
): { readonly path: string; readonly shared: boolean } | null {
  const v3Ctx = resolveV3BundleContext(bundleDir);
  if (v3Ctx !== null) {
    const sealed = readV3ManifestArchFileSetSafely(v3Ctx.bundleRoot, v3Ctx.archKey);
    if (sealed === null) return null;
    const archRel = `${v3Ctx.archKey}/${relPath}`;
    const hasArch = sealed.has(archRel);
    const hasRoot = isShareableBundleRelPath(relPath) && sealed.has(relPath);
    // Fail closed if a malformed manifest lists both shared and arch-local paths.
    if (hasArch && hasRoot) return null;
    if (hasArch) {
      const archPath = join(v3Ctx.bundleRoot, archRel);
      try {
        lstatSync(archPath);
        return { path: archPath, shared: false };
      } catch {
        return null;
      }
    }
    if (hasRoot) {
      const rootPath = join(v3Ctx.bundleRoot, relPath);
      try {
        lstatSync(rootPath);
        return { path: rootPath, shared: true };
      } catch {
        return null;
      }
    }
    return null;
  }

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
      { path: join(catalogDir, area, bundleName, "arm64"), kind: "primary" },
      { path: join(catalogDir, dom, bundleName), kind: "legacy" },
    ];
  }
  if (dom.endsWith("-wasm") && dom.length > 5) {
    const area = dom.slice(0, dom.length - 5);
    return [
      { path: join(catalogDir, area, bundleName, "wasm32"), kind: "primary" },
      { path: join(catalogDir, area, bundleName, "wasm64"), kind: "cross_arch" },
      { path: join(catalogDir, dom, bundleName), kind: "legacy" },
    ];
  }
  if (dom === "wasm") {
    return [
      { path: join(catalogDir, "wasm", bundleName, "wasm32"), kind: "primary" },
      { path: join(catalogDir, "wasm", bundleName, "wasm64"), kind: "cross_arch" },
      { path: join(catalogDir, "wasm", bundleName, "x86_64"), kind: "cross_arch" },
      { path: join(catalogDir, "wasm", bundleName, "arm64"), kind: "cross_arch" },
      { path: join(catalogDir, "wasm", bundleName), kind: "legacy" },
    ];
  }
  return [
    { path: join(catalogDir, dom, bundleName, "x86_64"), kind: "primary" },
    { path: join(catalogDir, dom, bundleName, "arm64"), kind: "cross_arch" },
    { path: join(catalogDir, dom, bundleName, "wasm32"), kind: "cross_arch" },
    { path: join(catalogDir, dom, bundleName, "wasm64"), kind: "cross_arch" },
    { path: join(catalogDir, dom, bundleName), kind: "legacy" },
  ];
}

function bundleContainerHasArchSubdir(bundlePath: string): boolean {
  const v3Arches = readV3ManifestArchesSafely(bundlePath);
  if (v3Arches !== null && v3Arches.size > 0) return true;
  for (let i = 0; i < CATALOG_AREA_ARCH_DIRS.length; i++) {
    const sub = join(bundlePath, CATALOG_AREA_ARCH_DIRS[i]!);
    try {
      if (lstatSync(sub).isDirectory() && hasManifestEntry(sub)) return true;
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

function readManifestJsonObjectSafely(bundleDir: string): ReturnType<typeof asObj> {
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
    return asObj(parsed.value);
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

function readV3ManifestArchesSafely(bundleRoot: string): Map<string, string> | null {
  const obj = readManifestJsonObjectSafely(bundleRoot);
  if (obj === null) return null;
  if (asString(objGet(obj, "schema")) !== "zerolang-manifest-v3") return null;
  const archesObj = asObj(objGet(obj, "arches"));
  if (archesObj === null) return new Map<string, string>();
  const out = new Map<string, string>();
  for (let i = 0; i < archesObj.keys.length; i++) {
    const k = archesObj.keys[i]!;
    const entry = asObj(archesObj.values[i] ?? null);
    const id = entry !== null ? asString(objGet(entry, "id")) : null;
    if (id !== null) out.set(k, id);
  }
  return out;
}

function readManifestIdSafely(bundleDir: string): string | null {
  const v3 = resolveV3BundleContext(bundleDir);
  if (v3 !== null) {
    const arches = readV3ManifestArchesSafely(v3.bundleRoot);
    return arches !== null ? (arches.get(v3.archKey) ?? null) : null;
  }
  const obj = readManifestJsonObjectSafely(bundleDir);
  if (obj === null) return null;
  return asString(objGet(obj, "id"));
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
      if (hasManifestEntry(cand.path)) {
        return cand.path;
      }
      // Unified v3 bundle: parent `<bundle>@<ver>/manifest.json` lists this arch.
      const v3Arches = readV3ManifestArchesSafely(dirname(cand.path));
      if (v3Arches !== null) {
        const archKey = basename(cand.path);
        if (v3Arches.has(archKey)) {
          return cand.path;
        }
        continue;
      }
      // Do not confuse a legacy flat bundle's `x86_64/` code folder (`<bundle>/manifest.json` +
      // `<bundle>/x86_64/code.hex`) with a nested `<bundle>/x86_64/` bundle directory.
      if (hasManifestEntry(dirname(cand.path))) {
        continue;
      }
      if (existsSync(join(cand.path, "code.hex"))) {
        continue;
      }
      return cand.path;
    }
    if (cand.kind === "cross_arch") {
      const mId = readManifestIdSafely(cand.path);
      if (mId === id) {
        return cand.path;
      }
      continue;
    }
    // Legacy flat candidate: never return a unified v3 bundle container (whose manifest.json holds
    // `arches` or whose arch subfolders hold `code.hex` without a root `contract.json`).
    if (readV3ManifestArchesSafely(cand.path) !== null) {
      continue;
    }
    let hasArchCodeSubdir = false;
    for (let ai = 0; ai < CATALOG_AREA_ARCH_DIRS.length; ai++) {
      if (existsSync(join(cand.path, CATALOG_AREA_ARCH_DIRS[ai]!, "code.hex"))) {
        hasArchCodeSubdir = true;
        break;
      }
    }
    if (hasArchCodeSubdir && !existsSync(join(cand.path, "contract.json"))) {
      continue;
    }
    try {
      lstatSync(join(cand.path, "manifest.json"));
      return cand.path;
    } catch {
      if (!bundleContainerHasArchSubdir(cand.path)) {
        return cand.path;
      }
    }
  }
  return null;
}

/**
 * Enumerates every sealed bundle directory under `catalogDir` in deterministic order,
 * supporting `catalog/<area>/<name>@<ver>/<arch>/manifest.json` and legacy flat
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
      if (child.startsWith(".") || child.indexOf("@") <= 0) continue;
      const childPath = join(areaPath, child);
      let childSt: ReturnType<typeof lstatSync>;
      try {
        childSt = lstatSync(childPath);
      } catch {
        continue;
      }
      if (childSt.isSymbolicLink() || !childSt.isDirectory()) continue;

      const v3Arches = readV3ManifestArchesSafely(childPath);
      if (v3Arches !== null) {
        const archKeys = [...v3Arches.keys()].sort();
        for (let si = 0; si < archKeys.length; si++) {
          const sub = archKeys[si]!;
          if (!isAreaArchDirName(sub)) continue;
          const bdir = join(childPath, sub);
          let bSt: ReturnType<typeof lstatSync>;
          try {
            bSt = lstatSync(bdir);
          } catch {
            continue;
          }
          if (bSt.isSymbolicLink() || !bSt.isDirectory()) continue;
          out.push({
            area,
            archDir: sub,
            bundleName: child,
            relDir: `${area}/${child}/${sub}`,
            absDir: bdir,
          });
        }
        continue;
      }

      if (hasManifestEntry(childPath)) {
        // Check if childPath has a hostile/unreadable v3-style manifest with arch subdirs (e.g. symlink/FIFO/oversized).
        let emittedHostileV3 = false;
        if (!existsSync(join(childPath, "contract.json"))) {
          let subDirs: string[] = [];
          try {
            subDirs = readdirSync(childPath).sort();
          } catch {
            subDirs = [];
          }
          for (let si = 0; si < subDirs.length; si++) {
            const sub = subDirs[si]!;
            if (!isAreaArchDirName(sub)) continue;
            const bdir = join(childPath, sub);
            try {
              const bSt = lstatSync(bdir);
              if (!bSt.isSymbolicLink() && bSt.isDirectory() && existsSync(join(bdir, "code.hex"))) {
                out.push({
                  area,
                  archDir: sub,
                  bundleName: child,
                  relDir: `${area}/${child}/${sub}`,
                  absDir: bdir,
                });
                emittedHostileV3 = true;
              }
            } catch {
              continue;
            }
          }
        }
        if (!emittedHostileV3) {
          out.push({
            area,
            archDir: null,
            bundleName: child,
            relDir: `${area}/${child}`,
            absDir: childPath,
          });
        }
      }

      let subEntries: string[];
      try {
        subEntries = readdirSync(childPath).sort();
      } catch {
        continue;
      }
      for (let si = 0; si < subEntries.length; si++) {
        const sub = subEntries[si]!;
        if (!isAreaArchDirName(sub)) continue;
        const bdir = join(childPath, sub);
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
          archDir: sub,
          bundleName: child,
          relDir: `${area}/${child}/${sub}`,
          absDir: bdir,
        });
      }
    }
  }
  out.sort((a, b) => (a.relDir < b.relDir ? -1 : a.relDir > b.relDir ? 1 : 0));
  return out;
}
