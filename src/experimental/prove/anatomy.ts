/**
 * Folder-anatomy discovery for `zerolang` catalog items and whole programs:
 *
 *   <root>/
 *     manifest.json                 (zerolang-manifest-v2 with `kind`, or legacy v1)
 *     intent.md                     (freeform prose, never parsed)
 *     spec.json | specs/<name>.spec.json
 *     contract.json | contracts/<name>.json
 *     src/<arch>/<name>.hex         (or legacy <arch>/code.hex)
 *     proof/<arch>/<name>.proof.json | proof/<arch>/proof.json | <arch>/proof.json
 *     tests/public.json | tests/*.test.ts | tests/test_*.py
 *
 * Every discovered file is verified to be a non-symlink regular file strictly contained
 * inside `<root>` so an untrusted bundle can never escape via symlinks or `..`.
 */
import { closeSync, constants, existsSync, fstatSync, lstatSync, openSync, readdirSync, readSync, realpathSync } from "node:fs";
import { basename, dirname, join, resolve, sep } from "node:path";

import { type AnatomyArch } from "../../arch/targets.ts";
import { MAX_JSON_CHARS, parseJson } from "../../catalog/json.ts";
import { bundleSharedDir, resolveBundleFileOnDisk, resolveV3BundleContext } from "../../catalog/layout.ts";
import { validateManifest, validateV3ArchManifest, type CatalogItemKind } from "../../catalog/schema.ts";

export type { AnatomyArch };

export type AnatomyDiscoveryInput = {
  dir: string | null;
  hexPath: string | null;
  specPath: string | null;
  contractPath: string | null;
  hintsPath: string | null;
  arch: string | null;
  routine: string | null;
};

export type AnatomyDiscoveryResult =
  | {
      ok: true;
      anatomyRoot: string | null;
      manifestKind: CatalogItemKind | null;
      arch: AnatomyArch;
      routine: string | null;
      hexPath: string;
      specPath: string;
      contractPath: string | null;
      hintsPath: string | null;
      autoDiscoveredHints: boolean;
    }
  | {
      ok: false;
      code: string;
      message: string;
    };

function normalizeArch(raw: string | null): AnatomyArch | null {
  if (raw === null || raw.length === 0 || raw === "x86_64" || raw === "linux-x86_64" || raw === "x64") return "x86_64";
  if (raw === "aarch64" || raw === "arm64" || raw === "linux-aarch64") return "aarch64";
  if (raw === "wasm32-threads" || raw === "wasm32-core-threads" || raw === "wasm32-browser-threads") return "wasm32-threads";
  if (raw === "wasm64-threads" || raw === "wasm64-core-threads" || raw === "wasm64-browser-threads") return "wasm64-threads";
  if (raw === "wasm32" || raw === "wasm" || raw === "wasm32-browser" || raw === "wasm32-core" || raw === "wasm32-wasi") return "wasm32";
  if (raw === "wasm64" || raw === "wasm64-core" || raw === "wasm64-wasi" || raw === "wasm64-browser") return "wasm64";
  return null;
}

function isWasmAnatomyArch(arch: AnatomyArch): boolean {
  return arch === "wasm32" || arch === "wasm64" || arch === "wasm32-threads" || arch === "wasm64-threads";
}

function isContainedRegularFile(rootReal: string, candidate: string): boolean {
  if (!existsSync(candidate)) return false;
  let st;
  try {
    st = lstatSync(candidate);
  } catch {
    return false;
  }
  if (st.isSymbolicLink() || !st.isFile()) return false;
  let resolved: string;
  try {
    resolved = realpathSync(candidate);
  } catch {
    return false;
  }
  return resolved === rootReal || resolved.startsWith(rootReal + sep);
}

function isContainedDirectory(rootReal: string, candidate: string): boolean {
  if (!existsSync(candidate)) return false;
  let st;
  try {
    st = lstatSync(candidate);
  } catch {
    return false;
  }
  if (st.isSymbolicLink() || !st.isDirectory()) return false;
  let resolved: string;
  try {
    resolved = realpathSync(candidate);
  } catch {
    return false;
  }
  return resolved === rootReal || resolved.startsWith(rootReal + sep);
}

function isSafeRoutineName(name: string): boolean {
  return name.length > 0 && name.length <= 128 && /^[a-z0-9][a-z0-9._-]*$/.test(name) && name.indexOf("..") < 0;
}

const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const REGULAR_READ_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG | O_NOFOLLOW_FLAG;

function readBoundedManifestUtf8(filePath: string): { ok: true; text: string } | { ok: false; code: string; message: string } {
  let fd: number;
  try {
    fd = openSync(filePath, REGULAR_READ_FLAGS);
  } catch (err) {
    return { ok: false, code: "anatomy-read-error", message: `cannot open manifest.json: ${(err as Error).message}` };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, code: "anatomy-read-error", message: `manifest.json is not a regular file: ${filePath}` };
    }
    if (st.size > MAX_JSON_CHARS) {
      return {
        ok: false,
        code: "anatomy-manifest-too-large",
        message: `manifest.json size (${String(st.size)} bytes) exceeds ${String(MAX_JSON_CHARS)}-byte cap`,
      };
    }
    const chunks: Buffer[] = [];
    const chunkBuf = Buffer.alloc(65_536);
    let total = 0;
    while (true) {
      const n = readSync(fd, chunkBuf, 0, chunkBuf.length, null);
      if (n <= 0) break;
      total += n;
      if (total > MAX_JSON_CHARS) {
        return {
          ok: false,
          code: "anatomy-manifest-too-large",
          message: `manifest.json exceeds ${String(MAX_JSON_CHARS)}-byte cap`,
        };
      }
      chunks.push(Buffer.from(chunkBuf.subarray(0, n)));
    }
    return { ok: true, text: Buffer.concat(chunks, total).toString("utf8") };
  } catch (err) {
    return { ok: false, code: "anatomy-read-error", message: `cannot read manifest.json: ${(err as Error).message}` };
  } finally {
    try {
      closeSync(fd);
    } catch {
      // ignore close error
    }
  }
}

function readManifestKind(rootReal: string): { ok: true; kind: CatalogItemKind } | { ok: false; code: string; message: string } {
  const v3Ctx = resolveV3BundleContext(rootReal);
  if (v3Ctx !== null) {
    let parentReal: string;
    try {
      parentReal = realpathSync(v3Ctx.bundleRoot);
    } catch (err) {
      return { ok: false, code: "anatomy-read-error", message: (err as Error).message };
    }
    if (!isContainedRegularFile(parentReal, v3Ctx.manifestPath)) {
      return { ok: false, code: "anatomy-missing-manifest", message: `manifest.json not found in ${parentReal}` };
    }
    const bounded = readBoundedManifestUtf8(v3Ctx.manifestPath);
    if (!bounded.ok) return bounded;
    const parsed = parseJson(bounded.text);
    if (!parsed.ok) {
      return { ok: false, code: "anatomy-invalid-manifest", message: `invalid manifest.json: ${parsed.message}` };
    }
    const checked = validateV3ArchManifest(parsed.value, v3Ctx.archKey);
    if (!checked.ok) {
      const first = checked.errors[0];
      return {
        ok: false,
        code: "anatomy-invalid-manifest",
        message: first !== undefined ? `manifest.json (${first.path}): ${first.message}` : "manifest.json validation failed",
      };
    }
    return { ok: true, kind: checked.value.manifest.kind };
  }
  const mPath = join(rootReal, "manifest.json");
  if (!isContainedRegularFile(rootReal, mPath)) {
    return { ok: false, code: "anatomy-missing-manifest", message: `manifest.json not found in ${rootReal}` };
  }
  const bounded = readBoundedManifestUtf8(mPath);
  if (!bounded.ok) return bounded;
  const parsed = parseJson(bounded.text);
  if (!parsed.ok) {
    return { ok: false, code: "anatomy-invalid-manifest", message: `invalid manifest.json: ${parsed.message}` };
  }
  const checked = validateManifest(parsed.value);
  if (!checked.ok) {
    const first = checked.errors[0];
    return {
      ok: false,
      code: "anatomy-invalid-manifest",
      message: first !== undefined ? `manifest.json (${first.path}): ${first.message}` : "manifest.json validation failed",
    };
  }
  return { ok: true, kind: checked.value.kind };
}

function pickFirstContained(rootReal: string, relCandidates: readonly string[]): string | null {
  for (let i = 0; i < relCandidates.length; i++) {
    const full = join(rootReal, relCandidates[i] as string);
    if (isContainedRegularFile(rootReal, full)) return full;
  }
  return null;
}

function detectRootFromHex(hexPath: string): { rootReal: string; arch: AnatomyArch; routine: string } | null {
  let absHex: string;
  try {
    absHex = resolve(hexPath);
  } catch {
    return null;
  }
  const file = basename(absHex);
  if (!file.endsWith(".hex")) return null;
  const routine = file.slice(0, file.length - 4);
  const parent = dirname(absHex);
  const parentName = basename(parent);
  const arch = normalizeArch(parentName);
  if (arch === null) return null;

  // Flat nested per-arch catalog bundle: <area>/<bundle>@<ver>/<arch>/code.hex
  // Strictly requires a unified v3 bundle container (`<name>@<ver>/manifest.json` with schema v3)
  // so an arbitrary `src/x86_64/manifest.json` inside a project never matches.
  if (resolveV3BundleContext(parent) !== null) {
    try {
      const rootReal = realpathSync(parent);
      if (isContainedRegularFile(rootReal, absHex)) {
        return { rootReal, arch, routine };
      }
    } catch {
      return null;
    }
  }

  // Approved anatomy: <root>/src/<arch>/<routine>.hex
  const grandParent = dirname(parent);
  if (basename(grandParent) === "src") {
    const rootCand = dirname(grandParent);
    if (existsSync(join(rootCand, "manifest.json")) || existsSync(join(rootCand, "proof"))) {
      try {
        const rootReal = realpathSync(rootCand);
        if (isContainedRegularFile(rootReal, absHex)) {
          return { rootReal, arch, routine };
        }
      } catch {
        return null;
      }
    }
  }

  // Legacy catalog bundle: <root>/<arch>/code.hex
  if (existsSync(join(grandParent, "manifest.json")) || existsSync(join(grandParent, "proof"))) {
    try {
      const rootReal = realpathSync(grandParent);
      if (isContainedRegularFile(rootReal, absHex)) {
        return { rootReal, arch, routine };
      }
    } catch {
      return null;
    }
  }

  return null;
}

function discoverHintsPath(rootReal: string, arch: AnatomyArch, routine: string | null): string | null {
  const v3Ctx = resolveV3BundleContext(rootReal);
  if (v3Ctx !== null) {
    const resolved = resolveBundleFileOnDisk(rootReal, "proof.json");
    if (resolved === null) return null;
    try {
      const containerReal = realpathSync(v3Ctx.bundleRoot);
      if (isContainedRegularFile(containerReal, resolved.path)) {
        return realpathSync(resolved.path);
      }
    } catch {
      return null;
    }
    return null;
  }
  const candidates: string[] = [];
  if (routine !== null && isSafeRoutineName(routine)) {
    candidates.push(join("proof", arch, routine + ".proof.json"));
    candidates.push(join("proof", arch, routine + "." + arch + ".proof.json"));
  }
  candidates.push("proof.json");
  candidates.push(join("proof", arch, "proof.json"));
  candidates.push(join(arch, "proof.json"));
  return pickFirstContained(rootReal, candidates);
}

function discoverContractPath(rootReal: string, routine: string | null): string | null {
  if (resolveV3BundleContext(rootReal) !== null) {
    return rootReal;
  }
  const candidates: string[] = [];
  if (routine !== null && isSafeRoutineName(routine)) {
    candidates.push(join("contracts", routine + ".json"));
  }
  candidates.push("contract.json");
  return pickFirstContained(rootReal, candidates);
}

function discoverSpecPath(rootReal: string, arch: AnatomyArch, routine: string | null): string | null {
  const v3Ctx = resolveV3BundleContext(rootReal);
  if (v3Ctx !== null) {
    // Unified v3 bundles MUST resolve spec.json strictly through the manifest-bound
    // `resolveBundleFileOnDisk` rule so an unsealed `<arch>/spec.json` can never shadow
    // the sealed bundle-root `spec.json`.
    const resolved = resolveBundleFileOnDisk(rootReal, "spec.json");
    if (resolved === null) return null;
    try {
      const containerReal = realpathSync(v3Ctx.bundleRoot);
      if (isContainedRegularFile(containerReal, resolved.path)) {
        return realpathSync(resolved.path);
      }
    } catch {
      return null;
    }
    return null;
  }
  const candidates: string[] = [];
  if (routine !== null && isSafeRoutineName(routine)) {
    candidates.push(join("specs", routine + ".spec.json"));
    candidates.push(join("src", arch, routine + ".spec.json"));
  }
  candidates.push("spec.json");
  const local = pickFirstContained(rootReal, candidates);
  if (local !== null) return local;
  const sharedDir = bundleSharedDir(rootReal);
  if (sharedDir !== null) {
    try {
      const st = lstatSync(sharedDir);
      if (!st.isSymbolicLink() && st.isDirectory()) {
        const sharedReal = realpathSync(sharedDir);
        const sharedCandidates: string[] = [];
        if (routine !== null && isSafeRoutineName(routine)) {
          sharedCandidates.push(join("specs", routine + ".spec.json"));
        }
        sharedCandidates.push("spec.json");
        return pickFirstContained(sharedReal, sharedCandidates);
      }
    } catch {
      return null;
    }
  }
  return null;
}

export function discoverAnatomyProofTarget(input: AnatomyDiscoveryInput): AnatomyDiscoveryResult {
  const normArch = normalizeArch(input.arch);
  if (normArch === null) {
    return {
      ok: false,
      code: "usage",
      message: `--arch must be x86_64, aarch64, wasm32, wasm64, wasm32-threads, or wasm64-threads (got '${String(input.arch)}')`,
    };
  }

  if (input.routine !== null && input.routine.length > 0 && !isSafeRoutineName(input.routine)) {
    return { ok: false, code: "usage", message: `invalid --routine name '${input.routine}'` };
  }

  if (input.dir !== null && input.dir.length > 0) {
    let rootReal: string;
    try {
      const st = lstatSync(input.dir);
      if (st.isSymbolicLink() || !st.isDirectory()) {
        return { ok: false, code: "anatomy-invalid-dir", message: `--dir must be a non-symlink directory: ${input.dir}` };
      }
      rootReal = realpathSync(input.dir);
    } catch {
      return { ok: false, code: "anatomy-invalid-dir", message: `--dir directory does not exist: ${input.dir}` };
    }

    let manifestKind: CatalogItemKind | null = null;
    if (existsSync(join(rootReal, "manifest.json"))) {
      const mRes = readManifestKind(rootReal);
      if (!mRes.ok) return mRes;
      manifestKind = mRes.kind;
    }

    let routine = input.routine !== null && input.routine.length > 0 ? input.routine : null;
    let hexPath = input.hexPath;

    if (hexPath === null || hexPath.length === 0) {
      const srcArchDir = join(rootReal, "src", normArch);
      if (routine !== null) {
        hexPath = pickFirstContained(rootReal, [
          join("src", normArch, routine + ".hex"),
          join(normArch, routine + ".hex"),
        ]);
      } else if (isContainedDirectory(rootReal, srcArchDir)) {
        const hexFiles = readdirSync(srcArchDir)
          .filter((f) => f.endsWith(".hex"))
          .sort();
        if (hexFiles.length === 1) {
          const single = hexFiles[0] as string;
          const full = join(srcArchDir, single);
          if (isContainedRegularFile(rootReal, full)) {
            hexPath = full;
            routine = single.slice(0, single.length - 4);
          }
        } else if (hexFiles.length > 1) {
          return {
            ok: false,
            code: "anatomy-ambiguous-routine",
            message: `multiple .hex files found under src/${normArch}/ (${hexFiles.join(", ")}); pass --routine <name>`,
          };
        }
      }
      if (hexPath === null || hexPath.length === 0) {
        hexPath = pickFirstContained(rootReal, ["code.hex", join(normArch, "code.hex")]);
        if (hexPath !== null && routine === null) routine = "code";
      }
      if (hexPath === null || hexPath.length === 0) {
        return {
          ok: false,
          code: "anatomy-missing-hex",
          message: `no .hex source found for arch '${normArch}' in ${input.dir}`,
        };
      }
    } else if (routine === null) {
      const b = basename(hexPath);
      if (b.endsWith(".hex")) routine = b.slice(0, b.length - 4);
    }

    const specPath = input.specPath !== null && input.specPath.length > 0
      ? input.specPath
      : discoverSpecPath(rootReal, normArch, routine);
    if (specPath === null) {
      return {
        ok: false,
        code: "anatomy-missing-spec",
        message: `no spec.json found for routine '${routine ?? "default"}' in ${input.dir}`,
      };
    }

    const contractPath = input.contractPath !== null && input.contractPath.length > 0
      ? input.contractPath
      : isWasmAnatomyArch(normArch)
        ? null
        : discoverContractPath(rootReal, routine);
    const autoHints = input.hintsPath === null || input.hintsPath.length === 0
      ? discoverHintsPath(rootReal, normArch, routine)
      : null;
    const hintsPath = input.hintsPath !== null && input.hintsPath.length > 0 ? input.hintsPath : autoHints;

    return {
      ok: true,
      anatomyRoot: rootReal,
      manifestKind,
      arch: normArch,
      routine,
      hexPath,
      specPath,
      contractPath,
      hintsPath,
      autoDiscoveredHints: autoHints !== null,
    };
  }

  // Fallback: explicit `--hex` (still supports `proof/` and `contracts/` auto-discovery when `--hex` sits in an anatomy tree!)
  if (input.hexPath === null || input.hexPath.length === 0) {
    return { ok: false, code: "usage", message: "missing required --hex <path> (or --dir <path>)" };
  }

  const detected = detectRootFromHex(input.hexPath);
  let manifestKind: CatalogItemKind | null = null;
  let specPath = input.specPath;
  let contractPath = input.contractPath;
  let hintsPath = input.hintsPath;
  let autoDiscoveredHints = false;
  const effectiveArch: AnatomyArch = detected !== null ? detected.arch : normArch;
  const effectiveRoutine: string | null = input.routine ?? (detected !== null ? detected.routine : null);

  if (detected !== null) {
    if (existsSync(join(detected.rootReal, "manifest.json"))) {
      const mRes = readManifestKind(detected.rootReal);
      if (mRes.ok) manifestKind = mRes.kind;
    }
    if (specPath === null || specPath.length === 0) {
      specPath = discoverSpecPath(detected.rootReal, detected.arch, effectiveRoutine);
    }
    if ((contractPath === null || contractPath.length === 0) && !isWasmAnatomyArch(effectiveArch)) {
      contractPath = discoverContractPath(detected.rootReal, effectiveRoutine);
    }
    if (hintsPath === null || hintsPath.length === 0) {
      const discovered = discoverHintsPath(detected.rootReal, detected.arch, effectiveRoutine);
      if (discovered !== null) {
        hintsPath = discovered;
        autoDiscoveredHints = true;
      }
    }
  }

  if (specPath === null || specPath.length === 0) {
    return { ok: false, code: "usage", message: "missing required --spec <path>" };
  }

  return {
    ok: true,
    anatomyRoot: detected !== null ? detected.rootReal : null,
    manifestKind,
    arch: effectiveArch,
    routine: effectiveRoutine,
    hexPath: input.hexPath,
    specPath,
    contractPath: contractPath !== null && contractPath.length > 0 ? contractPath : null,
    hintsPath: hintsPath !== null && hintsPath.length > 0 ? hintsPath : null,
    autoDiscoveredHints,
  };
}
