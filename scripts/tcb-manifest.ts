/**
 * Reproducible TCB import-graph & trusted-blob manifest generator.
 *
 * Walks TypeScript imports from the verifier/prover entry roots and classifies
 * every edge into:
 * - `runtime_static`: value imports / re-exports included at runtime
 * - `type_only`: `import type`, `export type`, or all-`type` named specifiers
 *   (excluded from the runtime TCB closure)
 * - `dynamic`: `import("...")` lazy module edges (included in runtime TCB)
 * - `worker_url`: `new URL("...", import.meta.url)` worker entry edges (included)
 *
 * Also censuses native C/header helpers under `native/` and unproved trusted
 * binary blobs (pinned startup envelopes, portable OS shims, and audited
 * syscall catalog primitives) with deterministic SHA-256 digests.
 */
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_ROOT: string = fileURLToPath(new URL("..", import.meta.url));

export const DEFAULT_TCB_ROOTS: readonly string[] = [
  "src/verify/index.ts",
  "src/verify/elf.ts",
  "src/verify/project-verify.ts",
  "src/verify/alloc-liveness.ts",
  "src/verify/verify-worker.ts",
  "src/wasm/verify-leaf.ts",
  "src/wasm/interp/race-lint.ts",
  "src/xplat/verify-core.ts",
  "src/xplat/write-safety.ts",
  "src/xplat/receipt.ts",
  "src/experimental/prove/cli.ts",
  "src/experimental/prove/verify-receipt.ts",
];

export type EdgeKind = "runtime_static" | "type_only" | "dynamic" | "worker_url";

export type ImportEdge = {
  readonly from: string;
  readonly to: string;
  readonly kind: EdgeKind;
};

export type TcbFileEntry = {
  readonly path: string;
  readonly loc: number;
  readonly sha256: string;
};

export type TrustedBlobEntry = {
  readonly kind: "startup_envelope" | "portable_shim" | "audited_syscall_primitive";
  readonly id: string;
  readonly path: string;
  readonly sha256: string;
};

export type TcbManifest = {
  readonly schema: "zerolang-tcb-manifest-v1";
  readonly ok: boolean;
  readonly roots: readonly string[];
  readonly runtimeTcb: {
    readonly fileCount: number;
    readonly totalLoc: number;
    readonly files: readonly TcbFileEntry[];
  };
  readonly allReachable: {
    readonly fileCount: number;
    readonly totalLoc: number;
    readonly typeOnlyExtraFiles: readonly string[];
  };
  readonly edges: {
    readonly runtimeStatic: number;
    readonly typeOnly: number;
    readonly dynamic: readonly ImportEdge[];
    readonly workerUrls: readonly ImportEdge[];
    readonly unresolved: readonly ImportEdge[];
  };
  readonly nativeHelpers: {
    readonly fileCount: number;
    readonly totalLoc: number;
    readonly files: readonly TcbFileEntry[];
  };
  readonly trustedBlobs: {
    readonly startupEnvelopes: readonly TrustedBlobEntry[];
    readonly portableShims: readonly TrustedBlobEntry[];
    readonly auditedSyscallPrimitives: readonly TrustedBlobEntry[];
  };
  readonly manifestSha256: string;
};

function sha256Text(text: string): string {
  return "sha256:" + createHash("sha256").update(text, "utf8").digest("hex");
}

function countLoc(text: string): number {
  if (text.length === 0) return 0;
  let lines = 1;
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) lines += 1;
  }
  if (text.charCodeAt(text.length - 1) === 10) lines -= 1;
  return lines;
}

function stripCommentsPreserveLines(source: string): string {
  const out: string[] = [];
  const n = source.length;
  let i = 0;
  let quote = 0;
  while (i < n) {
    const ch = source.charCodeAt(i);
    if (quote !== 0) {
      out.push(source[i]!);
      if (ch === 92 && i + 1 < n) {
        out.push(source[i + 1]!);
        i += 2;
        continue;
      }
      if (ch === quote) quote = 0;
      i += 1;
      continue;
    }
    if (ch === 34 || ch === 39 || ch === 96) {
      quote = ch;
      out.push(source[i]!);
      i += 1;
      continue;
    }
    if (ch === 47 && i + 1 < n && source.charCodeAt(i + 1) === 47) {
      i += 2;
      while (i < n && source.charCodeAt(i) !== 10) {
        out.push(" ");
        i += 1;
      }
      continue;
    }
    if (ch === 47 && i + 1 < n && source.charCodeAt(i + 1) === 42) {
      i += 2;
      while (i < n) {
        if (source.charCodeAt(i) === 42 && i + 1 < n && source.charCodeAt(i + 1) === 47) {
          i += 2;
          break;
        }
        out.push(source.charCodeAt(i) === 10 ? "\n" : " ");
        i += 1;
      }
      continue;
    }
    out.push(source[i]!);
    i += 1;
  }
  return out.join("");
}

// Match exact ES/TS `import ... from "..."` and `export ... from "..."` statements
// without spanning across preceding `export type` / `export interface` declarations.
// Only top-level `import type` and `export type` are erased completely at runtime;
// `import { type X } from "..."` and `import {} from "..."` still evaluate the target
// module in Node and therefore stay in `runtime_static`.
const STATIC_IMPORT_EXPORT_RE =
  /(?:^|[;\r\n])\s*(?:import|export)\s+(type\s+)?(?:\*(?:\s+as\s+[A-Za-z_$][A-Za-z0-9_$]*)?|\{[^{};=]*\}|[A-Za-z_$][A-Za-z0-9_$]*(?:\s*,\s*(?:\*\s+as\s+[A-Za-z_$][A-Za-z0-9_$]*|\{[^{};=]*\}))?)\s*from\s*["']([^"']+)["']/g;
const SIDE_EFFECT_IMPORT_RE = /(?:^|[;\r\n])\s*import\s*["']([^"']+)["']/g;
const DYNAMIC_IMPORT_RE = /\bimport\s*\(\s*["']([^"']+)["']\s*\)/g;
const WORKER_URL_RE = /\bnew\s+URL\s*\(\s*["']([^"']+)["']\s*,\s*import\.meta\.url\s*\)/g;

export function extractLocalEdges(
  root: string,
  fromRel: string,
  source: string,
): { resolved: ImportEdge[]; unresolved: ImportEdge[] } {
  const stripped = stripCommentsPreserveLines(source);
  const fromAbs = resolve(root, fromRel);
  const fromDir = dirname(fromAbs);
  const resolved: ImportEdge[] = [];
  const unresolved: ImportEdge[] = [];
  const seen = new Set<string>();

  const record = (spec: string, kind: EdgeKind): void => {
    if (!spec.startsWith(".")) return;
    const targetAbs = resolve(fromDir, spec);
    const targetRel = relative(root, targetAbs).replace(/\\/g, "/");
    const key = `${kind}:${targetRel}`;
    if (seen.has(key)) return;
    seen.add(key);
    if (existsSync(targetAbs) && statSync(targetAbs).isFile()) {
      resolved.push({ from: fromRel, to: targetRel, kind });
    } else {
      unresolved.push({ from: fromRel, to: targetRel, kind });
    }
  };

  STATIC_IMPORT_EXPORT_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = STATIC_IMPORT_EXPORT_RE.exec(stripped)) !== null) {
    const hasTopType = m[1] !== undefined;
    const spec = m[2] as string;
    const kind: EdgeKind = hasTopType ? "type_only" : "runtime_static";
    record(spec, kind);
  }

  SIDE_EFFECT_IMPORT_RE.lastIndex = 0;
  while ((m = SIDE_EFFECT_IMPORT_RE.exec(stripped)) !== null) {
    record(m[1] as string, "runtime_static");
  }

  DYNAMIC_IMPORT_RE.lastIndex = 0;
  while ((m = DYNAMIC_IMPORT_RE.exec(stripped)) !== null) {
    record(m[1] as string, "dynamic");
  }

  WORKER_URL_RE.lastIndex = 0;
  while ((m = WORKER_URL_RE.exec(stripped)) !== null) {
    const spec = m[1] as string;
    if (spec.endsWith(".ts") || spec.endsWith(".js") || spec.endsWith(".mjs")) {
      record(spec, "worker_url");
    }
  }

  return { resolved, unresolved };
}

function collectFilesMatching(dir: string, exts: readonly string[], out: string[]): void {
  if (!existsSync(dir)) return;
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      collectFilesMatching(full, exts, out);
      continue;
    }
    if (exts.some((ext) => entry.endsWith(ext))) {
      out.push(full);
    }
  }
}

function censusStartupEnvelopes(root: string): TrustedBlobEntry[] {
  const out: TrustedBlobEntry[] = [];
  const elfPath = resolve(root, "src/verify/elf.ts");
  if (!existsSync(elfPath)) return out;
  const text = readFileSync(elfPath, "utf8");
  const descPath = resolve(root, "src/arch/descriptor.ts");
  const descText = existsSync(descPath) ? readFileSync(descPath, "utf8") : "";

  const re = /export\s+const\s+([A-Z0-9_]*ENVELOPE_SHA256)\s*:\s*string\s*=\s*([^;]+);/g;
  const hexRe = /["'](?:sha256:)?([0-9a-f]{64})["']/i;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const name = m[1] as string;
    const rhs = (m[2] as string).trim();
    let hexMatch = hexRe.exec(rhs);
    if (hexMatch === null && rhs.includes("X86_64_ARCH.envelopeSha256")) {
      const dm = /X64_ENVELOPE_SHA256\s*:\s*string\s*=\s*["'](?:sha256:)?([0-9a-f]{64})["']/i.exec(descText);
      if (dm !== null) hexMatch = dm;
    } else if (hexMatch === null && rhs.includes("AARCH64_ARCH.envelopeSha256")) {
      const dm = /ARM64_PIE_ENVELOPE_SHA256\s*:\s*string\s*=\s*["'](?:sha256:)?([0-9a-f]{64})["']/i.exec(descText);
      if (dm !== null) hexMatch = dm;
    }
    out.push({
      kind: "startup_envelope",
      id: name,
      path: "src/verify/elf.ts",
      sha256: hexMatch !== null ? "sha256:" + (hexMatch[1] as string).toLowerCase() : "unresolved",
    });
  }
  out.sort((a, b) => a.id.localeCompare(b.id));
  return out;
}

function censusPortableShims(root: string): TrustedBlobEntry[] {
  const out: TrustedBlobEntry[] = [];
  const xplatDir = resolve(root, "src/xplat");
  if (!existsSync(xplatDir)) return out;
  for (const entry of readdirSync(xplatDir).sort()) {
    if (!entry.endsWith("-shim.ts")) continue;
    const full = join(xplatDir, entry);
    const rel = relative(root, full).replace(/\\/g, "/");
    out.push({
      kind: "portable_shim",
      id: entry.replace(/\.ts$/, ""),
      path: rel,
      sha256: sha256Text(readFileSync(full, "utf8")),
    });
  }
  return out;
}

function censusAuditedSyscallPrimitives(root: string): TrustedBlobEntry[] {
  const out: TrustedBlobEntry[] = [];
  const catDir = resolve(root, "catalog");
  if (!existsSync(catDir)) return out;
  const contracts: string[] = [];
  collectFilesMatching(catDir, ["contract.json"], contracts);
  contracts.sort();
  for (const full of contracts) {
    const raw = readFileSync(full, "utf8");
    let parsed: { id?: string; verification_mode?: string } | null = null;
    try {
      parsed = JSON.parse(raw) as { id?: string; verification_mode?: string };
    } catch {
      continue;
    }
    if (parsed?.verification_mode !== "audited_syscall_primitive") continue;
    const rel = relative(root, full).replace(/\\/g, "/");
    out.push({
      kind: "audited_syscall_primitive",
      id: typeof parsed.id === "string" ? parsed.id : rel,
      path: rel,
      sha256: sha256Text(raw),
    });
  }
  const manifests: string[] = [];
  collectFilesMatching(catDir, ["manifest.json"], manifests);
  manifests.sort();
  type V3ManifestSummary = {
    schema?: string;
    arches?: Record<string, { id?: string; contract?: { id?: string; verification_mode?: string } }>;
  };
  for (const full of manifests) {
    const raw = readFileSync(full, "utf8");
    let parsed: V3ManifestSummary | null = null;
    try {
      parsed = JSON.parse(raw) as V3ManifestSummary;
    } catch {
      continue;
    }
    if (parsed?.schema !== "zerolang-manifest-v3" || !parsed.arches) continue;
    const relDir = relative(root, dirname(full)).replace(/\\/g, "/");
    for (const archKey of Object.keys(parsed.arches).sort()) {
      const entry = parsed.arches[archKey];
      if (entry?.contract?.verification_mode !== "audited_syscall_primitive") continue;
      const id = typeof entry.id === "string" ? entry.id : `${relDir}/${archKey}`;
      out.push({
        kind: "audited_syscall_primitive",
        id,
        path: `${relDir}/${archKey}/code.hex`,
        sha256: sha256Text(JSON.stringify(entry.contract)),
      });
    }
  }
  out.sort((a, b) => a.id.localeCompare(b.id) || a.path.localeCompare(b.path));
  return out;
}

export function buildTcbManifest(
  root: string = DEFAULT_ROOT,
  roots: readonly string[] = DEFAULT_TCB_ROOTS,
): TcbManifest {
  const absRoot = resolve(root);
  const existingRoots = roots.filter((r) => existsSync(resolve(absRoot, r)));

  const runtimeSet = new Set<string>();
  const allSet = new Set<string>();
  const runtimeQueue: string[] = [];
  const allQueue: string[] = [];

  for (const r of existingRoots) {
    const norm = r.replace(/\\/g, "/");
    runtimeSet.add(norm);
    allSet.add(norm);
    runtimeQueue.push(norm);
    allQueue.push(norm);
  }

  let runtimeStaticCount = 0;
  let typeOnlyCount = 0;
  const dynamicEdges: ImportEdge[] = [];
  const workerUrlEdges: ImportEdge[] = [];
  const unresolvedEdges: ImportEdge[] = [];
  const edgeCache = new Map<string, { resolved: ImportEdge[]; unresolved: ImportEdge[] }>();

  const getEdges = (rel: string): { resolved: ImportEdge[]; unresolved: ImportEdge[] } => {
    const cached = edgeCache.get(rel);
    if (cached !== undefined) return cached;
    const txt = readFileSync(resolve(absRoot, rel), "utf8");
    const res = extractLocalEdges(absRoot, rel, txt);
    edgeCache.set(rel, res);
    return res;
  };

  const unresolvedSeen = new Set<string>();
  const recordUnresolved = (u: ImportEdge): void => {
    const key = `${u.from}|${u.kind}|${u.to}`;
    if (unresolvedSeen.has(key)) return;
    unresolvedSeen.add(key);
    unresolvedEdges.push(u);
  };

  while (runtimeQueue.length > 0) {
    const cur = runtimeQueue.shift()!;
    const { resolved, unresolved } = getEdges(cur);
    for (const u of unresolved) recordUnresolved(u);
    for (const e of resolved) {
      if (e.kind === "type_only") {
        typeOnlyCount += 1;
        if (!allSet.has(e.to)) {
          allSet.add(e.to);
          allQueue.push(e.to);
        }
        continue;
      }
      if (e.kind === "runtime_static") runtimeStaticCount += 1;
      else if (e.kind === "dynamic") dynamicEdges.push(e);
      else if (e.kind === "worker_url") workerUrlEdges.push(e);

      if (!runtimeSet.has(e.to)) {
        runtimeSet.add(e.to);
        runtimeQueue.push(e.to);
      }
      if (!allSet.has(e.to)) {
        allSet.add(e.to);
        allQueue.push(e.to);
      }
    }
  }

  while (allQueue.length > 0) {
    const cur = allQueue.shift()!;
    const { resolved, unresolved } = getEdges(cur);
    for (const u of unresolved) recordUnresolved(u);
    for (const e of resolved) {
      if (!allSet.has(e.to)) {
        allSet.add(e.to);
        allQueue.push(e.to);
      }
    }
  }

  const runtimeFiles: TcbFileEntry[] = [];
  let runtimeLoc = 0;
  for (const rel of Array.from(runtimeSet).sort()) {
    const text = readFileSync(resolve(absRoot, rel), "utf8");
    const loc = countLoc(text);
    runtimeLoc += loc;
    runtimeFiles.push({ path: rel, loc, sha256: sha256Text(text) });
  }

  let allLoc = runtimeLoc;
  const typeOnlyExtraFiles: string[] = [];
  for (const rel of Array.from(allSet).sort()) {
    if (runtimeSet.has(rel)) continue;
    typeOnlyExtraFiles.push(rel);
    allLoc += countLoc(readFileSync(resolve(absRoot, rel), "utf8"));
  }

  const nativePaths: string[] = [];
  collectFilesMatching(resolve(absRoot, "native"), [".c", ".h"], nativePaths);
  nativePaths.sort();
  const nativeFiles: TcbFileEntry[] = [];
  let nativeLoc = 0;
  for (const full of nativePaths) {
    const rel = relative(absRoot, full).replace(/\\/g, "/");
    const text = readFileSync(full, "utf8");
    const loc = countLoc(text);
    nativeLoc += loc;
    nativeFiles.push({ path: rel, loc, sha256: sha256Text(text) });
  }

  const startupEnvelopes = censusStartupEnvelopes(absRoot);
  const portableShims = censusPortableShims(absRoot);
  const auditedSyscallPrimitives = censusAuditedSyscallPrimitives(absRoot);

  dynamicEdges.sort((a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to));
  workerUrlEdges.sort((a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to));
  unresolvedEdges.sort((a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to));

  const body = {
    schema: "zerolang-tcb-manifest-v1" as const,
    ok: existingRoots.length === roots.length && unresolvedEdges.length === 0,
    roots: existingRoots,
    runtimeTcb: {
      fileCount: runtimeFiles.length,
      totalLoc: runtimeLoc,
      files: runtimeFiles,
    },
    allReachable: {
      fileCount: allSet.size,
      totalLoc: allLoc,
      typeOnlyExtraFiles,
    },
    edges: {
      runtimeStatic: runtimeStaticCount,
      typeOnly: typeOnlyCount,
      dynamic: dynamicEdges,
      workerUrls: workerUrlEdges,
      unresolved: unresolvedEdges,
    },
    nativeHelpers: {
      fileCount: nativeFiles.length,
      totalLoc: nativeLoc,
      files: nativeFiles,
    },
    trustedBlobs: {
      startupEnvelopes,
      portableShims,
      auditedSyscallPrimitives,
    },
  };

  return {
    ...body,
    manifestSha256: sha256Text(JSON.stringify(body)),
  };
}

function main(): number {
  const argv = process.argv.slice(2);
  let root = DEFAULT_ROOT;
  let asJson = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--json") {
      asJson = true;
    } else if (a === "--root" && i + 1 < argv.length) {
      root = resolve(argv[++i]!);
    } else if (a.startsWith("--root=")) {
      root = resolve(a.slice("--root=".length));
    } else {
      console.error("usage: node scripts/tcb-manifest.ts [--root <dir>] [--json]");
      return 2;
    }
  }

  const manifest = buildTcbManifest(root);
  if (asJson) {
    console.log(JSON.stringify(manifest, null, 2));
  } else {
    console.log(
      `tcb-manifest: runtime=${String(manifest.runtimeTcb.fileCount)} files (${String(manifest.runtimeTcb.totalLoc)} LOC), ` +
        `all=${String(manifest.allReachable.fileCount)} files (${String(manifest.allReachable.totalLoc)} LOC), ` +
        `native=${String(manifest.nativeHelpers.fileCount)} files (${String(manifest.nativeHelpers.totalLoc)} LOC), ` +
        `blobs=${String(manifest.trustedBlobs.startupEnvelopes.length)} envelopes + ` +
        `${String(manifest.trustedBlobs.portableShims.length)} shims + ` +
        `${String(manifest.trustedBlobs.auditedSyscallPrimitives.length)} audited primitives, ` +
        `sha256=${manifest.manifestSha256}`,
    );
  }
  return manifest.ok ? 0 : 1;
}

const isEntry =
  process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isEntry) {
  process.exitCode = main();
}
