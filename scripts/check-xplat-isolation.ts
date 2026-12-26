/**
 * Cross-platform (`src/xplat/`) isolation check.
 *
 * Portable macOS/Windows support is an opt-in layer under `src/xplat/` that must impose
 * zero cost on existing Linux `.hex` users. Core modules under `src/` (including
 * `src/arch/`, `src/verify/`, `src/project/`, `src/receipt/`, `src/arm64/emu/`, and
 * `src/templates/`) must never import from `src/xplat/` outside the explicit opt-in
 * adapter allowlist, and `src/xplat/` must never import from `src/experimental/`.
 *
 * Exits 1 with one line per violation, and 0 with a one-line summary.
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_ROOT: string = fileURLToPath(new URL("..", import.meta.url));

/** `from "..."`, `import "..."`, and `import("...")`. */
const SPECIFIER = /(?:\bfrom\s+|\bimport\s*\(\s*|\bimport\s+)["']([^"']+)["']/g;

/**
 * Shipped modules outside `src/xplat/` allowed to import opt-in adapters from `src/xplat/`.
 * Strictly limited to the opt-in `--experimental=xplat` CLI adapter (`src/experimental/xplat/index.ts`).
 * `src/arm64/emu/` and all default Linux core modules are permanently forbidden from importing `src/xplat/`.
 */
export const ALLOWED_XPLAT_IMPORTERS: ReadonlySet<string> = new Set([
  "src/experimental/xplat/index.ts",
]);

export type XplatIsolationViolation = {
  readonly where: string;
  readonly message: string;
};

export type XplatIsolationReport = {
  readonly ok: boolean;
  readonly filesChecked: number;
  readonly xplatFiles: number;
  readonly xplatImporters: readonly string[];
  readonly violations: readonly XplatIsolationViolation[];
};

function collectSources(dir: string, out: string[]): void {
  if (!existsSync(dir)) return;
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      collectSources(full, out);
      continue;
    }
    if (entry.endsWith(".ts")) {
      out.push(full);
    }
  }
}

function inside(path: string, dir: string): boolean {
  return path === dir || path.startsWith(dir + sep);
}

function showRel(root: string, path: string): string {
  return relative(root, path).split(sep).join("/");
}

export function checkXplatIsolation(rootDir: string = DEFAULT_ROOT): XplatIsolationReport {
  const srcDir = join(rootDir, "src");
  const xplatDir = join(srcDir, "xplat");
  const experimentalDir = join(srcDir, "experimental");

  const files: string[] = [];
  collectSources(srcDir, files);
  files.sort();

  const violations: XplatIsolationViolation[] = [];
  const importerSet = new Set<string>();
  let xplatFiles = 0;

  for (let fi = 0; fi < files.length; fi++) {
    const file = files[fi]!;
    const rel = showRel(rootDir, file);
    const inXplat = inside(file, xplatDir);
    if (inXplat) xplatFiles += 1;

    const text = readFileSync(file, "utf8");
    for (const match of text.matchAll(SPECIFIER)) {
      const specifier = match[1];
      if (specifier === undefined || !specifier.startsWith(".")) continue;
      const target = resolve(file, "..", specifier);
      const targetRel = showRel(rootDir, target);

      if (inXplat && inside(target, experimentalDir)) {
        violations.push({
          where: rel,
          message: `imports ${targetRel} from src/experimental/`,
        });
        continue;
      }

      if (inXplat || !inside(target, xplatDir)) continue;

      if (rel.startsWith("src/arm64/emu/")) {
        violations.push({
          where: rel,
          message: `imports ${targetRel}; src/arm64/emu/ must never import from src/xplat/`,
        });
        continue;
      }

      if (ALLOWED_XPLAT_IMPORTERS.has(rel)) {
        importerSet.add(rel);
      } else {
        violations.push({
          where: rel,
          message: `imports ${targetRel} which is outside the allowed xplat adapter boundary`,
        });
      }
    }
  }

  return {
    ok: violations.length === 0,
    filesChecked: files.length,
    xplatFiles,
    xplatImporters: Array.from(importerSet).sort(),
    violations,
  };
}

function parseRootArg(argv: readonly string[]): string | null {
  let root = DEFAULT_ROOT;
  for (let i = 2; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--root") {
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("-")) return null;
      root = resolve(next);
      i += 1;
      continue;
    }
    if (arg.startsWith("--root=")) {
      const val = arg.slice("--root=".length);
      if (val.length === 0) return null;
      root = resolve(val);
      continue;
    }
    return null;
  }
  return root;
}

function main(): number {
  const root = parseRootArg(process.argv);
  if (root === null) {
    console.error("usage: node scripts/check-xplat-isolation.ts [--root <dir>]");
    return 2;
  }
  const report = checkXplatIsolation(root);
  if (!report.ok) {
    for (let i = 0; i < report.violations.length; i++) {
      const v = report.violations[i]!;
      console.error(`check-xplat-isolation: ${v.where} ${v.message}`);
    }
    console.error(`check-xplat-isolation: ${String(report.violations.length)} violation(s)`);
    return 1;
  }
  console.log(
    `check-xplat-isolation: ${String(report.filesChecked)} files under src/, ` +
      `${String(report.xplatFiles)} under src/xplat/, ` +
      `${String(report.xplatImporters.length)} allowed importer(s), clean`,
  );
  return 0;
}

const isEntry =
  process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isEntry) {
  process.exitCode = main();
}
