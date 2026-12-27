/**
 * Foreign-binary isolation check.
 *
 * Foreign-binary support is an additive layer under `src/foreign/` that activates only
 * behind explicit opt-in flags. Core `.hex` and project modules under `src/` must never
 * import from `src/foreign/`, and `src/foreign/` must never import from `src/experimental/`.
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
 * Shipped modules outside `src/foreign/` that are allowed to import opt-in adapters from
 * `src/foreign/` when the caller passes explicit foreign flags. Every other module under
 * `src/` (including `src/verify/`, `src/project/`, `src/receipt/`, `src/store/`, `src/arch/`,
 * `src/catalog/`, `src/wasm/`, `src/lint/`, `src/fmt/`, `src/offset/`, `src/lsp/`, `src/mcp/`)
 * is forbidden from importing `src/foreign/`.
 */
export const ALLOWED_FOREIGN_IMPORTERS: ReadonlySet<string> = new Set([
  "src/evaluator.ts",
  "src/cli/commands.ts",
  "src/host/cli.ts",
  "src/host/guest-exec.ts",
  "src/fuzz/runner.ts",
  "src/coverage/cli.ts",
  "src/coverage/map.ts",
  "src/experimental/clobbers/index.ts",
  "src/experimental/prove/cli.ts",
]);

export type IsolationViolation = {
  where: string;
  message: string;
};

export type ForeignIsolationReport = {
  ok: boolean;
  filesChecked: number;
  foreignFiles: number;
  foreignImporters: string[];
  violations: IsolationViolation[];
};

function collectSources(dir: string, out: string[]): void {
  if (!existsSync(dir)) {
    return;
  }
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

export function checkForeignIsolation(rootDir: string = DEFAULT_ROOT): ForeignIsolationReport {
  const srcDir = join(rootDir, "src");
  const foreignDir = join(srcDir, "foreign");
  const experimentalDir = join(srcDir, "experimental");

  const files: string[] = [];
  collectSources(srcDir, files);
  files.sort();

  const violations: IsolationViolation[] = [];
  const importerSet = new Set<string>();
  let foreignFiles = 0;

  for (const file of files) {
    const rel = showRel(rootDir, file);
    const inForeign = inside(file, foreignDir);
    if (inForeign) {
      foreignFiles += 1;
    }
    const text = readFileSync(file, "utf8");

    for (const match of text.matchAll(SPECIFIER)) {
      const specifier = match[1];
      if (specifier === undefined || specifier.startsWith(".") === false) {
        continue;
      }
      const target = resolve(file, "..", specifier);
      const targetRel = showRel(rootDir, target);

      if (inForeign && inside(target, experimentalDir)) {
        violations.push({
          where: rel,
          message: "imports " + targetRel + " from src/experimental/",
        });
        continue;
      }

      if (inForeign || inside(target, foreignDir) === false) {
        continue;
      }

      if (ALLOWED_FOREIGN_IMPORTERS.has(rel)) {
        importerSet.add(rel);
      } else {
        violations.push({
          where: rel,
          message: "imports " + targetRel + " which is outside the allowed foreign adapter boundary",
        });
      }
    }
  }

  const foreignImporters = Array.from(importerSet).sort();
  return {
    ok: violations.length === 0,
    filesChecked: files.length,
    foreignFiles,
    foreignImporters,
    violations,
  };
}

function parseRootArg(argv: readonly string[]): string | null {
  let root = DEFAULT_ROOT;
  for (let i = 2; i < argv.length; i++) {
    const arg = argv[i] as string;
    if (arg === "--root") {
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("-")) {
        return null;
      }
      root = resolve(next);
      i += 1;
      continue;
    }
    if (arg.startsWith("--root=")) {
      const val = arg.slice("--root=".length);
      if (val.length === 0) {
        return null;
      }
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
    console.error("usage: node scripts/check-foreign-isolation.ts [--root <dir>]");
    return 2;
  }

  const report = checkForeignIsolation(root);
  if (report.ok === false) {
    for (const violation of report.violations) {
      console.error("check-foreign-isolation: " + violation.where + " " + violation.message);
    }
    console.error("check-foreign-isolation: " + String(report.violations.length) + " violation(s)");
    return 1;
  }

  console.log(
    "check-foreign-isolation: " +
      String(report.filesChecked) +
      " files under src/, " +
      String(report.foreignFiles) +
      " under src/foreign/, " +
      String(report.foreignImporters.length) +
      " allowed importer(s), clean",
  );
  return 0;
}

const isEntry =
  process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isEntry) {
  process.exitCode = main();
}
