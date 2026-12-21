/**
 * Experimental isolation check.
 *
 * Experimental code answers only when a caller opts in, so it must sit outside the stable
 * surface: exactly one shipped module, `src/cli.ts`, imports from `src/experimental/`, and
 * an experiment imports nothing from another experiment. This check reads every `.ts` file
 * under `src/` and reports an import that breaks either rule. Tests are not shipped and may
 * import the registry directly.
 *
 * It exits 1 with one line per violation, and 0 with a one-line summary.
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT: string = fileURLToPath(new URL("..", import.meta.url));
const SRC: string = join(ROOT, "src");
const CLI: string = join(SRC, "cli.ts");
const EXPERIMENTAL: string = join(SRC, "experimental");
const REGISTRY: string = join(EXPERIMENTAL, "registry.ts");

/** `from "..."`, `import "..."`, and `import("...")`. */
const SPECIFIER = /(?:\bfrom\s+|\bimport\s*\(\s*|\bimport\s+)["']([^"']+)["']/g;

type Violation = { where: string; message: string };

function sources(dir: string, out: string[]): void {
  for (const entry of readdirSync(dir)) {
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) {
      sources(path, out);
      continue;
    }
    if (entry.endsWith(".ts")) {
      out.push(path);
    }
  }
}

function inside(path: string, dir: string): boolean {
  return path === dir || path.startsWith(dir + sep);
}

/** The directory name of the experiment a path belongs to, or null. */
function experimentOf(path: string): string | null {
  if (inside(path, EXPERIMENTAL) === false) {
    return null;
  }
  const parts = relative(EXPERIMENTAL, path).split(sep);
  return parts.length > 1 ? (parts[0] as string) : null;
}

function show(path: string): string {
  return relative(ROOT, path).split(sep).join("/");
}

function main(): number {
  const files: string[] = [];
  sources(SRC, files);
  files.sort();

  const violations: Violation[] = [];
  const experimentalImporters: string[] = [];
  let cliImportsRegistry = false;

  for (const file of files) {
    const text = readFileSync(file, "utf8");
    const importerExperiment = experimentOf(file);
    const shippedStable = file !== CLI && inside(file, EXPERIMENTAL) === false;

    for (const match of text.matchAll(SPECIFIER)) {
      const specifier = match[1] as string;
      if (specifier.startsWith(".") === false) {
        continue;
      }
      const target = resolve(file, "..", specifier);
      if (inside(target, EXPERIMENTAL) === false) {
        continue;
      }
      if (shippedStable) {
        violations.push({
          where: show(file),
          message:
            "imports " + show(target) + "; only src/cli.ts may import experimental code",
        });
        continue;
      }
      if (file === CLI) {
        if (target === REGISTRY) {
          cliImportsRegistry = true;
        }
        experimentalImporters.push(show(file));
        continue;
      }
      const targetExperiment = experimentOf(target);
      if (targetExperiment !== null && importerExperiment !== null && targetExperiment !== importerExperiment) {
        violations.push({
          where: show(file),
          message: "imports " + show(target) + " from another experiment",
        });
      }
    }
  }

  if (cliImportsRegistry === false && violations.length === 0) {
    violations.push({
      where: show(CLI),
      message: "does not import src/experimental/registry.ts",
    });
  }

  if (violations.length > 0) {
    for (const violation of violations) {
      console.error("check-experimental-isolation: " + violation.where + " " + violation.message);
    }
    console.error("check-experimental-isolation: " + violations.length + " violation(s)");
    return 1;
  }

  const importers = experimentalImporters.length === 0 ? 0 : new Set(experimentalImporters).size;
  console.log(
    "check-experimental-isolation: " + files.length + " files under src/, " +
      importers + " importing experimental code (src/cli.ts), clean",
  );
  return 0;
}

process.exitCode = main();
