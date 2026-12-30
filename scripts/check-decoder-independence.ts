/**
 * Decoder independence boundary check (`P1.2` / `FB2-15`).
 *
 * Enforces:
 * 1. Primary decoders (`src/verify/decode-*.ts`) NEVER import secondary oracles (`oracle-*.ts`).
 * 2. Secondary oracles (`src/verify/oracle-*.ts`) NEVER import primary decoders (`decode-*.ts`).
 * 3. External third-decoder comparators (`scripts/third-decoder/compare.ts` and
 *    `scripts/arm64-third-decoder/compare.ts`) NEVER import mapping tables or helpers from
 *    `src/verify/cross-check*.ts` or `src/verify/oracle-*.ts`.
 *
 * Standalone TypeScript script runnable under Node 24 (`node scripts/check-decoder-independence.ts`).
 */
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export type DecoderIndependenceViolation = {
  readonly file: string;
  readonly line: number;
  readonly specifier: string;
  readonly rule:
    | "decode-imports-oracle"
    | "oracle-imports-decode"
    | "third-decoder-imports-crosscheck"
    | "second-checker-imports-primary";
};

export type DecoderIndependenceReport = {
  readonly ok: boolean;
  readonly filesScanned: number;
  readonly violations: readonly DecoderIndependenceViolation[];
};

function extractImportSpecifiers(content: string): Array<{ readonly line: number; readonly specifier: string }> {
  const out: Array<{ readonly line: number; readonly specifier: string }> = [];
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const trimmed = line.trim();
    if (trimmed.startsWith("//") || trimmed.startsWith("*")) continue;
    const m = /\bfrom\s*["']([^"']+)["']/.exec(line);
    if (m !== null && /^\s*(?:import|export|\}|\w)/.test(line)) {
      out.push({ line: i + 1, specifier: m[1]! });
    }
  }
  return out;
}

export function checkDecoderIndependence(repoRoot: string): DecoderIndependenceReport {
  const violations: DecoderIndependenceViolation[] = [];
  let filesScanned = 0;

  const verifyDir = join(repoRoot, "src/verify");
  if (existsSync(verifyDir)) {
    const files = readdirSync(verifyDir).filter((f) => f.endsWith(".ts")).sort();
    for (let i = 0; i < files.length; i++) {
      const f = files[i]!;
      const rel = `src/verify/${f}`;
      if (f.startsWith("decode-")) {
        filesScanned += 1;
        const specs = extractImportSpecifiers(readFileSync(join(verifyDir, f), "utf8"));
        for (const s of specs) {
          if (/(?:^|\/)oracle-[^/]+\.ts$/.test(s.specifier)) {
            violations.push({ file: rel, line: s.line, specifier: s.specifier, rule: "decode-imports-oracle" });
          }
        }
      } else if (f.startsWith("oracle-")) {
        filesScanned += 1;
        const specs = extractImportSpecifiers(readFileSync(join(verifyDir, f), "utf8"));
        for (const s of specs) {
          if (/(?:^|\/)decode-[^/]+\.ts$/.test(s.specifier)) {
            violations.push({ file: rel, line: s.line, specifier: s.specifier, rule: "oracle-imports-decode" });
          }
        }
      }
    }
  }

  const thirdComparators = [
    "scripts/third-decoder/compare.ts",
    "scripts/arm64-third-decoder/compare.ts",
  ];
  for (let i = 0; i < thirdComparators.length; i++) {
    const rel = thirdComparators[i]!;
    const full = join(repoRoot, rel);
    if (!existsSync(full)) continue;
    filesScanned += 1;
    const specs = extractImportSpecifiers(readFileSync(full, "utf8"));
    for (const s of specs) {
      if (/(?:^|\/)(?:cross-check[^/]*|oracle-[^/]+)\.ts$/.test(s.specifier)) {
        violations.push({
          file: rel,
          line: s.line,
          specifier: s.specifier,
          rule: "third-decoder-imports-crosscheck",
        });
      }
    }
  }

  const secondCheckerRel = "src/verify/spec-second-checker.ts";
  const secondCheckerFull = join(repoRoot, secondCheckerRel);
  if (existsSync(secondCheckerFull)) {
    filesScanned += 1;
    const specs = extractImportSpecifiers(readFileSync(secondCheckerFull, "utf8"));
    for (const s of specs) {
      if (/(?:^|\/)(?:decode-[^/]+|cross-check[^/]*|index)\.ts$/.test(s.specifier)) {
        violations.push({
          file: secondCheckerRel,
          line: s.line,
          specifier: s.specifier,
          rule: "second-checker-imports-primary",
        });
      }
    }
  }

  return {
    ok: violations.length === 0,
    filesScanned,
    violations,
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const repoRoot = join(import.meta.dirname, "..");
  const report = checkDecoderIndependence(repoRoot);
  if (!report.ok) {
    for (const v of report.violations) {
      process.stderr.write(`check-decoder-independence: ${v.file}:${String(v.line)} [${v.rule}] forbidden import '${v.specifier}'\n`);
    }
    process.exit(1);
  }
  process.stdout.write(`check-decoder-independence: ${String(report.filesScanned)} decoder/comparator files, clean\n`);
}
