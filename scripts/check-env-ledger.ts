/**
 * Environment-variable ledger check across `src/`.
 *
 * Inventories every `process.env` access across `src/` TypeScript files and fails closed on:
 * 1. Any literal `process.env["NAME"]` or `process.env.NAME` read whose variable
 *    is not listed in `ENV_LEDGER`.
 * 2. Any non-literal / dynamic `process.env` access (e.g., `process.env[key]` or
 *    forwarding `process.env`) outside `ALLOWED_DYNAMIC_ENV_FILES`.
 *
 * Also computes a deterministic `envAllowlistSha256` over the canonical ledger.
 * Exits 1 with one line per violation, and 0 with a one-line summary.
 */
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_ROOT: string = fileURLToPath(new URL("..", import.meta.url));

export type EnvCategory =
  | "solver"
  | "catalog"
  | "cache"
  | "mcp"
  | "host"
  | "coverage"
  | "verifier"
  | "cli"
  | "runtime";

export type EnvLedgerEntry = {
  readonly name: string;
  readonly category: EnvCategory;
  readonly purpose: string;
};

/**
 * Canonical allowlist of literal `process.env` variable names read under `src/`.
 * Sorted alphabetically for deterministic `envAllowlistSha256` derivation.
 */
export const ENV_LEDGER: readonly EnvLedgerEntry[] = [
  { name: "HOME", category: "runtime", purpose: "User home directory for receipt/cache defaults" },
  { name: "LOCALAPPDATA", category: "cache", purpose: "Windows local cache root" },
  { name: "PATH", category: "solver", purpose: "Executable search path for solvers and diff tools" },
  { name: "Path", category: "solver", purpose: "Windows case-variant PATH lookup" },
  { name: "SYSTEMROOT", category: "host", purpose: "Windows system root forwarded to child env" },
  { name: "SystemRoot", category: "host", purpose: "Windows case-variant SystemRoot lookup" },
  { name: "USERPROFILE", category: "runtime", purpose: "Windows user home directory fallback" },
  { name: "XDG_CACHE_HOME", category: "cache", purpose: "XDG cache root for proof and verify caches" },
  { name: "ZEROLANG_SKILLS_DIR", category: "cli", purpose: "Override directory for skill discovery" },
  { name: "ZERO_CATALOG_DIR", category: "catalog", purpose: "Catalog root override (workspace-guarded)" },
  { name: "ZERO_COVERAGE_DIR", category: "coverage", purpose: "Coverage output directory override" },
  { name: "ZERO_COVERAGE_HOME", category: "coverage", purpose: "Coverage home directory root" },
  { name: "ZERO_COVERAGE_TRUSTED_DIR", category: "coverage", purpose: "Trusted coverage directory override" },
  { name: "ZERO_IR_SHADOW", category: "verifier", purpose: "Opt-in IR shadow verification diagnostic" },
  { name: "ZERO_MCP_MODE", category: "mcp", purpose: "MCP server mode indicator" },
  { name: "ZERO_MCP_WORKSPACE_DIR", category: "mcp", purpose: "Workspace containment root set by MCP server" },
  { name: "ZERO_OUTPUT", category: "cli", purpose: "Default output format override for xplat CLI" },
];

const ENV_LEDGER_SET: ReadonlySet<string> = new Set(ENV_LEDGER.map((e) => e.name));

/**
 * Audited modules permitted to pass `process.env` to scrubbed-environment helpers
 * or index `process.env` via typed module constants (e.g., `KEY_PATH_ENV`, `SOLVER_CONFIG_ENV`).
 */
export const ALLOWED_DYNAMIC_ENV_FILES: ReadonlySet<string> = new Set([
  "src/catalog/place.ts",
  "src/cli.ts",
  "src/cli/output-mode.ts",
  "src/experimental/prove/attestation.ts",
  "src/experimental/prove/solver.ts",
  "src/host/guest-exec.ts",
  "src/host/wsl.ts",
  "src/mcp/server.ts",
  "src/receipt/key.ts",
  "src/test-runner/scripts.ts",
  "src/verify/cache.ts",
  "src/verify/safe-cache-io.ts",
]);

export type EnvLedgerRule = "unlisted-env-var" | "unallowlisted-dynamic-env";

export type EnvLedgerViolation = {
  readonly where: string;
  readonly line: number;
  readonly rule: EnvLedgerRule;
  readonly message: string;
};

export type EnvLedgerReport = {
  readonly ok: boolean;
  readonly filesChecked: number;
  readonly literalVarsSeen: readonly string[];
  readonly dynamicEnvFilesSeen: readonly string[];
  readonly envAllowlistSha256: string;
  readonly violations: readonly EnvLedgerViolation[];
};

export function computeEnvAllowlistSha256(): string {
  const canonical = JSON.stringify({
    ledger: ENV_LEDGER.map((e) => ({ name: e.name, category: e.category })),
    dynamicFiles: Array.from(ALLOWED_DYNAMIC_ENV_FILES).sort(),
  });
  return "sha256:" + createHash("sha256").update(canonical).digest("hex");
}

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

function lineNumberAt(text: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset; i++) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

const PROCESS_ENV_RE =
  /\bprocess(?:\s*\??\.\s*env\b|\s*(?:\?\.)?\s*\[\s*["'`]env["'`]\s*\])/g;
const LITERAL_BRACKET_RE = /^\s*(?:\?\.)?\s*\[\s*["'`]([^"'`]+)["'`]\s*\]/;
const LITERAL_DOT_RE = /^\s*\??\.\s*([A-Za-z_$][A-Za-z0-9_$]*)/;

export function checkEnvLedger(root: string = DEFAULT_ROOT): EnvLedgerReport {
  const srcDir = resolve(root, "src");
  const files: string[] = [];
  collectSources(srcDir, files);
  files.sort();

  const violations: EnvLedgerViolation[] = [];
  const literalVarsSet = new Set<string>();
  const dynamicFilesSet = new Set<string>();

  for (let i = 0; i < files.length; i++) {
    const file = files[i]!;
    const rel = relative(root, file).replace(/\\/g, "/");
    const raw = readFileSync(file, "utf8");
    const stripped = stripCommentsPreserveLines(raw);

    PROCESS_ENV_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = PROCESS_ENV_RE.exec(stripped)) !== null) {
      const after = stripped.slice(m.index + m[0].length);
      const lineNo = lineNumberAt(stripped, m.index);

      const bracketMatch = LITERAL_BRACKET_RE.exec(after);
      if (bracketMatch !== null) {
        const varName = bracketMatch[1] as string;
        literalVarsSet.add(varName);
        if (!ENV_LEDGER_SET.has(varName)) {
          violations.push({
            where: rel,
            line: lineNo,
            rule: "unlisted-env-var",
            message: `reads unlisted environment variable '${varName}'`,
          });
        }
        continue;
      }

      const dotMatch = LITERAL_DOT_RE.exec(after);
      if (dotMatch !== null) {
        const varName = dotMatch[1] as string;
        literalVarsSet.add(varName);
        if (!ENV_LEDGER_SET.has(varName)) {
          violations.push({
            where: rel,
            line: lineNo,
            rule: "unlisted-env-var",
            message: `reads unlisted environment variable '${varName}'`,
          });
        }
        continue;
      }

      dynamicFilesSet.add(rel);
      if (!ALLOWED_DYNAMIC_ENV_FILES.has(rel)) {
        violations.push({
          where: rel,
          line: lineNo,
          rule: "unallowlisted-dynamic-env",
          message: `performs dynamic or forwarded process.env access outside ALLOWED_DYNAMIC_ENV_FILES`,
        });
      }
    }
  }

  return {
    ok: violations.length === 0,
    filesChecked: files.length,
    literalVarsSeen: Array.from(literalVarsSet).sort(),
    dynamicEnvFilesSeen: Array.from(dynamicFilesSet).sort(),
    envAllowlistSha256: computeEnvAllowlistSha256(),
    violations,
  };
}

function parseRootArg(argv: readonly string[]): { root: string; asJson: boolean } | null {
  let root = DEFAULT_ROOT;
  let asJson = false;
  for (let i = 2; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--json") {
      asJson = true;
      continue;
    }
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
  return { root, asJson };
}

function main(): number {
  const parsed = parseRootArg(process.argv);
  if (parsed === null) {
    console.error("usage: node scripts/check-env-ledger.ts [--root <dir>] [--json]");
    return 2;
  }
  const report = checkEnvLedger(parsed.root);
  if (parsed.asJson) {
    console.log(JSON.stringify(report, null, 2));
    return report.ok ? 0 : 1;
  }
  if (!report.ok) {
    for (let i = 0; i < report.violations.length; i++) {
      const v = report.violations[i]!;
      console.error(`check-env-ledger: ${v.where}:${String(v.line)} [${v.rule}] ${v.message}`);
    }
    console.error(`check-env-ledger: ${String(report.violations.length)} violation(s)`);
    return 1;
  }
  console.log(
    `check-env-ledger: ${String(report.filesChecked)} files under src/, ` +
      `${String(report.literalVarsSeen.length)} listed env vars, ` +
      `${String(report.dynamicEnvFilesSeen.length)} allowed dynamic files, ` +
      `allowlist=${report.envAllowlistSha256}, clean`,
  );
  return 0;
}

const isEntry =
  process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isEntry) {
  process.exitCode = main();
}
