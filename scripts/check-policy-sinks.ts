/**
 * Policy-sink isolation check across `src/`.
 *
 * Enforces that:
 * 1. No file in `src/` defaults a missing/empty verdict to an accepting label
 *    (`?? "PROVED"`, `|| "verified"`, etc.).
 * 2. Only audited proof modules inspect or emit proof verdict strings
 *    (`"PROVED"`, `"FUNCTIONAL_PROVED"`, `"SIDE_CHANNEL_PROVED"`).
 * 3. Only audited receipt/seal modules call `verifyProofReceipt` / `verifyProofReceiptSeal`.
 * 4. Only audited project-verify modules handle `receipt_shortcut` / `trustLocalReceipt`.
 *
 * Exits 1 with one line per violation, and 0 with a one-line summary.
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_ROOT: string = fileURLToPath(new URL("..", import.meta.url));

export const ALLOWED_PROVE_VERDICT_FILES: ReadonlySet<string> = new Set([
  "src/experimental/prove/cache.ts",
  "src/experimental/prove/cli.ts",
  "src/experimental/prove/coverage-bridge.ts",
  "src/experimental/prove/lsp-bridge.ts",
  "src/experimental/prove/path-coverage.ts",
  "src/experimental/prove/policy-adapter.ts",
  "src/experimental/prove/prove-all.ts",
  "src/experimental/prove/schema.ts",
  "src/experimental/prove/solver.ts",
  "src/experimental/prove/verify-receipt.ts",
]);

export const ALLOWED_PROOF_SEAL_FILES: ReadonlySet<string> = new Set([
  "src/experimental/prove/attestation.ts",
  "src/experimental/prove/cli.ts",
  "src/experimental/prove/coverage-bridge.ts",
  "src/experimental/prove/index.ts",
  "src/experimental/prove/policy-adapter.ts",
  "src/experimental/prove/prove-all.ts",
  "src/experimental/prove/verify-receipt.ts",
]);

export const ALLOWED_RECEIPT_SHORTCUT_FILES: ReadonlySet<string> = new Set([
  "src/evaluator.ts",
  "src/verify/project-verify.ts",
]);

export type PolicySinkRule =
  | "fail-open-verdict-default"
  | "unallowlisted-verdict-sink"
  | "unallowlisted-seal-sink"
  | "unallowlisted-shortcut-sink";

export type PolicySinkViolation = {
  readonly where: string;
  readonly line: number;
  readonly rule: PolicySinkRule;
  readonly message: string;
};

export type PolicySinkReport = {
  readonly ok: boolean;
  readonly filesChecked: number;
  readonly violations: readonly PolicySinkViolation[];
};

const FAIL_OPEN_DEFAULT_RE =
  /(?:\?\?|\|\|)\s*["'](PROVED|FUNCTIONAL_PROVED|SIDE_CHANNEL_PROVED|verified)["']/g;
const PROVE_VERDICT_RE = /["'](PROVED|FUNCTIONAL_PROVED|SIDE_CHANNEL_PROVED)["']/;
const PROOF_SEAL_RE = /\bverifyProofReceipt[A-Za-z0-9_]*\b/;
const RECEIPT_SHORTCUT_RE = /\b(?:receipt_shortcut|trustLocalReceipt)\b/;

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

/**
 * Replaces JS/TS line and block comments with spaces while preserving newlines
 * and string literals so line numbers remain exact and docstrings never cause
 * false positives.
 */
function stripCommentsPreserveLines(source: string): string {
  const out: string[] = [];
  const n = source.length;
  let i = 0;
  let quote = 0; // 0 = none, 34 = ", 39 = ', 96 = `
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

export function checkPolicySinks(root: string = DEFAULT_ROOT): PolicySinkReport {
  const srcDir = resolve(root, "src");
  const files: string[] = [];
  collectSources(srcDir, files);
  files.sort();

  const violations: PolicySinkViolation[] = [];

  for (let i = 0; i < files.length; i++) {
    const file = files[i]!;
    const rel = relative(root, file).replace(/\\/g, "/");
    const raw = readFileSync(file, "utf8");
    const stripped = stripCommentsPreserveLines(raw);

    // Whole-file scan catches multi-line fail-open fallbacks such as `raw ??\n  "PROVED"`.
    FAIL_OPEN_DEFAULT_RE.lastIndex = 0;
    let failOpen: RegExpExecArray | null;
    while ((failOpen = FAIL_OPEN_DEFAULT_RE.exec(stripped)) !== null) {
      let lineNo = 1;
      for (let k = 0; k < failOpen.index; k++) {
        if (stripped.charCodeAt(k) === 10) lineNo += 1;
      }
      violations.push({
        where: rel,
        line: lineNo,
        rule: "fail-open-verdict-default",
        message: `defaults missing/falsy value to accepting verdict '${failOpen[1]}'`,
      });
    }

    const lines = stripped.split("\n");

    let reportedVerdict = false;
    let reportedSeal = false;
    let reportedShortcut = false;

    for (let ln = 0; ln < lines.length; ln++) {
      const line = lines[ln]!;
      const lineNo = ln + 1;

      if (!reportedVerdict && !ALLOWED_PROVE_VERDICT_FILES.has(rel)) {
        const vm = PROVE_VERDICT_RE.exec(line);
        if (vm !== null) {
          reportedVerdict = true;
          violations.push({
            where: rel,
            line: lineNo,
            rule: "unallowlisted-verdict-sink",
            message: `references proof verdict '${vm[1]}' outside ALLOWED_PROVE_VERDICT_FILES`,
          });
        }
      }

      if (!reportedSeal && !ALLOWED_PROOF_SEAL_FILES.has(rel)) {
        const sm = PROOF_SEAL_RE.exec(line);
        if (sm !== null) {
          reportedSeal = true;
          violations.push({
            where: rel,
            line: lineNo,
            rule: "unallowlisted-seal-sink",
            message: `calls '${sm[0]}' outside ALLOWED_PROOF_SEAL_FILES`,
          });
        }
      }

      if (!reportedShortcut && !ALLOWED_RECEIPT_SHORTCUT_FILES.has(rel)) {
        const sc = RECEIPT_SHORTCUT_RE.exec(line);
        if (sc !== null) {
          reportedShortcut = true;
          violations.push({
            where: rel,
            line: lineNo,
            rule: "unallowlisted-shortcut-sink",
            message: `references '${sc[0]}' outside ALLOWED_RECEIPT_SHORTCUT_FILES`,
          });
        }
      }
    }
  }

  return {
    ok: violations.length === 0,
    filesChecked: files.length,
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
    console.error("usage: node scripts/check-policy-sinks.ts [--root <dir>]");
    return 2;
  }
  const report = checkPolicySinks(root);
  if (!report.ok) {
    for (let i = 0; i < report.violations.length; i++) {
      const v = report.violations[i]!;
      console.error(`check-policy-sinks: ${v.where}:${String(v.line)} [${v.rule}] ${v.message}`);
    }
    console.error(`check-policy-sinks: ${String(report.violations.length)} violation(s)`);
    return 1;
  }
  console.log(`check-policy-sinks: ${String(report.filesChecked)} files under src/, clean`);
  return 0;
}

const isEntry =
  process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isEntry) {
  process.exitCode = main();
}
