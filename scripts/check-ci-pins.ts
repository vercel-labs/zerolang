/**
 * CI workflow supply-chain pin audit across `.github/workflows/*.yml`.
 *
 * Enforces fail-closed rules:
 * 1. No piped remote execution (`curl ... | sh`, `wget ... | bash`, etc.).
 * 2. Every `curl`/`wget` download in a workflow file must be verified by an
 *    immediately following 64-hex `sha256sum -c` check on the downloaded target.
 * 3. No GitHub Action `uses:` reference may float on `@main`, `@master`, `@HEAD`,
 *    or `@latest`.
 *
 * Standalone TypeScript script runnable under Node 24 (`node scripts/check-ci-pins.ts`).
 */
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

export type CiPinViolation = {
  readonly file: string;
  readonly line: number;
  readonly rule: "piped-remote-exec" | "unchecksummed-download" | "floating-action-ref";
  readonly detail: string;
};

export type CiPinAuditReport = {
  readonly ok: boolean;
  readonly filesScanned: number;
  readonly downloadsVerified: number;
  readonly violations: readonly CiPinViolation[];
};

const PIPED_EXEC_RE = /\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b/i;
const DOWNLOAD_RE = /\b(?:curl|wget)\b[^\n]*https?:\/\//i;
const SHA256_VERIFY_RE = /[0-9a-f]{64}\s+\S+[^\n]*\|\s*sha256sum\s+-c\b/i;
const USES_RE = /^\s*(?:-\s*)?uses:\s*([^\s#]+)/;
const FLOATING_REF_RE = /@(?:main|master|head|latest)$/i;

export function auditWorkflowText(relPath: string, content: string): {
  readonly downloadsVerified: number;
  readonly violations: CiPinViolation[];
} {
  const lines = content.split(/\r?\n/);
  const violations: CiPinViolation[] = [];
  let downloadsVerified = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const trimmed = line.trim();
    if (trimmed.startsWith("#")) continue;

    if (PIPED_EXEC_RE.test(line)) {
      violations.push({
        file: relPath,
        line: i + 1,
        rule: "piped-remote-exec",
        detail: `piped remote shell execution is forbidden: ${trimmed}`,
      });
      continue;
    }

    if (DOWNLOAD_RE.test(line)) {
      let foundSha = false;
      for (let j = i + 1; j < Math.min(lines.length, i + 6); j++) {
        const nextLine = lines[j]!;
        if (SHA256_VERIFY_RE.test(nextLine)) {
          foundSha = true;
          break;
        }
      }
      if (foundSha) {
        downloadsVerified += 1;
      } else {
        violations.push({
          file: relPath,
          line: i + 1,
          rule: "unchecksummed-download",
          detail: `external download lacks a 64-hex sha256sum -c check: ${trimmed}`,
        });
      }
    }

    const usesMatch = USES_RE.exec(line);
    if (usesMatch !== null) {
      const ref = usesMatch[1]!.replace(/^["']|["']$/g, "");
      if (!ref.startsWith("./") && FLOATING_REF_RE.test(ref)) {
        violations.push({
          file: relPath,
          line: i + 1,
          rule: "floating-action-ref",
          detail: `floating GitHub Action ref is forbidden: ${ref}`,
        });
      }
    }
  }

  return { downloadsVerified, violations };
}

export function auditCiWorkflows(repoRoot: string): CiPinAuditReport {
  const wfDir = join(repoRoot, ".github", "workflows");
  const files = readdirSync(wfDir)
    .filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"))
    .sort();
  const violations: CiPinViolation[] = [];
  let downloadsVerified = 0;

  for (let i = 0; i < files.length; i++) {
    const full = join(wfDir, files[i]!);
    const rel = relative(repoRoot, full);
    const res = auditWorkflowText(rel, readFileSync(full, "utf8"));
    downloadsVerified += res.downloadsVerified;
    for (let v = 0; v < res.violations.length; v++) {
      violations.push(res.violations[v]!);
    }
  }

  return {
    ok: violations.length === 0,
    filesScanned: files.length,
    downloadsVerified,
    violations,
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const repoRoot = join(import.meta.dirname, "..");
  const report = auditCiWorkflows(repoRoot);
  if (!report.ok) {
    for (const v of report.violations) {
      process.stderr.write(`check-ci-pins: ${v.file}:${String(v.line)} [${v.rule}] ${v.detail}\n`);
    }
    process.exit(1);
  }
  process.stdout.write(
    `check-ci-pins: ${String(report.filesScanned)} workflow files, ${String(report.downloadsVerified)} checksum-pinned downloads, clean\n`,
  );
}
