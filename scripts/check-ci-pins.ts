/**
 * CI workflow supply-chain pin audit across `.github/workflows/*.yml`.
 *
 * Enforces fail-closed rules:
 * 1. No piped or command-substituted remote execution (`curl ... | sh`,
 *    `curl ... | /bin/bash`, `bash <(curl ...)`, backslash-continued pipes, etc.).
 * 2. Every `curl`/`wget` download in a workflow file must specify an explicit
 *    output target (`-o`/`--output` or `-O`/`--output-document`) and be verified
 *    on the immediately following non-empty, non-comment command by an unswallowed
 *    64-hex `sha256sum -c` (or `shasum -a 256 -c`) check on that exact target.
 * 3. Every GitHub Action `uses:` reference must be either a safe local `./` path
 *    (no `..`), a digest-pinned `docker://...@sha256:<64-hex>`, or an external
 *    action pinned to a 40-hex commit SHA or numeric version tag (`@vN[.M[.P]]`).
 *
 * Standalone TypeScript script runnable under Node 24 (`node scripts/check-ci-pins.ts`).
 */
import { closeSync, constants, fstatSync, openSync, readdirSync, readSync } from "node:fs";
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

type LogicalLine = {
  readonly lineNo: number;
  readonly text: string;
  readonly trimmed: string;
};

const MAX_WORKFLOW_FILE_BYTES = 2 * 1024 * 1024;
const YAML_META_LINE_RE = /^\s*(?:-\s*)?(?:name|if|id|description|working-directory|shell):/i;
const DOWNLOAD_CMD_RE = /(?:^|[\s;|&(])(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?(?:curl|wget)\b/i;
const VERSION_ONLY_RE = /\b(?:curl|wget)\s+(?:--version|--help|-V)\s*$/i;
const PIPED_EXEC_RE =
  /\b(?:curl|wget)\b[^\n]*\|\s*(?:(?:sudo(?:\s+-\S+)*|env(?:\s+\S+=\S+)*)\s+)*(?:\/[\w./-]+\/)?(?:ba|da|z|k|a|c|tc)?sh\b|\b(?:curl|wget)\b[^\n]*\|\s*(?:(?:sudo(?:\s+-\S+)*|env(?:\s+\S+=\S+)*)\s+)*(?:\/[\w./-]+\/)?(?:fish|pwsh|powershell|python[23]?|node|perl|ruby|php|xargs|eval)\b/i;
const SUBST_EXEC_RE =
  /(?:\b(?:(?:ba|da|z|k|a)?sh|eval|source|python[23]?|node|perl|ruby)\b|^\s*\.)[^\n]*(?:\$\(|`|<\()\s*(?:\/[\w./-]+\/)?(?:curl|wget)\b/i;
const USES_LINE_RE = /(?:^\s*(?:-\s*)?|[{,]\s*)uses:\s*("([^"]+)"|'([^']+)'|([^\s#,}]+))/;
const SHA40_RE = /^[0-9a-f]{40}$/;
const VERSION_TAG_RE = /^v\d+(?:\.\d+){0,2}$/;
const LOCAL_USES_RE = /^\.\/[A-Za-z0-9._/@-]+$/;
const DOCKER_PINNED_RE = /^docker:\/\/[^\s@]+@sha256:[0-9a-f]{64}$/;
const ACTION_REF_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_./-]+)?@([^\s@]+)$/;

function stripOuterQuotes(s: string): string {
  if (s.length >= 2) {
    const first = s[0];
    const last = s[s.length - 1];
    if ((first === '"' && last === '"') || (first === "'" && last === "'")) {
      return s.slice(1, -1);
    }
  }
  return s;
}

function buildLogicalLines(content: string): LogicalLine[] {
  const rawLines = content.split(/\r?\n/);
  const logical: LogicalLine[] = [];
  let i = 0;
  while (i < rawLines.length) {
    const startLineNo = i + 1;
    let combined = rawLines[i]!;
    if (!combined.trim().startsWith("#")) {
      while (combined.endsWith("\\") && i + 1 < rawLines.length) {
        i += 1;
        combined = combined.slice(0, -1) + " " + rawLines[i]!.trimStart();
      }
    }
    logical.push({ lineNo: startLineNo, text: combined, trimmed: combined.trim() });
    i += 1;
  }
  return logical;
}

function extractDownloadTarget(cmd: string): string | null {
  const isCurl = /(?:^|[\s;|&(])(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?curl\b/i.test(cmd);
  const isWget = /(?:^|[\s;|&(])(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?wget\b/i.test(cmd);

  // Refuse multi-URL downloads in a single invocation so every artifact requires its own checksummed step.
  const urlMatches = cmd.match(/\b(?:https?|ftp):\/\/[^\s"';|&]+/gi);
  if (urlMatches !== null && urlMatches.length > 1) {
    return null;
  }

  if (isCurl) {
    // Refuse implicit remote-name, config-file, or chained `--next` / `-:` curl forms that can download unchecked artifacts.
    if (/(?:^|\s)(?:-[A-Za-z]*O[A-Za-z]*|--remote-name(?:-all)?|-K\b|--config(?:=|\s)|--next\b|-:\b)/.test(cmd)) {
      return null;
    }
    const matches = Array.from(
      cmd.matchAll(/(?:^|\s)(?:-o\s*|--output(?:=|\s+))(?:"([^"]+)"|'([^']+)'|([^\s;|&]+))/g),
    );
    if (matches.length !== 1) return null;
    const m = matches[0]!;
    const target = m[1] ?? m[2] ?? m[3] ?? "";
    return target.length > 0 && target !== "-" ? target : null;
  }

  if (isWget) {
    // Refuse `-i`/`--input-file` batch downloads or multiple `-O`/`--output-document` targets.
    if (/(?:^|\s)(?:-i\b|--input-file(?:=|\s))/.test(cmd)) {
      return null;
    }
    const matches = Array.from(
      cmd.matchAll(/(?:^|\s)(?:-O\s*|--output-document(?:=|\s+))(?:"([^"]+)"|'([^']+)'|([^\s;|&]+))/g),
    );
    if (matches.length !== 1) return null;
    const m = matches[0]!;
    const target = m[1] ?? m[2] ?? m[3] ?? "";
    return target.length > 0 && target !== "-" ? target : null;
  }

  return null;
}

function hasUnsafeChaining(cmd: string): boolean {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i]!;
    if (ch === "\\" && !inSingle && i + 1 < cmd.length) {
      i += 1;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (!inSingle) {
      if (ch === "`") return true;
      if (ch === "$" && cmd[i + 1] === "(") return true;
    }
    if (!inSingle && !inDouble) {
      if (ch === "|" || ch === ";" || ch === "&" || ch === ">") return true;
      if (ch === "<" && cmd[i + 1] === "(") return true;
    }
  }
  return false;
}

function verifyChecksumLineMatchesTarget(trimmed: string, expectedTarget: string): boolean {
  // Reject any command chaining, fallback (`|| true`), backgrounding, or permissive check flags.
  if (/[;&`]|\|\||--ignore-missing\b|--warn\b|--status\b/i.test(trimmed)) {
    return false;
  }
  const parts = trimmed.split("|");
  if (parts.length !== 2) return false;
  const lhs = parts[0]!.trim();
  const rhs = parts[1]!.trim();
  const rhsOk =
    /^(?:sha256sum\s+(?:--check|-c)(?:\s+-)?|shasum\s+-a\s*256\s+(?:--check|-c)(?:\s+-)?)$/.test(rhs);
  if (!rhsOk) return false;
  const lhsMatch = /^(?:echo|printf)\s+(.+)$/.exec(lhs);
  if (lhsMatch === null) return false;
  const payload = stripOuterQuotes(lhsMatch[1]!.trim()).replace(/\\n$/, "").trim();
  const shaTarget = /^([0-9a-f]{64})[ \t]+\*?(\S+)$/i.exec(payload);
  if (shaTarget === null) return false;
  const verifiedTarget = stripOuterQuotes(shaTarget[2]!);
  return verifiedTarget === expectedTarget;
}

function isPinnedActionRef(ref: string): boolean {
  if (ref.startsWith("./")) {
    if (!LOCAL_USES_RE.test(ref)) return false;
    const segments = ref.split("/");
    for (let i = 0; i < segments.length; i++) {
      if (segments[i] === "..") return false;
    }
    return true;
  }
  if (ref.startsWith("docker://")) {
    return DOCKER_PINNED_RE.test(ref);
  }
  const m = ACTION_REF_RE.exec(ref);
  if (m === null) return false;
  const pin = m[1]!;
  return SHA40_RE.test(pin) || VERSION_TAG_RE.test(pin);
}

export function auditWorkflowText(relPath: string, content: string): {
  readonly downloadsVerified: number;
  readonly violations: CiPinViolation[];
} {
  const lines = buildLogicalLines(content);
  const violations: CiPinViolation[] = [];
  const consumedChecksumIdx = new Set<number>();
  let downloadsVerified = 0;

  for (let i = 0; i < lines.length; i++) {
    const entry = lines[i]!;
    const line = entry.text;
    const trimmed = entry.trimmed;
    if (trimmed.length === 0 || trimmed.startsWith("#")) continue;

    const usesMatch = USES_LINE_RE.exec(line);
    if (usesMatch !== null) {
      const ref = (usesMatch[2] ?? usesMatch[3] ?? usesMatch[4] ?? "").trim();
      if (!isPinnedActionRef(ref)) {
        violations.push({
          file: relPath,
          line: entry.lineNo,
          rule: "floating-action-ref",
          detail: `unpinned or floating GitHub Action ref is forbidden: ${ref}`,
        });
      }
      continue;
    }

    if (YAML_META_LINE_RE.test(line)) continue;

    if (PIPED_EXEC_RE.test(line) || SUBST_EXEC_RE.test(line)) {
      violations.push({
        file: relPath,
        line: entry.lineNo,
        rule: "piped-remote-exec",
        detail: `piped or substituted remote shell execution is forbidden: ${trimmed}`,
      });
      continue;
    }

    const cmdText = trimmed.replace(/^(?:-\s*)?run:\s*/i, "");
    if (DOWNLOAD_CMD_RE.test(cmdText) && !VERSION_ONLY_RE.test(cmdText)) {
      const target = extractDownloadTarget(cmdText);
      const hasChaining = hasUnsafeChaining(cmdText);
      let nextIdx = -1;
      for (let j = i + 1; j < lines.length; j++) {
        const nextTrimmed = lines[j]!.trimmed;
        if (nextTrimmed.length === 0 || nextTrimmed.startsWith("#")) continue;
        nextIdx = j;
        break;
      }

      if (
        !hasChaining &&
        target !== null &&
        nextIdx >= 0 &&
        !consumedChecksumIdx.has(nextIdx) &&
        verifyChecksumLineMatchesTarget(lines[nextIdx]!.trimmed, target)
      ) {
        consumedChecksumIdx.add(nextIdx);
        downloadsVerified += 1;
      } else {
        violations.push({
          file: relPath,
          line: entry.lineNo,
          rule: "unchecksummed-download",
          detail: `external download lacks an immediately following 64-hex sha256sum -c check for its exact output target: ${trimmed}`,
        });
      }
    }
  }

  return { downloadsVerified, violations };
}

function readBoundedRegularWorkflow(filePath: string): { readonly ok: true; readonly text: string } | { readonly ok: false } {
  const flags = constants.O_RDONLY | (process.platform === "win32" ? 0 : constants.O_NOFOLLOW);
  let fd: number;
  try {
    fd = openSync(filePath, flags);
  } catch {
    return { ok: false };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > MAX_WORKFLOW_FILE_BYTES) {
      return { ok: false };
    }
    const buf = Buffer.allocUnsafe(st.size + 1);
    let offset = 0;
    while (offset < buf.length) {
      const n = readSync(fd, buf, offset, buf.length - offset, null);
      if (n <= 0) break;
      offset += n;
    }
    if (offset > MAX_WORKFLOW_FILE_BYTES) {
      return { ok: false };
    }
    return { ok: true, text: buf.subarray(0, offset).toString("utf8") };
  } finally {
    closeSync(fd);
  }
}

export function auditCiWorkflows(repoRoot: string): CiPinAuditReport {
  const wfDir = join(repoRoot, ".github", "workflows");
  const files = readdirSync(wfDir)
    .filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"))
    .sort();
  const violations: CiPinViolation[] = [];
  let downloadsVerified = 0;

  if (files.length === 0) {
    violations.push({
      file: ".github/workflows",
      line: 1,
      rule: "floating-action-ref",
      detail: "no workflow files found under .github/workflows",
    });
    return { ok: false, filesScanned: 0, downloadsVerified: 0, violations };
  }

  for (let i = 0; i < files.length; i++) {
    const full = join(wfDir, files[i]!);
    const rel = relative(repoRoot, full);
    const loaded = readBoundedRegularWorkflow(full);
    if (!loaded.ok) {
      violations.push({
        file: rel,
        line: 1,
        rule: "floating-action-ref",
        detail: "workflow entry must be a bounded regular file (symlinks and oversized files are refused)",
      });
      continue;
    }
    const res = auditWorkflowText(rel, loaded.text);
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
