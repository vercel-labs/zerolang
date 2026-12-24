/**
 * Tool and skill-section ablation engine and per-sink token instrumentation
 * for `bench/gate-eval/`.
 *
 * Supports ablating any skill file, any Markdown heading section inside the skill,
 * any CLI subcommand, or any CLI flag inside an isolated evaluation workspace.
 */
import { createHash } from "node:crypto";
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join, relative, resolve, sep } from "node:path";

export type ArmConfig = {
  readonly name: string;
  /** Path to `zero` executable or `src/cli.ts` script. */
  readonly zeroBin: string;
  /** Path to the skill directory (`skills/zerolang` by default). */
  readonly skillDir: string;
  /** Skill ablations: `section:<heading>`, `file:<relpath>`, `strip-skill`, `compact-skill`. */
  readonly ablateSkill: readonly string[];
  /** Tool ablations: `cmd:<subcommand>`, `flag:<--flag>`, `block-experimental:<name>`, `enable-experimental:<name>`. */
  readonly ablateTool: readonly string[];
  /** Optional extra prompt hint for an arm (kept empty in standard A/B runs). */
  readonly promptSuffix?: string;
};

export type BuiltArmAssets = {
  readonly name: string;
  readonly zeroWrapper: string;
  readonly skillDir: string;
  readonly skillBytes: number;
  readonly skillDigest: string;
  readonly toolDigest: string;
};

export type ToolCallRecord = {
  readonly name?: string;
  readonly status?: string;
  readonly arguments?: Record<string, unknown>;
  readonly duration_ms?: number;
  readonly result?: {
    readonly text?: string;
    readonly bytes?: number;
    readonly truncated?: boolean;
  };
  readonly command_result?: {
    readonly command?: string;
    readonly exit_code?: number;
    readonly stdout_bytes?: number;
    readonly stderr_bytes?: number;
  };
};

export type TokenSinkStats = {
  readonly totalToolCalls: number;
  readonly totalToolResultBytes: number;
  readonly wholeFileReadCalls: number;
  readonly wholeFileReadBytes: number;
  readonly skillReadCalls: number;
  readonly skillReadBytes: number;
  readonly indexReadCalls: number;
  readonly indexReadBytes: number;
  readonly errorOutputCalls: number;
  readonly errorOutputBytes: number;
  readonly searchSliceCalls: number;
  readonly searchSliceBytes: number;
  readonly scopeFlagCalls: number;
  readonly retryCalls: number;
  readonly verifyCalls: number;
  readonly lintCalls: number;
};

/**
 * Strips any Markdown section whose heading (`#`, `##`, `###`, `####`) contains
 * `headingNeedle` (case-insensitive), removing lines until the next heading of
 * equal or higher level.
 */
export function stripMarkdownSection(markdown: string, headingNeedle: string): string {
  const needle = headingNeedle.trim().toLowerCase();
  if (needle.length === 0) return markdown;
  const lines = markdown.split("\n");
  const out: string[] = [];
  let skipLevel: number | null = null;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    const match = /^(#{1,6})\s+(.*)$/.exec(line);
    if (match !== null) {
      const level = (match[1] as string).length;
      const title = (match[2] as string).trim().toLowerCase();
      if (skipLevel !== null && level <= skipLevel) {
        skipLevel = null;
      }
      if (skipLevel === null && title.includes(needle)) {
        skipLevel = level;
        continue;
      }
    }
    if (skipLevel === null) {
      out.push(line);
    }
  }
  return out.join("\n").replace(/\n{3,}/g, "\n\n");
}

/**
 * Compacts a Markdown skill file by stripping fenced code blocks longer than 10 lines
 * and markdown tables with more than 6 rows, keeping headings and concise bullets intact.
 */
export function compactSkillMarkdown(markdown: string): string {
  const lines = markdown.split("\n");
  const out: string[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i] as string;
    if (line.trimStart().startsWith("```")) {
      const block: string[] = [line];
      i += 1;
      while (i < lines.length) {
        const cur = lines[i] as string;
        block.push(cur);
        i += 1;
        if (cur.trimStart().startsWith("```")) break;
      }
      if (block.length <= 12) {
        for (const b of block) out.push(b);
      } else {
        out.push(block[0] as string);
        for (let k = 1; k <= 6; k++) out.push(block[k] as string);
        out.push("...");
        out.push(block[block.length - 1] as string);
      }
      continue;
    }
    out.push(line);
    i += 1;
  }
  return out.join("\n").replace(/\n{3,}/g, "\n\n");
}

function collectFilesRecursive(dir: string, out: string[]): void {
  if (!existsSync(dir)) return;
  const entries = readdirSync(dir).sort();
  for (let i = 0; i < entries.length; i++) {
    const full = join(dir, entries[i] as string);
    if (statSync(full).isDirectory()) {
      collectFilesRecursive(full, out);
    } else {
      out.push(full);
    }
  }
}

const SAFE_TOKEN_RE = /^[a-z0-9][a-z0-9-]*$/;
const SAFE_FLAG_RE = /^--[a-z0-9][a-z0-9-]*$/;

function shellSingleQuote(value: string): string {
  return "'" + value.replace(/'/g, "'\\''") + "'";
}

function requireSafeToken(value: string, label: string): string {
  if (!SAFE_TOKEN_RE.test(value)) {
    throw new Error(`Invalid ${label} in ablation spec: ${JSON.stringify(value)}`);
  }
  return value;
}

function requireSafeFlag(value: string): string {
  const normalized = value.startsWith("--") ? value : `--${value}`;
  if (!SAFE_FLAG_RE.test(normalized)) {
    throw new Error(`Invalid flag in ablation spec: ${JSON.stringify(value)}`);
  }
  return normalized;
}

export function buildZeroWrapperScript(
  zeroBin: string,
  ablateTool: readonly string[],
): string {
  if (zeroBin.includes("\0") || zeroBin.includes("\n") || zeroBin.includes("\r")) {
    throw new Error("Invalid zero binary path");
  }
  const blockedCmds: string[] = [];
  const blockedFlags: string[] = [];
  const blockedExperimental: string[] = [];
  const enabledExperimental: string[] = [];

  for (let i = 0; i < ablateTool.length; i++) {
    const spec = ablateTool[i] as string;
    if (spec.startsWith("cmd:")) {
      blockedCmds.push(requireSafeToken(spec.slice("cmd:".length).trim(), "command"));
    } else if (spec.startsWith("flag:")) {
      blockedFlags.push(requireSafeFlag(spec.slice("flag:".length).trim()));
    } else if (spec.startsWith("block-experimental:")) {
      blockedExperimental.push(
        requireSafeToken(spec.slice("block-experimental:".length).trim(), "experimental feature"),
      );
    } else if (spec.startsWith("enable-experimental:")) {
      enabledExperimental.push(
        requireSafeToken(spec.slice("enable-experimental:".length).trim(), "experimental feature"),
      );
    } else {
      throw new Error(`Unknown tool ablation spec: ${JSON.stringify(spec)}`);
    }
  }

  const isTs = zeroBin.endsWith(".ts");
  const execLine = isTs
    ? `exec ${shellSingleQuote(process.execPath)} ${shellSingleQuote(zeroBin)} "$@"`
    : `exec ${shellSingleQuote(zeroBin)} "$@"`;

  const lines: string[] = [
    "#!/usr/bin/env bash",
    "set -euo pipefail",
  ];

  if (enabledExperimental.length > 0) {
    const joined = enabledExperimental.join(",");
    lines.push(
      `if [ -n "\${ZERO_EXPERIMENTAL:-}" ]; then export ZERO_EXPERIMENTAL="\${ZERO_EXPERIMENTAL},${joined}"; else export ZERO_EXPERIMENTAL=${shellSingleQuote(joined)}; fi`,
    );
  }

  if (blockedExperimental.length > 0) {
    lines.push("unset ZERO_EXPERIMENTAL");
    for (const feat of blockedExperimental) {
      const errJson = JSON.stringify({
        ok: false,
        code: "usage",
        message: `feature disabled in ablation: ${feat}`,
      });
      lines.push(
        `for arg in "$@"; do case "$arg" in --experimental=*${feat}*) printf '%s\\n' ${shellSingleQuote(errJson)} >&2; exit 2;; esac; done`,
      );
    }
  }

  if (blockedFlags.length > 0) {
    for (const flag of blockedFlags) {
      const errJson = JSON.stringify({
        ok: false,
        code: "usage",
        message: `flag disabled in ablation: ${flag}`,
      });
      lines.push(
        `for arg in "$@"; do case "$arg" in ${shellSingleQuote(flag)}|${shellSingleQuote(flag)}=*) printf '%s\\n' ${shellSingleQuote(errJson)} >&2; exit 2;; esac; done`,
      );
    }
  }

  if (blockedCmds.length > 0) {
    lines.push('first_cmd=""');
    lines.push('for arg in "$@"; do case "$arg" in --experimental=*) continue;; *) first_cmd="$arg"; break;; esac; done');
    for (const cmd of blockedCmds) {
      const errJson = JSON.stringify({
        ok: false,
        error: "unknown-command",
        command: cmd,
      });
      lines.push(
        `if [ "$first_cmd" = ${shellSingleQuote(cmd)} ]; then printf '%s\\n' ${shellSingleQuote(errJson)} >&2; exit 2; fi`,
      );
    }
  }

  lines.push(execLine);
  return lines.join("\n") + "\n";
}

export function materializeArmAssets(
  assetsRoot: string,
  arm: ArmConfig,
): BuiltArmAssets {
  const safeName = arm.name.replace(/[^a-zA-Z0-9._-]/g, "_");
  if (safeName.length === 0 || safeName === "." || safeName === "..") {
    throw new Error(`Invalid arm name: ${JSON.stringify(arm.name)}`);
  }
  const resolvedAssetsRoot = resolve(assetsRoot);
  const armDir = resolve(resolvedAssetsRoot, safeName);
  if (!armDir.startsWith(resolvedAssetsRoot + sep)) {
    throw new Error(`Arm directory escapes assets root: ${arm.name}`);
  }
  rmSync(armDir, { recursive: true, force: true });
  mkdirSync(armDir, { recursive: true });

  const skillDest = resolve(armDir, "skill");
  mkdirSync(skillDest, { recursive: true });

  const stripEntireSkill = arm.ablateSkill.includes("strip-skill");
  if (!stripEntireSkill && existsSync(arm.skillDir)) {
    cpSync(arm.skillDir, skillDest, { recursive: true });

    for (let i = 0; i < arm.ablateSkill.length; i++) {
      const spec = arm.ablateSkill[i] as string;
      if (spec.startsWith("file:")) {
        const rel = spec.slice("file:".length).trim().replace(/^\/+/, "");
        if (rel.length === 0 || rel.includes("\0")) {
          throw new Error(`Invalid skill file ablation spec: ${JSON.stringify(spec)}`);
        }
        const target = resolve(skillDest, rel);
        if (target === skillDest || !target.startsWith(skillDest + sep)) {
          throw new Error(`Skill file ablation escapes skill directory: ${JSON.stringify(spec)}`);
        }
        if (existsSync(target)) {
          rmSync(target, { recursive: true, force: true });
        }
        const skillMdPath = join(skillDest, "SKILL.md");
        if (existsSync(skillMdPath)) {
          const text = readFileSync(skillMdPath, "utf8");
          const filtered = text
            .split("\n")
            .filter((line) => !line.includes(rel))
            .join("\n");
          writeFileSync(skillMdPath, filtered, "utf8");
        }
      }
    }

    const mdFiles: string[] = [];
    collectFilesRecursive(skillDest, mdFiles);
    for (let fi = 0; fi < mdFiles.length; fi++) {
      const filePath = mdFiles[fi] as string;
      if (!filePath.endsWith(".md")) continue;
      let text = readFileSync(filePath, "utf8");
      for (let i = 0; i < arm.ablateSkill.length; i++) {
        const spec = arm.ablateSkill[i] as string;
        if (spec.startsWith("section:")) {
          text = stripMarkdownSection(text, spec.slice("section:".length));
        } else if (spec === "compact-skill") {
          text = compactSkillMarkdown(text);
        }
      }
      writeFileSync(filePath, text, "utf8");
    }
  }

  const skillFiles: string[] = [];
  collectFilesRecursive(skillDest, skillFiles);
  const skillHasher = createHash("sha256");
  let skillBytes = 0;
  for (let i = 0; i < skillFiles.length; i++) {
    const f = skillFiles[i] as string;
    const data = readFileSync(f);
    skillBytes += data.length;
    skillHasher.update(relative(skillDest, f) + "\0");
    skillHasher.update(data);
  }
  const skillDigest = "sha256:" + skillHasher.digest("hex");

  const wrapperText = buildZeroWrapperScript(arm.zeroBin, arm.ablateTool);
  const zeroWrapper = join(armDir, "zero");
  writeFileSync(zeroWrapper, wrapperText, "utf8");
  chmodSync(zeroWrapper, 0o755);
  const toolDigest = "sha256:" + createHash("sha256").update(wrapperText, "utf8").digest("hex");

  return {
    name: arm.name,
    zeroWrapper,
    skillDir: skillDest,
    skillBytes,
    skillDigest,
    toolDigest,
  };
}

/**
 * Attributes tool-call volume and failures to concrete token sinks so runs can
 * rank whole-file reads, long error output, skill size, up-front index reads,
 * and retries directly from raw session logs.
 */
export function analyzeToolCallSinks(
  toolCalls: readonly ToolCallRecord[],
): TokenSinkStats {
  let totalToolResultBytes = 0;
  let wholeFileReadCalls = 0;
  let wholeFileReadBytes = 0;
  let skillReadCalls = 0;
  let skillReadBytes = 0;
  let indexReadCalls = 0;
  let indexReadBytes = 0;
  let errorOutputCalls = 0;
  let errorOutputBytes = 0;
  let searchSliceCalls = 0;
  let searchSliceBytes = 0;
  let scopeFlagCalls = 0;
  let retryCalls = 0;
  let verifyCalls = 0;
  let lintCalls = 0;

  for (let i = 0; i < toolCalls.length; i++) {
    const tc = toolCalls[i] as ToolCallRecord;
    const name = String(tc.name ?? "");
    const args = tc.arguments ?? {};
    const pathArg = String(args["path"] ?? "");
    const cmdArg = String(args["command"] ?? tc.command_result?.command ?? "");
    const resultBytes = Number(tc.result?.bytes ?? 0);
    const resultText = String(tc.result?.text ?? "");
    const exitCode = tc.command_result?.exit_code;

    totalToolResultBytes += resultBytes;

    // 1. Skill reads
    if (
      pathArg.includes("/skill/") ||
      pathArg.endsWith("SKILL.md") ||
      pathArg.includes("references/") ||
      /\b(cat|head|tail|sed)\b[^;\n]*(SKILL\.md|references\/|\/skill\/)/.test(cmdArg)
    ) {
      skillReadCalls += 1;
      skillReadBytes += resultBytes;
    }

    // 2. Whole-file reads of .hex / source files and index reads (vs bounded line slices or zero search/slice)
    if (name === "read_file") {
      if (pathArg.includes("index-")) {
        indexReadCalls += 1;
        indexReadBytes += resultBytes;
      }
      const lineCount = args["line_count"];
      const isHex = pathArg.endsWith(".hex");
      const isBoundedSmall = typeof lineCount === "number" && lineCount <= 120;
      if (isHex && !isBoundedSmall) {
        wholeFileReadCalls += 1;
        wholeFileReadBytes += resultBytes;
      }
    } else if (name === "shell") {
      if (/\b(cat|nl)\b[^;\n]*\.hex\b/.test(cmdArg)) {
        wholeFileReadCalls += 1;
        wholeFileReadBytes += resultBytes;
      }
      if (/\b(zero|\/zero)\b[^;\n]*\bindex\b/.test(cmdArg) || /\bindex-/.test(cmdArg)) {
        indexReadCalls += 1;
        indexReadBytes += resultBytes;
      }
      if (/\b(zero|\/zero)\b[^;\n]*\b(search|slice)\b/.test(cmdArg)) {
        searchSliceCalls += 1;
        searchSliceBytes += resultBytes;
      }
      if (cmdArg.includes("--scope")) {
        scopeFlagCalls += 1;
      }
      if (/\b(verify-leaf|verify-elf|verify\s+--project)\b/.test(cmdArg)) {
        verifyCalls += 1;
      }
      if (/\b(lint|lint-offsets)\b/.test(cmdArg)) {
        lintCalls += 1;
      }
    }

    // 3. Error output & retries
    const failedCommand = typeof exitCode === "number" && exitCode !== 0;
    const failedStatus = tc.status === "error";
    const jsonRefusal = resultText.includes('"ok":false') || resultText.includes('"ok": false');
    if (failedCommand || failedStatus || jsonRefusal) {
      errorOutputCalls += 1;
      errorOutputBytes += resultBytes;
      if (
        /\b(verify-leaf|verify-elf|verify\s|lint|lint-offsets|test\s|write\s|edit\s|pack\s|run-leaf|run-elf)\b/.test(
          cmdArg,
        )
      ) {
        retryCalls += 1;
      }
    }
  }

  return {
    totalToolCalls: toolCalls.length,
    totalToolResultBytes,
    wholeFileReadCalls,
    wholeFileReadBytes,
    skillReadCalls,
    skillReadBytes,
    indexReadCalls,
    indexReadBytes,
    errorOutputCalls,
    errorOutputBytes,
    searchSliceCalls,
    searchSliceBytes,
    scopeFlagCalls,
    retryCalls,
    verifyCalls,
    lintCalls,
  };
}
