/**
 * Output verbosity selection (`compact` vs `full` JSON) for `zero` CLI commands.
 *
 * Precedence (highest first):
 *   1. Explicit CLI flag: `--compact` forces compact; `--no-compact` forces full.
 *      Passing both together is a usage error (exit 2).
 *   2. Explicit environment variable: `ZERO_OUTPUT=compact` or `ZERO_OUTPUT=full`
 *      (ASCII case-insensitive, trimmed). Any other non-empty value is a usage error (exit 2).
 *   3. Reliable coding-agent environment detection (when `ZERO_OUTPUT` is unset/empty):
 *      if any signal in `AGENT_ENV_SIGNALS` is set to a non-empty, non-falsy value
 *      (not `"0"` or `"false"`), default to compact output. Generic CI/TTY signals
 *      (`CI`, `TERM`, non-TTY pipes) are never treated as agent signals so humans,
 *      scripts, and CI jobs continue to receive full JSON by default.
 *   4. Default: full JSON.
 */

export const ZERO_OUTPUT_ENV = "ZERO_OUTPUT";

/**
 * Documented coding-agent environment variables that default `zero` to compact output
 * when neither `--compact`/`--no-compact` nor `ZERO_OUTPUT` is set.
 */
export const AGENT_ENV_SIGNALS: readonly string[] = [
  "AI_AGENT",
  "CLAUDECODE",
  "CLAUDE_CODE_ENTRYPOINT",
  "CODEX_SANDBOX",
  "CODEX_CI",
  "CODEX_THREAD_ID",
  "CURSOR_AGENT",
  "OPENCODE",
  "AMP_CURRENT_THREAD_ID",
  "GOOSE_PROVIDER",
  "AIDER_MODEL",
  "WINDSURF_AGENT",
  "GEMINI_CLI",
];

export type OutputModeSource = "flag" | "env" | "agent" | "default";

export type OutputModeOk = {
  ok: true;
  compact: boolean;
  /** True only when the caller explicitly passed `--compact` on the command line. */
  explicitCompact: boolean;
  source: OutputModeSource;
  signal: string | null;
};

export type OutputModeError = {
  ok: false;
  detail: string;
};

export type OutputModeResult = OutputModeOk | OutputModeError;

function isTruthySignalValue(raw: string | undefined): boolean {
  if (raw === undefined) return false;
  const trimmed = raw.trim().toLowerCase();
  if (trimmed.length === 0) return false;
  if (trimmed === "0" || trimmed === "false") return false;
  return true;
}

/**
 * Returns the first matching coding-agent environment variable name from `AGENT_ENV_SIGNALS`,
 * or `null` when none is set to a truthy value.
 */
export function detectAgentEnv(env: NodeJS.ProcessEnv = process.env): string | null {
  for (let i = 0; i < AGENT_ENV_SIGNALS.length; i++) {
    const name = AGENT_ENV_SIGNALS[i] as string;
    if (isTruthySignalValue(env[name])) {
      return name;
    }
  }
  return null;
}

/** Resolve output mode from pre-parsed boolean flags plus environment. */
export function resolveOutputModeFromFlags(
  hasCompact: boolean,
  hasNoCompact: boolean,
  env: NodeJS.ProcessEnv = process.env,
): OutputModeResult {
  if (hasCompact && hasNoCompact) {
    return { ok: false, detail: "pass either --compact or --no-compact, not both" };
  }
  if (hasCompact) {
    return { ok: true, compact: true, explicitCompact: true, source: "flag", signal: null };
  }
  if (hasNoCompact) {
    return { ok: true, compact: false, explicitCompact: false, source: "flag", signal: null };
  }
  const rawEnv = env[ZERO_OUTPUT_ENV];
  if (rawEnv !== undefined) {
    const trimmed = rawEnv.trim();
    if (trimmed.length > 0) {
      const lower = trimmed.toLowerCase();
      if (lower === "compact") {
        return { ok: true, compact: true, explicitCompact: false, source: "env", signal: ZERO_OUTPUT_ENV };
      }
      if (lower === "full") {
        return { ok: true, compact: false, explicitCompact: false, source: "env", signal: ZERO_OUTPUT_ENV };
      }
      return {
        ok: false,
        detail: `${ZERO_OUTPUT_ENV} must be "compact" or "full", got "${trimmed}"`,
      };
    }
  }
  const detected = detectAgentEnv(env);
  if (detected !== null) {
    return { ok: true, compact: true, explicitCompact: false, source: "agent", signal: detected };
  }
  return { ok: true, compact: false, explicitCompact: false, source: "default", signal: null };
}

/** Resolve output mode directly from a CLI argument vector plus environment. */
export function resolveOutputMode(
  args: readonly string[],
  env: NodeJS.ProcessEnv = process.env,
): OutputModeResult {
  let hasCompact = false;
  let hasNoCompact = false;
  for (let i = 0; i < args.length; i++) {
    const tok = args[i] as string;
    if (tok === "--compact") hasCompact = true;
    else if (tok === "--no-compact") hasNoCompact = true;
  }
  return resolveOutputModeFromFlags(hasCompact, hasNoCompact, env);
}
