/**
 * Phase 0 PR-00a: Sealed 3-arch caller-callee composition pilot runner.
 *
 * Validates SHA-256 digests of every routine image, spec, and callee artifact before invoking
 * `zero prove --callee`, rejects `assume:` callees and invalid native `--fp-model opaque-bv`
 * flags fail-closed, and runs live uncached proofs across `linux-x86_64`, `linux-aarch64`,
 * and `wasm32`.
 *
 * Usage:
 *   node scripts/media-composition-pilot.ts [--manifest PATH] [--target TARGET] [--solver z3|none] [--json]
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { parseHexInput } from "../src/verify/parse-hex.ts";

export const MEDIA_COMPOSITION_PILOT_SCHEMA = "zerolang-media-composition-pilot-v1";

export type PilotCalleeEntry =
  | {
      readonly kind: "native";
      readonly rel_offset: string;
      readonly hex: string;
      readonly spec: string;
      readonly hints?: string;
      readonly contract?: string;
    }
  | {
      readonly kind: "wasm";
      readonly func: string;
      readonly spec: string;
      readonly hints?: string;
    };

export type PilotTargetEntry = {
  readonly id: string;
  readonly target: "linux-x86_64" | "linux-aarch64" | "wasm32";
  readonly hex?: string;
  readonly offset?: number;
  readonly length?: number;
  readonly wasm_hex?: string;
  readonly func?: string;
  readonly spec: string;
  readonly hints?: string;
  readonly fp_model: "refuse" | "opaque-bv" | "ieee";
  readonly smt_only: boolean;
  readonly callees: readonly PilotCalleeEntry[];
};

export type PilotManifest = {
  readonly schema: typeof MEDIA_COMPOSITION_PILOT_SCHEMA;
  readonly description: string;
  readonly wasm_composition_note: string;
  readonly digests: Readonly<Record<string, string>>;
  readonly targets: readonly PilotTargetEntry[];
};

export type PilotTargetResult = {
  readonly id: string;
  readonly target: string;
  readonly ok: boolean;
  readonly verdict: string;
  readonly code: string;
  readonly elapsed_ms: number;
  readonly vc_count: number;
  readonly assumed_callees: number;
  readonly message: string | null;
};

export type PilotValidationResult =
  | { readonly ok: true; readonly manifest: PilotManifest }
  | { readonly ok: false; readonly code: string; readonly message: string };

function sha256File(absPath: string): string {
  const buf = readFileSync(absPath);
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

function isNativeTarget(target: string): boolean {
  return target === "linux-x86_64" || target === "linux-aarch64";
}

/**
 * Parses and strictly validates a composition pilot manifest, failing closed on missing files,
 * digest mismatches, native `opaque-bv` fp_model, or `assume:` callees.
 */
export function loadAndValidatePilotManifest(
  manifestPath: string,
  repoRoot: string,
): PilotValidationResult {
  if (!existsSync(manifestPath)) {
    return { ok: false, code: "pilot-manifest-missing", message: `manifest not found: ${manifestPath}` };
  }
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(manifestPath, "utf8")) as unknown;
  } catch (err) {
    return {
      ok: false,
      code: "pilot-manifest-invalid-json",
      message: err instanceof Error ? err.message : String(err),
    };
  }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    return { ok: false, code: "pilot-manifest-invalid", message: "manifest root must be a JSON object" };
  }
  const obj = raw as Record<string, unknown>;
  if (obj["schema"] !== MEDIA_COMPOSITION_PILOT_SCHEMA) {
    return {
      ok: false,
      code: "pilot-schema-mismatch",
      message: `expected schema '${MEDIA_COMPOSITION_PILOT_SCHEMA}'`,
    };
  }
  const digests = obj["digests"];
  if (digests === null || typeof digests !== "object" || Array.isArray(digests)) {
    return { ok: false, code: "pilot-digests-invalid", message: "manifest missing digests map" };
  }
  const digestMap = digests as Record<string, unknown>;
  for (const rel of Object.keys(digestMap)) {
    const expected = digestMap[rel];
    if (typeof expected !== "string" || !/^sha256:[0-9a-f]{64}$/.test(expected)) {
      return { ok: false, code: "pilot-digest-format", message: `invalid sha256 digest for '${rel}'` };
    }
    const abs = resolve(repoRoot, rel);
    if (!existsSync(abs)) {
      return { ok: false, code: "pilot-artifact-missing", message: `sealed file missing: '${rel}'` };
    }
    const actual = sha256File(abs);
    if (actual !== expected) {
      return {
        ok: false,
        code: "pilot-digest-mismatch",
        message: `stale digest for '${rel}': expected ${expected}, got ${actual}`,
      };
    }
  }

  const targetsRaw = obj["targets"];
  if (!Array.isArray(targetsRaw) || targetsRaw.length === 0) {
    return { ok: false, code: "pilot-targets-empty", message: "manifest requires non-empty targets array" };
  }

  for (let i = 0; i < targetsRaw.length; i++) {
    const t = targetsRaw[i] as Record<string, unknown>;
    const target = t["target"];
    if (target !== "linux-x86_64" && target !== "linux-aarch64" && target !== "wasm32") {
      return { ok: false, code: "pilot-target-invalid", message: `unsupported target at index ${String(i)}` };
    }
    const fpModel = t["fp_model"];
    if (fpModel !== "refuse" && fpModel !== "opaque-bv" && fpModel !== "ieee") {
      return { ok: false, code: "pilot-fp-model-invalid", message: `invalid fp_model '${String(fpModel)}'` };
    }
    if (fpModel === "opaque-bv" && isNativeTarget(target)) {
      return {
        ok: false,
        code: "pilot-native-opaque-bv-forbidden",
        message: `target '${target}' refuses --fp-model opaque-bv (WebAssembly only)`,
      };
    }
    const specRel = t["spec"];
    if (typeof specRel !== "string" || typeof digestMap[specRel] !== "string") {
      return { ok: false, code: "pilot-unsealed-spec", message: `spec '${String(specRel)}' is not sealed in digests` };
    }
    if (t["hints"] !== undefined) {
      const hintsRel = t["hints"];
      if (typeof hintsRel !== "string" || typeof digestMap[hintsRel] !== "string") {
        return { ok: false, code: "pilot-unsealed-hints", message: `hints '${String(hintsRel)}' is not sealed in digests` };
      }
    }
    if (isNativeTarget(target)) {
      const hexRel = t["hex"];
      if (typeof hexRel !== "string" || typeof digestMap[hexRel] !== "string") {
        return { ok: false, code: "pilot-unsealed-hex", message: `hex '${String(hexRel)}' is not sealed in digests` };
      }
    } else {
      const wRel = t["wasm_hex"];
      if (typeof wRel !== "string" || typeof digestMap[wRel] !== "string") {
        return { ok: false, code: "pilot-unsealed-wasm", message: `wasm_hex '${String(wRel)}' is not sealed in digests` };
      }
    }
    const callees = t["callees"];
    if (!Array.isArray(callees) || callees.length === 0) {
      return { ok: false, code: "pilot-callees-missing", message: `target '${String(t["id"])}' has no callees` };
    }
    for (let j = 0; j < callees.length; j++) {
      const c = callees[j] as Record<string, unknown>;
      const cSpec = c["spec"];
      if (typeof cSpec !== "string" || typeof digestMap[cSpec] !== "string") {
        return { ok: false, code: "pilot-unsealed-callee-spec", message: `callee spec '${String(cSpec)}' not sealed` };
      }
      if (c["hints"] !== undefined) {
        const cHints = c["hints"];
        if (typeof cHints !== "string" || typeof digestMap[cHints] !== "string") {
          return {
            ok: false,
            code: "pilot-unsealed-callee-hints",
            message: `callee hints '${String(cHints)}' not sealed`,
          };
        }
      }
      if (c["contract"] !== undefined) {
        const cContract = c["contract"];
        if (typeof cContract !== "string" || typeof digestMap[cContract] !== "string") {
          return {
            ok: false,
            code: "pilot-unsealed-callee-contract",
            message: `callee contract '${String(cContract)}' not sealed`,
          };
        }
      }
      if (c["kind"] === "wasm") {
        const fnName = c["func"];
        if (typeof fnName !== "string" || fnName.length === 0 || fnName.startsWith("assume:")) {
          return {
            ok: false,
            code: "pilot-assumed-callee-forbidden",
            message: `wasm callee '${String(fnName)}' must be verified (assume: is forbidden)`,
          };
        }
      } else if (c["kind"] === "native") {
        const cHex = c["hex"];
        if (typeof cHex !== "string" || typeof digestMap[cHex] !== "string") {
          return { ok: false, code: "pilot-unsealed-callee-hex", message: `callee hex '${String(cHex)}' not sealed` };
        }
      } else {
        return { ok: false, code: "pilot-callee-kind-invalid", message: `invalid callee kind '${String(c["kind"])}'` };
      }
    }
  }

  return { ok: true, manifest: raw as PilotManifest };
}

/** Builds deterministic `zero prove` CLI arguments for one validated pilot target entry. */
export function buildPilotProveArgs(
  entry: PilotTargetEntry,
  opts: {
    readonly repoRoot: string;
    readonly wasmTempDir: string;
    readonly solver: "z3" | "none";
    readonly timeoutMs: number;
    readonly noCache: boolean;
  },
): string[] {
  const args: string[] = ["prove", "--target", entry.target];
  if (entry.target === "wasm32") {
    const rawHex = readFileSync(resolve(opts.repoRoot, entry.wasm_hex as string), "utf8");
    const parsed = parseHexInput(rawHex);
    if (!parsed.ok) {
      throw new Error(`failed to parse wasm hex '${String(entry.wasm_hex)}': ${parsed.error.message}`);
    }
    const wasmOut = join(opts.wasmTempDir, `${entry.id.replace(/[^a-zA-Z0-9._-]/g, "_")}.wasm`);
    writeFileSync(wasmOut, Uint8Array.from(parsed.bytes));
    args.push("--wasm", wasmOut, "--func", entry.func as string);
  } else {
    args.push("--hex", resolve(opts.repoRoot, entry.hex as string));
    if (entry.offset !== undefined) args.push("--offset", String(entry.offset));
    if (entry.length !== undefined) args.push("--length", String(entry.length));
    if (entry.smt_only) args.push("--smt-only");
  }

  args.push("--spec", resolve(opts.repoRoot, entry.spec));
  if (entry.hints !== undefined) {
    args.push("--hints", resolve(opts.repoRoot, entry.hints));
  }
  if (entry.fp_model !== "refuse") {
    args.push("--fp-model", entry.fp_model);
  }
  for (let i = 0; i < entry.callees.length; i++) {
    const c = entry.callees[i] as PilotCalleeEntry;
    if (c.kind === "native") {
      const parts = [c.rel_offset, resolve(opts.repoRoot, c.hex), resolve(opts.repoRoot, c.spec)];
      if (c.hints !== undefined || c.contract !== undefined) {
        parts.push(c.hints !== undefined ? resolve(opts.repoRoot, c.hints) : "");
      }
      if (c.contract !== undefined) {
        parts.push(resolve(opts.repoRoot, c.contract));
      }
      args.push("--callee", parts.join(":"));
    } else {
      const parts = [c.func, resolve(opts.repoRoot, c.spec)];
      if (c.hints !== undefined) parts.push(resolve(opts.repoRoot, c.hints));
      args.push("--callee", parts.join(":"));
    }
  }
  args.push("--solver", opts.solver, "--timeout-ms", String(opts.timeoutMs), "--json");
  if (opts.noCache) args.push("--no-cache");
  return args;
}

export function runCompositionPilot(opts: {
  readonly manifestPath: string;
  readonly repoRoot: string;
  readonly targetFilter?: string;
  readonly solver: "z3" | "none";
  readonly timeoutMs?: number;
  readonly noCache?: boolean;
}): { readonly ok: boolean; readonly errorCode?: string; readonly errorMessage?: string; readonly results: readonly PilotTargetResult[] } {
  const validated = loadAndValidatePilotManifest(opts.manifestPath, opts.repoRoot);
  if (!validated.ok) {
    return { ok: false, errorCode: validated.code, errorMessage: validated.message, results: [] };
  }
  const zeroBin = process.env["ZERO_BIN"] ? resolve(opts.repoRoot, process.env["ZERO_BIN"]) : null;
  const cliTs = join(opts.repoRoot, "src", "cli.ts");
  const timeoutMs = opts.timeoutMs ?? 60_000;
  const noCache = opts.noCache ?? true;
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-comp-pilot-"));
  const results: PilotTargetResult[] = [];
  let allOk = true;

  try {
    for (let i = 0; i < validated.manifest.targets.length; i++) {
      const entry = validated.manifest.targets[i] as PilotTargetEntry;
      if (opts.targetFilter !== undefined && entry.target !== opts.targetFilter) continue;
      const argv = buildPilotProveArgs(entry, {
        repoRoot: opts.repoRoot,
        wasmTempDir: tmpDir,
        solver: opts.solver,
        timeoutMs,
        noCache,
      });
      const cmd = zeroBin ?? process.execPath;
      const cmdArgs = zeroBin ? argv : [cliTs, ...argv];
      const t0 = Date.now();
      const res = spawnSync(cmd, cmdArgs, {
        cwd: opts.repoRoot,
        encoding: "utf8",
        timeout: Math.max(timeoutMs * 3, 120_000),
        maxBuffer: 16 * 1024 * 1024,
      });
      const elapsedMs = Date.now() - t0;
      let parsed: Record<string, unknown> = {};
      try {
        parsed = JSON.parse(res.stdout || "{}") as Record<string, unknown>;
      } catch {
        parsed = {};
      }
      const verdict = typeof parsed["verdict"] === "string" ? parsed["verdict"] : "ERROR";
      const code = typeof parsed["code"] === "string" ? parsed["code"] : "unknown";
      const vcs = Array.isArray(parsed["vcs"]) ? parsed["vcs"] : [];
      const assumed = Array.isArray(parsed["assumed_callees"]) ? parsed["assumed_callees"].length : 0;
      const ok = res.status === 0 && parsed["ok"] === true && verdict === "PROVED" && assumed === 0;
      if (!ok) allOk = false;
      results.push({
        id: entry.id,
        target: entry.target,
        ok,
        verdict,
        code,
        elapsed_ms: elapsedMs,
        vc_count: vcs.length,
        assumed_callees: assumed,
        message: typeof parsed["message"] === "string" ? parsed["message"] : (res.stderr.trim() || null),
      });
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }

  return { ok: allOk && results.length > 0, results };
}

function main(): void {
  const argv = process.argv.slice(2);
  const scriptDir = resolve(fileURLToPath(new URL(".", import.meta.url)));
  const repoRoot = resolve(scriptDir, "..");
  let manifestPath = join(repoRoot, "test/experimental/fixtures/media-composition-pilot/pilot.json");
  let targetFilter: string | undefined = undefined;
  let solver: "z3" | "none" = "z3";
  let asJson = false;

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] as string;
    if (a === "--manifest" && i + 1 < argv.length) {
      manifestPath = resolve(argv[++i] as string);
    } else if (a === "--target" && i + 1 < argv.length) {
      targetFilter = argv[++i] as string;
    } else if (a === "--solver" && i + 1 < argv.length) {
      const sv = argv[++i] as string;
      if (sv !== "z3" && sv !== "none") {
        process.stderr.write(`invalid --solver '${sv}' (expected z3 or none)\n`);
        process.exit(2);
      }
      solver = sv;
    } else if (a === "--json") {
      asJson = true;
    }
  }

  const out = runCompositionPilot({ manifestPath, repoRoot, targetFilter, solver, noCache: true });
  if (asJson) {
    process.stdout.write(JSON.stringify(out, null, 2) + "\n");
  } else {
    if (!out.ok && out.errorCode !== undefined) {
      process.stderr.write(`${out.errorCode}: ${String(out.errorMessage)}\n`);
    }
    for (const r of out.results) {
      process.stdout.write(
        `${r.id} | ${r.verdict} | vcs=${String(r.vc_count)} | assumed=${String(r.assumed_callees)} | ${String(r.elapsed_ms)}ms\n`,
      );
    }
  }
  process.exit(out.ok ? 0 : 1);
}

const isEntry = process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isEntry) {
  main();
}
