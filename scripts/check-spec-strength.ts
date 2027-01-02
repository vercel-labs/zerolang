/**
 * Dynamic catalog spec-strength & no-new-safety-only ratchet (`ZL-P1-1`).
 *
 * Scans every catalog bundle carrying `spec.json` using the frozen per-pointer classifier
 * (`classifyRawSpecMemoryCoupling`) + syntactic tautology detector (`isNonVacuousStrongSpec`)
 * + `ret_exprs` hint-bypass check (`checkHintRetExprSoundness`):
 *   1. Always fails closed (`exit 1`) on ANY vacuous/tautological `spec.json` or forbidden
 *      `ret_exprs` hint bypass anywhere in `catalog/`.
 *   2. When `--base-ref <git-ref>` (or `--base-catalog <dir>`) is passed, computes the base
 *      branch's legacy safety-only obligation ID set dynamically at check time (never a
 *      hard-coded count file) and fails closed if HEAD introduces ANY new safety-only
 *      obligation ID not present in base!
 *
 * Usage:
 *   node scripts/check-spec-strength.ts [--catalog <dir>] [--base-ref <git-ref>]
 *     [--base-catalog <dir>] [--json]
 */
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { asObj, asString, objGet, parseJson } from "../src/catalog/json.ts";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";
import { parseProofHints } from "../src/experimental/prove/hints.ts";
import { parseAndValidateSpec } from "../src/experimental/prove/schema.ts";
import { checkHintRetExprSoundness } from "../src/experimental/prove/spec-strength.ts";
import { classifyRawSpecMemoryCoupling, isNonVacuousStrongSpec } from "../src/verify/strong-spec-coverage.ts";
import type { ProofTarget } from "../src/arch/targets.ts";

export const CHECK_SPEC_STRENGTH_SCHEMA = "zerolang-check-spec-strength-v1";

export type CatalogSpecStrengthScan = {
  readonly totalObligations: number;
  readonly memoryCoupled: number;
  readonly vacuousIds: readonly string[];
  readonly hintBypassErrors: readonly string[];
  readonly safetyOnlyIds: readonly string[];
  readonly readBlindCount: number;
  readonly writeBlindCount: number;
};

export type CatalogSpecStrengthReport = {
  readonly schema: typeof CHECK_SPEC_STRENGTH_SCHEMA;
  readonly ok: boolean;
  readonly totalObligations: number;
  readonly memoryCoupled: number;
  readonly safetyOnlyCount: number;
  readonly readBlindCount: number;
  readonly writeBlindCount: number;
  readonly vacuousIds: readonly string[];
  readonly hintBypassErrors: readonly string[];
  readonly baseSafetyOnlyCount: number | null;
  readonly newSafetyOnlyIds: readonly string[];
  readonly burnedDownSafetyOnlyIds: readonly string[];
};

const ARCH_KEYS: readonly string[] = ["x86_64", "arm64", "wasm32", "wasm64"];

function proofTargetForArchKey(archKey: string): ProofTarget {
  if (archKey === "arm64") return "linux-aarch64";
  if (archKey === "wasm32") return "wasm32";
  if (archKey === "wasm64") return "wasm64";
  return "linux-x86_64";
}

/** Scans a catalog directory with the frozen per-pointer classifier + tautology + hint-bypass checks. */
export function scanCatalogSpecStrength(catalogRoot: string): CatalogSpecStrengthScan {
  const absRoot = resolve(catalogRoot);
  if (!existsSync(absRoot) || !statSync(absRoot).isDirectory()) {
    throw new Error(`catalog directory does not exist: ${absRoot}`);
  }

  let totalObligations = 0;
  let memoryCoupled = 0;
  let readBlindCount = 0;
  let writeBlindCount = 0;
  const vacuousIds: string[] = [];
  const hintBypassErrors: string[] = [];
  const safetyOnlyIds: string[] = [];

  const checkOne = (
    obligationId: string,
    specText: string,
    contractText: string | null,
    contractObj: ReturnType<typeof asObj>,
    proofPath: string | null,
    target: ProofTarget,
  ): void => {
    totalObligations += 1;
    if (!isNonVacuousStrongSpec(specText)) {
      vacuousIds.push(obligationId);
      return;
    }

    if (proofPath !== null && existsSync(proofPath)) {
      let parsedSpec = parseAndValidateSpec(specText, contractText);
      if (!parsedSpec.ok && contractText !== null) {
        // Standalone spec.json declares its own params/returns even when a sibling contract.json exists.
        parsedSpec = parseAndValidateSpec(specText, null);
      }
      if (!parsedSpec.ok) {
        hintBypassErrors.push(`${obligationId}: failed to parse spec for hint-bypass check: ${parsedSpec.message}`);
      } else {
        const parsedHints = parseProofHints(readFileSync(proofPath, "utf8"), parsedSpec.spec);
        if (!parsedHints.ok) {
          if (parsedHints.code === "hints-ret-expr-disallowed-op") {
            hintBypassErrors.push(`${obligationId}: ${parsedHints.message}`);
          }
        } else {
          const errs = checkHintRetExprSoundness(parsedHints.hints, parsedSpec.spec);
          for (const e of errs) {
            hintBypassErrors.push(`${obligationId}: ${e}`);
          }
        }
      }
    }

    const coupling = classifyRawSpecMemoryCoupling(specText, contractObj);
    if (coupling.safetyOnly) {
      safetyOnlyIds.push(obligationId);
      if (coupling.readBlind) readBlindCount += 1;
      if (coupling.writeBlind) writeBlindCount += 1;
    } else {
      memoryCoupled += 1;
    }
  };

  const walk = (dir: string, relPrefix: string): void => {
    const entries = readdirSync(dir).sort();
    for (let i = 0; i < entries.length; i++) {
      const ent = entries[i]!;
      const full = join(dir, ent);
      if (!statSync(full).isDirectory()) continue;
      const rel = relPrefix.length > 0 ? `${relPrefix}/${ent}` : ent;
      const manifestPath = join(full, "manifest.json");
      if (existsSync(manifestPath)) {
        const mp = parseJson(readFileSync(manifestPath, "utf8"));
        const mObj = mp.ok ? asObj(mp.value) : null;
        if (mObj !== null && asString(objGet(mObj, "schema")) === "zerolang-manifest-v3") {
          const arches = asObj(objGet(mObj, "arches"));
          if (arches !== null) {
            for (let ai = 0; ai < ARCH_KEYS.length; ai++) {
              const akey = ARCH_KEYS[ai]!;
              const aObj = asObj(objGet(arches, akey));
              if (aObj === null) continue;
              const filesObj = asObj(objGet(aObj, "files"));
              if (
                filesObj !== null &&
                filesObj.keys.indexOf("spec.json") < 0 &&
                filesObj.keys.indexOf(`${akey}/spec.json`) < 0
              ) {
                continue;
              }
              const archDir = join(full, akey);
              const resolvedSpec = resolveBundleFileOnDisk(archDir, "spec.json");
              if (resolvedSpec === null) continue;
              const cObj = asObj(objGet(aObj, "contract"));
              const targetStr = cObj !== null ? asString(objGet(cObj, "target")) : null;
              const obId = `${rel}:${targetStr ?? akey}`;
              const resolvedProof = resolveBundleFileOnDisk(archDir, "proof.json");
              const cText = cObj !== null ? JSON.stringify(JSON.parse(readFileSync(manifestPath, "utf8")).arches[akey].contract) : null;
              checkOne(
                obId,
                readFileSync(resolvedSpec.path, "utf8"),
                cText,
                cObj,
                resolvedProof !== null ? resolvedProof.path : null,
                proofTargetForArchKey(akey),
              );
            }
          }
          continue;
        }
      }

      const contractPath = join(full, "contract.json");
      if (existsSync(contractPath)) {
        const specPath = join(full, "spec.json");
        if (existsSync(specPath)) {
          const cText = readFileSync(contractPath, "utf8");
          const cp = parseJson(cText);
          const cObj = cp.ok ? asObj(cp.value) : null;
          const targetStr = cObj !== null ? asString(objGet(cObj, "target")) ?? "linux-x86_64" : "linux-x86_64";
          const obId = `${rel}:${targetStr}`;
          const proofPath = existsSync(join(full, "proof.json")) ? join(full, "proof.json") : null;
          checkOne(obId, readFileSync(specPath, "utf8"), cText, cObj, proofPath, proofTargetForArchKey(targetStr));
        }
      } else {
        walk(full, rel);
      }
    }
  };

  walk(absRoot, "");
  vacuousIds.sort();
  hintBypassErrors.sort();
  safetyOnlyIds.sort();
  return {
    totalObligations,
    memoryCoupled,
    vacuousIds,
    hintBypassErrors,
    safetyOnlyIds,
    readBlindCount,
    writeBlindCount,
  };
}

/** Compares head catalog scan against an optional base scan (no new safety-only IDs permitted). */
export function evaluateCatalogSpecStrengthRatchet(
  head: CatalogSpecStrengthScan,
  base: CatalogSpecStrengthScan | null,
): CatalogSpecStrengthReport {
  const newSafetyOnlyIds: string[] = [];
  const burnedDownSafetyOnlyIds: string[] = [];
  if (base !== null) {
    const baseSet = new Set(base.safetyOnlyIds);
    const headSet = new Set(head.safetyOnlyIds);
    for (const id of head.safetyOnlyIds) {
      if (!baseSet.has(id)) newSafetyOnlyIds.push(id);
    }
    for (const id of base.safetyOnlyIds) {
      if (!headSet.has(id)) burnedDownSafetyOnlyIds.push(id);
    }
  }
  const ok =
    head.vacuousIds.length === 0 &&
    head.hintBypassErrors.length === 0 &&
    newSafetyOnlyIds.length === 0;
  return {
    schema: CHECK_SPEC_STRENGTH_SCHEMA,
    ok,
    totalObligations: head.totalObligations,
    memoryCoupled: head.memoryCoupled,
    safetyOnlyCount: head.safetyOnlyIds.length,
    readBlindCount: head.readBlindCount,
    writeBlindCount: head.writeBlindCount,
    vacuousIds: head.vacuousIds,
    hintBypassErrors: head.hintBypassErrors,
    baseSafetyOnlyCount: base !== null ? base.safetyOnlyIds.length : null,
    newSafetyOnlyIds,
    burnedDownSafetyOnlyIds,
  };
}

export function validateBaseRef(baseRef: string): { readonly ok: true; readonly ref: string } | { readonly ok: false; readonly message: string } {
  const trimmed = baseRef.trim();
  if (trimmed.length === 0 || trimmed.length > 256) {
    return { ok: false, message: "invalid --base-ref: must be 1..256 characters" };
  }
  if (trimmed.startsWith("-") || trimmed.includes("..") || trimmed.includes("@{")) {
    return { ok: false, message: `invalid --base-ref '${trimmed}': leading '-', '..', and '@{' are forbidden` };
  }
  if (!/^[A-Za-z0-9._/@^~-]+$/.test(trimmed)) {
    return { ok: false, message: `invalid --base-ref '${trimmed}': contains disallowed characters` };
  }
  return { ok: true, ref: trimmed };
}

function main(argv: readonly string[]): number {
  const flag = (name: string): string | undefined => {
    const idx = argv.indexOf(name);
    return idx === -1 ? undefined : argv[idx + 1];
  };
  const repoRoot = resolve(join(import.meta.dirname, ".."));
  const catalogDir = resolve(flag("--catalog") ?? join(repoRoot, "catalog"));
  const baseCatalogFlag = flag("--base-catalog");
  const baseRef = flag("--base-ref");
  const jsonOut = argv.includes("--json");

  const head = scanCatalogSpecStrength(catalogDir);
  let base: CatalogSpecStrengthScan | null = null;
  let tmpWorktree: string | null = null;
  try {
    if (baseCatalogFlag !== undefined && baseCatalogFlag.length > 0) {
      base = scanCatalogSpecStrength(resolve(baseCatalogFlag));
    } else if (baseRef !== undefined && baseRef.length > 0) {
      const checked = validateBaseRef(baseRef);
      if (!checked.ok) {
        process.stderr.write(`check-spec-strength: ${checked.message}\n`);
        return 2;
      }
      const resolvedSha = execFileSync("git", ["rev-parse", "--verify", "--end-of-options", `${checked.ref}^{commit}`], {
        cwd: repoRoot,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      }).trim();
      if (!/^[0-9a-f]{40}$/.test(resolvedSha)) {
        process.stderr.write(`check-spec-strength: could not resolve --base-ref '${checked.ref}' to a commit SHA\n`);
        return 2;
      }
      tmpWorktree = mkdtempSync(join(tmpdir(), "zl-spec-strength-base-"));
      execFileSync("git", ["worktree", "add", "--detach", "--", tmpWorktree, resolvedSha], {
        cwd: repoRoot,
        stdio: ["ignore", "ignore", "pipe"],
      });
      base = scanCatalogSpecStrength(join(tmpWorktree, "catalog"));
    }
  } finally {
    if (tmpWorktree !== null) {
      try {
        execFileSync("git", ["worktree", "remove", "--force", tmpWorktree], {
          cwd: repoRoot,
          stdio: "ignore",
        });
      } catch {
        rmSync(tmpWorktree, { recursive: true, force: true });
      }
    }
  }

  const report = evaluateCatalogSpecStrengthRatchet(head, base);
  if (jsonOut) {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  } else {
    process.stdout.write(
      `check-spec-strength: obligations=${String(report.totalObligations)}, memory-coupled=${String(report.memoryCoupled)}, safety-only=${String(report.safetyOnlyCount)} (read-blind=${String(report.readBlindCount)}, write-blind=${String(report.writeBlindCount)}), vacuous=${String(report.vacuousIds.length)}, hint-bypass=${String(report.hintBypassErrors.length)}`,
    );
    if (report.baseSafetyOnlyCount !== null) {
      process.stdout.write(
        `, base-safety-only=${String(report.baseSafetyOnlyCount)}, new-safety-only=${String(report.newSafetyOnlyIds.length)}, burned-down=${String(report.burnedDownSafetyOnlyIds.length)}`,
      );
    }
    process.stdout.write(report.ok ? ", clean\n" : ", FAILED\n");
    for (const v of report.vacuousIds) {
      process.stderr.write(`  VACUOUS ${v}\n`);
    }
    for (const hb of report.hintBypassErrors) {
      process.stderr.write(`  HINT-BYPASS ${hb}\n`);
    }
    for (const n of report.newSafetyOnlyIds) {
      process.stderr.write(`  NEW-SAFETY-ONLY ${n}: new safety-only specs are refused; couple all pointer params in ensures\n`);
    }
  }
  return report.ok ? 0 : 1;
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1]) {
  process.exitCode = main(process.argv.slice(2));
}
