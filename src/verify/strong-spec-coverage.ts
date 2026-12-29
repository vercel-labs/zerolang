/**
 * Per-architecture strong-specification executable-byte coverage census (`P4.1` / `A2-18`, `FB2-03`).
 *
 * Measures across all four target architectures (`x86_64`, `aarch64`, `wasm32`, `wasm64`):
 *   - Total catalog bundles and executable bytes (`code.hex` / `src/<arch>/*.hex`).
 *   - Bundles carrying a valid, non-vacuous `zerolang-spec-v1` specification (`ensures.length >= 1`,
 *     rejecting empty or trivially constant-true `ensures`).
 *   - Bundles carrying BOTH a non-vacuous `zerolang-spec-v1` specification AND an architecture-matching
 *     `proof/<arch>/proof.json` (`zerolang-proof-hints-v1`).
 *
 * Honesty invariant (`FB2-03`):
 *   `toPromotionArchCoverage` NEVER conflates `strong_spec_bytes` with `mechanized_certified_bytes`.
 *   Unless explicit compiled HOL4/CakeML verified byte counts are passed in
 *   `hol4VerifiedBytesByArch`, `mechanized_certified_bytes` is reported honestly as `0`.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

import { asArr, asBool, asObj, asString, objGet, parseJson, type JsonValue } from "../catalog/json.ts";
import type { ArchByteCoverage } from "./profile-promotion.ts";
import { parseHexWithMap } from "./source-map.ts";

export type CoverageArch = ArchByteCoverage["arch"];

export const COVERAGE_ARCHES: readonly CoverageArch[] = ["x86_64", "aarch64", "wasm32", "wasm64"];

export type StrongSpecArchSummary = {
  readonly arch: CoverageArch;
  readonly total_bundles: number;
  readonly strong_spec_bundles: number;
  readonly strong_spec_with_proof_bundles: number;
  readonly vacuous_spec_bundles: number;
  readonly total_exec_bytes: number;
  readonly strong_spec_bytes: number;
  readonly strong_spec_with_proof_bytes: number;
  readonly strong_spec_byte_pct: number;
  readonly strong_spec_with_proof_byte_pct: number;
};

export type StrongSpecCatalogReport = {
  readonly schema: "zerolang-strong-spec-coverage-v1";
  readonly per_arch: readonly StrongSpecArchSummary[];
  readonly total_bundles: number;
  readonly total_exec_bytes: number;
  readonly strong_spec_bundles: number;
  readonly strong_spec_bytes: number;
  readonly strong_spec_with_proof_bundles: number;
  readonly strong_spec_with_proof_bytes: number;
  readonly report_sha256: string;
};

function isTriviallyTrueEnsure(val: JsonValue): boolean {
  const obj = asObj(val);
  if (obj === null) return true;
  const op = asString(objGet(obj, "op"));
  if (op === null || op.trim().length === 0) return true;
  if (op === "lit" && asBool(objGet(obj, "v")) === true) return true;
  return false;
}

export function isNonVacuousStrongSpec(specJsonText: string): boolean {
  const jp = parseJson(specJsonText);
  if (!jp.ok) return false;
  const root = asObj(jp.value);
  if (root === null) return false;
  if (asString(objGet(root, "schema")) !== "zerolang-spec-v1") return false;
  const ensures = asArr(objGet(root, "ensures"));
  if (ensures === null || ensures.length === 0) return false;
  for (let i = 0; i < ensures.length; i++) {
    if (!isTriviallyTrueEnsure(ensures[i]!)) {
      return true;
    }
  }
  return false;
}

function isValidProofHints(proofJsonText: string): boolean {
  const jp = parseJson(proofJsonText);
  if (!jp.ok) return false;
  const root = asObj(jp.value);
  if (root === null) return false;
  return asString(objGet(root, "schema")) === "zerolang-proof-hints-v1";
}

function findCodeHexForArch(bundleDir: string, arch: CoverageArch): string | null {
  const direct = join(bundleDir, arch, "code.hex");
  if (existsSync(direct)) return direct;
  const srcDir = join(bundleDir, "src", arch);
  if (existsSync(srcDir)) {
    const entries = readdirSync(srcDir).filter((f) => f.endsWith(".hex")).sort();
    if (entries.length > 0) return join(srcDir, entries[0]!);
  }
  return null;
}

function pct(part: number, whole: number): number {
  return whole > 0 ? Math.round((part / whole) * 10000) / 100 : 0;
}

export function measureStrongSpecCatalogCoverage(catalogRoot: string): StrongSpecCatalogReport {
  if (!existsSync(catalogRoot) || !statSync(catalogRoot).isDirectory()) {
    throw new Error(`catalog root does not exist or is not a directory: '${catalogRoot}'`);
  }

  type Acc = {
    total_bundles: number;
    strong_spec_bundles: number;
    strong_spec_with_proof_bundles: number;
    vacuous_spec_bundles: number;
    total_exec_bytes: number;
    strong_spec_bytes: number;
    strong_spec_with_proof_bytes: number;
  };
  const accs = new Map<CoverageArch, Acc>();
  for (let i = 0; i < COVERAGE_ARCHES.length; i++) {
    accs.set(COVERAGE_ARCHES[i]!, {
      total_bundles: 0,
      strong_spec_bundles: 0,
      strong_spec_with_proof_bundles: 0,
      vacuous_spec_bundles: 0,
      total_exec_bytes: 0,
      strong_spec_bytes: 0,
      strong_spec_with_proof_bytes: 0,
    });
  }

  const walk = (dir: string): void => {
    for (const ent of readdirSync(dir).sort()) {
      const full = join(dir, ent);
      const st = statSync(full);
      if (!st.isDirectory()) continue;
      const contractPath = join(full, "contract.json");
      if (existsSync(contractPath)) {
        const specPath = join(full, "spec.json");
        const hasSpecFile = existsSync(specPath);
        const strongSpecValid = hasSpecFile ? isNonVacuousStrongSpec(readFileSync(specPath, "utf8")) : false;

        for (let ai = 0; ai < COVERAGE_ARCHES.length; ai++) {
          const arch = COVERAGE_ARCHES[ai]!;
          const hexPath = findCodeHexForArch(full, arch);
          if (hexPath === null) continue;
          const parsed = parseHexWithMap(readFileSync(hexPath, "utf8"), hexPath);
          if (!parsed.ok) {
            throw new Error(`failed to parse catalog hex '${hexPath}': ${parsed.error.message}`);
          }
          const byteLen = parsed.map.bytes.length;
          const a = accs.get(arch)!;
          a.total_bundles += 1;
          a.total_exec_bytes += byteLen;

          if (hasSpecFile && !strongSpecValid) {
            a.vacuous_spec_bundles += 1;
          }
          if (strongSpecValid) {
            a.strong_spec_bundles += 1;
            a.strong_spec_bytes += byteLen;

            const proofPath = join(full, "proof", arch, "proof.json");
            if (existsSync(proofPath) && isValidProofHints(readFileSync(proofPath, "utf8"))) {
              a.strong_spec_with_proof_bundles += 1;
              a.strong_spec_with_proof_bytes += byteLen;
            }
          }
        }
      } else {
        walk(full);
      }
    }
  };
  walk(catalogRoot);

  const per_arch: StrongSpecArchSummary[] = [];
  let total_bundles = 0;
  let total_exec_bytes = 0;
  let strong_spec_bundles = 0;
  let strong_spec_bytes = 0;
  let strong_spec_with_proof_bundles = 0;
  let strong_spec_with_proof_bytes = 0;

  for (let i = 0; i < COVERAGE_ARCHES.length; i++) {
    const arch = COVERAGE_ARCHES[i]!;
    const a = accs.get(arch)!;
    total_bundles += a.total_bundles;
    total_exec_bytes += a.total_exec_bytes;
    strong_spec_bundles += a.strong_spec_bundles;
    strong_spec_bytes += a.strong_spec_bytes;
    strong_spec_with_proof_bundles += a.strong_spec_with_proof_bundles;
    strong_spec_with_proof_bytes += a.strong_spec_with_proof_bytes;
    per_arch.push({
      arch,
      total_bundles: a.total_bundles,
      strong_spec_bundles: a.strong_spec_bundles,
      strong_spec_with_proof_bundles: a.strong_spec_with_proof_bundles,
      vacuous_spec_bundles: a.vacuous_spec_bundles,
      total_exec_bytes: a.total_exec_bytes,
      strong_spec_bytes: a.strong_spec_bytes,
      strong_spec_with_proof_bytes: a.strong_spec_with_proof_bytes,
      strong_spec_byte_pct: pct(a.strong_spec_bytes, a.total_exec_bytes),
      strong_spec_with_proof_byte_pct: pct(a.strong_spec_with_proof_bytes, a.total_exec_bytes),
    });
  }

  const canonical = JSON.stringify({
    schema: "zerolang-strong-spec-coverage-v1",
    per_arch,
    total_bundles,
    total_exec_bytes,
    strong_spec_bundles,
    strong_spec_bytes,
    strong_spec_with_proof_bundles,
    strong_spec_with_proof_bytes,
  });
  const report_sha256 = "sha256:" + createHash("sha256").update(canonical, "utf8").digest("hex");

  return {
    schema: "zerolang-strong-spec-coverage-v1",
    per_arch,
    total_bundles,
    total_exec_bytes,
    strong_spec_bundles,
    strong_spec_bytes,
    strong_spec_with_proof_bundles,
    strong_spec_with_proof_bytes,
    report_sha256,
  };
}

export function toPromotionArchCoverage(
  report: StrongSpecCatalogReport,
  hol4VerifiedBytesByArch: Readonly<Partial<Record<CoverageArch, number>>> = {},
): ArchByteCoverage[] {
  const out: ArchByteCoverage[] = [];
  for (let i = 0; i < report.per_arch.length; i++) {
    const row = report.per_arch[i]!;
    out.push({
      arch: row.arch,
      total_exec_bytes: row.total_exec_bytes,
      mechanized_certified_bytes: hol4VerifiedBytesByArch[row.arch] ?? 0,
    });
  }
  return out;
}
