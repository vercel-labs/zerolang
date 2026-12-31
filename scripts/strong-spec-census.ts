/**
 * Prints per-architecture strong-specification executable-byte coverage across `catalog/`.
 *
 * Usage:
 *   node scripts/strong-spec-census.ts [--json] [--catalog <dir>]
 */
import { join, resolve } from "node:path";

import { measureStrongSpecCatalogCoverage } from "../src/verify/strong-spec-coverage.ts";

function main(): void {
  const args = process.argv.slice(2);
  let asJson = false;
  let catalogDir = resolve(join(import.meta.dirname, "..", "catalog"));
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--json") asJson = true;
    else if (args[i] === "--catalog" && i + 1 < args.length) catalogDir = resolve(args[++i]!);
  }
  const report = measureStrongSpecCatalogCoverage(catalogDir);
  if (asJson) {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
    return;
  }
  process.stdout.write("| Arch | Bundles | Non-Trivial Spec | Memory-Coupled | Safety-Only | Spec+Proof | Total Bytes | Spec Bytes (%) | Spec+Proof Bytes (%) |\n");
  process.stdout.write("|---|---:|---:|---:|---:|---:|---:|---:|---:|\n");
  for (const r of report.per_arch) {
    process.stdout.write(
      `| ${r.arch} | ${String(r.total_bundles)} | ${String(r.strong_spec_bundles)} | ${String(r.memory_coupled_bundles)} | ${String(r.safety_only_bundles)} | ${String(r.strong_spec_with_proof_bundles)} | ${String(r.total_exec_bytes)} | ${String(r.strong_spec_bytes)} (${String(r.strong_spec_byte_pct)}%) | ${String(r.strong_spec_with_proof_bytes)} (${String(r.strong_spec_with_proof_byte_pct)}%) |\n`,
    );
  }
}

main();
