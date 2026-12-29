/**
 * Cross-checks every AArch64 `.hex` leaf in `catalog/` against `llvm-mc`.
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

import { parseHexInput } from "../../src/verify/parse-hex.ts";
import { checkArm64Cases } from "./check.ts";
import { ROOT } from "./oracle.ts";

export type Arm64CorpusLeaf = {
  path: string;
  bytes: number[];
};

function walkHexFiles(dir: string, out: string[]): void {
  let entries: string[];
  try {
    entries = readdirSync(dir);
  } catch {
    return;
  }
  entries.sort();
  for (const name of entries) {
    const full = join(dir, name);
    let st;
    try {
      st = statSync(full);
    } catch {
      continue;
    }
    if (st.isDirectory()) {
      walkHexFiles(full, out);
    } else if (
      name.endsWith(".hex") &&
      !name.endsWith("rodata.hex") &&
      (full.indexOf("/arm64/") >= 0 || full.indexOf("/aarch64/") >= 0)
    ) {
      out.push(full);
    }
  }
}

export function collectArm64CorpusLeaves(rootDir: string = ROOT): Arm64CorpusLeaf[] {
  const files: string[] = [];
  walkHexFiles(join(rootDir, "catalog"), files);
  const leaves: Arm64CorpusLeaf[] = [];
  for (const file of files) {
    const text = readFileSync(file, "utf8");
    const parsed = parseHexInput(text);
    if (parsed.ok === false || parsed.bytes.length === 0) continue;
    leaves.push({ path: relative(rootDir, file), bytes: parsed.bytes });
  }
  return leaves;
}

function main(): void {
  const leaves = collectArm64CorpusLeaves(ROOT);
  const samples = leaves.map((l) => l.bytes);
  const summary = checkArm64Cases(samples);
  if (summary.ok === false) {
    process.stderr.write(`${summary.message}\n`);
    process.exit(2);
  }
  process.stdout.write(
    `arm64 corpus cross-check (${summary.version}): ${String(summary.total)} leaves, ` +
      `${String(summary.accepted)} accepted, ${String(summary.disagreements.length)} outside disagreements, ` +
      `${String(summary.internalDisagreements.length)} internal disagreements\n`,
  );
  for (const d of summary.disagreements) {
    process.stderr.write(`${d.message}\n`);
  }
  for (const d of summary.internalDisagreements) {
    process.stderr.write(`internal: ${d}\n`);
  }
  if (summary.disagreements.length > 0 || summary.internalDisagreements.length > 0) {
    process.exit(1);
  }
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1]) {
  main();
}
