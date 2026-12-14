/**
 * Differential parity: the source entry point and the `scriptc --strict` binary must
 * agree exactly on every case: exit status, stdout bytes, and stderr bytes. Both are
 * the same command, `zero`, so the comparison covers the whole surface a person uses.
 *
 * Failing closed matters here: a missing or unbuilt binary is a failure, not a skip.
 */
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";

import { CASES, ROOT } from "./harness.ts";

const BIN: string = join(ROOT, "dist", "zero");

type Outcome = {
  status: number;
  stdout: string;
  stderr: string;
};

type Mismatch = {
  args: readonly string[];
  field: "status" | "stdout" | "stderr";
  node: string | number;
  scriptc: string | number;
};

function run(file: string, prefix: readonly string[], args: readonly string[]): Outcome {
  const result = spawnSync(file, [...prefix, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 30_000,
  });
  return {
    status: result.status ?? -1,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

function describe(args: readonly string[]): string {
  return args.length === 0 ? "(no arguments)" : args.join(" ");
}

function main(): number {
  if (!existsSync(BIN)) {
    console.error(`parity: ${BIN} is missing; run \`pnpm run build\` first`);
    return 1;
  }

  const mismatches: Mismatch[] = [];
  const results: { case: string; status: number }[] = [];

  for (const args of CASES) {
    const node = run(process.execPath, ["src/cli.ts"], args);
    const scriptc = run(BIN, [], args);

    if (node.status !== scriptc.status) {
      mismatches.push({ args, field: "status", node: node.status, scriptc: scriptc.status });
    }
    if (node.stdout !== scriptc.stdout) {
      mismatches.push({ args, field: "stdout", node: node.stdout, scriptc: scriptc.stdout });
    }
    if (node.stderr !== scriptc.stderr) {
      mismatches.push({ args, field: "stderr", node: node.stderr, scriptc: scriptc.stderr });
    }
    results.push({ case: describe(args), status: node.status });
  }

  const summary = {
    ok: mismatches.length === 0,
    cases: results.length,
    mismatched: mismatches.length,
    results,
    mismatches,
  };
  process.stdout.write(JSON.stringify(summary, null, 2) + "\n");

  if (mismatches.length > 0) {
    console.error(`parity: ${mismatches.length} disagreement(s) between Node and scriptc --strict`);
    return 1;
  }
  return 0;
}

process.exitCode = main();
