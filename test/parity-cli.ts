/**
 * Differential parity for the project CLI: the Node build and the `scriptc --strict`
 * binary must agree on every payload and exit status across a whole project flow.
 *
 * Each transcript runs in its own directory with identical content, so the only thing
 * that could differ is the tool itself. The directory name is normalized out.
 */
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ROOT } from "./harness.ts";

const LEAF: string = "31 c0 48 85 f6 74 11 31 d2 0f b6 0c 17 48 01 c8 48 ff c2 48 39 f2 72 f1 c3";

type Step = { args: (dir: string) => string[] };

const STEPS: Step[] = [
  { args: (dir) => ["create", dir, "--range", "leaf_sum:4096:64", "--leaf", LEAF] },
  { args: (dir) => ["observe", "--project", dir] },
  { args: (dir) => ["observe", "--project", dir, "--range", "leaf_sum"] },
  { args: (dir) => ["observe", "--project", dir, "--range", "leaf_missing"] },
  { args: (dir) => ["receipt", "--project", dir] },
  { args: (dir) => ["test", "--project", dir] },
  { args: (dir) => ["revisions", "--project", dir] },
  {
    args: (dir) => [
      "edit", "--project", dir, "--range", "leaf_sum", "--offset", "13",
      "--expected", "48 01 c8", "--new", "48 01 d0",
    ],
  },
  {
    args: (dir) => [
      "edit", "--project", dir, "--range", "leaf_sum", "--offset", "2",
      "--expected", "48 85 f6", "--new", "0f 05 90",
    ],
  },
  { args: (dir) => ["observe", "--project", dir] },
  { args: (dir) => ["receipt", "--project", dir] },
  { args: (dir) => ["test", "--project", dir] },
  { args: () => ["--version", "--json"] },
  { args: () => ["--help", "--json"] },
  { args: () => ["frobnicate"] },
  { args: (dir) => ["observe", "--project", join(dir, "missing")] },
  { args: (dir) => ["trace-leaf", "--code", join(dir, "leaf.bin"), "--predict", join(dir, "pred-bare.json")] },
  { args: (dir) => ["trace-leaf", "--code", join(dir, "leaf.bin"), "--predict", join(dir, "pred-null.json")] },
  { args: (dir) => ["trace-leaf", "--code", join(dir, "leaf.bin"), "--predict", join(dir, "pred-unknown.json")] },
];

type Transcript = { status: number; stdout: string; stderr: string; dir: string };

function run(command: { file: string; prefix: string[] }, args: string[]): { status: number; stdout: string; stderr: string } {
  const result = spawnSync(command.file, [...command.prefix, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 60_000,
  });
  return { status: result.status ?? -1, stdout: result.stdout ?? "", stderr: result.stderr ?? "" };
}

function transcript(command: { file: string; prefix: string[] }): Transcript[] {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-parity-"));
  writeFileSync(join(dir, "leaf.bin"), Buffer.from("b82a000000c3", "hex"));
  writeFileSync(join(dir, "pred-bare.json"), '[{"offset":0,"rax":"0x0"},{"offset":5,"rax":"0x2a"}]');
  writeFileSync(join(dir, "pred-null.json"), "[null]");
  writeFileSync(join(dir, "pred-unknown.json"), '[{"offset":0,"bogus":"x"}]');
  const out: Transcript[] = [];
  for (const step of STEPS) {
    const result = run(command, step.args(dir));
    out.push({ status: result.status, stdout: result.stdout.split(dir).join("<dir>"), stderr: result.stderr.split(dir).join("<dir>"), dir });
  }
  return out;
}

const node = transcript({ file: process.execPath, prefix: ["src/cli.ts"] });
const binary = transcript({ file: join(ROOT, "dist/zero"), prefix: [] });

const mismatches: { index: number; field: string; node: string; binary: string }[] = [];
for (let index = 0; index < STEPS.length; index++) {
  const left = node[index] as Transcript;
  const right = binary[index] as Transcript;
  if (left.status !== right.status) {
    mismatches.push({ index, field: "status", node: String(left.status), binary: String(right.status) });
  }
  if (left.stdout !== right.stdout) {
    mismatches.push({ index, field: "stdout", node: left.stdout, binary: right.stdout });
  }
  if (left.stderr !== right.stderr) {
    mismatches.push({ index, field: "stderr", node: left.stderr, binary: right.stderr });
  }
}

if (mismatches.length > 0) {
  const first = mismatches[0] as { index: number; field: string };
  console.error(
    JSON.stringify({ ok: false, cases: STEPS.length, mismatched: mismatches.length, first }, null, 2),
  );
  process.exitCode = 1;
} else {
  console.log(JSON.stringify({ ok: true, cases: STEPS.length, mismatched: 0 }, null, 2));
}
