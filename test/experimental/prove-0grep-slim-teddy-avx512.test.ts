import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  PROOF_RECEIPT_SCHEMA,
  parseAndValidateProofReceipt,
  parseAndValidateSpec,
  parseProofHints,
  resolveSolver,
} from "../../src/experimental/prove/index.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = join(__dirname, "..", "..");
const FIXTURES = join(__dirname, "fixtures", "prove");
const CLI = join(REPO_ROOT, "src", "cli.ts");

function runZero(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const zeroBin = process.env.ZERO_BIN;
  if (zeroBin) {
    const r = spawnSync(zeroBin, args, { encoding: "utf8", cwd: REPO_ROOT });
    return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
  }
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", cwd: REPO_ROOT });
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

function readFixture(name: string): string {
  return readFileSync(join(FIXTURES, name), "utf8");
}

test("0grep-slim_teddy_4b_avx512 proves natively on x64-ir-v1 (7/7 AVX-512) and refutes wrong next_p stride", () => {
  const z3Info = resolveSolver("z3");
  const hasZ3 = z3Info.ok;
  const specText = readFixture("0grep-slim_teddy_4b_avx512.spec.json");
  const parsed = parseAndValidateSpec(specText, null);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const hRes = parseProofHints(readFixture("0grep-slim_teddy_4b_avx512.x86_64.proof.json"), parsed.spec);
  assert.equal(hRes.ok, true);

  const hexPath = join(FIXTURES, "0grep-slim_teddy_4b_avx512.hex");
  const specPath = join(FIXTURES, "0grep-slim_teddy_4b_avx512.spec.json");
  const hintsPath = join(FIXTURES, "0grep-slim_teddy_4b_avx512.x86_64.proof.json");

  const res = runZero([
    "--experimental=prove", "prove",
    "--hex", hexPath,
    "--spec", specPath,
    "--hints", hintsPath,
    "--fragment-exit", "0x109",
    "--fragment-exit", "-0x249e1",
    "--smt-only",
    "--jobs", "4",
    "--solver", hasZ3 ? "z3" : "none",
    "--timeout-ms", "60000",
  ]);
  assert.equal(res.status, hasZ3 ? 0 : 1, `0grep-slim_teddy_4b_avx512 prove failed: ${res.stdout} ${res.stderr}`);
  const j = JSON.parse(res.stdout) as { ok: boolean; verdict: string; schema: string; lowering: string; ir_schema: string };
  assert.equal(j.ok, hasZ3);
  assert.equal(j.verdict, hasZ3 ? "PROVED" : "UNPROVED");
  assert.equal(j.schema, PROOF_RECEIPT_SCHEMA);
  assert.equal(j.lowering, "x64-ir-v1");
  assert.equal(j.ir_schema, "zerolang-ir-x64-v1");
  assert.equal(parseAndValidateProofReceipt(res.stdout).ok, true);

  // Negative control: corrupting the zero-mask advance from `p + 64` to `p + 32` must REFUTE live on Z3.
  if (hasZ3) {
    const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-teddy-neg-"));
    try {
      const badSpec = JSON.parse(specText) as { ensures: Array<Record<string, unknown>> };
      badSpec.ensures = [
        badSpec.ensures[0]!,
        {
          op: "ite",
          cond: { op: "eq", a: { op: "result", name: "mask" }, b: { op: "lit", sort: "u64", v: 0 } },
          then: { op: "eq", a: { op: "result", name: "next_p" }, b: { op: "add", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: 32 } } },
          else: { op: "eq", a: { op: "result", name: "next_p" }, b: { op: "param", name: "p" } },
        },
      ];
      const negSpec = join(tmpDir, "teddy_bad_stride.spec.json");
      writeFileSync(negSpec, JSON.stringify(badSpec), "utf8");
      const negRes = runZero([
        "--experimental=prove", "prove",
        "--hex", hexPath, "--spec", negSpec, "--hints", hintsPath,
        "--fragment-exit", "0x109", "--fragment-exit", "-0x249e1",
        "--smt-only", "--jobs", "4", "--solver", "z3", "--timeout-ms", "45000",
      ]);
      assert.equal(negRes.status, 1, `slim_teddy with wrong next_p stride must refute: ${negRes.stdout}`);
      const negJ = JSON.parse(negRes.stdout) as { ok: boolean; verdict: string; code: string };
      assert.equal(negJ.ok, false);
      assert.equal(negJ.verdict, "REFUTED");
      assert.equal(negJ.code, "prove-refuted");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  }
});
