import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { resolveSolver } from "../../src/experimental/prove/solver.ts";

const ROOT = resolve(import.meta.dirname, "../..");
const FIXTURES = join(ROOT, "test/experimental/fixtures/prove");
const CLI = join(ROOT, "src/cli.ts");
const ZERO_BIN = process.env["ZERO_BIN"] ? resolve(ROOT, process.env["ZERO_BIN"]) : null;

function runZero(args: string[], timeoutMs = 240_000): { status: number | null; stdout: string; stderr: string } {
  const cmd = ZERO_BIN ?? process.execPath;
  const cmdArgs = ZERO_BIN ? args : [CLI, ...args];
  const r = spawnSync(cmd, cmdArgs, {
    cwd: ROOT,
    encoding: "utf8",
    timeout: timeoutMs,
    maxBuffer: 32 * 1024 * 1024,
  });
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

test("0grep-count_lf_avx2 proves natively on x64-ir-v1 (3-level linked avx2 -> sse2 -> scalar) and refutes wrong stride", () => {
  const hasZ3 = resolveSolver("z3").ok;
  const linkedHex = join(FIXTURES, "0grep-count_lf_linked.hex");
  const specPath = join(FIXTURES, "0grep-count_lf_avx2.spec.json");
  const hintsPath = join(FIXTURES, "0grep-count_lf_avx2.x86_64.proof.json");
  const scalarCallee = `-0x120:${join(FIXTURES, "0grep-count_lf_scalar.hex")}:${join(FIXTURES, "0grep-count_lf_scalar.spec.json")}:${join(FIXTURES, "0grep-count_lf_scalar.x86_64.proof.json")}`;
  const sse2TailCallee = `-0x11a50:${join(FIXTURES, "0grep-count_lf_sse2.hex")}:${join(FIXTURES, "0grep-count_lf_sse2.spec.json")}:${join(FIXTURES, "0grep-count_lf_sse2.x86_64.proof.json")}|${scalarCallee}`;

  const res = runZero([
    "--experimental=prove", "prove",
    "--hex", linkedHex,
    "--offset", "0x11b70",
    "--length", "186",
    "--spec", specPath,
    "--hints", hintsPath,
    "--callee-tail", sse2TailCallee,
    "--smt-only",
    "--no-cache",
    "--json",
    ...(hasZ3 ? ["--solver", "z3", "--timeout-ms", "45000"] : ["--solver", "none"]),
  ]);
  assert.equal(res.status, hasZ3 ? 0 : 1, `0grep-count_lf_avx2 failed: ${res.stdout}\n${res.stderr}`);
  const j = JSON.parse(res.stdout) as {
    ok: boolean;
    verdict: string;
    lowering: string;
    vcs: { name: string; status: string; reduction_status: string }[];
  };
  assert.equal(j.lowering, "x64-ir-v1");
  if (hasZ3) {
    assert.equal(j.ok, true);
    assert.equal(j.verdict, "PROVED");
    for (const vc of j.vcs) {
      if (vc.name === "vc_non_vacuity") assert.equal(vc.status, "sat");
      else {
        assert.equal(vc.status, "unsat", `VC ${vc.name} not unsat`);
        assert.equal(vc.reduction_status, "checked", `VC ${vc.name} reduction not checked`);
      }
    }
  } else {
    assert.equal(j.ok, false);
    assert.equal(j.verdict, "UNPROVED");
  }

  if (hasZ3) {
    const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-count-lf-avx2-neg-"));
    try {
      // Negative control: tampering `cmp rsi, 128` (`48 81 fe 80 00 00 00`) -> `cmp rsi, 64` (`48 81 fe 40 00 00 00`)
      // lets buffers of length 64..127 enter the 128-byte AVX2 loop and must REFUTE.
      const hexText = readFileSync(linkedHex, "utf8");
      const tampered = hexText.replace("48 81 fe 80 00 00 00", "48 81 fe 40 00 00 00");
      assert.notEqual(tampered, hexText, "expected cmp rsi, 128 bytes in linked hex");
      const negHex = join(tmpDir, "neg-linked.hex");
      writeFileSync(negHex, tampered);
      const negRes = runZero([
        "--experimental=prove", "prove",
        "--hex", negHex,
        "--offset", "0x11b70",
        "--length", "186",
        "--spec", specPath,
        "--hints", hintsPath,
        "--callee-tail", sse2TailCallee,
        "--smt-only",
        "--no-cache",
        "--solver", "z3",
        "--timeout-ms", "45000",
        "--json",
      ]);
      assert.equal(negRes.status, 1, `negative control unexpectedly passed: ${negRes.stdout}`);
      const jNeg = JSON.parse(negRes.stdout) as { ok: boolean; verdict: string; code: string };
      assert.equal(jNeg.ok, false);
      assert.equal(jNeg.verdict, "REFUTED");
      assert.equal(jNeg.code, "prove-refuted");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  }
});
