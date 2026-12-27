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

function runZero(args: string[], timeoutMs = 180_000): { status: number | null; stdout: string; stderr: string } {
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

test("0grep-count_lf_sse2 proves natively on x64-ir-v1 with verified scalar tail callee and refutes wrong divisor", () => {
  const hasZ3 = resolveSolver("z3").ok;
  const linkedHex = join(FIXTURES, "0grep-count_lf_linked.hex");
  const specPath = join(FIXTURES, "0grep-count_lf_sse2.spec.json");
  const hintsPath = join(FIXTURES, "0grep-count_lf_sse2.x86_64.proof.json");
  const scalarCallee = `-0x120:${join(FIXTURES, "0grep-count_lf_scalar.hex")}:${join(FIXTURES, "0grep-count_lf_scalar.spec.json")}:${join(FIXTURES, "0grep-count_lf_scalar.x86_64.proof.json")}`;

  const res = runZero([
    "--experimental=prove", "prove",
    "--hex", linkedHex,
    "--offset", "0x120",
    "--length", "113",
    "--spec", specPath,
    "--hints", hintsPath,
    "--callee", scalarCallee,
    "--smt-only",
    "--no-cache",
    "--json",
    ...(hasZ3 ? ["--solver", "z3", "--timeout-ms", "45000"] : ["--solver", "none"]),
  ]);
  assert.equal(res.status, hasZ3 ? 0 : 1, `0grep-count_lf_sse2 failed: ${res.stdout}\n${res.stderr}`);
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
    const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-count-lf-sse2-neg-"));
    try {
      // Negative control: tampering `mov ecx, 255` (`b9 ff 00 00 00`) -> `mov ecx, 0` (`b9 00 00 00 00`)
      // triggers a #DE divide-by-zero safety violation on `div rcx` and must REFUTE.
      const hexText = readFileSync(linkedHex, "utf8");
      const tampered = hexText.replace("b9 ff 00 00 00", "b9 00 00 00 00");
      assert.notEqual(tampered, hexText, "expected mov ecx, 255 bytes in linked hex");
      const negHex = join(tmpDir, "neg-linked.hex");
      writeFileSync(negHex, tampered);
      const negRes = runZero([
        "--experimental=prove", "prove",
        "--hex", negHex,
        "--offset", "0x120",
        "--length", "113",
        "--spec", specPath,
        "--hints", hintsPath,
        "--callee", scalarCallee,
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
