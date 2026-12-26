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

test("0grep-zstd_wildcopy_overlap proves natively on x64-ir-v1 (18/18) and refutes wrong loop stride", () => {
  const hasZ3 = resolveSolver("z3").ok;
  const hexPath = join(FIXTURES, "0grep-zstd_wildcopy_overlap.hex");
  const specPath = join(FIXTURES, "0grep-zstd_wildcopy_overlap.spec.json");
  const hintsPath = join(FIXTURES, "0grep-zstd_wildcopy_overlap.x86_64.proof.json");

  const res = runZero([
    "--experimental=prove", "prove",
    "--hex", hexPath,
    "--spec", specPath,
    "--hints", hintsPath,
    "--fragment-exit", "-0x2ac23",
    "--smt-only",
    "--no-cache",
    "--json",
    ...(hasZ3 ? ["--solver", "z3", "--timeout-ms", "60000"] : ["--solver", "none"]),
  ]);
  assert.equal(res.status, hasZ3 ? 0 : 1, `0grep-zstd_wildcopy_overlap failed: ${res.stdout}\n${res.stderr}`);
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
    const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-zstd-wildcopy-neg-"));
    try {
      // Negative control: tampering `add r14, 16` (`49 83 c6 10`) -> `add r14, 17` (`49 83 c6 11`)
      // breaks the 16-byte SSE2 wildcopy alignment/stride invariant and must REFUTE.
      const hexText = readFileSync(hexPath, "utf8");
      const tampered = hexText.replace("49 83 c6 10", "49 83 c6 11");
      assert.notEqual(tampered, hexText, "expected add r14, 16 bytes in zstd_wildcopy_overlap hex");
      const negHex = join(tmpDir, "neg.hex");
      writeFileSync(negHex, tampered);
      const negRes = runZero([
        "--experimental=prove", "prove",
        "--hex", negHex,
        "--spec", specPath,
        "--hints", hintsPath,
        "--fragment-exit", "-0x2ac23",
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
