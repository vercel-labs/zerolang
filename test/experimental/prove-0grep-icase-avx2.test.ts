import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { decodeReachableX64 } from "../../src/experimental/prove/smt-x64.ts";
import { decodeLeaf } from "../../src/verify/decode-x64.ts";
import { liftX64Insns } from "../../src/verify/lift-x64.ts";

const ROOT = join(import.meta.dirname, "..", "..");
const FIXTURES = join(ROOT, "test", "experimental", "fixtures", "prove");
const CLI = join(ROOT, "src", "cli.ts");
const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
const REQUIRE_Z3 = process.env.ZERO_REQUIRE_Z3 === "1";

function runProve(args: readonly string[], timeoutMs = 300_000) {
  const zeroBin = process.env.ZERO_TEST_BIN;
  if (zeroBin !== undefined && zeroBin.length > 0) {
    return spawnSync(zeroBin, args, { cwd: ROOT, encoding: "utf8", timeout: timeoutMs });
  }
  return spawnSync(process.execPath, [CLI, ...args], { cwd: ROOT, encoding: "utf8", timeout: timeoutMs });
}

test("divU64 exact-tier lift and fail-closed decodeReachableX64 dead-gap check", () => {
  // `48 f7 f1 c3` = `div rcx; ret` must lift on the exact tier with `divU64`.
  const dec = decodeLeaf([0x48, 0xf7, 0xf1, 0xc3]);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const lifted = liftX64Insns(dec.insns);
  assert.equal(lifted[0]?.tier, "exact");
  assert.equal(lifted[0]?.stmts[0]?.kind, "divU64");

  // Dead `0x00` padding after unconditional `jmp +1` is allowed by `decodeReachableX64`;
  // non-padding dead bytes (`0xcc` int3) after `jmp +1` must fail closed.
  const okPad = decodeReachableX64([0xeb, 0x01, 0x00, 0xc3]);
  assert.equal(okPad.ok, true);
  const badPad = decodeReachableX64([0xeb, 0x01, 0xcc, 0xc3]);
  assert.equal(badPad.ok, false);
});

test("0grep single_lit_icase_prefilter_avx2 proves with checked reductions and refutes broken postcondition", { skip: !HAS_Z3 && !REQUIRE_Z3 }, () => {
  assert.equal(HAS_Z3, true, "ZERO_REQUIRE_Z3=1 requires z3 on PATH");
  const hexPath = join(FIXTURES, "0grep-single_lit_icase_prefilter_avx2.hex");
  const specPath = join(FIXTURES, "0grep-single_lit_icase_prefilter_avx2.spec.json");
  const hintsPath = join(FIXTURES, "0grep-single_lit_icase_prefilter_avx2.x86_64.proof.json");

  const pos = runProve([
    "--experimental=prove",
    "prove",
    "--hex", hexPath,
    "--spec", specPath,
    "--hints", hintsPath,
    "--fragment-exit", "0x14a",
    "--fragment-exit", "-0x116be",
    "--fragment-exit", "-0x13eee",
    "--smt-only",
    "--jobs", "8",
    "--timeout-ms", "60000",
    "--json",
  ]);
  assert.equal(pos.status, 0, `expected exit 0, got ${String(pos.status)}: ${pos.stdout} ${pos.stderr}`);
  const parsed = JSON.parse(pos.stdout) as {
    ok: boolean;
    verdict: string;
    code: string;
    vcs: Array<{ name: string; status: string; reduction_status: string }>;
  };
  assert.equal(parsed.ok, true);
  assert.equal(parsed.verdict, "PROVED");
  assert.equal(parsed.code, "ok");
  assert.equal(parsed.vcs.length, 23);
  for (const vc of parsed.vcs) {
    if (vc.name === "vc_non_vacuity") {
      assert.equal(vc.status, "sat");
    } else {
      assert.equal(vc.status, "unsat", `${vc.name} expected unsat`);
      assert.equal(vc.reduction_status, "checked", `${vc.name} expected checked reduction`);
    }
  }

  // Negative control: tampering with `add rdi, 128` -> `add rdi, 129` (`48 81 c7 80` -> `48 81 c7 81`)
  // inside the 128-byte AVX2 loop skips an unchecked byte and must REFUTE with `prove-refuted`.
  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-0grep-icase-avx2-neg-"));
  try {
    const origHex = readFileSync(hexPath, "utf8");
    assert.equal(origHex.includes("48 81 c7 80"), true);
    const negHexPath = join(tmpDir, "icase_neg.hex");
    writeFileSync(negHexPath, origHex.replace("48 81 c7 80", "48 81 c7 81"), "utf8");
    const neg = runProve([
      "--experimental=prove",
      "prove",
      "--hex", negHexPath,
      "--spec", specPath,
      "--hints", hintsPath,
      "--fragment-exit", "0x14a",
      "--fragment-exit", "-0x116be",
      "--fragment-exit", "-0x13eee",
      "--smt-only",
      "--jobs", "8",
      "--timeout-ms", "15000",
      "--json",
    ]);
    assert.equal(neg.status, 1, `expected exit 1 on tampered machine code: ${neg.stdout} ${neg.stderr}`);
    const negJson = JSON.parse(neg.stdout) as { ok: boolean; verdict: string; code: string };
    assert.equal(negJson.ok, false);
    assert.equal(negJson.verdict, "REFUTED");
    assert.equal(negJson.code, "prove-refuted");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
