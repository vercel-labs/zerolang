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
  const zeroBin = process.env.ZERO_BIN || process.env.ZERO_TEST_BIN;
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

test("--smt-only CLI pre-check uses decodeReachableX64 for dead padding and still fails closed", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-smt-only-reachable-"));
  try {
    const specPath = join(tmpDir, "id.spec.json");
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "x" } }],
      }),
      "utf8",
    );

    // Positive: `jmp +1; db 0x00; mov rax, rdi; ret` — linear decodeLeaf desyncs on `00 48 89 f8 c3`
    // (`00 c5 fd d7` pattern), whereas `decodeReachableX64` accepts dead 0x00 alignment padding.
    // Use `eb 01 00 c5 fd d7 c4 c3` (`jmp +1; db 0x00; vpmovmskb eax, ymm4; ret`) where linear
    // decodeLeaf specifically desyncs on `00 c5 fd d7` (`opcode d7 is outside the v1 leaf allowlist`).
    const okPadHex = join(tmpDir, "ok-pad.hex");
    writeFileSync(okPadHex, "eb 01 00 c5 fd d7 c4 c3\n", "utf8");
    const okRes = runProve([
      "--experimental=prove", "prove",
      "--hex", okPadHex, "--spec", specPath,
      "--smt-only", "--solver", "none", "--json",
    ]);
    assert.equal(okRes.status, 1, `expected exit 1 UNPROVED with --solver none and dead 0x00 padding: ${okRes.stdout} ${okRes.stderr}`);
    const okJson = JSON.parse(okRes.stdout) as { ok: boolean; verdict: string; code: string };
    assert.equal(okJson.ok, false);
    assert.equal(okJson.verdict, "UNPROVED");
    assert.equal(okJson.code, "prove-no-solver");

    // Negative 1: non-padding dead byte (`0xcc` int3) after `jmp +1` must fail closed with `decode-error`.
    const badPadHex = join(tmpDir, "bad-pad.hex");
    writeFileSync(badPadHex, "eb 01 cc c5 fd d7 c4 c3\n", "utf8");
    const badPadRes = runProve([
      "--experimental=prove", "prove",
      "--hex", badPadHex, "--spec", specPath,
      "--smt-only", "--solver", "none", "--json",
    ]);
    assert.equal(badPadRes.status, 1, `expected exit 1 on non-padding dead byte: ${badPadRes.stdout}`);
    const badPadJson = JSON.parse(badPadRes.stdout) as { ok: boolean; verdict: string; code: string; verify_code: string };
    assert.equal(badPadJson.ok, false);
    assert.equal(badPadJson.verdict, "VERIFY_FAILED");
    assert.equal(badPadJson.code, "prove-verify-failed");
    assert.equal(badPadJson.verify_code, "decode-error");

    // Negative 2: forbidden opcode (`syscall`, `0f 05`) reachable after dead 0x00 padding must be refused.
    const badOpHex = join(tmpDir, "bad-op.hex");
    writeFileSync(badOpHex, "eb 01 00 0f 05 c3\n", "utf8");
    const badOpRes = runProve([
      "--experimental=prove", "prove",
      "--hex", badOpHex, "--spec", specPath,
      "--smt-only", "--solver", "none", "--json",
    ]);
    assert.equal(badOpRes.status, 1, `expected exit 1 on reachable forbidden syscall: ${badOpRes.stdout}`);
    const badOpJson = JSON.parse(badOpRes.stdout) as { ok: boolean; verdict: string; code: string; verify_code: string };
    assert.equal(badOpJson.ok, false);
    assert.equal(badOpJson.verdict, "VERIFY_FAILED");
    assert.equal(badOpJson.code, "prove-verify-failed");
    assert.equal(badOpJson.verify_code, "opcode-not-allowed");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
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
