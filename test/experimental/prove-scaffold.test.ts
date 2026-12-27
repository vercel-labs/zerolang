/**
 * Focused Section 4 (Low proof burden) tests for:
 *  1. Hint-local `lets` in `zerolang-proof-hints-v1`: typechecking, chained reuse across
 *     invariants/rankings/ret_exprs, live-Z3 proof equivalence, shadowing refusal, and
 *     exponential-expansion node-cap protection.
 *  2. Read-only `zero --experimental=prove scaffold`: ABI `reg_bindings`/`ret_bindings`,
 *     exact CFG loop `cutpoints`, preserved-register seeds, monotone counter & `ranking`
 *     inference on x86-64 and AArch64, direct feed into `zero prove`, and fail-closed checks.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

import {
  buildProofScaffold,
  HINTS_SCHEMA,
  parseAndValidateSpec,
  parseProofHints,
  PROVE_SCAFFOLD_SCHEMA,
  type ProofScaffoldReport,
} from "../../src/experimental/prove/index.ts";
import { ROOT } from "../harness.ts";

const FIXTURES = join(ROOT, "test/experimental/fixtures/prove");
const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
const REQUIRE_Z3 = process.env["ZERO_REQUIRE_Z3"] === "1";

function runZeroCli(args: readonly string[], timeoutMs = 60_000) {
  const zeroBin = process.env["ZERO_BIN"];
  if (zeroBin !== undefined && zeroBin.length > 0) {
    return spawnSync(resolve(ROOT, zeroBin), args, { cwd: ROOT, encoding: "utf8", timeout: timeoutMs });
  }
  return spawnSync(process.execPath, ["src/cli.ts", ...args], { cwd: ROOT, encoding: "utf8", timeout: timeoutMs });
}

test("hint-local lets: positive chaining, shadowing/cycle refusal, and exponential blowup cap", () => {
  const specText = readFileSync(join(FIXTURES, "0grep-count_lf_scalar.spec.json"), "utf8");
  const specRes = parseAndValidateSpec(specText, null);
  assert.equal(specRes.ok, true);
  if (!specRes.ok) return;
  const spec = specRes.spec;

  // 1. Positive: chained hint-local lets reused across invariant expr and ranking
  const validHintsText = JSON.stringify({
    schema: HINTS_SCHEMA,
    target: "linux-x86_64",
    lets: {
      rem: { op: "reg", name: "rsi", sort: "u64" },
      processed: { op: "sub", a: { op: "param", name: "len" }, b: { op: "let", name: "rem" } },
    },
    reg_bindings: { p: "rdi", len: "rsi" },
    ret_bindings: { count: "rax" },
    invariants: [
      {
        label: "loop",
        offset: "0xa",
        expr: {
          op: "and",
          args: [
            { op: "ule", a: { op: "let", name: "rem" }, b: { op: "param", name: "len" } },
            { op: "eq", a: { op: "reg", name: "rdi", sort: "u64" }, b: { op: "add", a: { op: "param", name: "p" }, b: { op: "let", name: "processed" } } },
            { op: "eq", a: { op: "reg", name: "rax", sort: "u64" }, b: { op: "fold_at", name: "lf_count", index: { op: "let", name: "processed" } } },
          ],
        },
        ranking: { op: "let", name: "rem" },
      },
    ],
  });
  const parsedOk = parseProofHints(validHintsText, spec);
  assert.equal(parsedOk.ok, true, parsedOk.ok ? "" : parsedOk.message);
  if (parsedOk.ok) {
    assert.equal(parsedOk.hints.invariants.length, 1);
    assert.equal(parsedOk.hints.invariants[0]?.ranking?.op, "reg");
  }

  // 2. Negative: shadowing a spec param name fails closed
  const shadowParam = parseProofHints(
    JSON.stringify({
      schema: HINTS_SCHEMA,
      target: "linux-x86_64",
      lets: { len: { op: "reg", name: "rsi", sort: "u64" } },
      reg_bindings: { p: "rdi", len: "rsi" },
      ret_bindings: { count: "rax" },
      invariants: [],
    }),
    spec,
  );
  assert.equal(shadowParam.ok, false);
  if (!shadowParam.ok) assert.equal(shadowParam.code, "hints-duplicate-let");

  // 3. Negative: forward reference to undeclared let fails closed
  const fwdRef = parseProofHints(
    JSON.stringify({
      schema: HINTS_SCHEMA,
      target: "linux-x86_64",
      lets: {
        a: { op: "let", name: "b" },
        b: { op: "reg", name: "rsi", sort: "u64" },
      },
      reg_bindings: { p: "rdi", len: "rsi" },
      ret_bindings: { count: "rax" },
      invariants: [],
    }),
    spec,
  );
  assert.equal(fwdRef.ok, false);

  // 4. Negative: invalid machine register inside a hint let fails closed
  const badReg = parseProofHints(
    JSON.stringify({
      schema: HINTS_SCHEMA,
      target: "linux-x86_64",
      lets: { bad: { op: "reg", name: "r99", sort: "u64" } },
      reg_bindings: { p: "rdi", len: "rsi" },
      ret_bindings: { count: "rax" },
      invariants: [],
    }),
    spec,
  );
  assert.equal(badReg.ok, false);

  // 5. Security regression: exponential let-chain blowup (2^20 nodes) fails closed fast with hints-too-large
  const blowupLets: Record<string, object> = {
    l0: { op: "reg", name: "rsi", sort: "u64" },
  };
  for (let k = 1; k <= 20; k++) {
    const prev = `l${String(k - 1)}`;
    blowupLets[`l${String(k)}`] = {
      op: "add",
      a: { op: "let", name: prev },
      b: { op: "let", name: prev },
    };
  }
  const t0 = Date.now();
  const blowupRes = parseProofHints(
    JSON.stringify({
      schema: HINTS_SCHEMA,
      target: "linux-x86_64",
      lets: blowupLets,
      reg_bindings: { p: "rdi", len: "rsi" },
      ret_bindings: { count: "rax" },
      invariants: [],
    }),
    spec,
  );
  const elapsedMs = Date.now() - t0;
  assert.equal(blowupRes.ok, false, "exponential hint-let chain must fail closed");
  if (!blowupRes.ok) assert.equal(blowupRes.code, "hints-too-large");
  assert.ok(elapsedMs < 500, `exponential hint-let rejection must be fast, took ${String(elapsedMs)}ms`);
});

test("buildProofScaffold infers ABI bindings, loop cutpoints, counters, and rankings for x86-64 and AArch64", () => {
  // 1. x86-64 countdown loop: 0grep-count_lf_scalar
  const lfHexText = readFileSync(join(FIXTURES, "0grep-count_lf_scalar.hex"), "utf8");
  const lfBytes = lfHexText
    .replace(/#.*$/gm, "")
    .trim()
    .split(/\s+/)
    .map((h) => parseInt(h, 16));
  const lfSpecText = readFileSync(join(FIXTURES, "0grep-count_lf_scalar.spec.json"), "utf8");
  const lfSpecRes = parseAndValidateSpec(lfSpecText, null);
  assert.equal(lfSpecRes.ok, true);
  if (!lfSpecRes.ok) return;

  const sc = buildProofScaffold({
    target: "linux-x86_64",
    bytes: lfBytes,
    spec: lfSpecRes.spec,
    contract: null,
  });
  assert.equal(sc.ok, true, sc.ok ? "" : sc.message);
  if (!sc.ok) return;
  assert.equal(sc.report.schema, PROVE_SCAFFOLD_SCHEMA);
  assert.equal(sc.report.analysis.verified_leaf, true);
  assert.deepEqual(sc.report.hints.reg_bindings, { p: "rdi", len: "rsi" });
  assert.deepEqual(sc.report.hints.ret_bindings, { count: "rax" });
  assert.equal(sc.report.hints.auto_frame, true);
  assert.equal(sc.report.analysis.loops.length, 1);
  assert.equal(sc.report.analysis.loops[0]?.header_hex, "0x9");
  assert.equal(sc.report.analysis.loops[0]?.inferred_counter_reg, "rdx");
  assert.equal(sc.report.analysis.loops[0]?.inferred_direction, "up");
  assert.deepEqual(sc.report.analysis.loops[0]?.preserved_param_regs, ["rdi", "rsi"]);
  assert.deepEqual(sc.report.hints.invariants[0]?.ranking, {
    op: "sub",
    a: { op: "param", name: "len" },
    b: { op: "reg", name: "rdx", sort: "u64" },
  });

  // Emitted scaffold hints MUST validate cleanly under parseProofHints!
  const reParsed = parseProofHints(JSON.stringify(sc.report.hints), lfSpecRes.spec);
  assert.equal(reParsed.ok, true, reParsed.ok ? "" : reParsed.message);

  // 2. AArch64 simple countdown loop: `mov x0, #0; cbz x1, +16; add x0, x0, #1; subs x1, x1, #1; b.ne -8; ret`
  const arm64LoopBytes = [
    0x00, 0x00, 0x80, 0xd2, // movz x0, #0
    0x81, 0x00, 0x00, 0xb4, // cbz x1, +16 (to ret at +20)
    0x00, 0x04, 0x00, 0x91, // add x0, x0, #1
    0x21, 0x04, 0x00, 0xf1, // subs x1, x1, #1
    0xc1, 0xff, 0xff, 0x54, // b.ne -8 (to +8)
    0xc0, 0x03, 0x5f, 0xd6, // ret
  ];
  const armSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "unused", kind: "int", sort: "u64" },
        { name: "n", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "res", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "res" }, b: { op: "param", name: "n" } }],
    }),
    null,
  );
  assert.equal(armSpecRes.ok, true);
  if (!armSpecRes.ok) return;

  const scArm = buildProofScaffold({
    target: "linux-aarch64",
    bytes: arm64LoopBytes,
    spec: armSpecRes.spec,
    contract: null,
  });
  assert.equal(scArm.ok, true, scArm.ok ? "" : scArm.message);
  if (!scArm.ok) return;
  assert.equal(scArm.report.hints.target, "linux-aarch64");
  assert.deepEqual(scArm.report.hints.reg_bindings, { unused: "x0", n: "x1" });
  assert.deepEqual(scArm.report.hints.ret_bindings, { res: "x0" });
  assert.equal(scArm.report.analysis.loops.length, 1);
  assert.equal(scArm.report.analysis.loops[0]?.header_hex, "0x8");
  assert.equal(scArm.report.analysis.loops[0]?.inferred_counter_reg, "x1");
  assert.equal(scArm.report.analysis.loops[0]?.inferred_direction, "down");
  assert.equal(parseProofHints(JSON.stringify(scArm.report.hints), armSpecRes.spec).ok, true);

  // 3. Regressions for PRRT_kwDOSejWrM7I2Ylv (empty-conjunct loop emits valid {"op":"lit","sort":"bool","v":true}),
  //    PRRT_kwDOSejWrM7I2Yl4 (two integer results bind distinct registers rax/rdx instead of duplicate rax),
  //    and PRRT_kwDOSejWrM7I2Yl0 (xmm6_q0 / ymm6_q0 qword lanes accepted by hints.ts).
  const twoRetSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "a", kind: "int", sort: "u64" }],
      returns: [
        { name: "q", sort: "u64" },
        { name: "r", sort: "u64" },
      ],
      requires: [],
      ensures: [
        { op: "eq", a: { op: "result", name: "q" }, b: { op: "param", name: "a" } },
        { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } },
      ],
    }),
    null,
  );
  assert.equal(twoRetSpecRes.ok, true);
  if (twoRetSpecRes.ok) {
    // x86-64 loop that clobbers rdi (param `a`), leaving 0 preserved-param conjuncts and 0 counter bounds:
    //   0x0: 48 83 ef 01  sub rdi, 1
    //   0x4: 75 fa        jne 0x0
    //   0x6: c3           ret
    const emptyConjBytes = [0x48, 0x83, 0xef, 0x01, 0x75, 0xfa, 0xc3];
    const scTwo = buildProofScaffold({
      target: "linux-x86_64",
      bytes: emptyConjBytes,
      spec: twoRetSpecRes.spec,
      contract: null,
    });
    assert.equal(scTwo.ok, true, scTwo.ok ? "" : scTwo.message);
    if (scTwo.ok) {
      assert.equal(scTwo.report.hints.ret_bindings["q"], "rax");
      assert.equal(scTwo.report.hints.ret_bindings["r"], "rdx");
      assert.equal(scTwo.report.hints.invariants.length, 1);
      const parsedTwo = parseProofHints(JSON.stringify(scTwo.report.hints), twoRetSpecRes.spec);
      assert.equal(parsedTwo.ok, true, parsedTwo.ok ? "" : parsedTwo.message);
    }

    const qLaneHints = parseProofHints(
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { a: "rdi" },
        ret_bindings: { q: "rax", r: "rdx" },
        invariants: [
          {
            label: "vec_q",
            offset: "0x0",
            expr: {
              op: "eq",
              a: { op: "reg", name: "ymm6_q0", sort: "u64" },
              b: { op: "reg", name: "xmm6_q0", sort: "u64" },
            },
          },
        ],
      }),
      twoRetSpecRes.spec,
    );
    assert.equal(qLaneHints.ok, true, qLaneHints.ok ? "" : qLaneHints.message);
  }

  // 4. Regression for AArch64 boolean results: must bind NZCV flags (`c`, `z`) instead of GPRs (`x0`)
  const armBoolSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [
        { name: "ok", sort: "bool" },
        { name: "zero", sort: "bool" },
      ],
      requires: [],
      ensures: [
        { op: "eq", a: { op: "result", name: "ok" }, b: { op: "lit", sort: "bool", v: true } },
        { op: "eq", a: { op: "result", name: "zero" }, b: { op: "lit", sort: "bool", v: false } },
      ],
    }),
    null,
  );
  assert.equal(armBoolSpecRes.ok, true);
  if (armBoolSpecRes.ok) {
    // AArch64 `ret` = c0 03 5f d6
    const scArmBool = buildProofScaffold({
      target: "linux-aarch64",
      bytes: [0xc0, 0x03, 0x5f, 0xd6],
      spec: armBoolSpecRes.spec,
      contract: null,
    });
    assert.equal(scArmBool.ok, true, scArmBool.ok ? "" : scArmBool.message);
    if (scArmBool.ok) {
      assert.equal(scArmBool.report.hints.ret_bindings["ok"], "c");
      assert.equal(scArmBool.report.hints.ret_bindings["zero"], "z");
      const parsedArmBool = parseProofHints(JSON.stringify(scArmBool.report.hints), armBoolSpecRes.spec);
      assert.equal(parsedArmBool.ok, true, parsedArmBool.ok ? "" : parsedArmBool.message);
    }
  }

  // 5. Security regression: oversized routine bytes must be rejected with `capacity-overflow`
  //    without falling back to decoding, and small `.hex` files whose ruler gaps expand past
  //    the profile limit must be rejected quickly before gap allocation/decoding.
  const oversized = new Array<number>(20_000).fill(0x90);
  const scBig = buildProofScaffold({
    target: "linux-x86_64",
    bytes: oversized,
    spec: null,
    contract: null,
  });
  assert.equal(scBig.ok, false);
  if (!scBig.ok) assert.equal(scBig.code, "capacity-overflow");

  const gapTmp = mkdtempSync(join(tmpdir(), "zl-scaffold-gap-"));
  try {
    const gapHexPath = join(gapTmp, "gap-bomb.hex");
    // 23-byte file whose ruler jumps to 0x200000 (2 MiB of zero bytes if unbounded)
    writeFileSync(gapHexPath, "000000: 90\n200000: c3\n", "utf8");
    const t0 = Date.now();
    const rGap = runZeroCli(["--experimental=prove", "scaffold", "--hex", gapHexPath]);
    const elapsedMs = Date.now() - t0;
    assert.equal(rGap.status, 1, rGap.stdout + rGap.stderr);
    const jGap = JSON.parse(rGap.stdout) as { ok: boolean; code: string };
    assert.equal(jGap.ok, false);
    assert.ok(jGap.code === "hex-invalid" || jGap.code === "capacity-overflow", `unexpected code: ${jGap.code}`);
    assert.ok(elapsedMs < 5_000, `gap-bomb rejection took too long: ${String(elapsedMs)} ms`);

    // Multi-routine hex image with trailing bytes after an explicit --length slice must still succeed
    const multiHexPath = join(gapTmp, "multi-routine.hex");
    writeFileSync(multiHexPath, "0000: c3\n0010: 90 90 c3\n", "utf8");
    const rSlice = runZeroCli(["--experimental=prove", "scaffold", "--hex", multiHexPath, "--offset", "0", "--length", "1"]);
    assert.equal(rSlice.status, 0, rSlice.stdout + rSlice.stderr);
  } finally {
    rmSync(gapTmp, { recursive: true, force: true });
  }
});

test("live CLI scaffold + hint-local lets: scaffold feeds zero prove directly and hint-local lets prove count_lf_scalar", { skip: !HAS_Z3 && !REQUIRE_Z3 }, () => {
  if (!HAS_Z3) assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is missing");

  const tmpDir = mkdtempSync(join(tmpdir(), "zl-scaffold-cli-"));
  try {
    // 1. Run `zero --experimental=prove scaffold` on a SysV u64 routine (`lea rax, [rdi + rsi]; ret`)
    // and feed its emitted hints directly into `zero prove` with 0 edits -> PROVED.
    const addHexPath = join(tmpDir, "add_u64.hex");
    const addSpecPath = join(tmpDir, "add_u64.spec.json");
    writeFileSync(addHexPath, "48 8d 04 37 c3\n", "utf8");
    writeFileSync(
      addSpecPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "a", kind: "int", sort: "u64" },
          { name: "b", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "sum", sort: "u64" }],
        requires: [],
        ensures: [
          {
            op: "eq",
            a: { op: "result", name: "sum" },
            b: { op: "add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
          },
        ],
      }),
      "utf8",
    );
    const beforeFiles = readdirSync(tmpDir).sort();
    const scRes = runZeroCli([
      "--experimental=prove",
      "scaffold",
      "--hex",
      addHexPath,
      "--spec",
      addSpecPath,
    ]);
    assert.equal(scRes.status, 0, scRes.stdout + scRes.stderr);
    const scReport = JSON.parse(scRes.stdout) as ProofScaffoldReport;
    assert.equal(scReport.schema, PROVE_SCAFFOLD_SCHEMA);
    assert.equal(scReport.ok, true);
    assert.equal(scReport.analysis.verified_leaf, true);
    // Read-only check: scaffold wrote 0 files into tmpDir
    assert.deepEqual(readdirSync(tmpDir).sort(), beforeFiles);

    const scHintsPath = join(tmpDir, "add_u64.scaffold.proof.json");
    writeFileSync(scHintsPath, JSON.stringify(scReport.hints, null, 2), "utf8");
    const proveAdd = runZeroCli([
      "--experimental=prove",
      "prove",
      "--hex",
      addHexPath,
      "--spec",
      addSpecPath,
      "--hints",
      scHintsPath,
      "--solver",
      "z3",
      "--no-cache",
    ]);
    assert.equal(proveAdd.status, 0, proveAdd.stdout + proveAdd.stderr);
    assert.equal((JSON.parse(proveAdd.stdout) as { verdict: string }).verdict, "PROVED");

    // 2. Live Z3 proof of 0grep-count_lf_scalar using hint-local `lets`
    const letsHintsPath = join(tmpDir, "count_lf_lets.proof.json");
    writeFileSync(
      letsHintsPath,
      JSON.stringify({
        schema: HINTS_SCHEMA,
        target: "linux-x86_64",
        lets: {
          idx: { op: "reg", name: "rdx", sort: "u64" },
          rem: { op: "sub", a: { op: "param", name: "len" }, b: { op: "let", name: "idx" } },
        },
        reg_bindings: { p: "rdi", len: "rsi" },
        ret_bindings: { count: "rax" },
        invariants: [
          {
            label: "scan_loop",
            offset: "0x09",
            expr: {
              op: "and",
              args: [
                { op: "mem_unchanged_all" },
                { op: "eq", a: { op: "reg", name: "rdi", sort: "u64" }, b: { op: "param", name: "p" } },
                { op: "eq", a: { op: "reg", name: "rsi", sort: "u64" }, b: { op: "param", name: "len" } },
                { op: "ult", a: { op: "let", name: "idx" }, b: { op: "param", name: "len" } },
                { op: "ule", a: { op: "reg", name: "rax", sort: "u64" }, b: { op: "let", name: "idx" } },
                { op: "eq", a: { op: "reg", name: "rax", sort: "u64" }, b: { op: "fold_at", name: "lf_count", index: { op: "let", name: "idx" } } },
              ],
            },
            ranking: { op: "let", name: "rem" },
          },
        ],
      }),
      "utf8",
    );
    const proveLf = runZeroCli([
      "--experimental=prove",
      "prove",
      "--hex",
      join(FIXTURES, "0grep-count_lf_scalar.hex"),
      "--spec",
      join(FIXTURES, "0grep-count_lf_scalar.spec.json"),
      "--hints",
      letsHintsPath,
      "--solver",
      "z3",
      "--no-cache",
    ]);
    assert.equal(proveLf.status, 0, proveLf.stdout + proveLf.stderr);
    assert.equal((JSON.parse(proveLf.stdout) as { verdict: string }).verdict, "PROVED");

    // 3. Negative CLI controls
    assert.equal(runZeroCli(["--experimental=prove", "scaffold"]).status, 2);
    assert.equal(
      runZeroCli(["--experimental=prove", "scaffold", "--target", "wasm32", "--hex", join(FIXTURES, "0grep-count_lf_scalar.hex")]).status,
      2,
    );
    const badHex = join(tmpDir, "bad.hex");
    writeFileSync(badHex, "ff ff ff ff\n", "utf8");
    assert.equal(runZeroCli(["--experimental=prove", "scaffold", "--hex", badHex]).status, 1);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
