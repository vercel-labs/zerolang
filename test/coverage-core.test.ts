/**
 * Positive and negative tests for `zero coverage` static mapping, sealed
 * `zerolang-covraw-v1` counter files, lineage-preserving merges, conservative line
 * aggregation, and the `zero coverage merge` CLI command.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  defaultEvaluatorCoverageDir,
  isTrustedEvaluatorRootPath,
  writeFileSafeNoFollow,
} from "../src/coverage/safe-io.ts";
import { guestBinaryPath } from "../src/host/guest-exec.ts";

import {
  buildCovRawFile,
  parseCovRawJson,
  serializeCovRawFile,
  verifyCovRawSeal,
} from "../src/coverage/covraw.ts";
import {
  buildLeafCoverageMap,
  buildProjectCoverageMap,
  buildWasmCoverageMap,
} from "../src/coverage/map.ts";
import { mergeCovRawFiles } from "../src/coverage/merge.ts";
import { formatSummaryTable, summarizeCoverage } from "../src/coverage/summary.ts";
import {
  COVRAW_SCHEMA,
  MAX_SAFE_COUNTER,
  saturatingAdd,
  type CoverageMap,
  type CoverageSubject,
  type CovRawFile,
  type CovRawManifest,
} from "../src/coverage/types.ts";
import { loadProject, testsDigest } from "../src/project/project.ts";
import { KEY_PATH_ENV, openEvaluatorKey } from "../src/receipt/key.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { parseHexWithMap } from "../src/verify/source-map.ts";
import { ROOT, runCli } from "./harness.ts";

const LEAF_SUM_HEX =
  "31 c0 48 85 f6 74 11 31 d2 0f b6 0c 17 48 01 c8 48 ff c2 48 39 f2 72 f1 c3";
const LEAF_CLAMP_HEX = "48 89 f0 48 3d ff 00 00 00 76 05 b8 ff 00 00 00 c3";
const ARM64_LEAF_HEX = "e0 03 01 aa c0 03 5f d6";

function hexBytes(hex: string): number[] {
  const parsed = parseHexInput(hex);
  assert.equal(parsed.ok, true);
  return parsed.ok ? parsed.bytes : [];
}

function makeSubject(map: CoverageMap): CoverageSubject {
  const r0 = map.routines[0]!;
  return {
    target: map.target,
    image_sha256: map.image_sha256,
    slice_offset: r0.file_offset,
    slice_length: r0.used_length,
    wasm_func_index: r0.wasm_func_index,
    map_digest: map.map_digest,
    selector_mode: map.selector_mode,
    exclusions_digest: null,
  };
}

function makeManifest(overrides: Partial<CovRawManifest> = {}): CovRawManifest {
  return {
    tests_digest: null,
    expected_cases: 1,
    completed_cases: 1,
    expected_shards: 1,
    completed_shards: 1,
    all_cases_passed: true,
    complete: true,
    truncated: false,
    saturated: false,
    tool_version: "0.15.0",
    backend: "test-fixture",
    ...overrides,
  };
}

/** Builds a minimal valid wasm32 module with two functions: one with `br_if` and one empty. */
function buildTestWasm32Module(): Uint8Array {
  // Type section: () -> () and (i32) -> (i32)
  const typeSection = [
    0x01, 0x09, 0x02,
    0x60, 0x00, 0x00,
    0x60, 0x01, 0x7f, 0x01, 0x7f,
  ];
  // Function section: func 0 = type 1, func 1 = type 0
  const funcSection = [0x03, 0x03, 0x02, 0x01, 0x00];
  // Export section: "branchy" -> func 0, "empty_fn" -> func 1
  const exportSection = [
    0x07, 0x16, 0x02,
    0x07, ...Array.from(Buffer.from("branchy")), 0x00, 0x00,
    0x08, ...Array.from(Buffer.from("empty_fn")), 0x00, 0x01,
  ];
  // Code 0: block (result i32) { i32.const 1; local.get 0; br_if 0; drop; i32.const 2; } end
  const body0 = [
    0x00, // 0 locals
    0x02, 0x7f, // block (result i32)
    0x41, 0x01, // i32.const 1
    0x20, 0x00, // local.get 0
    0x0d, 0x00, // br_if 0
    0x1a, // drop
    0x41, 0x02, // i32.const 2
    0x0b, // end block
    0x0b, // end func
  ];
  // Code 1: empty function (only `end`)
  const body1 = [0x00, 0x0b];
  const codePayload = [0x02, body0.length, ...body0, body1.length, ...body1];
  const codeSection = [0x0a, codePayload.length, ...codePayload];
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSection,
    ...funcSection,
    ...exportSection,
    ...codeSection,
  ]);
}

test("buildLeafCoverageMap verifies x86-64 and AArch64 leaves and catalog/core/memchr", () => {
  const sumRes = buildLeafCoverageMap(hexBytes(LEAF_SUM_HEX), "linux-x86_64", "leaf_sum");
  assert.equal(sumRes.ok, true);
  if (!sumRes.ok) return;
  assert.equal(sumRes.map.selector_mode, "distinct-arcs");
  assert.equal(sumRes.map.routines.length, 1);
  const rSum = sumRes.map.routines[0]!;
  assert.equal(rSum.used_length, 25);
  assert.equal(rSum.insns.length, 10);
  assert.equal(rSum.branches.length, 2);
  assert.equal(rSum.branches[0]!.arms.length, 2);
  assert.equal(rSum.branches[0]!.line_block_id, 0);
  assert.equal(rSum.branches[1]!.line_block_id, 0);

  const clampRes = buildLeafCoverageMap(hexBytes(LEAF_CLAMP_HEX), "linux-x86_64", "leaf_clamp");
  assert.equal(clampRes.ok, true);
  if (!clampRes.ok) return;
  assert.equal(clampRes.map.routines[0]!.used_length, 17);
  assert.equal(clampRes.map.routines[0]!.insns.length, 5);
  assert.equal(clampRes.map.routines[0]!.branches.length, 1);

  const memchrText = readFileSync(join(ROOT, "catalog/core/x86_64/memchr@0.0.0/x86_64/code.hex"), "utf8");
  const memchrParsed = parseHexInput(memchrText);
  assert.equal(memchrParsed.ok, true);
  if (!memchrParsed.ok) return;
  const memchrRes = buildLeafCoverageMap(memchrParsed.bytes, "linux-x86_64", "core/memchr");
  assert.equal(memchrRes.ok, true);
  if (!memchrRes.ok) return;
  assert.equal(memchrRes.map.routines[0]!.used_length, 28);
  assert.equal(memchrRes.map.routines[0]!.insns.length, 12);
  let memchrArms = 0;
  for (const br of memchrRes.map.routines[0]!.branches) memchrArms += br.arms.length;
  assert.equal(memchrArms, 6);

  const armRes = buildLeafCoverageMap(hexBytes(ARM64_LEAF_HEX), "linux-aarch64", "arm_ret");
  assert.equal(armRes.ok, true);
  if (!armRes.ok) return;
  assert.equal(armRes.map.routines[0]!.used_length, 8);
  assert.equal(armRes.map.routines[0]!.insns.length, 2);
});

test("buildLeafCoverageMap refuses data: marker on verified code, byte mismatch, empty target, and unverified leaf", () => {
  // 1. data: marker attempting to hide executable bytes -> cov-source-contradiction
  const badDataSrc = parseHexWithMap(
    [
      "0000: 48 89 f0 # mov rax, rsi",
      "0003: 48 3d ff 00 00 00 # cmp rax, 255",
      "0009: 76 05 # jbe 0010",
      "# data: trying to hide uncovered bytes",
      "000b: b8 ff 00 00 00 # mov eax, 255",
      "# code:",
      "0010: c3 # ret",
    ].join("\n"),
    "clamp.hex",
  );
  assert.equal(badDataSrc.ok, true);
  if (!badDataSrc.ok) return;
  const contra = buildLeafCoverageMap(hexBytes(LEAF_CLAMP_HEX), "linux-x86_64", "leaf_clamp", badDataSrc.map);
  assert.equal(contra.ok, false);
  if (!contra.ok) assert.equal(contra.code, "cov-source-contradiction");

  // 2. Mismatched bytes in --source -> cov-source-mismatch
  const wrongSrc = parseHexWithMap("0000: 31 c0 c3\n", "wrong.hex");
  assert.equal(wrongSrc.ok, true);
  if (!wrongSrc.ok) return;
  const mismatch = buildLeafCoverageMap(hexBytes(LEAF_CLAMP_HEX), "linux-x86_64", "leaf_clamp", wrongSrc.map);
  assert.equal(mismatch.ok, false);
  if (!mismatch.ok) assert.equal(mismatch.code, "cov-source-mismatch");

  // 3. Disallowed instruction (syscall) fails verification before mapping
  const badLeaf = buildLeafCoverageMap([0x0f, 0x05, 0xc3], "linux-x86_64", "bad");
  assert.equal(badLeaf.ok, false);

  // 4. Empty target fails closed
  const emptyLeaf = buildLeafCoverageMap([], "linux-x86_64", "empty");
  assert.equal(emptyLeaf.ok, false);
});

test("multi-instruction hex lines enforce the conservative all-covered line rule", () => {
  const twoOnOneLine = parseHexWithMap(
    "0000: 48 89 f0 48 3d ff 00 00 00 # two insns on line 1\n" +
      "0009: 76 05 # jbe 0010\n" +
      "000b: b8 ff 00 00 00 # mov eax, 255\n" +
      "0010: c3 # ret\n",
    "packed.hex",
  );
  assert.equal(twoOnOneLine.ok, true);
  if (!twoOnOneLine.ok) return;
  const built = buildLeafCoverageMap(hexBytes(LEAF_CLAMP_HEX), "linux-x86_64", "leaf_clamp", twoOnOneLine.map);
  assert.equal(built.ok, true);
  if (!built.ok) return;

  // Hit only the first instruction (0x00) on line 1, leaving 0x03 uncovered.
  const raw = buildCovRawFile({
    provenance: "direct",
    subject: makeSubject(built.map),
    manifest: makeManifest(),
    entries: [{ range_id: "leaf_clamp", test_entries: 1, fuzz_entries: 0 }],
    insns: [{ image_offset: 0, test_hits: 1, fuzz_hits: 0 }],
    branches: [],
  });
  const partialSummary = summarizeCoverage(built.map, raw, { scope: "all" });
  assert.equal(partialSummary.summary.instructions.covered, 1);
  assert.equal(partialSummary.summary.lines.total, 4);
  assert.equal(partialSummary.summary.lines.covered, 0);

  // Hit both instructions on line 1 -> now line 1 counts as covered.
  const rawBoth = buildCovRawFile({
    provenance: "direct",
    subject: makeSubject(built.map),
    manifest: makeManifest(),
    entries: [{ range_id: "leaf_clamp", test_entries: 1, fuzz_entries: 0 }],
    insns: [
      { image_offset: 0, test_hits: 1, fuzz_hits: 0 },
      { image_offset: 3, test_hits: 1, fuzz_hits: 0 },
    ],
    branches: [],
  });
  const bothSummary = summarizeCoverage(built.map, rawBoth, { scope: "all" });
  assert.equal(bothSummary.summary.lines.covered, 1);
});

test("buildWasmCoverageMap verifies all functions, excludes structural delimiters, and handles empty functions", () => {
  const modBytes = buildTestWasm32Module();
  const built = buildWasmCoverageMap(modBytes, "wasm32-core", "demo.wasm");
  assert.equal(built.ok, true);
  if (!built.ok) return;
  assert.equal(built.map.selector_mode, "selector-arms");
  assert.equal(built.map.routines.length, 2);

  const branchy = built.map.routines[0]!;
  assert.equal(branchy.range_id, "branchy");
  assert.equal(branchy.wasm_func_index, 0);
  // Executable insns: i32.const 1, local.get 0, br_if 0, drop, i32.const 2 (5 insns; block + 2 ends excluded)
  assert.equal(branchy.insns.length, 5);
  assert.equal(branchy.branches.length, 1);
  assert.equal(branchy.branches[0]!.arms.length, 2);

  const emptyFn = built.map.routines[1]!;
  assert.equal(emptyFn.range_id, "empty_fn");
  assert.equal(emptyFn.insns.length, 0);
  const summary = summarizeCoverage(built.map, null, { scope: "all" });
  assert.equal(summary.routines[1]!.instructions.pct_covered, null);
  assert.ok(formatSummaryTable(summary).includes("N/A"));
});

test("covraw seals, checked sums, saturation, nested merge dedupe, conflict refusal, and mixed test/fuzz preservation", () => {
  // Saturation at 2^53 - 1
  const sat = saturatingAdd(MAX_SAFE_COUNTER - 5, 10);
  assert.equal(sat.value, MAX_SAFE_COUNTER);
  assert.equal(sat.saturated, true);

  const built = buildLeafCoverageMap(hexBytes(LEAF_CLAMP_HEX), "linux-x86_64", "leaf_clamp");
  assert.equal(built.ok, true);
  if (!built.ok) return;
  const subject = makeSubject(built.map);
  const key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

  // Run A: passing test hits arm 1 (taken)
  const fileA = buildCovRawFile({
    provenance: "direct",
    subject,
    manifest: makeManifest({ backend: "guest-exec", expected_cases: 1, completed_cases: 1 }),
    entries: [{ range_id: "leaf_clamp", test_entries: 1, fuzz_entries: 0 }],
    insns: [
      { image_offset: 0, test_hits: 1, fuzz_hits: 0 },
      { image_offset: 3, test_hits: 1, fuzz_hits: 0 },
      { image_offset: 9, test_hits: 1, fuzz_hits: 0 },
      { image_offset: 16, test_hits: 1, fuzz_hits: 0 },
    ],
    branches: [{ image_offset: 9, arm: 1, test_hits: 1, fuzz_hits: 0 }],
    evaluatorKey: key,
  });

  // Deterministic run_id check
  const fileA2 = buildCovRawFile({
    provenance: "direct",
    subject,
    manifest: makeManifest({ backend: "guest-exec", expected_cases: 1, completed_cases: 1 }),
    entries: [{ range_id: "leaf_clamp", test_entries: 1, fuzz_entries: 0 }],
    insns: [
      { image_offset: 16, test_hits: 1, fuzz_hits: 0 },
      { image_offset: 0, test_hits: 1, fuzz_hits: 0 },
      { image_offset: 9, test_hits: 1, fuzz_hits: 0 },
      { image_offset: 3, test_hits: 1, fuzz_hits: 0 },
    ],
    branches: [{ image_offset: 9, arm: 1, test_hits: 1, fuzz_hits: 0 }],
    evaluatorKey: key,
  });
  assert.equal(fileA.run_id, fileA2.run_id);
  assert.equal(verifyCovRawSeal(fileA, key).ok, true);
  assert.equal(verifyCovRawSeal(fileA, "wrong-key").ok, false);

  // Run B: fuzz hits arm 0 (fallthrough) and offset 11
  const fileB = buildCovRawFile({
    provenance: "direct",
    subject,
    manifest: makeManifest({ backend: "fuzz", expected_cases: 5, completed_cases: 5 }),
    entries: [{ range_id: "leaf_clamp", test_entries: 0, fuzz_entries: 5 }],
    insns: [
      { image_offset: 0, test_hits: 0, fuzz_hits: 5 },
      { image_offset: 11, test_hits: 0, fuzz_hits: 5 },
    ],
    branches: [{ image_offset: 9, arm: 0, test_hits: 0, fuzz_hits: 5 }],
    evaluatorKey: key,
  });

  // Run C: distinct passing test
  const fileC = buildCovRawFile({
    provenance: "direct",
    subject,
    manifest: makeManifest({ backend: "guest-exec", expected_cases: 2, completed_cases: 2 }),
    entries: [{ range_id: "leaf_clamp", test_entries: 2, fuzz_entries: 0 }],
    insns: [{ image_offset: 0, test_hits: 2, fuzz_hits: 0 }],
    branches: [],
    evaluatorKey: key,
  });

  // Merge AB = merge(A, B), then merge(AB, B) -> B is deduplicated once!
  const ab = mergeCovRawFiles([fileA, fileB], { map: built.map, evaluatorKey: key, requireSealed: true });
  assert.equal(ab.ok, true);
  if (!ab.ok) return;
  const abb = mergeCovRawFiles([ab.merged, fileB], { map: built.map, evaluatorKey: key, requireSealed: true });
  assert.equal(abb.ok, true);
  if (!abb.ok) return;
  assert.equal(abb.inputs_deduped, 1);
  assert.equal(abb.merged.constituent_run_ids.length, 2);

  // Mixed test + fuzz preserved after nested merge!
  const combinedReport = summarizeCoverage(built.map, abb.merged, { scope: "all", requirePassingTestsOnly: false });
  assert.equal(combinedReport.summary.branches.covered, 2);
  const strictReport = summarizeCoverage(built.map, abb.merged, { scope: "all", requirePassingTestsOnly: true });
  assert.equal(strictReport.summary.branches.covered, 1);

  // Partial overlap conflict: merge(AB, BC) -> cov-merge-conflict
  const bc = mergeCovRawFiles([fileB, fileC], { map: built.map, evaluatorKey: key, requireSealed: true });
  assert.equal(bc.ok, true);
  if (!bc.ok) return;
  const conflict = mergeCovRawFiles([ab.merged, bc.merged], { map: built.map, evaluatorKey: key });
  assert.equal(conflict.ok, false);
  if (!conflict.ok) assert.equal(conflict.code, "cov-merge-conflict");

  // Tampered checked_sums fails parseCovRawJson
  const tamperedText = serializeCovRawFile(fileA).replace('"test_insn_sum":4', '"test_insn_sum":99');
  const tamperedParse = parseCovRawJson(tamperedText, built.map);
  assert.equal(tamperedParse.ok, false);

  // Unknown offset fails parseCovRawJson against map
  const badOffsetFile = buildCovRawFile({
    provenance: "direct",
    subject,
    manifest: makeManifest(),
    entries: [],
    insns: [{ image_offset: 1, test_hits: 1, fuzz_hits: 0 }],
    branches: [],
  });
  const badOffsetParse = parseCovRawJson(serializeCovRawFile(badOffsetFile), built.map);
  assert.equal(badOffsetParse.ok, false);

  // Unsealed script file rejected under requireSealed
  const scriptFile: CovRawFile = buildCovRawFile({
    provenance: "script",
    subject,
    manifest: makeManifest(),
    entries: [],
    insns: [{ image_offset: 0, test_hits: 1, fuzz_hits: 0 }],
    branches: [],
  });
  assert.equal(scriptFile.seal, null);
  const unsealedMerge = mergeCovRawFiles([scriptFile], { map: built.map, evaluatorKey: key, requireSealed: true });
  assert.equal(unsealedMerge.ok, false);
  if (!unsealedMerge.ok) assert.equal(unsealedMerge.code, "cov-untrusted-evidence");
});

test("CLI zero coverage merge works end-to-end on project counter files and refuses stale or bad inputs", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-cov1-"));
  const keyFile = join(work, "eval.key");
  const prevKey = process.env[KEY_PATH_ENV];
  process.env[KEY_PATH_ENV] = keyFile;
  try {
    const projDir = join(work, "proj");
    const created = runCli(
      ["create", projDir, "--range", "leaf_sum:4096:64", "--leaf", LEAF_SUM_HEX],
    );
    assert.equal(created.status, 0, created.stderr || created.stdout);

    const loaded = loadProject(projDir);
    assert.equal(loaded.ok, true);
    if (!loaded.ok) return;
    const mapRes = buildProjectCoverageMap(loaded.project);
    assert.equal(mapRes.ok, true);
    if (!mapRes.ok) return;

    const keyOpened = openEvaluatorKey();
    assert.equal(keyOpened.ok, true);
    if (!keyOpened.ok) return;
    const tDigest = testsDigest(loaded.project);
    const subject = makeSubject(mapRes.map);

    const run1 = buildCovRawFile({
      provenance: "direct",
      subject,
      manifest: makeManifest({ tests_digest: tDigest, backend: "guest-exec" }),
      entries: [{ range_id: "leaf_sum", test_entries: 1, fuzz_entries: 0 }],
      insns: [{ image_offset: 4096, test_hits: 1, fuzz_hits: 0 }],
      branches: [{ image_offset: 4101, arm: 0, test_hits: 1, fuzz_hits: 0 }],
      evaluatorKey: keyOpened.key,
    });
    const run2 = buildCovRawFile({
      provenance: "direct",
      subject,
      manifest: makeManifest({ tests_digest: tDigest, backend: "fuzz" }),
      entries: [{ range_id: "leaf_sum", test_entries: 0, fuzz_entries: 2 }],
      insns: [{ image_offset: 4096, test_hits: 0, fuzz_hits: 2 }],
      branches: [{ image_offset: 4101, arm: 1, test_hits: 0, fuzz_hits: 2 }],
      evaluatorKey: keyOpened.key,
    });

    const f1 = join(work, "a.covraw.json");
    const f2 = join(work, "b.covraw.json");
    const outPath = join(work, "merged.covraw.json");
    writeFileSync(f1, serializeCovRawFile(run1) + "\n", "utf8");
    writeFileSync(f2, serializeCovRawFile(run2) + "\n", "utf8");

    const mergedCli = runCli(
      ["coverage", "merge", "--project", projDir, "--counters", f1, "--counters", f2, "--require-sealed", "-o", outPath],
    );
    assert.equal(mergedCli.status, 0, mergedCli.stderr || mergedCli.stdout);
    const report = JSON.parse(mergedCli.stdout) as {
      ok: boolean;
      action: string;
      constituent_runs: number;
      sealed: boolean;
    };
    assert.equal(report.ok, true);
    assert.equal(report.action, "merge");
    assert.equal(report.constituent_runs, 2);
    assert.equal(report.sealed, true);

    const parsedOut = parseCovRawJson(readFileSync(outPath, "utf8"), mapRes.map);
    assert.equal(parsedOut.ok, true);
    if (!parsedOut.ok) return;
    assert.equal(parsedOut.file.schema, COVRAW_SCHEMA);
    assert.equal(parsedOut.file.insns[0]!.test_hits, 1);
    assert.equal(parsedOut.file.insns[0]!.fuzz_hits, 2);

    // Usage error exits 2
    const badUsage = runCli(["coverage", "merge"]);
    assert.equal(badUsage.status, 2);

    // Stale tests_digest exits 1
    const staleRun = buildCovRawFile({
      provenance: "direct",
      subject,
      manifest: makeManifest({ tests_digest: "sha256:" + "0".repeat(64) }),
      entries: [],
      insns: [{ image_offset: 4096, test_hits: 1, fuzz_hits: 0 }],
      branches: [],
      evaluatorKey: keyOpened.key,
    });
    const fStale = join(work, "stale.covraw.json");
    writeFileSync(fStale, serializeCovRawFile(staleRun) + "\n", "utf8");
    const staleRes = runCli(
      ["coverage", "merge", "--project", projDir, "--counters", fStale, "-o", join(work, "stale-out.json")],
    );
    assert.equal(staleRes.status, 1);
    assert.equal((JSON.parse(staleRes.stdout) as { code: string }).code, "cov-stale-tests");
  } finally {
    if (prevKey === undefined) delete process.env[KEY_PATH_ENV];
    else process.env[KEY_PATH_ENV] = prevKey;
    rmSync(work, { recursive: true, force: true });
  }
});

test("non-ELF projects with catalog calls pass coverage mapping and stale catalog digests are refused", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-cov1-cat-"));
  const keyFile = join(work, "eval.key");
  const prevKey = process.env[KEY_PATH_ENV];
  process.env[KEY_PATH_ENV] = keyFile;
  try {
    const projDir = join(work, "cat-proj");
    const callerHex = "ba 0a 00 00 00 e8 76 00 00 00 c3";
    const c1 = runCli([
      "create",
      projDir,
      "--range",
      "caller:4096:128",
      "--range",
      "memchr_slot:4224:128",
      "--leaf",
      "31 c0 c3",
    ]);
    assert.equal(c1.status, 0, c1.stderr || c1.stdout);

    const placed = runCli([
      "catalog",
      "place",
      "--project",
      projDir,
      "--range",
      "memchr_slot",
      "--bundle",
      join(ROOT, "catalog/core/x86_64/memchr@0.0.0"),
    ]);
    assert.equal(placed.status, 0, placed.stderr || placed.stdout);

    const wrote = runCli([
      "write",
      "--project",
      projDir,
      "--range",
      "caller",
      "--leaf-hex",
      callerHex,
    ]);
    assert.equal(wrote.status, 0, wrote.stderr || wrote.stdout);

    const loaded = loadProject(projDir);
    assert.equal(loaded.ok, true);
    if (!loaded.ok) return;
    const mapped = buildProjectCoverageMap(loaded.project);
    assert.equal(mapped.ok, true, mapped.ok ? "" : mapped.code + ": " + mapped.message);
    if (!mapped.ok) return;
    assert.equal(mapped.map.routines.length, 2);
    assert.equal(mapped.map.routines[0]!.scope, "authored");
    assert.equal(mapped.map.routines[1]!.scope, "catalog");

    // Stale catalog bundle_digest in project.json must be refused
    const projFilePath = join(projDir, "project.json");
    const projText = readFileSync(projFilePath, "utf8");
    const mutated = projText.replace(
      loaded.project.file.ranges[1]!.catalog!.bundle_digest,
      "sha256:" + "0".repeat(64),
    );
    writeFileSync(projFilePath, mutated, "utf8");
    const reloaded = loadProject(projDir);
    assert.equal(reloaded.ok, true);
    if (!reloaded.ok) return;
    const staleMap = buildProjectCoverageMap(reloaded.project);
    assert.equal(staleMap.ok, false);
    if (!staleMap.ok) assert.equal(staleMap.code, "catalog-digest-mismatch");
  } finally {
    if (prevKey === undefined) delete process.env[KEY_PATH_ENV];
    else process.env[KEY_PATH_ENV] = prevKey;
    rmSync(work, { recursive: true, force: true });
  }
});

test("mergeCovRawFiles refuses counter files with identical constituent lineage but conflicting payloads", () => {
  const built = buildLeafCoverageMap(hexBytes(LEAF_CLAMP_HEX), "linux-x86_64", "leaf_clamp");
  assert.equal(built.ok, true);
  if (!built.ok) return;
  const subject = makeSubject(built.map);

  const idA = "sha256:" + "a".repeat(64);
  const idB = "sha256:" + "b".repeat(64);

  const merged1 = buildCovRawFile({
    provenance: "direct",
    subject,
    manifest: makeManifest({ expected_cases: 2, completed_cases: 2 }),
    entries: [{ range_id: "leaf_clamp", test_entries: 2, fuzz_entries: 0 }],
    insns: [{ image_offset: 0, test_hits: 2, fuzz_hits: 0 }],
    branches: [],
    constituentRunIds: [idA, idB],
  });
  const merged2Conflicting = buildCovRawFile({
    provenance: "direct",
    subject,
    manifest: makeManifest({ expected_cases: 2, completed_cases: 2 }),
    entries: [{ range_id: "leaf_clamp", test_entries: 9, fuzz_entries: 0 }],
    insns: [{ image_offset: 0, test_hits: 9, fuzz_hits: 0 }],
    branches: [],
    constituentRunIds: [idA, idB],
  });

  const res = mergeCovRawFiles([merged1, merged2Conflicting], { map: built.map });
  assert.equal(res.ok, false);
  if (!res.ok) assert.equal(res.code, "cov-merge-conflict");

  // Single-constituent file claiming a different constituent_run_ids[0] than its run_id is rejected on parse
  const forgedLeaf = buildCovRawFile({
    provenance: "direct",
    subject,
    manifest: makeManifest(),
    entries: [],
    insns: [{ image_offset: 0, test_hits: 7, fuzz_hits: 0 }],
    branches: [],
    constituentRunIds: [idA],
  });
  const forgedParse = parseCovRawJson(serializeCovRawFile(forgedLeaf), built.map);
  assert.equal(forgedParse.ok, false);
  if (!forgedParse.ok) assert.equal(forgedParse.code, "cov-merge-conflict");

  // Disjoint aggregates with identical counter totals (same run_id, disjoint constituent_run_ids)
  // must both be merged rather than silently deduplicated.
  const idC = "sha256:" + "c".repeat(64);
  const idD = "sha256:" + "d".repeat(64);
  const disjointSameCounts = buildCovRawFile({
    provenance: "direct",
    subject,
    manifest: makeManifest({ expected_cases: 2, completed_cases: 2 }),
    entries: [{ range_id: "leaf_clamp", test_entries: 2, fuzz_entries: 0 }],
    insns: [{ image_offset: 0, test_hits: 2, fuzz_hits: 0 }],
    branches: [],
    constituentRunIds: [idC, idD],
  });
  assert.equal(disjointSameCounts.run_id, merged1.run_id);
  const disjointMerged = mergeCovRawFiles([merged1, disjointSameCounts], { map: built.map });
  assert.equal(disjointMerged.ok, true);
  if (!disjointMerged.ok) return;
  assert.equal(disjointMerged.inputs_deduped, 0);
  assert.equal(disjointMerged.merged.constituent_run_ids.length, 4);
  assert.equal(disjointMerged.merged.insns[0]!.test_hits, 4);
});

test("security regression: zero coverage merge refuses leaf and ancestor symlinks via descriptor-anchored openat/renameat", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-cov-merge-sec-"));
  const keyFile = join(work, "eval.key");
  const prevKey = process.env[KEY_PATH_ENV];
  process.env[KEY_PATH_ENV] = keyFile;
  try {
    const projDir = join(work, "proj");
    assert.equal(runCli(["new", projDir, "--leaf", "31 c0 c3"]).status, 0);
    const loaded = loadProject(projDir);
    assert.equal(loaded.ok, true);
    if (!loaded.ok) throw new Error("unreachable");
    const built = buildProjectCoverageMap(loaded.project);
    assert.equal(built.ok, true);
    if (!built.ok) throw new Error("unreachable");
    const map = built.map;

    const r = map.routines[0]!;
    const kRes = openEvaluatorKey();
    assert.equal(kRes.ok, true);
    if (!kRes.ok) throw new Error("unreachable");

    const rawFile = buildCovRawFile({
      provenance: "direct",
      subject: {
        target: map.target,
        image_sha256: map.image_sha256,
        slice_offset: r.file_offset,
        slice_length: r.used_length,
        wasm_func_index: null,
        map_digest: map.map_digest,
        selector_mode: map.selector_mode,
        exclusions_digest: null,
      },
      manifest: makeManifest({ tests_digest: testsDigest(loaded.project), expected_cases: 1, completed_cases: 1 }),
      entries: [{ range_id: r.range_id, test_entries: 1, fuzz_entries: 0 }],
      insns: [{ image_offset: r.insns[0]!.image_offset, test_hits: 1, fuzz_hits: 0 }],
      branches: [],
      evaluatorKey: kRes.key,
    });
    const inDir = join(work, "in-counters");
    mkdirSync(inDir, { recursive: true });
    const inFile = join(inDir, "run.covraw.json");
    writeFileSync(inFile, serializeCovRawFile(rawFile) + "\n", "utf8");

    // 1. Leaf symlink inside project pointing to outside fake auth key MUST fail closed (would overwrite before fix!)
    const fakeAuthKey = join(work, "outside-auth.key");
    writeFileSync(fakeAuthKey, "SECRET_EVALUATOR_KEY\n", "utf8");
    const leafLink = join(projDir, "merged.covraw.json");
    symlinkSync(fakeAuthKey, leafLink);

    const leafRes = runCli(["coverage", "merge", "--project", projDir, "--counters", inFile, "-o", leafLink]);
    assert.equal(leafRes.status, 1);
    assert.equal((JSON.parse(leafRes.stdout) as { code: string }).code, "cov-write-failed");
    assert.equal(readFileSync(fakeAuthKey, "utf8"), "SECRET_EVALUATOR_KEY\n");

    // 2. Ancestor directory symlink inside project pointing outside MUST fail closed!
    const outsideDir = join(work, "outside-dir");
    mkdirSync(outsideDir, { recursive: true });
    symlinkSync(outsideDir, join(projDir, "escaped-dir"));
    const ancRes = runCli([
      "coverage",
      "merge",
      "--project",
      projDir,
      "--counters",
      inFile,
      "-o",
      join(projDir, "escaped-dir", "out.covraw.json"),
    ]);
    assert.equal(ancRes.status, 1);
    assert.equal((JSON.parse(ancRes.stdout) as { code: string }).code, "cov-write-failed");

    // 3. Direct native guest-exec --safe-write check on Linux: verifies real openat/renameat + --safe-write-root
    const helper = guestBinaryPath();
    if (process.platform === "linux" && helper.length > 0) {
      const okTarget = join(work, "native-sw", "nested", "ok.txt");
      const okRun = spawnSync(helper, ["--safe-write", okTarget, "--safe-write-root", work], {
        input: "HELLO_OPENAT\n",
        encoding: "utf8",
      });
      assert.equal(okRun.status, 0, okRun.stderr || okRun.stdout);
      assert.equal(readFileSync(okTarget, "utf8"), "HELLO_OPENAT\n");

      // Root escape refused
      const escRun = spawnSync(helper, ["--safe-write", join(work, "escape.txt"), "--safe-write-root", projDir], {
        input: "NOPE\n",
        encoding: "utf8",
      });
      assert.equal(escRun.status, 1);
    }

    // 4. Fail-before/pass-after regression: when guest-exec is absent, NEVER fall back to path-based writes
    // inside a project checkout or bare /tmp — ONLY private 0700 evaluator-owned roots are permitted!
    assert.equal(isTrustedEvaluatorRootPath(join(projDir, "merged.covraw.json")), false);
    assert.throws(
      () => writeFileSafeNoFollow(join(projDir, "no-helper.covraw.json"), "{}\n", projDir, ""),
      /refusing path-based coverage write/,
    );
    assert.throws(
      () => writeFileSafeNoFollow(join(work, "bare-tmp.covraw.json"), "{}\n", null, ""),
      /refusing path-based coverage write/,
    );
    // Private 0700 evaluator-owned dir outside project succeeds even without guest-exec; 0755 dir is refused!
    const prevHome = process.env["ZERO_COVERAGE_HOME"];
    const privHome = join(work, "private-eval-home");
    const sharedHome = join(work, "shared-eval-home");
    mkdirSync(sharedHome, { recursive: true });
    chmodSync(sharedHome, 0o755);
    try {
      process.env["ZERO_COVERAGE_HOME"] = privHome;
      const evalOut = join(defaultEvaluatorCoverageDir(projDir), "safe.covraw.json");
      writeFileSafeNoFollow(evalOut, "{\"ok\":true}\n", null, "");
      assert.equal(readFileSync(evalOut, "utf8"), "{\"ok\":true}\n");
      if (process.platform !== "win32") {
        assert.equal(statSync(privHome).mode & 0o077, 0);
      }

      process.env["ZERO_COVERAGE_HOME"] = sharedHome;
      assert.throws(
        () => writeFileSafeNoFollow(join(defaultEvaluatorCoverageDir(projDir), "bad.covraw.json"), "{}\n", null, ""),
        /refusing shared or non-0700/,
      );
    } finally {
      if (prevHome === undefined) delete process.env["ZERO_COVERAGE_HOME"];
      else process.env["ZERO_COVERAGE_HOME"] = prevHome;
    }
  } finally {
    if (prevKey === undefined) delete process.env[KEY_PATH_ENV];
    else process.env[KEY_PATH_ENV] = prevKey;
    rmSync(work, { recursive: true, force: true });
  }
});
