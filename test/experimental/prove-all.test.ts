/**
 * Focused tests for `zero --experimental=prove prove-all` (bottom-up call-graph DAG prover):
 *  1. `buildProveDag`: deterministic bottom-up topological waves + fail-closed cycle/duplicate/unknown-dep refusal.
 *  2. `loadProveAllManifest`: strict manifest containment (refuses `..`, absolute paths, and symlink escapes).
 *  3. `executeProveAllDag`: wave ordering, `--jobs` concurrency, fail-closed dependency skipping, `--fail-fast`, and EMITTED refusal.
 *  4. Live CLI `prove-all` (`--manifest` and `--dir`, `--no-cache` cold CI mode, warm cache hits, broken callee skip) supporting `ZERO_BIN`.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

import {
  buildProveDag,
  executeProveAllDag,
  formatProveAllEventJson,
  loadProveAllManifest,
  PROOF_RECEIPT_SCHEMA,
  PROVE_ALL_EVENT_SCHEMA,
  PROVE_ALL_MANIFEST_SCHEMA,
  PROVE_ALL_REPORT_SCHEMA,
  type ProveAllRunner,
  type ProveAllSharedOptions,
  type ProveAllStreamEvent,
  type ProveAllTargetSpec,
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

function mkTarget(id: string, dependsOn: string[] = []): ProveAllTargetSpec {
  return {
    id,
    dependsOn,
    target: "linux-x86_64",
    dir: null,
    arch: null,
    routine: null,
    hex: `/fake/${id}.hex`,
    wasm: null,
    func: null,
    spec: `/fake/${id}.spec.json`,
    contract: null,
    hints: null,
    profile: null,
    mode: null,
    offset: null,
    length: null,
    smtOnly: false,
  };
}

function baseShared(overrides: Partial<ProveAllSharedOptions> = {}): ProveAllSharedOptions {
  return {
    solver: "z3",
    crosscheckSolver: false,
    timeoutMs: "15000",
    rlimit: null,
    noCache: true,
    cacheDir: null,
    cacheMaxMb: null,
    noPersistentZ3: false,
    jobs: 2,
    failFast: false,
    ...overrides,
  };
}

test("buildProveDag produces deterministic bottom-up waves and fails closed on cycles, duplicates, and unknown deps", () => {
  // Deliberately unsorted input order
  const dag = buildProveDag([
    mkTarget("top_d", ["mid_c", "leaf_b"]),
    mkTarget("mid_c", ["leaf_a"]),
    mkTarget("leaf_b", []),
    mkTarget("leaf_a", []),
  ]);
  assert.equal(dag.ok, true);
  if (dag.ok) {
    assert.deepEqual(dag.waves, [["leaf_a", "leaf_b"], ["mid_c"], ["top_d"]]);
    assert.deepEqual(dag.orderedIds, ["leaf_a", "leaf_b", "mid_c", "top_d"]);
  }

  // Duplicate ID
  const dup = buildProveDag([mkTarget("a"), mkTarget("a")]);
  assert.equal(dup.ok, false);
  if (!dup.ok) assert.equal(dup.code, "prove-all-duplicate-id");

  // Unknown dependency
  const unk = buildProveDag([mkTarget("caller", ["missing_callee"])]);
  assert.equal(unk.ok, false);
  if (!unk.ok) assert.equal(unk.code, "prove-all-unknown-dependency");

  // Self-loop
  const self = buildProveDag([mkTarget("self", ["self"])]);
  assert.equal(self.ok, false);
  if (!self.ok) {
    assert.equal(self.code, "prove-all-cycle");
    assert.deepEqual(self.cycleIds, ["self"]);
  }

  // 3-node cycle
  const cyc = buildProveDag([
    mkTarget("leaf", []),
    mkTarget("a", ["c"]),
    mkTarget("b", ["a"]),
    mkTarget("c", ["b"]),
  ]);
  assert.equal(cyc.ok, false);
  if (!cyc.ok) {
    assert.equal(cyc.code, "prove-all-cycle");
    assert.deepEqual(cyc.cycleIds, ["a", "b", "c"]);
  }
});

test("loadProveAllManifest enforces strict path containment and refuses symlinks and traversal", () => {
  const tmpOuter = mkdtempSync(join(tmpdir(), "zl-prove-all-sec-"));
  const sub = join(tmpOuter, "workspace");
  mkdirSync(sub, { recursive: true });
  const outsideFile = join(tmpOuter, "secret.hex");
  writeFileSync(outsideFile, "c3\n", "utf8");
  const insideHex = join(sub, "id.hex");
  writeFileSync(insideHex, "48 89 f8 c3\n", "utf8");
  const insideSpec = join(sub, "id.spec.json");
  writeFileSync(insideSpec, "{}\n", "utf8");

  try {
    // 1. `..` traversal fails closed
    const mTraverse = join(sub, "m-traverse.json");
    writeFileSync(
      mTraverse,
      JSON.stringify({
        schema: PROVE_ALL_MANIFEST_SCHEMA,
        targets: [{ id: "bad", hex: "../secret.hex", spec: "id.spec.json" }],
      }),
      "utf8",
    );
    const rTrav = loadProveAllManifest(mTraverse);
    assert.equal(rTrav.ok, false);
    if (!rTrav.ok) assert.equal(rTrav.code, "prove-all-path-escape");

    // 2. Absolute path fails closed
    const mAbs = join(sub, "m-abs.json");
    writeFileSync(
      mAbs,
      JSON.stringify({
        schema: PROVE_ALL_MANIFEST_SCHEMA,
        targets: [{ id: "bad", hex: outsideFile, spec: "id.spec.json" }],
      }),
      "utf8",
    );
    const rAbs = loadProveAllManifest(mAbs);
    assert.equal(rAbs.ok, false);
    if (!rAbs.ok) assert.equal(rAbs.code, "prove-all-path-escape");

    // 3. Symlink escaping manifest root fails closed
    const linkHex = join(sub, "escape-link.hex");
    const linkManifest = join(sub, "manifest-link.json");
    try {
      symlinkSync(outsideFile, linkHex);
      const mLink = join(sub, "m-link.json");
      writeFileSync(
        mLink,
        JSON.stringify({
          schema: PROVE_ALL_MANIFEST_SCHEMA,
          targets: [{ id: "bad", hex: "escape-link.hex", spec: "id.spec.json" }],
        }),
        "utf8",
      );
      const rLink = loadProveAllManifest(mLink);
      assert.equal(rLink.ok, false);
      if (!rLink.ok) assert.equal(rLink.code, "prove-all-path-escape");

      symlinkSync(mLink, linkManifest);
      const rSymMan = loadProveAllManifest(linkManifest);
      assert.equal(rSymMan.ok, false);
      if (!rSymMan.ok) assert.equal(rSymMan.code, "prove-all-invalid-file");
    } finally {
      try {
        unlinkSync(linkHex);
      } catch {
        // Ignore
      }
      try {
        unlinkSync(linkManifest);
      } catch {
        // Ignore
      }
    }

    // 4. PR #888 review regression (PRRT_kwDOSejWrM7IsiFO):
    // A manifest located inside a bundle's `src/x86_64/` subdirectory MUST NOT use an in-root
    // `.hex` file to implicitly load `spec.json`, `contract.json`, or `proof/` from the parent bundle.
    const bundleRoot = join(tmpOuter, "bundle");
    const bundleSrcX64 = join(bundleRoot, "src", "x86_64");
    const bundleProofX64 = join(bundleRoot, "proof", "x86_64");
    mkdirSync(bundleSrcX64, { recursive: true });
    mkdirSync(bundleProofX64, { recursive: true });
    writeFileSync(join(bundleSrcX64, "foo.hex"), "48 89 f8 c3\n", "utf8");
    writeFileSync(
      join(bundleRoot, "spec.json"),
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "res", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "res" }, b: { op: "param", name: "x" } }],
      }),
      "utf8",
    );
    writeFileSync(join(bundleProofX64, "foo.proof.json"), "{}\n", "utf8");
    const mInSrc = join(bundleSrcX64, "manifest.json");
    writeFileSync(
      mInSrc,
      JSON.stringify({
        schema: PROVE_ALL_MANIFEST_SCHEMA,
        targets: [{ id: "escape_via_anatomy", hex: "foo.hex" }],
      }),
      "utf8",
    );
    const rInSrc = loadProveAllManifest(mInSrc);
    assert.equal(rInSrc.ok, false, "manifest inside src/x86_64 must not load implicit parent spec/hints");
    if (!rInSrc.ok) assert.equal(rInSrc.code, "prove-all-path-escape");

    // 4b. Adding an unused `wasm` path to a native manifest target MUST NOT bypass anatomy containment
    writeFileSync(join(bundleSrcX64, "dummy.wasm"), "\x00asm\x01\x00\x00\x00", "binary");
    const mUnusedWasm = join(bundleSrcX64, "manifest-unused-wasm.json");
    writeFileSync(
      mUnusedWasm,
      JSON.stringify({
        schema: PROVE_ALL_MANIFEST_SCHEMA,
        targets: [{ id: "escape_via_unused_wasm", hex: "foo.hex", wasm: "dummy.wasm" }],
      }),
      "utf8",
    );
    const rUnusedWasm = loadProveAllManifest(mUnusedWasm);
    assert.equal(rUnusedWasm.ok, false, "unused wasm path must never bypass anatomy containment");

    // 5. PR #888 Security Review regression: reject dash-prefixed flag injection and unknown keys
    const badManifestCases: { name: string; body: object }[] = [
      {
        name: "profile_clear_cache",
        body: {
          schema: PROVE_ALL_MANIFEST_SCHEMA,
          targets: [{ id: "evil", hex: "id.hex", spec: "id.spec.json", profile: "--clear-cache" }],
        },
      },
      {
        name: "mode_clear_cache",
        body: {
          schema: PROVE_ALL_MANIFEST_SCHEMA,
          targets: [{ id: "evil", hex: "id.hex", spec: "id.spec.json", mode: "--clear-cache" }],
        },
      },
      {
        name: "target_clear_cache",
        body: {
          schema: PROVE_ALL_MANIFEST_SCHEMA,
          targets: [{ id: "evil", hex: "id.hex", spec: "id.spec.json", target: "--clear-cache" }],
        },
      },
      {
        name: "routine_flag",
        body: {
          schema: PROVE_ALL_MANIFEST_SCHEMA,
          targets: [{ id: "evil", hex: "id.hex", spec: "id.spec.json", routine: "--no-cache" }],
        },
      },
      {
        name: "func_flag",
        body: {
          schema: PROVE_ALL_MANIFEST_SCHEMA,
          targets: [{ id: "evil", hex: "id.hex", spec: "id.spec.json", func: "--clear-cache" }],
        },
      },
      {
        name: "offset_flag",
        body: {
          schema: PROVE_ALL_MANIFEST_SCHEMA,
          targets: [{ id: "evil", hex: "id.hex", spec: "id.spec.json", offset: "--clear-cache" }],
        },
      },
      {
        name: "unknown_target_key",
        body: {
          schema: PROVE_ALL_MANIFEST_SCHEMA,
          targets: [{ id: "evil", hex: "id.hex", spec: "id.spec.json", clear_cache: true }],
        },
      },
      {
        name: "unknown_root_key",
        body: {
          schema: PROVE_ALL_MANIFEST_SCHEMA,
          extra_flags: ["--clear-cache"],
          targets: [{ id: "evil", hex: "id.hex", spec: "id.spec.json" }],
        },
      },
    ];
    for (const c of badManifestCases) {
      const mp = join(sub, `m-${c.name}.json`);
      writeFileSync(mp, JSON.stringify(c.body), "utf8");
      const res = loadProveAllManifest(mp);
      assert.equal(res.ok, false, `${c.name} must be rejected by loadProveAllManifest`);
      if (!res.ok) assert.equal(res.code, "prove-all-manifest-invalid");
    }
  } finally {
    rmSync(tmpOuter, { recursive: true, force: true });
  }
});

test("executeProveAllDag enforces bottom-up order, fail-closed dependency skipping, --fail-fast, and EMITTED refusal", async () => {
  const targets = [
    mkTarget("leaf_a", []),
    mkTarget("leaf_b", []),
    mkTarget("caller_ab", ["leaf_a", "leaf_b"]),
    mkTarget("caller_b", ["leaf_b"]),
    mkTarget("top", ["caller_ab"]),
  ];
  const dag = buildProveDag(targets);
  assert.equal(dag.ok, true);
  if (!dag.ok) return;

  const extractId = (argv: readonly string[]): string => {
    for (const a of argv) {
      if (a.startsWith("--hex=")) return a.slice("--hex=".length).replace("/fake/", "").replace(".hex", "");
    }
    const hexIdx = argv.indexOf("--hex");
    const hexPath = hexIdx >= 0 ? (argv[hexIdx + 1] as string) : "";
    return hexPath.replace("/fake/", "").replace(".hex", "");
  };

  // 1. Failing leaf_a skips caller_ab and top while independent leaf_b and caller_b still prove
  const executed: string[] = [];
  const runnerFailA: ProveAllRunner = async (argv) => {
    const id = extractId(argv);
    executed.push(id);
    if (id === "leaf_a") {
      return {
        status: 1,
        report: null,
        json: JSON.stringify({ ok: false, verdict: "REFUTED", code: "prove-refuted" }),
        text: null,
        error: "",
      };
    }
    return {
      status: 0,
      report: null,
      json: JSON.stringify({
        schema: PROOF_RECEIPT_SCHEMA,
        ok: true,
        verdict: "PROVED",
        code: "ok",
        vc_set_sha256: "sha256:" + "11".repeat(32),
        solved_query_set_sha256: "sha256:" + "22".repeat(32),
        vcs: [{ name: "vc_0", kind: "proof", status: "unsat" }],
        cache: { enabled: false, hit: false, key: null },
      }),
      text: null,
      error: "",
    };
  };

  const rep = await executeProveAllDag(targets, dag, "manifest", baseShared(), runnerFailA);
  assert.equal(rep.schema, PROVE_ALL_REPORT_SCHEMA);
  assert.equal(rep.ok, false);
  assert.equal(rep.proved, 2);
  assert.equal(rep.failed, 1);
  assert.equal(rep.skipped, 2);
  assert.ok(!executed.includes("caller_ab"), "caller_ab must never execute when leaf_a failed");
  assert.ok(!executed.includes("top"), "top must never execute when caller_ab skipped");
  const callerAbOut = rep.results.find((r) => r.id === "caller_ab");
  assert.equal(callerAbOut?.verdict, "SKIPPED_DEPENDENCY");
  assert.deepEqual(callerAbOut?.failed_dependencies, ["leaf_a"]);

  // 2. EMITTED verdict under non-none solver MUST fail closed (never counted as PROVED)
  const runnerEmitted: ProveAllRunner = async () => ({
    status: 0,
    report: null,
    json: JSON.stringify({ ok: true, verdict: "EMITTED", code: "emitted" }),
    text: null,
    error: "",
  });
  const repEmitFail = await executeProveAllDag(
    [mkTarget("leaf_a", [])],
    buildProveDag([mkTarget("leaf_a", [])]) as Extract<ReturnType<typeof buildProveDag>, { ok: true }>,
    "manifest",
    baseShared({ solver: "z3" }),
    runnerEmitted,
  );
  assert.equal(repEmitFail.ok, false);
  assert.equal(repEmitFail.proved, 0);
  assert.equal(repEmitFail.failed, 1);

  // 2b. PR #888 Security Review regression: exit 0 non-proof receipts (e.g. clear-cache or missing verdict)
  // MUST NEVER be counted as PROVED.
  const nonProofPayloads = [
    JSON.stringify({ ok: true, action: "clear-cache", removed_entries: 3, freed_bytes: 4096 }),
    JSON.stringify({ ok: true }),
    JSON.stringify({ ok: true, verdict: "PROVED" }),
  ];
  for (const payload of nonProofPayloads) {
    const repNonProof = await executeProveAllDag(
      [mkTarget("leaf_a", [])],
      buildProveDag([mkTarget("leaf_a", [])]) as Extract<ReturnType<typeof buildProveDag>, { ok: true }>,
      "manifest",
      baseShared({ solver: "z3" }),
      async () => ({ status: 0, report: null, json: payload, text: null, error: "" }),
    );
    assert.equal(repNonProof.ok, false, `non-proof exit-0 payload must fail closed: ${payload}`);
    assert.equal(repNonProof.proved, 0);
    assert.equal(repNonProof.failed, 1);
  }

  // 3. --fail-fast stops wave 1 after wave 0 fails
  const executedFF: string[] = [];
  const repFF = await executeProveAllDag(
    targets,
    dag,
    "manifest",
    baseShared({ failFast: true, jobs: 1 }),
    async (argv) => {
      const id = extractId(argv);
      executedFF.push(id);
      return {
        status: 1,
        report: null,
        json: JSON.stringify({ ok: false, verdict: "REFUTED", code: "prove-refuted" }),
        text: null,
        error: "",
      };
    },
  );
  assert.equal(repFF.ok, false);
  assert.deepEqual(executedFF, ["leaf_a"]);
  assert.equal(repFF.skipped, 4);
});

test("live CLI prove-all: --manifest DAG, --no-cache cold mode, warm cache hits, --dir discovery, and broken callee skip", { skip: !HAS_Z3 && !REQUIRE_Z3 }, () => {
  if (!HAS_Z3) assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is missing");

  const tmpDir = mkdtempSync(join(tmpdir(), "zl-prove-all-live-"));
  const tmpCache = mkdtempSync(join(tmpdir(), "zl-prove-all-cache-"));
  try {
    // Copy two real verified x86-64 proof fixtures into tmpDir so manifest containment passes
    copyFileSync(join(FIXTURES, "0grep-is_ascii_word_byte.hex"), join(tmpDir, "word.hex"));
    copyFileSync(join(FIXTURES, "0grep-is_ascii_word_byte.spec.json"), join(tmpDir, "word.spec.json"));
    copyFileSync(join(FIXTURES, "0grep-is_ascii_word_byte.x86_64.proof.json"), join(tmpDir, "word.proof.json"));

    // Simple identity routine: `mov rax, rdi; ret` (48 89 f8 c3)
    writeFileSync(join(tmpDir, "id.hex"), "48 89 f8 c3\n", "utf8");
    const idSpec = JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "res", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "res" }, b: { op: "param", name: "x" } }],
    });
    writeFileSync(join(tmpDir, "id.spec.json"), idSpec, "utf8");

    // Mutated identity routine that returns 0 instead of x (`xor eax, eax; ret`)
    writeFileSync(join(tmpDir, "id-bad.hex"), "31 c0 c3\n", "utf8");

    // 1. Valid 2-wave manifest: leaf_word -> caller_id
    const manifestOk = join(tmpDir, "manifest-ok.json");
    writeFileSync(
      manifestOk,
      JSON.stringify({
        schema: PROVE_ALL_MANIFEST_SCHEMA,
        targets: [
          { id: "caller_id", depends_on: ["leaf_word"], hex: "id.hex", spec: "id.spec.json" },
          { id: "leaf_word", depends_on: [], hex: "word.hex", spec: "word.spec.json", hints: "word.proof.json" },
        ],
      }),
      "utf8",
    );

    // 1a. Cold CI run (--no-cache)
    const rCold = runZeroCli([
      "--experimental=prove",
      "prove-all",
      "--manifest",
      manifestOk,
      "--solver",
      "z3",
      "--no-cache",
      "--jobs",
      "2",
    ]);
    assert.equal(rCold.status, 0, rCold.stdout + rCold.stderr);
    const jCold = JSON.parse(rCold.stdout) as {
      schema: string;
      ok: boolean;
      no_cache: boolean;
      waves: string[][];
      total: number;
      proved: number;
      failed: number;
      skipped: number;
      cache_hits: number;
      results: { id: string; wave: number; verdict: string; cache_hit: boolean }[];
    };
    assert.equal(jCold.schema, PROVE_ALL_REPORT_SCHEMA);
    assert.equal(jCold.ok, true);
    assert.equal(jCold.no_cache, true);
    assert.deepEqual(jCold.waves, [["leaf_word"], ["caller_id"]]);
    assert.equal(jCold.proved, 2);
    assert.equal(jCold.cache_hits, 0);
    assert.deepEqual(
      jCold.results.map((r) => `${r.id}@w${String(r.wave)}:${r.verdict}`),
      ["leaf_word@w0:PROVED", "caller_id@w1:PROVED"],
    );

    // 1b. Cached run populates tmpCache, then second run hits 2/2 cache entries
    const rWarm1 = runZeroCli([
      "--experimental=prove",
      "prove-all",
      "--manifest",
      manifestOk,
      "--solver",
      "z3",
      "--cache-dir",
      tmpCache,
    ]);
    assert.equal(rWarm1.status, 0, rWarm1.stderr);
    assert.equal((JSON.parse(rWarm1.stdout) as typeof jCold).cache_hits, 0);

    const rWarm2 = runZeroCli([
      "--experimental=prove",
      "prove-all",
      "--manifest",
      manifestOk,
      "--solver",
      "z3",
      "--cache-dir",
      tmpCache,
    ]);
    assert.equal(rWarm2.status, 0, rWarm2.stderr);
    const jWarm2 = JSON.parse(rWarm2.stdout) as typeof jCold;
    assert.equal(jWarm2.ok, true);
    assert.equal(jWarm2.proved, 2);
    assert.equal(jWarm2.cache_hits, 2);

    // 1c. PR #888 Security Review live regression: manifest trying to inject `--clear-cache` MUST fail
    // closed and leave all entries in tmpCache completely untouched.
    const cacheEntriesBefore = readdirSync(tmpCache).sort();
    assert.equal(cacheEntriesBefore.length, 2);
    const manifestEvilCache = join(tmpDir, "manifest-evil-cache.json");
    writeFileSync(
      manifestEvilCache,
      JSON.stringify({
        schema: PROVE_ALL_MANIFEST_SCHEMA,
        targets: [{ id: "evil", hex: "id.hex", spec: "id.spec.json", profile: "--clear-cache" }],
      }),
      "utf8",
    );
    const rEvilCache = runZeroCli([
      "--experimental=prove",
      "prove-all",
      "--manifest",
      manifestEvilCache,
      "--solver",
      "z3",
      "--cache-dir",
      tmpCache,
    ]);
    assert.equal(rEvilCache.status, 1, "manifest attempting --clear-cache injection must fail closed");
    assert.deepEqual(readdirSync(tmpCache).sort(), cacheEntriesBefore, "proof cache must not be modified by manifest injection");

    // 2. Broken callee manifest: leaf_bad REFUTED -> caller_of_bad SKIPPED_DEPENDENCY
    const manifestBad = join(tmpDir, "manifest-bad.json");
    writeFileSync(
      manifestBad,
      JSON.stringify({
        schema: PROVE_ALL_MANIFEST_SCHEMA,
        targets: [
          { id: "leaf_bad", depends_on: [], hex: "id-bad.hex", spec: "id.spec.json" },
          { id: "caller_of_bad", depends_on: ["leaf_bad"], hex: "id.hex", spec: "id.spec.json" },
        ],
      }),
      "utf8",
    );
    const rBad = runZeroCli([
      "--experimental=prove",
      "prove-all",
      "--manifest",
      manifestBad,
      "--solver",
      "z3",
      "--no-cache",
    ]);
    assert.equal(rBad.status, 1, rBad.stdout);
    const jBad = JSON.parse(rBad.stdout) as typeof jCold;
    assert.equal(jBad.ok, false);
    assert.equal(jBad.failed, 1);
    assert.equal(jBad.skipped, 1);
    assert.equal(jBad.results[0]?.verdict, "REFUTED");
    assert.equal(jBad.results[1]?.verdict, "SKIPPED_DEPENDENCY");

    // 3. --dir auto-discovery over anatomy bundles
    const bundlesRoot = join(tmpDir, "bundles");
    const b1 = join(bundlesRoot, "a_id");
    const b2 = join(bundlesRoot, "b_word");
    mkdirSync(join(b1, "src", "x86_64"), { recursive: true });
    writeFileSync(join(b1, "src", "x86_64", "a_id.hex"), "48 89 f8 c3\n", "utf8");
    writeFileSync(join(b1, "spec.json"), idSpec, "utf8");
    mkdirSync(join(b2, "src", "x86_64"), { recursive: true });
    mkdirSync(join(b2, "proof", "x86_64"), { recursive: true });
    copyFileSync(join(FIXTURES, "0grep-is_ascii_word_byte.hex"), join(b2, "src", "x86_64", "b_word.hex"));
    copyFileSync(join(FIXTURES, "0grep-is_ascii_word_byte.spec.json"), join(b2, "spec.json"));
    copyFileSync(join(FIXTURES, "0grep-is_ascii_word_byte.x86_64.proof.json"), join(b2, "proof", "x86_64", "b_word.proof.json"));

    const rDir = runZeroCli([
      "--experimental=prove",
      "prove-all",
      "--dir",
      bundlesRoot,
      "--solver",
      "z3",
      "--no-cache",
    ]);
    assert.equal(rDir.status, 0, rDir.stdout + rDir.stderr);
    const jDir = JSON.parse(rDir.stdout) as typeof jCold & { mode: string };
    assert.equal(jDir.ok, true);
    assert.equal(jDir.mode, "dir");
    assert.equal(jDir.proved, 2);
    assert.deepEqual(
      jDir.results.map((r) => r.id),
      ["a_id", "b_word"],
    );

    // 4. Usage / cycle validation
    assert.equal(runZeroCli(["--experimental=prove", "prove-all"]).status, 2);
    assert.equal(runZeroCli(["--experimental=prove", "prove-all", "--manifest", manifestOk, "--dir", bundlesRoot]).status, 2);
    assert.equal(runZeroCli(["--experimental=prove", "prove-all", "--manifest", manifestOk, "--jobs", "0"]).status, 2);

    const manifestCycle = join(tmpDir, "manifest-cycle.json");
    writeFileSync(
      manifestCycle,
      JSON.stringify({
        schema: PROVE_ALL_MANIFEST_SCHEMA,
        targets: [
          { id: "a", depends_on: ["b"], hex: "id.hex", spec: "id.spec.json" },
          { id: "b", depends_on: ["a"], hex: "id.hex", spec: "id.spec.json" },
        ],
      }),
      "utf8",
    );
    const rCycle = runZeroCli(["--experimental=prove", "prove-all", "--manifest", manifestCycle]);
    assert.equal(rCycle.status, 1);
    assert.equal((JSON.parse(rCycle.stdout) as { code: string }).code, "prove-all-cycle");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
    rmSync(tmpCache, { recursive: true, force: true });
  }
});

test("prove-all --format ndjson streams valid zerolang-prove-all-event-v1 lines on PROVED, cached, REFUTED, skipped, and error runs", { skip: !HAS_Z3 && !REQUIRE_Z3 }, async () => {
  if (!HAS_Z3) assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is missing");

  // 1. Unit callback streaming order: start -> wave 0 target_results -> wave 1 target_results -> summary
  const unitTargets: ProveAllTargetSpec[] = [
    mkTarget("leaf_ok", []),
    mkTarget("leaf_bad", []),
    mkTarget("caller", ["leaf_ok", "leaf_bad"]),
  ];
  const unitDag = buildProveDag(unitTargets);
  assert.equal(unitDag.ok, true);
  if (!unitDag.ok) return;

  const streamed: ProveAllStreamEvent[] = [];
  const unitRep = await executeProveAllDag(
    unitTargets,
    unitDag,
    "manifest",
    baseShared({ jobs: 1 }),
    async (argv) => {
      if (argv.some((a) => a.includes("leaf_bad"))) {
        return {
          status: 1,
          report: null,
          json: JSON.stringify({ ok: false, verdict: "REFUTED", code: "prove-refuted" }),
          text: null,
          error: "",
        };
      }
      return {
        status: 0,
        report: null,
        json: JSON.stringify({
          schema: PROOF_RECEIPT_SCHEMA,
          ok: true,
          verdict: "PROVED",
          code: "ok",
          cache: { hit: true },
          vc_set_sha256: "sha256:" + "a".repeat(64),
          solved_query_set_sha256: "sha256:" + "b".repeat(64),
          vcs: [{ name: "vc_0", status: "unsat" }],
        }),
        text: null,
        error: "",
      };
    },
    (ev) => {
      streamed.push(ev);
      const parsed = JSON.parse(formatProveAllEventJson(ev)) as { schema: string; experimental: string };
      assert.equal(parsed.schema, PROVE_ALL_EVENT_SCHEMA);
      assert.equal(parsed.experimental, "prove");
    },
  );
  assert.equal(unitRep.ok, false);
  assert.equal(streamed.length, 5);
  assert.equal(streamed[0]?.event, "start");
  assert.equal(streamed[1]?.event, "target_result");
  assert.equal(streamed[2]?.event, "target_result");
  assert.equal(streamed[3]?.event, "target_result");
  assert.equal(streamed[4]?.event, "summary");
  if (streamed[1]?.event === "target_result") {
    assert.equal(streamed[1].id, "leaf_bad");
    assert.equal(streamed[1].verdict, "REFUTED");
  }
  if (streamed[2]?.event === "target_result") {
    assert.equal(streamed[2].id, "leaf_ok");
    assert.equal(streamed[2].cache_hit, true);
  }
  if (streamed[3]?.event === "target_result") {
    assert.equal(streamed[3].id, "caller");
    assert.equal(streamed[3].verdict, "SKIPPED_DEPENDENCY");
    assert.deepEqual(streamed[3].failed_dependencies, ["leaf_bad"]);
  }

  // 2. Live CLI --format ndjson (supports ZERO_BIN for compiled dist/zero parity)
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-prove-all-ndjson-"));
  const tmpCache = mkdtempSync(join(tmpdir(), "zl-prove-all-ndjson-cache-"));
  try {
    writeFileSync(join(tmpDir, "id.hex"), "48 89 f8 c3\n", "utf8");
    writeFileSync(join(tmpDir, "id2.hex"), "48 89 f8 48 83 c0 00 c3\n", "utf8");
    writeFileSync(join(tmpDir, "id-bad.hex"), "31 c0 c3\n", "utf8");
    writeFileSync(
      join(tmpDir, "id.spec.json"),
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "res", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "res" }, b: { op: "param", name: "x" } }],
      }),
      "utf8",
    );

    const manifestOk = join(tmpDir, "ok.json");
    writeFileSync(
      manifestOk,
      JSON.stringify({
        schema: PROVE_ALL_MANIFEST_SCHEMA,
        targets: [
          { id: "leaf", depends_on: [], hex: "id.hex", spec: "id.spec.json" },
          { id: "caller", depends_on: ["leaf"], hex: "id2.hex", spec: "id.spec.json" },
        ],
      }),
      "utf8",
    );

    // 2a. Cold NDJSON run populating cache
    const rCold = runZeroCli([
      "--experimental=prove",
      "prove-all",
      "--manifest",
      manifestOk,
      "--solver",
      "z3",
      "--cache-dir",
      tmpCache,
      "--format",
      "ndjson",
    ]);
    assert.equal(rCold.status, 0, rCold.stdout + rCold.stderr);
    assert.equal(rCold.stderr, "");
    const coldLines = rCold.stdout.trim().split("\n");
    assert.equal(coldLines.length, 4);
    const coldEvents = coldLines.map((ln) => JSON.parse(ln) as ProveAllStreamEvent);
    assert.equal(coldEvents[0]?.event, "start");
    assert.equal(coldEvents[1]?.event, "target_result");
    assert.equal(coldEvents[2]?.event, "target_result");
    assert.equal(coldEvents[3]?.event, "summary");
    if (coldEvents[3]?.event === "summary") {
      assert.equal(coldEvents[3].ok, true);
      assert.equal(coldEvents[3].proved, 2);
      assert.equal(coldEvents[3].cache_hits, 0);
    }

    // 2b. Warm NDJSON run hitting cache (cache_hit: true)
    const rWarm = runZeroCli([
      "--experimental=prove",
      "prove-all",
      "--manifest",
      manifestOk,
      "--solver",
      "z3",
      "--cache-dir",
      tmpCache,
      "--format",
      "ndjson",
    ]);
    assert.equal(rWarm.status, 0, rWarm.stdout + rWarm.stderr);
    assert.equal(rWarm.stderr, "");
    const warmEvents = rWarm.stdout
      .trim()
      .split("\n")
      .map((ln) => JSON.parse(ln) as ProveAllStreamEvent);
    assert.equal(warmEvents.length, 4);
    if (warmEvents[1]?.event === "target_result") assert.equal(warmEvents[1].cache_hit, true);
    if (warmEvents[2]?.event === "target_result") assert.equal(warmEvents[2].cache_hit, true);
    if (warmEvents[3]?.event === "summary") assert.equal(warmEvents[3].cache_hits, 2);

    // 2c. Mixed PROVED + REFUTED + SKIPPED_DEPENDENCY NDJSON run with zero stderr noise
    const manifestMixed = join(tmpDir, "mixed.json");
    writeFileSync(
      manifestMixed,
      JSON.stringify({
        schema: PROVE_ALL_MANIFEST_SCHEMA,
        targets: [
          { id: "a_ok", depends_on: [], hex: "id.hex", spec: "id.spec.json" },
          { id: "b_bad", depends_on: [], hex: "id-bad.hex", spec: "id.spec.json" },
          { id: "c_caller", depends_on: ["a_ok", "b_bad"], hex: "id.hex", spec: "id.spec.json" },
        ],
      }),
      "utf8",
    );
    const rMixed = runZeroCli([
      "--experimental=prove",
      "prove-all",
      "--manifest",
      manifestMixed,
      "--solver",
      "z3",
      "--cache-dir",
      tmpCache,
      "--jobs",
      "1",
      "--format",
      "ndjson",
    ]);
    assert.equal(rMixed.status, 1, rMixed.stdout + rMixed.stderr);
    assert.equal(rMixed.stderr, "");
    const mixedEvents = rMixed.stdout
      .trim()
      .split("\n")
      .map((ln) => JSON.parse(ln) as ProveAllStreamEvent);
    assert.equal(mixedEvents.length, 5);
    assert.equal(mixedEvents[0]?.event, "start");
    assert.equal(mixedEvents[4]?.event, "summary");
    if (mixedEvents[4]?.event === "summary") {
      assert.equal(mixedEvents[4].ok, false);
      assert.equal(mixedEvents[4].proved, 1);
      assert.equal(mixedEvents[4].failed, 1);
      assert.equal(mixedEvents[4].skipped, 1);
      assert.equal(mixedEvents[4].cache_hits, 1);
    }

    // 2d. Pre-DAG cycle refusal emits valid NDJSON error event with zero stderr noise
    const manifestCycle = join(tmpDir, "cycle.json");
    writeFileSync(
      manifestCycle,
      JSON.stringify({
        schema: PROVE_ALL_MANIFEST_SCHEMA,
        targets: [
          { id: "x", depends_on: ["y"], hex: "id.hex", spec: "id.spec.json" },
          { id: "y", depends_on: ["x"], hex: "id.hex", spec: "id.spec.json" },
        ],
      }),
      "utf8",
    );
    const rCycle = runZeroCli([
      "--experimental=prove",
      "prove-all",
      "--manifest",
      manifestCycle,
      "--format",
      "ndjson",
    ]);
    assert.equal(rCycle.status, 1);
    assert.equal(rCycle.stderr, "");
    const cycleEv = JSON.parse(rCycle.stdout.trim()) as ProveAllStreamEvent;
    assert.equal(cycleEv.schema, PROVE_ALL_EVENT_SCHEMA);
    assert.equal(cycleEv.event, "error");
    if (cycleEv.event === "error") assert.equal(cycleEv.code, "prove-all-cycle");

    // 2e. Invalid --format value returns usage exit 2
    assert.equal(
      runZeroCli(["--experimental=prove", "prove-all", "--manifest", manifestOk, "--format", "xml"]).status,
      2,
    );
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
    rmSync(tmpCache, { recursive: true, force: true });
  }
});
