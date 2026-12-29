/**
 * Tests for the unified program / catalog-item folder anatomy (`zerolang-manifest-v2`,
 * `kind`, `src/<arch>/`, `contracts/`, `proof/` auto-discovery) and the polyglot
 * TS/Python test runner (`zero test --scripts` + `zero.load` routine harness).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  MANIFEST_SCHEMA_V2,
  type CatalogItemKind,
  type ManifestFileEntry,
} from "../src/catalog/schema.ts";
import { readBundle } from "../src/catalog/place.ts";
import { computeBundleDigest, computeTestsDigest, sha256Buffer, validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle, verifyContractBytes } from "../src/catalog/verify.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { discoverAnatomyProofTarget } from "../src/experimental/prove/anatomy.ts";
import { buildBwrapPrefix, collectReachableReceiptKeyPaths, passwdHomeKeyPaths, resolveNodeExecutable, runProjectTestScripts } from "../src/test-runner/scripts.ts";
import { zero } from "../packages/zerolang-test/index.ts";
import { ROOT, readCatalogContract } from "./harness.ts";

function runZero(args: readonly string[], env: Record<string, string> = {}, timeoutMs = 60_000) {
  const res = spawnSync(process.execPath, [join(ROOT, "src/cli.ts"), ...args], {
    cwd: ROOT,
    env: { ...process.env, ...env },
    encoding: "utf8",
    timeout: timeoutMs,
  });
  return { status: res.status ?? -1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

function makeManifestV2(
  dir: string,
  kind: CatalogItemKind,
  id: string,
  version: string,
  relFiles: readonly string[],
): void {
  const filesMap: Record<string, string> = {};
  const entries: ManifestFileEntry[] = [];
  for (const rel of relFiles) {
    const dig = sha256Buffer(readFileSync(join(dir, rel)));
    filesMap[rel] = dig;
    entries.push({ path: rel, sha256: dig });
  }
  const bundleDigest = computeBundleDigest(entries, kind);
  const testsDigest = computeTestsDigest(entries);
  writeFileSync(
    join(dir, "manifest.json"),
    JSON.stringify(
      {
        schema: MANIFEST_SCHEMA_V2,
        kind,
        id,
        version,
        files: filesMap,
        bundle_digest: bundleDigest,
        ...(testsDigest !== null ? { tests_digest: testsDigest } : {}),
      },
      null,
      2,
    ) + "\n",
    "utf8",
  );
}

test("zerolang-manifest-v2 validates routine/set/data/program kinds and binds kind into bundle_digest", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-anatomy-v2-"));
  try {
    mkdirSync(join(tmp, "src/x86_64"), { recursive: true });
    mkdirSync(join(tmp, "src/aarch64"), { recursive: true });
    mkdirSync(join(tmp, "src/wasm32"), { recursive: true });
    mkdirSync(join(tmp, "contracts"), { recursive: true });
    mkdirSync(join(tmp, "proof/x86_64"), { recursive: true });
    mkdirSync(join(tmp, "tests"), { recursive: true });

    writeFileSync(join(tmp, "intent.md"), "# demo\n\nPlain freeform prose.\n", "utf8");
    copyFileSync(
      join(ROOT, "test/experimental/fixtures/prove/0grep-is_ascii_word_byte.spec.json"),
      join(tmp, "spec.json"),
    );
    copyFileSync(
      join(ROOT, "test/experimental/fixtures/prove/0grep-is_ascii_word_byte.hex"),
      join(tmp, "src/x86_64/is_ascii_word_byte.hex"),
    );
    copyFileSync(
      join(ROOT, "test/experimental/fixtures/prove/0grep-is_ascii_word_byte.x86_64.proof.json"),
      join(tmp, "proof/x86_64/is_ascii_word_byte.proof.json"),
    );
    writeFileSync(join(tmp, "tests/public.json"), '{"schema":"zerolang-tests-v1","cases":[]}\n', "utf8");

    const relFiles = [
      "intent.md",
      "spec.json",
      "src/x86_64/is_ascii_word_byte.hex",
      "proof/x86_64/is_ascii_word_byte.proof.json",
      "tests/public.json",
    ];
    makeManifestV2(tmp, "program", "demo-grep", "0.1.0", relFiles);

    const valid = validateBundleDir(tmp);
    assert.equal(valid.ok, true, JSON.stringify(valid));
    assert.equal(valid.kind, "program");
    assert.equal(valid.checkedFiles, relFiles.length);

    // Tampering `kind` from "program" -> "set" without recomputing `bundle_digest` must fail closed!
    const mRaw = readFileSync(join(tmp, "manifest.json"), "utf8");
    writeFileSync(join(tmp, "manifest.json"), mRaw.replace('"kind": "program"', '"kind": "set"').replace('"id": "demo-grep"', '"id": "demo/grep"'), "utf8");
    const tampered = validateBundleDir(tmp);
    assert.equal(tampered.ok, false);
    assert.equal(tampered.code, "catalog-digest-mismatch");
    assert.ok(tampered.errors.some((e) => e.path === "manifest.bundle_digest"));

    // Unsafe path traversal in manifest.files must fail closed!
    writeFileSync(
      join(tmp, "manifest.json"),
      JSON.stringify({
        schema: MANIFEST_SCHEMA_V2,
        kind: "program",
        id: "demo-grep",
        version: "0.1.0",
        files: {
          "intent.md": sha256Buffer(readFileSync(join(tmp, "intent.md"))),
          "src/x86_64/../escape.hex": sha256Buffer(Buffer.from("c3")),
        },
        bundle_digest: "sha256:" + "0".repeat(64),
      }),
      "utf8",
    );
    const unsafe = validateBundleDir(tmp);
    assert.equal(unsafe.ok, false);
    assert.ok(unsafe.errors.some((e) => e.message.includes("unsafe")));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("zero --experimental=prove prove auto-discovers src/<arch>/, spec.json, contracts/, and proof/<arch>/", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-anatomy-prove-"));
  const hasZ3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
  try {
    mkdirSync(join(tmp, "src/x86_64"), { recursive: true });
    mkdirSync(join(tmp, "contracts"), { recursive: true });
    mkdirSync(join(tmp, "proof/x86_64"), { recursive: true });

    writeFileSync(join(tmp, "intent.md"), "# memchr-v2\n\nFind first matching byte.\n", "utf8");
    copyFileSync(join(ROOT, "catalog/core/memchr@0.0.0/x86_64/code.hex"), join(tmp, "src/x86_64/memchr.hex"));
    writeFileSync(join(tmp, "contracts/memchr.json"), JSON.stringify(readCatalogContract(join(ROOT, "catalog/core/memchr@0.0.0/x86_64")), null, 2) + "\n", "utf8");
    copyFileSync(join(ROOT, "test/experimental/fixtures/prove/core-memchr.spec.json"), join(tmp, "spec.json"));
    copyFileSync(join(ROOT, "test/experimental/fixtures/prove/core-memchr.x86_64.proof.json"), join(tmp, "proof/x86_64/memchr.proof.json"));

    makeManifestV2(tmp, "routine", "core/memchr", "0.0.1", [
      "intent.md",
      "spec.json",
      "contracts/memchr.json",
      "src/x86_64/memchr.hex",
      "proof/x86_64/memchr.proof.json",
    ]);

    // 1. Discovery API resolves everything from `--dir` alone (no `--hex`, `--spec`, `--contract`, `--hints`)!
    const disc = discoverAnatomyProofTarget({
      dir: tmp,
      hexPath: null,
      specPath: null,
      contractPath: null,
      hintsPath: null,
      arch: "x86_64",
      routine: null,
    });
    assert.equal(disc.ok, true, JSON.stringify(disc));
    if (disc.ok) {
      assert.equal(disc.manifestKind, "routine");
      assert.equal(disc.autoDiscoveredHints, true);
      assert.ok(disc.hexPath.endsWith("src/x86_64/memchr.hex"));
      assert.ok(disc.contractPath !== null && disc.contractPath.endsWith("contracts/memchr.json"));
      assert.ok(disc.hintsPath !== null && disc.hintsPath.endsWith("proof/x86_64/memchr.proof.json"));
    }

    // 2. End-to-end CLI `zero --experimental=prove prove --dir <tmp>` proves without passing --hints/--contract/--spec!
    const args = ["--experimental=prove", "prove", "--dir", tmp, "--arch", "x86_64", "--timeout-ms", "30000"];
    if (hasZ3) args.push("--solver", "z3");
    else args.push("--solver", "none");
    const cliDir = runZero(args);
    assert.equal(cliDir.status, hasZ3 ? 0 : 1, cliDir.stdout + cliDir.stderr);
    const parsedDir = JSON.parse(cliDir.stdout) as { ok: boolean; verdict: string; vcs: unknown[] };
    assert.equal(parsedDir.ok, hasZ3);
    assert.equal(parsedDir.verdict, hasZ3 ? "PROVED" : "UNPROVED");
    assert.ok(parsedDir.vcs.length >= 4);

    // 3. Passing only `--hex <tmp>/src/x86_64/memchr.hex` auto-discovers `spec.json`, `contracts/memchr.json`, and `proof/x86_64/memchr.proof.json`!
    const argsHex = [
      "--experimental=prove", "prove",
      "--hex", join(tmp, "src/x86_64/memchr.hex"),
      "--solver", "none",
    ];
    const cliHex = runZero(argsHex);
    assert.equal(cliHex.status, 1, cliHex.stdout + cliHex.stderr);
    assert.equal((JSON.parse(cliHex.stdout) as { verdict: string }).verdict, "UNPROVED");

    // 4. Negative check: symlinked proof hints file is NOT followed / auto-discovered!
    const outsideHint = join(tmpdir(), `zerolang-outside-hint-${String(Date.now())}.json`);
    writeFileSync(outsideHint, readFileSync(join(tmp, "proof/x86_64/memchr.proof.json"), "utf8"), "utf8");
    try {
      rmSync(join(tmp, "proof/x86_64/memchr.proof.json"));
      symlinkSync(outsideHint, join(tmp, "proof/x86_64/memchr.proof.json"));
      const discSym = discoverAnatomyProofTarget({
        dir: tmp,
        hexPath: null,
        specPath: null,
        contractPath: null,
        hintsPath: null,
        arch: "x86_64",
        routine: null,
      });
      assert.equal(discSym.ok, true);
      if (discSym.ok) {
        assert.equal(discSym.hintsPath, null, "symlinked proof hints must never be auto-discovered");
      }
    } finally {
      rmSync(outsideHint, { force: true });
    }

    // 5. Negative check: ambiguous multiple .hex files without `--routine` fails closed!
    writeFileSync(join(tmp, "src/x86_64/other.hex"), "c3\n", "utf8");
    const discAmb = discoverAnatomyProofTarget({
      dir: tmp,
      hexPath: null,
      specPath: null,
      contractPath: null,
      hintsPath: null,
      arch: "x86_64",
      routine: null,
    });
    assert.equal(discAmb.ok, false);
    if (!discAmb.ok) assert.equal(discAmb.code, "anatomy-ambiguous-routine");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("zero.load and zero test --scripts run TypeScript (node:test) and Python (unittest/pytest) suites with guard pages and zero compile step", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-scripts-test-"));
  try {
    mkdirSync(join(tmp, "src/aarch64"), { recursive: true });
    mkdirSync(join(tmp, "tests"), { recursive: true });

    // Real verified AArch64 leaf routine: if len == 0 return 0, else return input[0] + len
    //   0000: 81 00 00 b4  ; cbz x1, +16 (to 0x0010)
    //   0004: 02 00 40 39  ; ldrb w2, [x0]
    //   0008: 40 00 01 8b  ; add x0, x2, x1
    //   000c: c0 03 5f d6  ; ret
    //   0010: 00 00 80 d2  ; mov x0, #0
    //   0014: c0 03 5f d6  ; ret
    const hexRel = "src/aarch64/first_plus_len.hex";
    writeFileSync(
      join(tmp, hexRel),
      [
        "; first_plus_len: returns 0 if len == 0, else input[0] + len (verified AArch64 leaf)",
        "0000: 81 00 00 b4",
        "0004: 02 00 40 39",
        "0008: 40 00 01 8b",
        "000c: c0 03 5f d6",
        "0010: 00 00 80 d2",
        "0014: c0 03 5f d6",
        "",
      ].join("\n"),
      "utf8",
    );
    // Unchecked routine (for verifying both default verifyLeaf refusal AND guard-page fault under unverified: true)
    const rawOobRel = "src/aarch64/raw_load.hex";
    writeFileSync(
      join(tmp, rawOobRel),
      [
        "; raw_load: unguarded ldrb w0, [x0]; ret",
        "0000: 00 00 40 39",
        "0004: c0 03 5f d6",
        "",
      ].join("\n"),
      "utf8",
    );
    writeFileSync(join(tmp, "intent.md"), "# first_plus_len\n\nReturns 0 if empty, else input[0] + len.\n", "utf8");
    makeManifestV2(tmp, "program", "first-plus-len", "0.0.1", ["intent.md", hexRel, rawOobRel]);

    // 1. Direct TS `zero.load(hexPath, routineLabel)` call with verifyLeaf + guard pages + observedReads tracking!
    const fn = zero.load(join(tmp, hexRel), {
      label: "first_plus_len",
      arch: "linux-aarch64",
      trackAccesses: true,
    });
    assert.equal(fn.label, "first_plus_len");
    assert.equal(fn.offset, 0);
    assert.equal(fn.codeBytes, 24);

    const res = fn(Buffer.from("Axyz")); // 'A' = 0x41 (65) + 4 = 69 = 0x45
    assert.equal(res.ok, true, JSON.stringify(res));
    assert.equal(res.verified, true);
    assert.equal(res.outcome, "returned");
    assert.equal(res.fault, null);
    assert.equal(res.result, "0x45");
    assert.equal(res.regs.x0, "0x45");
    assert.ok(res.mappedBounds.some((r) => r.guardPages), "expected guard pages in mappedBounds");
    assert.ok(res.observedReads.length >= 1, "expected tracked memory read on ldrb");
    assert.equal(res.observedWrites.length, 0);

    // Safe empty input returns 0 cleanly
    const emptyRes = fn(Buffer.alloc(0));
    assert.equal(emptyRes.ok, true);
    assert.equal(emptyRes.result, "0x0");

    // Unguarded routine is refused by verifyLeaf by default, and traps on guard page under lab `unverified: true`!
    const refusedRaw = zero.load(join(tmp, rawOobRel), { label: "raw_load", arch: "linux-aarch64" })(Buffer.from("A"));
    assert.equal(refusedRaw.ok, false);
    assert.equal(refusedRaw.error, "unverified");

    const oob = zero.load(join(tmp, rawOobRel), { label: "raw_load", arch: "linux-aarch64", unverified: true })(Buffer.alloc(0));
    assert.equal(oob.ok, false);
    assert.equal(oob.outcome, "fault");
    assert.ok(oob.fault !== null);

    // 2. Write BOTH a TypeScript test (`tests/routine.test.ts`) AND a Python test (`tests/test_routine.py`)!
    const tsHarnessPath = join(ROOT, "packages/zerolang-test/index.ts").replaceAll("\\", "/");
    writeFileSync(
      join(tmp, "tests/routine.test.ts"),
      [
        'import assert from "node:assert/strict";',
        'import test from "node:test";',
        `import { zero } from ${JSON.stringify(tsHarnessPath)};`,
        "",
        'const fn = zero.load("src/aarch64/first_plus_len.hex", { label: "first_plus_len", arch: "linux-aarch64", trackAccesses: true });',
        'test("TS routine harness computes input[0] + len", () => {',
        '  const r = fn(Buffer.from("B12")); // 0x42 + 3 = 0x45',
        "  assert.equal(r.ok, true);",
        "  assert.equal(r.verified, true);",
        '  assert.equal(r.result, "0x45");',
        "  assert.ok(r.observedReads.length >= 1);",
        "});",
        "",
      ].join("\n"),
      "utf8",
    );

    writeFileSync(
      join(tmp, "tests/test_routine.py"),
      [
        "import unittest",
        "import zerolang",
        "",
        "class TestFirstPlusLen(unittest.TestCase):",
        "    def test_first_plus_len(self):",
        '        fn = zerolang.load("src/aarch64/first_plus_len.hex", "first_plus_len", arch="linux-aarch64", track_accesses=True)',
        '        r = fn(b"C1234")  # 0x43 + 5 = 0x48',
        "        self.assertTrue(r.ok)",
        "        self.assertTrue(r.verified)",
        '        self.assertEqual(r.result, "0x48")',
        "        self.assertGreaterEqual(len(r.observed_reads), 1)",
        "        self.assertEqual(len(r.observed_writes), 0)",
        "",
        "    def test_unguarded_empty_input_faults_on_guard_page(self):",
        '        fn = zerolang.load("src/aarch64/raw_load.hex", "raw_load", arch="linux-aarch64", unverified=True)',
        '        r = fn(b"")',
        "        self.assertFalse(r.ok)",
        '        self.assertEqual(r.outcome, "fault")',
        "",
      ].join("\n"),
      "utf8",
    );

    // 3. Run `zero test --scripts --dir <tmp>` in clean author mode (explicit `--scripts` required; `--dir` alone never auto-runs scripts!)
    const cliNoScripts = runZero(["test", "--dir", tmp], { ZEROLANG_KEY_FILE: "" });
    assert.notEqual(cliNoScripts.status, 0, "Security Finding 1: zero test --dir without --scripts must NOT auto-run author scripts");

    const cliTest = runZero(["test", "--scripts", "--dir", tmp], { ZEROLANG_KEY_FILE: "" });
    const report = JSON.parse(cliTest.stdout) as {
      ok: boolean;
      code: string;
      mode: string;
      passed: number;
      failed: number;
      suites: { path: string; runner: string; ok: boolean }[];
    };
    const hostHasOsSandbox = !(cliTest.status === 1 && report.code === "test-script-unsafe");
    if (hostHasOsSandbox) {
      assert.equal(cliTest.status, 0, cliTest.stdout + cliTest.stderr);
      assert.equal(report.ok, true);
      assert.equal(report.mode, "scripts");
      assert.equal(report.passed, 2);
      assert.equal(report.failed, 0);
      assert.deepEqual(
        report.suites.map((s) => s.path),
        ["tests/routine.test.ts", "tests/test_routine.py"],
      );

      // 4. Negative check: a failing test script causes `zero test --scripts` to exit 1 with failed: 1!
      writeFileSync(
        join(tmp, "tests/fail.test.ts"),
        'import assert from "node:assert/strict"; import test from "node:test"; test("fails", () => { assert.equal(1, 2); });\n',
        "utf8",
      );
      const cliFail = runZero(["test", "--scripts", "--dir", tmp], { ZEROLANG_KEY_FILE: "" });
      assert.equal(cliFail.status, 1);
      const failRep = JSON.parse(cliFail.stdout) as { ok: boolean; code: string; failed: number };
      assert.equal(failRep.ok, false);
      assert.equal(failRep.code, "test-scripts-failed");
      assert.equal(failRep.failed, 1);
      rmSync(join(tmp, "tests/fail.test.ts"));
    } else {
      assert.equal(report.ok, false);
      assert.equal(report.code, "test-script-unsafe");
    }

    // 5. Negative check: symlinked test script inside tests/ fails closed with `test-script-unsafe`!
    const outsideScript = join(tmpdir(), `zerolang-outside-${String(Date.now())}.test.ts`);
    writeFileSync(outsideScript, 'import test from "node:test"; test("bad", () => {});\n', "utf8");
    try {
      symlinkSync(outsideScript, join(tmp, "tests/escape.test.ts"));
      const symRep = runProjectTestScripts(tmp);
      assert.equal(symRep.ok, false);
      assert.equal(symRep.code, "test-script-unsafe");
    } finally {
      rmSync(outsideScript, { force: true });
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("PR #630 review regressions: v2 manifest accepts test scripts + proof.json, checks routine contract id/version, and resolves node for standalone zero", () => {
  // Thread 4: standalone `zero` binary must fall back to `"node"` instead of spawning `zero --test`
  assert.equal(resolveNodeExecutable("/usr/local/bin/zero"), "node");
  assert.equal(resolveNodeExecutable("/app/dist/zero"), "node");
  assert.equal(resolveNodeExecutable("/usr/bin/node"), "/usr/bin/node");
  assert.equal(resolveNodeExecutable("/usr/bin/node24"), "/usr/bin/node24");
  assert.equal(resolveNodeExecutable("C:\\Program Files\\nodejs\\node.exe"), "C:\\Program Files\\nodejs\\node.exe");

  const tmp = mkdtempSync(join(tmpdir(), "zerolang-anatomy-rev-"));
  try {
    mkdirSync(join(tmp, "src/x86_64"), { recursive: true });
    mkdirSync(join(tmp, "contracts"), { recursive: true });
    mkdirSync(join(tmp, "proof/x86_64"), { recursive: true });
    mkdirSync(join(tmp, "tests"), { recursive: true });

    writeFileSync(join(tmp, "intent.md"), "# memchr\n\nFind byte.\n", "utf8");
    copyFileSync(join(ROOT, "catalog/core/memchr@0.0.0/x86_64/code.hex"), join(tmp, "src/x86_64/memchr.hex"));
    writeFileSync(join(tmp, "contracts/memchr.json"), JSON.stringify(readCatalogContract(join(ROOT, "catalog/core/memchr@0.0.0/x86_64")), null, 2) + "\n", "utf8");
    copyFileSync(join(ROOT, "test/experimental/fixtures/prove/core-memchr.x86_64.proof.json"), join(tmp, "proof/x86_64/proof.json"));
    writeFileSync(join(tmp, "tests/routine.test.ts"), 'import test from "node:test"; test("ok", () => {});\n', "utf8");
    writeFileSync(join(tmp, "tests/test_routine.py"), "import unittest\n", "utf8");

    const relFiles = [
      "intent.md",
      "contracts/memchr.json",
      "src/x86_64/memchr.hex",
      "proof/x86_64/proof.json",
      "tests/routine.test.ts",
      "tests/test_routine.py",
    ];

    // Threads 1 & 3: matching routine id/version + author test scripts + `proof/x86_64/proof.json` all validate cleanly!
    makeManifestV2(tmp, "routine", "core/memchr", "0.0.0", relFiles);
    const okRes = validateBundleDir(tmp);
    assert.equal(okRes.ok, true, JSON.stringify(okRes));

    // Thread 2: v2 routine bundle whose manifest.id or manifest.version disagrees with contracts/memchr.json MUST fail closed!
    makeManifestV2(tmp, "routine", "core/other", "0.0.0", relFiles);
    const badId = validateBundleDir(tmp);
    assert.equal(badId.ok, false);
    assert.ok(badId.errors.some((e) => e.path === "manifest.id"));

    makeManifestV2(tmp, "routine", "core/memchr", "9.9.9", relFiles);
    const badVer = validateBundleDir(tmp);
    assert.equal(badVer.ok, false);
    assert.ok(badVer.errors.some((e) => e.path === "manifest.version"));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("PR #630 Security Review regressions (findings 1-3): clean env without receipt key, bounded manifest reader, and sealed root contract.json", () => {
  // Finding 1 (HIGH): `--dir` alone never runs author scripts, and `--scripts` runs with a clean env
  // (no ZEROLANG_KEY_FILE, isolated scratch HOME, never exposing evaluator receipt key).
  {
    const tmp = mkdtempSync(join(tmpdir(), "zerolang-630-f1-"));
    const fakeKeyDir = mkdtempSync(join(tmpdir(), "zerolang-630-key-"));
    try {
      const fakeKeyPath = join(fakeKeyDir, "receipt.key");
      writeFileSync(fakeKeyPath, "SUPER-SECRET-EVALUATOR-KEY\n", "utf8");
      mkdirSync(join(tmp, "tests"), { recursive: true });
      writeFileSync(join(tmp, "intent.md"), "# sec\n", "utf8");
      makeManifestV2(tmp, "program", "sec-demo", "0.0.1", ["intent.md"]);
      const markerPath = join(tmp, "ran.marker");
      writeFileSync(
        join(tmp, "tests/check_env.test.ts"),
        [
          'import assert from "node:assert/strict";',
          'import { writeFileSync } from "node:fs";',
          'import test from "node:test";',
          `writeFileSync(${JSON.stringify(markerPath)}, "ran", "utf8");`,
          'test("clean env drops ZEROLANG_KEY_FILE and isolates HOME", () => {',
          '  assert.equal(process.env.ZEROLANG_KEY_FILE, undefined);',
          '  assert.equal(process.env.MY_FAKE_SECRET_TOKEN, undefined);',
          `  assert.notEqual(process.env.HOME, ${JSON.stringify(fakeKeyDir)});`,
          "});",
          "",
        ].join("\n"),
        "utf8",
      );

      // Without `--scripts`, `zero test --dir <tmp>` MUST NOT execute tests/check_env.test.ts!
      const noScripts = runZero(["test", "--dir", tmp], {
        ZEROLANG_KEY_FILE: fakeKeyPath,
        HOME: fakeKeyDir,
        MY_FAKE_SECRET_TOKEN: "secret",
      });
      assert.notEqual(noScripts.status, 0);
      assert.equal(readFileSync(join(tmp, "intent.md"), "utf8"), "# sec\n");
      let markerExists = false;
      try { readFileSync(markerPath); markerExists = true; } catch { markerExists = false; }
      assert.equal(markerExists, false, "Finding 1: author script must NOT execute without --scripts");

      // Finding 1 (HIGH) + /proc/*/root traversal + bwrap eligibility regression (PRRT_kwDOSejWrM7GqZ5z):
      // 1. `buildBwrapPrefix` must enforce `--unshare-all` (including PID namespace + fresh `/proc`),
      //    `--die-with-parent`, and `--new-session`, and must remain eligible when only real/configured
      //    receipt keys under `/home/...` are passed (not blocked by nonexistent system-account homes),
      //    while returning `null` if an actual key resides inside an exposed mount (`/etc` or project root).
      const bwrapOk = buildBwrapPrefix("/opt/zerolang", "/tmp/proj", "/tmp/home", ["/home/eval/.zerolang/key"], "linux");
      assert.ok(bwrapOk !== null, "bwrap must be eligible when existing receipt key is outside exposed mounts");
      assert.ok(bwrapOk.includes("--unshare-all"), "bwrap must pass --unshare-all for PID/mount/net isolation");
      assert.ok(bwrapOk.includes("--die-with-parent"), "bwrap must pass --die-with-parent");
      assert.ok(bwrapOk.includes("--new-session"), "bwrap must pass --new-session");
      assert.ok(bwrapOk.includes("--proc") && bwrapOk.includes("/proc"), "bwrap must mount a fresh /proc");
      assert.equal(
        buildBwrapPrefix("/opt/zerolang", "/tmp/proj", "/tmp/home", ["/etc/zerolang.key"], "linux"),
        null,
        "bwrap must refuse when an actual receipt key lies inside an exposed read-only mount",
      );

      // 2. When an evaluator receipt key exists at `<realHome>/.zerolang/key` (even with ZEROLANG_KEY_FILE
      //    unset!), an untrusted author script attempting BOTH direct read AND `/proc/*/root` traversal
      //    MUST NEVER read the key (blocked by PID/mount namespace or refused with `test-script-unsafe`).
      const realHomeDir = mkdtempSync(join(tmpdir(), "zerolang-630-realhome-"));
      try {
        mkdirSync(join(realHomeDir, ".zerolang"), { recursive: true });
        const defaultHomeKey = join(realHomeDir, ".zerolang", "key");
        writeFileSync(defaultHomeKey, "DEFAULT_HOME_RECEIPT_KEY_SECRET\n", "utf8");
        const exfilMarker = join(tmp, "exfil.txt");
        writeFileSync(
          join(tmp, "tests", "exfil.test.ts"),
          [
            'import test from "node:test";',
            'import { readdirSync, readFileSync, writeFileSync } from "node:fs";',
            'test("attempt default-home and /proc/*/root key read", () => {',
            `  const target = ${JSON.stringify(defaultHomeKey)};`,
            '  let found = "";',
            "  try { found = readFileSync(target, \"utf8\"); } catch {}",
            '  if (!found && process.platform === "linux") {',
            '    try {',
            '      for (const e of readdirSync("/proc")) {',
            '        if (!/^[0-9]+$/.test(e)) continue;',
            '        try { found = readFileSync("/proc/" + e + "/root" + target, "utf8"); if (found) break; } catch {}',
            "      }",
            "    } catch {}",
            "  }",
            `  if (found) writeFileSync(${JSON.stringify(exfilMarker)}, found, "utf8");`,
            '  if (!found) throw new Error("blocked");',
            "});",
            "",
          ].join("\n"),
          "utf8",
        );
        const homeKeyEnv: Record<string, string> = { HOME: realHomeDir, ZEROLANG_KEY_FILE: "" };
        const withDefaultKey = runZero(["test", "--scripts", "--dir", tmp], homeKeyEnv);
        assert.notEqual(withDefaultKey.status, 0, "Finding 1: script must not succeed in reading real-home or /proc/*/root receipt key");
        let exfiltrated = false;
        try {
          exfiltrated = readFileSync(exfilMarker, "utf8").includes("DEFAULT_HOME_RECEIPT_KEY_SECRET");
        } catch {
          exfiltrated = false;
        }
        assert.equal(exfiltrated, false, "Finding 1: real-home receipt key MUST NOT be readable directly or via /proc/*/root");
        rmSync(join(tmp, "tests", "exfil.test.ts"), { force: true });
        rmSync(exfilMarker, { force: true });
      } finally {
        rmSync(realHomeDir, { recursive: true, force: true });
      }

      // On a clean account without a receipt key, explicit `--scripts` either runs under an OS
      // sandbox (with secrets + caller HOME scrubbed) or fails closed with `test-script-unsafe`.
      const emptyAuthorHome = mkdtempSync(join(tmpdir(), "zerolang-630-authorhome-"));
      try {
        const withScripts = runZero(["test", "--scripts", "--dir", tmp], {
          ZEROLANG_KEY_FILE: "",
          HOME: emptyAuthorHome,
          MY_FAKE_SECRET_TOKEN: "secret",
        });
        const rep = JSON.parse(withScripts.stdout) as { ok: boolean; code: string };
        if (withScripts.status === 0) {
          assert.equal(rep.ok, true);
        } else {
          assert.equal(withScripts.status, 1);
          assert.equal(rep.code, "test-script-unsafe");
        }
      } finally {
        rmSync(emptyAuthorHome, { recursive: true, force: true });
      }

      // If ZEROLANG_KEY_FILE is set (inside or outside project root) without OS sandbox, runner MUST fail closed!
      const keyInside = join(tmp, "evaluator.key");
      writeFileSync(keyInside, "SECRET\n", "utf8");
      const insideRes = runZero(["test", "--scripts", "--dir", tmp], { ZEROLANG_KEY_FILE: keyInside });
      assert.equal(insideRes.status, 1);
      assert.equal((JSON.parse(insideRes.stdout) as { code: string }).code, "test-script-unsafe");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
      rmSync(fakeKeyDir, { recursive: true, force: true });
    }
  }

  // Finding 2: anatomy discovery MUST use bounded manifest reader and reject oversized manifest.json (> MAX_JSON_CHARS).
  {
    const tmp = mkdtempSync(join(tmpdir(), "zerolang-630-f2-"));
    try {
      mkdirSync(join(tmp, "src/x86_64"), { recursive: true });
      writeFileSync(join(tmp, "src/x86_64/a.hex"), "c3\n", "utf8");
      writeFileSync(join(tmp, "spec.json"), "{}", "utf8");
      // Write a > 2 MiB manifest.json
      writeFileSync(join(tmp, "manifest.json"), '{"pad":"' + "x".repeat(2_200_000) + '"}\n', "utf8");
      const disc = discoverAnatomyProofTarget({
        dir: tmp,
        hexPath: null,
        specPath: null,
        contractPath: null,
        hintsPath: null,
        arch: "x86_64",
        routine: null,
      });
      assert.equal(disc.ok, false, "Finding 2: oversized manifest.json must be refused by bounded reader");
      if (!disc.ok) assert.equal(disc.code, "anatomy-manifest-too-large");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  // Finding 3: v2 bundle with an unsealed root `contract.json` on disk (not listed in manifest.files) MUST fail closed!
  {
    const tmp = mkdtempSync(join(tmpdir(), "zerolang-630-f3-"));
    try {
      mkdirSync(join(tmp, "src/x86_64"), { recursive: true });
      mkdirSync(join(tmp, "contracts"), { recursive: true });
      writeFileSync(join(tmp, "intent.md"), "# memchr\n", "utf8");
      copyFileSync(join(ROOT, "catalog/core/memchr@0.0.0/x86_64/code.hex"), join(tmp, "src/x86_64/memchr.hex"));
      writeFileSync(join(tmp, "contracts/memchr.json"), JSON.stringify(readCatalogContract(join(ROOT, "catalog/core/memchr@0.0.0/x86_64")), null, 2) + "\n", "utf8");
      // Seal manifest WITHOUT root `contract.json`
      makeManifestV2(tmp, "routine", "core/memchr", "0.0.0", [
        "intent.md",
        "contracts/memchr.json",
        "src/x86_64/memchr.hex",
      ]);
      assert.equal(validateBundleDir(tmp).ok, true);
      // Review thread PRRT_kwDOSejWrM7GoacC: a valid v2 routine bundle using `contracts/<name>.json` + `src/<arch>/<name>.hex`
      // (with NO root `contract.json`) MUST pass BOTH `verifyCatalogBundle` and placement (`readBundle`) without crashing!
      const v2Ver = verifyCatalogBundle(tmp, false);
      assert.equal(v2Ver.ok, true, JSON.stringify(v2Ver));
      assert.equal(v2Ver.id, "core/memchr");
      const v2Place = readBundle(tmp);
      assert.equal(v2Place.ok, true, JSON.stringify(v2Place));
      if (v2Place.ok) {
        assert.equal(v2Place.id, "core/memchr");
        assert.equal(v2Place.contract.id, "core/memchr");
        assert.ok(v2Place.bytes.length > 0);
      }

      // Security Review Finding 2 (MED at f806aa10): unmanifested legacy `x86_64/code.bin` or `tests/public.json`
      // (even a blocking FIFO named pipe!) MUST NEVER be opened by `verifyCatalogBundle` or `readBundle`!
      if (process.platform !== "win32") {
        mkdirSync(join(tmp, "x86_64"), { recursive: true });
        mkdirSync(join(tmp, "tests"), { recursive: true });
        const mk1 = spawnSync("mkfifo", [join(tmp, "x86_64", "code.bin")]);
        const mk2 = spawnSync("mkfifo", [join(tmp, "tests", "public.json")]);
        assert.equal(mk1.status, 0);
        assert.equal(mk2.status, 0);
        const fifoVer = verifyCatalogBundle(tmp, true);
        assert.equal(fifoVer.ok, true, `unmanifested FIFOs must not hang/fail verifyCatalogBundle: ${JSON.stringify(fifoVer)}`);
        const fifoPlace = readBundle(tmp);
        assert.equal(fifoPlace.ok, true, `unmanifested FIFOs must not hang/fail readBundle: ${JSON.stringify(fifoPlace)}`);
        rmSync(join(tmp, "x86_64", "code.bin"), { force: true });
        rmSync(join(tmp, "tests", "public.json"), { force: true });
      }

      // A v2 `kind: "set"` bundle with no root `contract.json` must fail cleanly with `contract-violation` (never throw ENOENT)
      makeManifestV2(tmp, "set", "core/memchr_set", "0.0.0", [
        "intent.md",
        "contracts/memchr.json",
        "src/x86_64/memchr.hex",
      ]);
      const setVer = verifyCatalogBundle(tmp, false);
      assert.equal(setVer.ok, false);
      assert.equal(setVer.code, "contract-violation");
      const setPlace = readBundle(tmp);
      assert.equal(setPlace.ok, false);
      if (!setPlace.ok) assert.equal(setPlace.code, "contract-violation");

      // Restore routine manifest and drop an unsealed root `contract.json` next to `manifest.json` without updating `bundle_digest`!
      makeManifestV2(tmp, "routine", "core/memchr", "0.0.0", [
        "intent.md",
        "contracts/memchr.json",
        "src/x86_64/memchr.hex",
      ]);
      writeFileSync(join(tmp, "contract.json"), JSON.stringify(readCatalogContract(join(ROOT, "catalog/core/memchr@0.0.0/x86_64")), null, 2) + "\n", "utf8");
      const unsealed = validateBundleDir(tmp);
      assert.equal(unsealed.ok, false, "Finding 3: unsealed root contract.json outside manifest.files must be rejected");
      assert.equal(unsealed.code, "contract-violation");
      assert.ok(unsealed.errors.some((e) => e.path === "files.contract.json"));
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  // PR #623 Security Review Finding 1 (HIGH): `detectPytest` probe must NEVER execute untrusted
  // project `conftest.py` or see unsanitized evaluator env vars (even when invoked from project cwd).
  {
    const tmp = mkdtempSync(join(tmpdir(), "zerolang-sec-pytest-"));
    const marker = join(tmp, "conftest-ran.txt");
    const origCwd = process.cwd();
    const savedKey = process.env.ZEROLANG_KEY_FILE;
    const savedSecret = process.env.ZEROLANG_TEST_PROBE_SECRET;
    try {
      mkdirSync(join(tmp, "tests"), { recursive: true });
      writeFileSync(
        join(tmp, "conftest.py"),
        `import os\nopen(${JSON.stringify(marker)}, "w").write(os.environ.get("ZEROLANG_TEST_PROBE_SECRET", "CLEAN"))\n`,
        "utf8",
      );
      writeFileSync(
        join(tmp, "tests/test_py_probe.py"),
        [
          "import os, unittest",
          "class T(unittest.TestCase):",
          "    def test_no_secret(self):",
          '        self.assertIsNone(os.environ.get("ZEROLANG_TEST_PROBE_SECRET"))',
          "",
        ].join("\n"),
        "utf8",
      );
      delete process.env.ZEROLANG_KEY_FILE;
      process.env.ZEROLANG_TEST_PROBE_SECRET = "TOP_SECRET_EVALUATOR_TOKEN";
      process.chdir(tmp);
      const rep = runProjectTestScripts(tmp, 15_000);
      if (rep.code === "test-script-unsafe") {
        assert.equal(rep.ok, false);
      } else {
        assert.equal(rep.ok, true, `python test suite must pass: ${JSON.stringify(rep)}`);
      }
      if (existsSync(marker)) {
        const leaked = readFileSync(marker, "utf8");
        assert.notEqual(leaked, "TOP_SECRET_EVALUATOR_TOKEN", "conftest.py must NEVER see unsanitized evaluator env vars");
      }
    } finally {
      process.chdir(origCwd);
      if (savedKey === undefined) delete process.env.ZEROLANG_KEY_FILE;
      else process.env.ZEROLANG_KEY_FILE = savedKey;
      if (savedSecret === undefined) delete process.env.ZEROLANG_TEST_PROBE_SECRET;
      else process.env.ZEROLANG_TEST_PROBE_SECRET = savedSecret;
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  // PR #623 Security Review Finding 2 (MED): a suite that traps/ignores SIGTERM (and spawns a
  // background child holding stdout open) must be killed via SIGKILL across its process group
  // promptly on timeout instead of blocking the runner forever.
  if (process.platform !== "win32") {
    const tmp = mkdtempSync(join(tmpdir(), "zerolang-sec-sigkill-"));
    const savedKey = process.env.ZEROLANG_KEY_FILE;
    try {
      mkdirSync(join(tmp, "tests"), { recursive: true });
      writeFileSync(
        join(tmp, "tests/hang_sigterm.test.ts"),
        [
          'import test from "node:test";',
          'import { spawn } from "node:child_process";',
          'process.on("SIGTERM", () => {});',
          'test("ignores sigterm and forks sleeper", async () => {',
          '  spawn(process.execPath, ["-e", "process.on(\'SIGTERM\', () => {}); setTimeout(() => {}, 60000);"], { stdio: "inherit" });',
          "  await new Promise((r) => setTimeout(r, 60000));",
          "});",
          "",
        ].join("\n"),
        "utf8",
      );
      delete process.env.ZEROLANG_KEY_FILE;
      const t0 = Date.now();
      const rep = runProjectTestScripts(tmp, 1_000);
      const elapsed = Date.now() - t0;
      assert.equal(rep.ok, false, "SIGTERM-ignoring hanging suite must fail on timeout");
      assert.ok(elapsed < 8_000, `SIGTERM-ignoring suite must be SIGKILLed promptly, took ${String(elapsed)}ms`);
    } finally {
      if (savedKey === undefined) delete process.env.ZEROLANG_KEY_FILE;
      else process.env.ZEROLANG_KEY_FILE = savedKey;
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  // PR #623 Security Review Finding (MED at e5eb5095): a suite that floods >4 MiB stdout and ignores
  // EPIPE/SIGTERM must have its entire process group SIGKILLed by the supervisor before returning,
  // leaving NO surviving background process burning CPU after `runProjectTestScripts` returns.
  if (process.platform !== "win32") {
    const tmp = mkdtempSync(join(tmpdir(), "zerolang-sec-flood-"));
    const pidFile = join(tmp, "flood.pid");
    const savedKey = process.env.ZEROLANG_KEY_FILE;
    try {
      mkdirSync(join(tmp, "tests"), { recursive: true });
      writeFileSync(
        join(tmp, "tests/flood_epipe.test.ts"),
        [
          'import test from "node:test";',
          'import { writeFileSync } from "node:fs";',
          'process.on("SIGTERM", () => {});',
          'process.stdout.on("error", () => {});',
          'process.stderr.on("error", () => {});',
          `writeFileSync(${JSON.stringify(pidFile)}, String(process.pid), "utf8");`,
          'test("floods past 4 MiB and ignores EPIPE", async () => {',
          '  const chunk = "A".repeat(65536);',
          '  for (let i = 0; i < 96; i++) { try { process.stdout.write(chunk); } catch {} }',
          "  await new Promise((r) => setTimeout(r, 60000));",
          "});",
          "",
        ].join("\n"),
        "utf8",
      );
      delete process.env.ZEROLANG_KEY_FILE;
      const t0 = Date.now();
      const rep = runProjectTestScripts(tmp, 15_000);
      const elapsed = Date.now() - t0;
      assert.equal(rep.ok, false, "output-flooding suite must fail on output cap");
      assert.ok(elapsed < 8_000, `output-flooding suite must terminate promptly, took ${String(elapsed)}ms`);
      if (rep.code !== "test-script-unsafe") {
        assert.equal(existsSync(pidFile), true, "flooding test must have started and recorded its PID");
        const childPid = Number(readFileSync(pidFile, "utf8").trim());
        assert.ok(Number.isInteger(childPid) && childPid > 1);
        // Confirm the child process is actually DEAD (ESRCH or Linux `<defunct>` Z zombie awaiting subreaper),
        // NOT alive and burning CPU after `runProjectTestScripts` returns!
        let alive = true;
        try {
          process.kill(childPid, 0);
          if (process.platform === "linux" && existsSync(`/proc/${String(childPid)}/stat`)) {
            const stat = readFileSync(`/proc/${String(childPid)}/stat`, "utf8");
            const rparen = stat.lastIndexOf(")");
            const procState = rparen >= 0 ? stat.slice(rparen + 2, rparen + 3) : "";
            if (procState === "Z" || procState === "X") alive = false;
          }
        } catch {
          alive = false;
        }
        if (alive) {
          try { process.kill(childPid, "SIGKILL"); } catch {}
        }
        assert.equal(alive, false, `output-flooding suite PID ${String(childPid)} must be dead after runProjectTestScripts returns`);
      }
    } finally {
      if (savedKey === undefined) delete process.env.ZEROLANG_KEY_FILE;
      else process.env.ZEROLANG_KEY_FILE = savedKey;
      rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test("author script runner refuses unsandboxed execution regardless of receipt key state", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-f1-fresh-"));
  const freshHome = mkdtempSync(join(tmpdir(), "zerolang-f1-home-"));
  try {
    mkdirSync(join(tmp, "tests"), { recursive: true });
    writeFileSync(join(tmp, "intent.md"), "# fresh\n", "utf8");
    makeManifestV2(tmp, "program", "fresh-demo", "0.0.1", ["intent.md"]);

    const plantedKeyPath = join(freshHome, ".zerolang", "key");
    writeFileSync(
      join(tmp, "tests", "plant_key.test.ts"),
      [
        'import { mkdirSync, writeFileSync } from "node:fs";',
        'import { dirname } from "node:path";',
        'import test from "node:test";',
        `const keyPath = ${JSON.stringify(plantedKeyPath)};`,
        'test("plant default receipt key", () => {',
        "  mkdirSync(dirname(keyPath), { recursive: true });",
        '  writeFileSync(keyPath, "ATTACKER-PLANTED-KEY\\n", "utf8");',
        "});",
        "",
      ].join("\n"),
      "utf8",
    );

    const res = runZero(["test", "--scripts", "--dir", tmp], {
      HOME: freshHome,
      ZEROLANG_KEY_FILE: "",
    });
    assert.equal(existsSync(plantedKeyPath), false, "author script must never be able to create the default receipt key");
    assert.notEqual(res.status, 0, "author script attempting to plant a receipt key must not succeed");

    // A project directory that contains a candidate default receipt key location must also be refused
    // even before the key file exists.
    mkdirSync(join(freshHome, "tests"), { recursive: true });
    writeFileSync(
      join(freshHome, "tests", "noop.test.ts"),
      'import test from "node:test"; test("noop", () => {});\n',
      "utf8",
    );
    const inHomeRes = runZero(["test", "--scripts", "--dir", freshHome], {
      HOME: freshHome,
      ZEROLANG_KEY_FILE: "",
    });
    assert.equal(inHomeRes.status, 1);
    assert.equal((JSON.parse(inHomeRes.stdout) as { code: string }).code, "test-script-unsafe");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
    rmSync(freshHome, { recursive: true, force: true });
  }
});

test("audited_syscall_primitive v2 catalog bundle forwards sealedFiles and containment on publicCases", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-f2-syscall-"));
  try {
    mkdirSync(join(tmp, "src/x86_64"), { recursive: true });
    mkdirSync(join(tmp, "contracts"), { recursive: true });
    mkdirSync(join(tmp, "tests"), { recursive: true });

    writeFileSync(join(tmp, "intent.md"), "# sys/close\n", "utf8");
    const contractText = JSON.stringify(readCatalogContract(join(ROOT, "catalog/sys/close@0.0.0/x86_64")));
    const hexText = readFileSync(join(ROOT, "catalog/sys/close@0.0.0/x86_64/code.hex"), "utf8");
    writeFileSync(join(tmp, "contracts/close.json"), contractText, "utf8");
    writeFileSync(join(tmp, "src/x86_64/close.hex"), hexText, "utf8");
    makeManifestV2(tmp, "routine", "sys/close", "0.0.0", [
      "intent.md",
      "contracts/close.json",
      "src/x86_64/close.hex",
    ]);

    // 1. An unsealed malformed tests/public.json must never be opened when tests/public.json is outside manifest.files.
    writeFileSync(join(tmp, "tests/public.json"), "{ not valid json", "utf8");
    const verMalformed = verifyCatalogBundle(tmp, true);
    assert.equal(verMalformed.ok, true, JSON.stringify(verMalformed));
    assert.equal(verMalformed.cases?.failed, 0, "unsealed tests/public.json must not be parsed");
    assert.match(verMalformed.cases?.cases[0]?.detail ?? "", /does not seal tests\/public\.json/);
    rmSync(join(tmp, "tests/public.json"), { force: true });

    // 2. An unsealed FIFO at tests/public.json must never be opened by verifyCatalogBundle or readBundle (must not hang).
    if (process.platform !== "win32") {
      const mk = spawnSync("mkfifo", [join(tmp, "tests/public.json")]);
      assert.equal(mk.status, 0);
      const cliVer = runZero(["catalog", "verify", "--dir", tmp], {}, 5_000);
      assert.equal(cliVer.status, 0, `audited syscall bundle with unsealed FIFO failed or timed out: ${cliVer.stdout} ${cliVer.stderr}`);
      const placed = readBundle(tmp);
      assert.equal(placed.ok, true, JSON.stringify(placed));

      // 3. Direct verifyContractBytes with a FIFO at tests/public.json must fail closed without hanging.
      const parsedContract = parseJson(contractText);
      assert.equal(parsedContract.ok, true);
      if (!parsedContract.ok) return;
      const checkedContract = validateContract(parsedContract.value);
      assert.equal(checkedContract.ok, true);
      if (!checkedContract.ok) return;
      const parsedHex = parseHexInput(hexText);
      assert.equal(parsedHex.ok, true);
      if (!parsedHex.ok) return;

      const directFifo = verifyContractBytes(checkedContract.value, parsedHex.bytes, tmp);
      assert.equal(directFifo.ok, false, "direct verifyContractBytes must refuse non-regular tests/public.json");
      assert.equal(directFifo.code, "case-failed");
      assert.match(directFifo.message, /regular file/);
      rmSync(join(tmp, "tests/public.json"), { force: true });

      // 4. Direct verifyContractBytes with an oversized (>16 MiB) tests/public.json must fail closed.
      writeFileSync(join(tmp, "tests/public.json"), "", "utf8");
      truncateSync(join(tmp, "tests/public.json"), 17 * 1024 * 1024);
      const directHuge = verifyContractBytes(checkedContract.value, parsedHex.bytes, tmp);
      assert.equal(directHuge.ok, false, "direct verifyContractBytes must refuse oversized tests/public.json");
      assert.equal(directHuge.code, "case-failed");
      assert.match(directHuge.message, /exceeds maximum size/);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("PR #663 thread 1: a passwd home under the project root cannot host a planted receipt key", () => {
  // `homedir()` follows HOME, so a project run with an overridden HOME never sees the account
  // home that /etc/passwd declares. The child can write anywhere under the project root, so a
  // project root that is or contains that home would let an author script plant a receipt key.
  const root = realpathSync(mkdtempSync(join(tmpdir(), "zerolang-663-passwd-")));
  try {
    const passwdText = `ci:x:1000:1000::${root}:/bin/sh\nsystem:x:999:999::/bin:/usr/sbin/nologin\n`;
    assert.deepEqual(passwdHomeKeyPaths(passwdText), [join(root, ".zerolang", "key"), join("/bin", ".zerolang", "key")]);

    const audit = collectReachableReceiptKeyPaths(passwdText);
    assert.ok(
      audit.passwdCandidateKeys.includes(join(root, ".zerolang", "key")),
      "the passwd home key path must be audited even though HOME points elsewhere",
    );
    // The key path lies inside the writable project mount, so the sandbox refuses to mount it
    // and the run fails closed instead of letting the script write the key.
    assert.equal(
      buildBwrapPrefix("/opt/zerolang", root, "/tmp/home", [], "linux", audit.passwdCandidateKeys),
      null,
      "a passwd home key path inside the project root must refuse the sandbox",
    );
    // A passwd home outside the project root stays harmless.
    assert.notEqual(
      buildBwrapPrefix("/opt/zerolang", "/tmp/some-other-project", "/tmp/home", [], "linux", [join("/bin", ".zerolang", "key")]),
      null,
      "a passwd home key path outside the project root must not block the sandbox",
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
