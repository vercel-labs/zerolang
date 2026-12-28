import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { copyVerifiedBundleSource, searchCatalog, showCatalogRoutine } from "../src/catalog/search.ts";
import { computeBundleDigest, computeTestsDigest, validateBundleDir } from "../src/catalog/validate.ts";
import { ROOT, runCli } from "./harness.ts";

type DiscoveryQuery = {
  id: string;
  query: string;
  target: string;
  profile: string;
  kind: string;
  expected_families: string[];
  forbidden_families?: string[];
  abstain: boolean;
};

test("frozen 15-query discovery suite: 100% hit@1 on positive queries, 100% abstention on negative controls, 0 invalid hits", () => {
  const raw = JSON.parse(readFileSync(join(ROOT, "bench/catalog-stdlib/queries.json"), "utf8")) as {
    queries: DiscoveryQuery[];
  };
  assert.equal(raw.queries.length, 15);

  for (const q of raw.queries) {
    const res = searchCatalog({
      target: q.target,
      profile: q.profile,
      query: q.query,
      limit: 5,
    });
    assert.equal(res.ok, true, q.id);
    assert.ok(res.total_scanned >= 108, `${q.id}: expected full catalog scan`);
    const ids = res.matches.map((m) => m.id);
    if (q.abstain) {
      assert.deepEqual(ids, [], `${q.id} (${q.kind}) should abstain, got ${JSON.stringify(ids)}`);
    } else {
      assert.ok(ids.length >= 1, `${q.id}: expected at least one match`);
      assert.ok(
        q.expected_families.includes(ids[0] as string),
        `${q.id}: expected hit@1 in ${JSON.stringify(q.expected_families)}, got ${JSON.stringify(ids)}`,
      );
      for (const ff of q.forbidden_families ?? []) {
        assert.equal(ids.includes(ff), false, `${q.id}: forbidden incompatible routine ${ff} returned`);
      }
    }
    // Discovery payload must stay compact (orders of magnitude smaller than a flat full-catalog dump).
    assert.ok(JSON.stringify(res).length < 2400, `${q.id}: search response too large`);
  }
});

test("CLI zero catalog search and show work end to end, enforce flags, and return verbatim sealed hex", () => {
  const searchRes = runCli([
    "catalog",
    "search",
    "--target",
    "linux-x86_64",
    "--profile",
    "zerolang-func-v2",
    "--q",
    "std::str::from_utf8",
    "--limit",
    "3",
    "--json",
  ]);
  assert.equal(searchRes.status, 0, searchRes.stderr);
  const searchJson = JSON.parse(searchRes.stdout) as {
    ok: boolean;
    matches: { id: string; version: string; source_hex: string }[];
  };
  assert.equal(searchJson.ok, true);
  assert.equal(searchJson.matches[0]?.id, "utf8/validate");

  const showRes = runCli([
    "catalog",
    "show",
    "--id",
    "utf8/validate@0.0.0",
    "--target",
    "linux-x86_64",
    "--hex",
    "--json",
  ]);
  assert.equal(showRes.status, 0, showRes.stderr);
  const showJson = JSON.parse(showRes.stdout) as {
    ok: boolean;
    id: string;
    code_bytes: number;
    source_hex: string;
    hex: string;
  };
  assert.equal(showJson.ok, true);
  assert.equal(showJson.id, "utf8/validate");
  assert.equal(showJson.code_bytes, 201);
  assert.equal(
    showJson.hex,
    readFileSync(join(ROOT, "catalog", showJson.source_hex), "utf8"),
    "catalog show --hex must match sealed source byte-for-byte",
  );
});

test("CLI zero catalog search and show fail closed on negative inputs (bad limit, unknown flag, missing routine)", () => {
  const badLimit = runCli(["catalog", "search", "--limit", "0", "--json"]);
  assert.equal(badLimit.status, 2);

  const badFlag = runCli(["catalog", "search", "--bogus", "1"]);
  assert.equal(badFlag.status, 2);

  const missingId = runCli(["catalog", "show", "--json"]);
  assert.equal(missingId.status, 2);

  const notFound = runCli(["catalog", "show", "--id", "utf8/does_not_exist", "--json"]);
  assert.equal(notFound.status, 1);
  const parsed = JSON.parse(notFound.stdout) as { ok: boolean; code: string };
  assert.equal(parsed.ok, false);
  assert.equal(parsed.code, "not-found");

  const wrongTarget = showCatalogRoutine("shade/sky_nishita", { target: "linux-aarch64" });
  assert.equal(wrongTarget.ok, false);
  if (!wrongTarget.ok) {
    assert.equal(wrongTarget.code, "not-found");
  }
});

function sha256Of(buf: Buffer | string): string {
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

test("catalog search and show fail closed on tampered source/contract and support v2 bundles sealing contracts/<name>.json", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-search-seal-"));
  try {
    const srcBundle = join(ROOT, "catalog/utf8/validate@0.0.0");
    const destDomain = join(tmp, "utf8");
    mkdirSync(destDomain, { recursive: true });

    // 1. Tampered source hex without updating seals: excluded from search and refused by show.
    const tamperedDir = join(destDomain, "validate@0.0.0");
    cpSync(srcBundle, tamperedDir, { recursive: true });
    const hexPath = join(tamperedDir, "src/x86_64/validate.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n; tampered\n", "utf8");

    const searchTampered = searchCatalog({
      catalogDir: tmp,
      target: "linux-x86_64",
      profile: "zerolang-func-v2",
      query: "utf8 validate",
    });
    assert.deepEqual(searchTampered.matches, [], "tampered source bundle must be omitted from search");

    const showTampered = showCatalogRoutine("utf8/validate@0.0.0", {
      catalogDir: tmp,
      target: "linux-x86_64",
      includeHex: true,
    });
    assert.equal(showTampered.ok, false, "tampered source bundle must be refused by show");
    if (!showTampered.ok) {
      assert.equal(showTampered.code, "catalog-digest-mismatch");
    }

    // 2. Tampered contract.json without updating seals: also excluded and refused.
    rmSync(tamperedDir, { recursive: true, force: true });
    cpSync(srcBundle, tamperedDir, { recursive: true });
    const cPath = join(tamperedDir, "contract.json");
    writeFileSync(cPath, readFileSync(cPath, "utf8") + "\n", "utf8");
    const searchTamperedContract = searchCatalog({
      catalogDir: tmp,
      target: "linux-x86_64",
      profile: "zerolang-func-v2",
      query: "utf8 validate",
    });
    assert.deepEqual(searchTamperedContract.matches, [], "tampered contract bundle must be omitted from search");
    const showTamperedContract = showCatalogRoutine("utf8/validate@0.0.0", {
      catalogDir: tmp,
      target: "linux-x86_64",
    });
    assert.equal(showTamperedContract.ok, false);
    if (!showTamperedContract.ok) {
      assert.equal(showTamperedContract.code, "catalog-digest-mismatch");
    }

    // 3. Valid v2 bundle sealing its contract under `contracts/validate.json` (no top-level contract.json).
    rmSync(tamperedDir, { recursive: true, force: true });
    cpSync(srcBundle, tamperedDir, { recursive: true });
    mkdirSync(join(tamperedDir, "contracts"), { recursive: true });
    const contractText = readFileSync(join(tamperedDir, "contract.json"), "utf8");
    unlinkSync(join(tamperedDir, "contract.json"));
    writeFileSync(join(tamperedDir, "contracts/validate.json"), contractText, "utf8");
    const mRaw = JSON.parse(readFileSync(join(tamperedDir, "manifest.json"), "utf8")) as {
      schema: string;
      kind: string;
      id: string;
      version: string;
      files: Record<string, string>;
      bundle_digest: string;
      tests_digest?: string;
    };
    delete mRaw.files["contract.json"];
    mRaw.files["contracts/validate.json"] = sha256Of(contractText);
    const sortedFiles: Record<string, string> = {};
    for (const k of Object.keys(mRaw.files).sort()) {
      sortedFiles[k] = mRaw.files[k] as string;
    }
    mRaw.files = sortedFiles;
    const entries = Object.keys(sortedFiles).map((path) => ({ path, sha256: sortedFiles[path] as string }));
    mRaw.bundle_digest = computeBundleDigest(entries, "routine");
    writeFileSync(join(tamperedDir, "manifest.json"), JSON.stringify(mRaw, null, 2) + "\n", "utf8");

    const searchNested = searchCatalog({
      catalogDir: tmp,
      target: "linux-x86_64",
      profile: "zerolang-func-v2",
      query: "utf8 validate",
    });
    assert.equal(searchNested.matches.length, 1, "v2 bundle with contracts/<name>.json must be found by search");
    assert.equal(searchNested.matches[0]?.id, "utf8/validate");

    const showNested = showCatalogRoutine("utf8/validate@0.0.0", {
      catalogDir: tmp,
      target: "linux-x86_64",
      includeHex: true,
    });
    assert.equal(showNested.ok, true, showNested.ok ? "" : showNested.message);
    if (showNested.ok) {
      assert.equal(showNested.id, "utf8/validate");
      assert.equal(showNested.code_bytes, 201);
      assert.equal(showNested.hex, readFileSync(join(srcBundle, "src/x86_64/validate.hex"), "utf8"));
    }

    // 4. `catalog show --out <path>` validates + verifies and writes verbatim hex; refuses symlink targets.
    const outFile = join(tmp, "copied.hex");
    const showOut = showCatalogRoutine("utf8/validate@0.0.0", {
      catalogDir: tmp,
      target: "linux-x86_64",
      outPath: outFile,
    });
    assert.equal(showOut.ok, true, showOut.ok ? "" : showOut.message);
    if (showOut.ok) {
      assert.equal(showOut.wrote, outFile);
      assert.equal(readFileSync(outFile, "utf8"), readFileSync(join(srcBundle, "src/x86_64/validate.hex"), "utf8"));
    }
    const symOut = join(tmp, "link.hex");
    symlinkSync(outFile, symOut);
    const badSym = showCatalogRoutine("utf8/validate@0.0.0", {
      catalogDir: tmp,
      target: "linux-x86_64",
      outPath: symOut,
    });
    assert.equal(badSym.ok, false);
    if (!badSym.ok) assert.equal(badSym.code, "usage");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

/** Rebuilds a copied bundle's manifest so one added sealed file is part of its digests. */
function sealExtraFile(bundleDir: string, relPath: string, text: string): void {
  const full = join(bundleDir, relPath);
  mkdirSync(join(bundleDir, relPath.slice(0, relPath.lastIndexOf("/"))), { recursive: true });
  writeFileSync(full, text, "utf8");
  const manifestPath = join(bundleDir, "manifest.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as {
    files: Record<string, string>;
    bundle_digest: string;
  };
  manifest.files[relPath] = sha256Of(text);
  const sortedFiles: Record<string, string> = {};
  for (const key of Object.keys(manifest.files).sort()) sortedFiles[key] = manifest.files[key] as string;
  manifest.files = sortedFiles;
  const entries = Object.keys(sortedFiles).map((path) => ({ path, sha256: sortedFiles[path] as string }));
  manifest.bundle_digest = computeBundleDigest(entries, "routine");
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n", "utf8");
}

test("catalog show --out copies the source the verifier approves and refuses a bundle sealing a second source", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-show-out-"));
  const cleanRoot = mkdtempSync(join(tmpdir(), "zl-show-clean-"));
  try {
    // A wasm bundle may seal a `.wasm` module, a `*.spec.json`, or a second `src/wasm32/*.hex`
    // beside the source the verifier approves. A copy must never come from any of them: `alpha.wasm`
    // sorts first among the sealed paths and holds bytes that were never verified.
    const dest = join(tmp, "wasm/tune_threads@0.0.0");
    mkdirSync(join(tmp, "wasm"), { recursive: true });
    cpSync(join(ROOT, "catalog/wasm/tune_threads@0.0.0"), dest, { recursive: true });
    sealExtraFile(dest, "src/wasm32/alpha.wasm", "not-hex-bytes\n");
    const canonicalInCopy = readFileSync(join(dest, "src/wasm32/tune_threads.hex"), "utf8");
    const extraOut = join(tmp, "extra.hex");
    const extra = showCatalogRoutine("wasm/tune_threads@0.0.0", {
      catalogDir: tmp,
      target: "wasm32-browser",
      outPath: extraOut,
    });
    assert.equal(extra.ok, true, extra.ok ? "" : extra.message);
    if (extra.ok) {
      assert.equal(extra.source_hex, "wasm/tune_threads@0.0.0/src/wasm32/tune_threads.hex");
    }
    assert.equal(readFileSync(extraOut, "utf8"), canonicalInCopy, "--out must copy the verified source, not a sibling file");
    assert.equal(readFileSync(extraOut, "utf8").includes("not-hex-bytes"), false);

    // A second `src/wasm32/*.hex` is a genuinely ambiguous source: refuse and write nothing.
    sealExtraFile(dest, "src/wasm32/copy.hex", "0000: 00\n");
    const outFile = join(tmp, "copied.hex");
    const ambiguous = showCatalogRoutine("wasm/tune_threads@0.0.0", {
      catalogDir: tmp,
      target: "wasm32-browser",
      outPath: outFile,
    });
    assert.equal(ambiguous.ok, false, "a bundle sealing two sources must be refused, not guessed");
    if (!ambiguous.ok) assert.equal(ambiguous.code, "contract-violation");
    assert.equal(existsSync(outFile), false, "a refused bundle must write nothing");
    const ambiguousHex = showCatalogRoutine("wasm/tune_threads@0.0.0", {
      catalogDir: tmp,
      target: "wasm32-browser",
      includeHex: true,
    });
    assert.equal(ambiguousHex.ok, false, "--hex must not print an unapproved source either");
    const ambiguousSearch = searchCatalog({ catalogDir: tmp, target: "wasm32-browser", query: "threads tune" });
    assert.deepEqual(ambiguousSearch.matches, [], "an ambiguous-source bundle must be omitted from search");

    // One source: the copy is exactly the verified bytes.
    mkdirSync(join(cleanRoot, "wasm"), { recursive: true });
    cpSync(join(ROOT, "catalog/wasm/tune_threads@0.0.0"), join(cleanRoot, "wasm/tune_threads@0.0.0"), { recursive: true });
    const canonical = readFileSync(join(cleanRoot, "wasm/tune_threads@0.0.0/src/wasm32/tune_threads.hex"), "utf8");
    const cleanOut = join(tmp, "clean.hex");
    const copied = showCatalogRoutine("wasm/tune_threads@0.0.0", {
      catalogDir: cleanRoot,
      target: "wasm32-browser",
      outPath: cleanOut,
    });
    assert.equal(copied.ok, true, copied.ok ? "" : copied.message);
    if (copied.ok) {
      assert.equal(readFileSync(cleanOut, "utf8"), canonical);
      assert.equal(copied.source_hex, "wasm/tune_threads@0.0.0/src/wasm32/tune_threads.hex");
    }

    // The real catalog copy: bytes on disk equal the sealed source, with --out on the CLI.
    const realOut = join(tmp, "real.hex");
    const cli = runCli(["catalog", "show", "--id", "wasm/tune_threads", "--target", "wasm32-browser", "--out", realOut, "--json"]);
    assert.equal(cli.status, 0, cli.stdout + cli.stderr);
    assert.equal(
      readFileSync(realOut, "utf8"),
      readFileSync(join(ROOT, "catalog/wasm/tune_threads@0.0.0/src/wasm32/tune_threads.hex"), "utf8"),
    );
    const cliJson = JSON.parse(cli.stdout) as { wrote: string; source_hex: string };
    assert.equal(cliJson.source_hex, "wasm/tune_threads@0.0.0/src/wasm32/tune_threads.hex");
    assert.equal(cliJson.wrote, realOut);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
    rmSync(cleanRoot, { recursive: true, force: true });
  }
});

test("catalog show --out refuses a planted symlink, its own bundle, a traversal id, and a directory target", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-show-guard-"));
  try {
    const victim = join(tmp, "victim.txt");
    writeFileSync(victim, "keep me\n", "utf8");
    const link = join(tmp, "link.hex");
    symlinkSync(victim, link);

    const viaLink = showCatalogRoutine("utf8/validate@0.0.0", {
      catalogDir: join(ROOT, "catalog"),
      target: "linux-x86_64",
      outPath: link,
    });
    assert.equal(viaLink.ok, false);
    if (!viaLink.ok) assert.equal(viaLink.code, "usage");
    assert.equal(readFileSync(victim, "utf8"), "keep me\n", "a symlinked target must never be written through");
    assert.equal(lstatSync(link).isSymbolicLink(), true, "the planted link stays a link");

    const bundleSource = join(ROOT, "catalog/utf8/validate@0.0.0/src/x86_64/validate.hex");
    const before = readFileSync(bundleSource, "utf8");
    const overBundle = showCatalogRoutine("utf8/validate@0.0.0", {
      catalogDir: join(ROOT, "catalog"),
      target: "linux-x86_64",
      outPath: bundleSource,
    });
    assert.equal(overBundle.ok, false, "--out must not overwrite the bundle it copies from");
    if (!overBundle.ok) assert.equal(overBundle.code, "usage");
    assert.equal(readFileSync(bundleSource, "utf8"), before);

    for (const badId of ["../../etc/passwd", "utf8/../../etc/passwd", "utf8/validate/extra", "..", "utf8/..", "/abs/path"]) {
      const refused = showCatalogRoutine(badId, { catalogDir: join(ROOT, "catalog"), outPath: join(tmp, "x.hex") });
      assert.equal(refused.ok, false, `${badId} must be refused`);
      if (!refused.ok) assert.equal(refused.code, "usage", badId);
    }
    assert.equal(existsSync(join(tmp, "x.hex")), false);

    const dirTarget = join(tmp, "adir");
    mkdirSync(dirTarget);
    const viaDir = showCatalogRoutine("utf8/validate@0.0.0", {
      catalogDir: join(ROOT, "catalog"),
      target: "linux-x86_64",
      outPath: dirTarget,
    });
    assert.equal(viaDir.ok, false);
    if (!viaDir.ok) assert.equal(viaDir.code, "usage");

    // Nothing may be left behind in the destination directory, and an existing file still updates.
    // The copy is a fresh file renamed over the destination, never a truncating write into it:
    // the destination's inode changes, so a link planted at that name is replaced, not followed.
    const existing = join(tmp, "existing.hex");
    writeFileSync(existing, "stale\n", "utf8");
    const beforeIno = lstatSync(existing).ino;
    const replaced = showCatalogRoutine("utf8/validate@0.0.0", {
      catalogDir: join(ROOT, "catalog"),
      target: "linux-x86_64",
      outPath: existing,
    });
    assert.equal(replaced.ok, true, replaced.ok ? "" : replaced.message);
    assert.equal(readFileSync(existing, "utf8"), readFileSync(bundleSource, "utf8"));
    assert.notEqual(lstatSync(existing).ino, beforeIno, "--out must stage a fresh file and rename it into place");
    assert.equal(lstatSync(existing).isSymbolicLink(), false);
    const leftovers = readdirSync(tmp).filter((name) => name.startsWith(".zero-show-"));
    assert.deepEqual(leftovers, [], "temporary copy files must not survive");

    // A symlinked parent directory pointing into the copied bundle must also be refused.
    const parentLink = join(tmp, "bundle-parent-link");
    symlinkSync(join(ROOT, "catalog/utf8/validate@0.0.0"), parentLink);
    const viaParentLink = showCatalogRoutine("utf8/validate@0.0.0", {
      catalogDir: join(ROOT, "catalog"),
      target: "linux-x86_64",
      outPath: join(parentLink, "injected.hex"),
    });
    assert.equal(viaParentLink.ok, false, "--out must refuse writing through a symlinked parent into the copied bundle");
    if (!viaParentLink.ok) assert.equal(viaParentLink.code, "usage");
    assert.equal(existsSync(join(ROOT, "catalog/utf8/validate@0.0.0/injected.hex")), false);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("unversioned catalog show skips a corrupted older version when a valid matching version exists", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-multi-ver-"));
  try {
    const srcBundle = join(ROOT, "catalog/utf8/validate@0.0.0");
    mkdirSync(join(tmp, "utf8"), { recursive: true });

    // Corrupted 0.0.0 (sorts before 0.0.1)
    const oldDir = join(tmp, "utf8/validate@0.0.0");
    cpSync(srcBundle, oldDir, { recursive: true });
    writeFileSync(join(oldDir, "src/x86_64/validate.hex"), "0000: 31 c0 ; tampered\n0002: c3 ; ret\n", "utf8");

    // Valid 0.0.1
    const newDir = join(tmp, "utf8/validate@0.0.1");
    cpSync(srcBundle, newDir, { recursive: true });
    const cObj = JSON.parse(readFileSync(join(newDir, "contract.json"), "utf8")) as { version: string };
    cObj.version = "0.0.1";
    const cText = JSON.stringify(cObj, null, 2) + "\n";
    writeFileSync(join(newDir, "contract.json"), cText, "utf8");
    const mObj = JSON.parse(readFileSync(join(newDir, "manifest.json"), "utf8")) as {
      version: string;
      files: Record<string, string>;
      bundle_digest: string;
    };
    mObj.version = "0.0.1";
    mObj.files["contract.json"] = sha256Of(cText);
    const entries = Object.keys(mObj.files)
      .sort()
      .map((path) => ({ path, sha256: mObj.files[path] as string }));
    mObj.bundle_digest = computeBundleDigest(entries, "routine");
    writeFileSync(join(newDir, "manifest.json"), JSON.stringify(mObj, null, 2) + "\n", "utf8");

    const sr = searchCatalog({ catalogDir: tmp, target: "linux-x86_64", profile: "zerolang-func-v2", query: "utf8 validate" });
    assert.equal(sr.matches.length, 1);
    assert.equal(sr.matches[0]?.version, "0.0.1");

    const unversioned = showCatalogRoutine("utf8/validate", { catalogDir: tmp, target: "linux-x86_64" });
    assert.equal(unversioned.ok, true, unversioned.ok ? "" : unversioned.message);
    if (unversioned.ok) {
      assert.equal(unversioned.version, "0.0.1");
    }

    // Pinned lookup of the corrupted version must still fail closed with its digest mismatch.
    const pinnedOld = showCatalogRoutine("utf8/validate@0.0.0", { catalogDir: tmp, target: "linux-x86_64" });
    assert.equal(pinnedOld.ok, false);
    if (!pinnedOld.ok) assert.equal(pinnedOld.code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("catalog show --out verifies and writes one in-memory buffer even if the on-disk source is swapped after verification", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-single-read-"));
  try {
    // 1. Native bundle: swap canonical hex file on disk immediately after verifyCatalogBundleWithSource returns.
    const nativeDir = join(tmp, "utf8/validate@0.0.0");
    mkdirSync(join(tmp, "utf8"), { recursive: true });
    cpSync(join(ROOT, "catalog/utf8/validate@0.0.0"), nativeDir, { recursive: true });
    const nativeHexPath = join(nativeDir, "src/x86_64/validate.hex");
    const nativeOriginal = readFileSync(nativeHexPath, "utf8");
    const nativeOut = join(tmp, "native-copied.hex");
    const swappedPayload = "0000: 90 ; unverified swapped bytes\n0001: c3 ; ret\n";

    const nativeRes = copyVerifiedBundleSource(nativeDir, nativeOut, () => {
      writeFileSync(nativeHexPath, swappedPayload, "utf8");
    });
    assert.equal(nativeRes.ok, true, nativeRes.ok ? "" : nativeRes.message);
    assert.equal(readFileSync(nativeOut, "utf8"), nativeOriginal, "--out must write the exact verified buffer, never the swapped on-disk file");
    assert.notEqual(readFileSync(nativeOut, "utf8"), swappedPayload);

    // 2. Wasm bundle: same swap test on a v2 wasm bundle.
    const wasmDir = join(tmp, "wasm/bounded_wait32@0.0.0");
    mkdirSync(join(tmp, "wasm"), { recursive: true });
    cpSync(join(ROOT, "catalog/wasm/bounded_wait32@0.0.0"), wasmDir, { recursive: true });
    const wasmHexPath = join(wasmDir, "src/wasm32/bounded_wait32.hex");
    const wasmOriginal = readFileSync(wasmHexPath, "utf8");
    const wasmOut = join(tmp, "wasm-copied.hex");

    const wasmRes = copyVerifiedBundleSource(wasmDir, wasmOut, () => {
      writeFileSync(wasmHexPath, swappedPayload, "utf8");
    });
    assert.equal(wasmRes.ok, true, wasmRes.ok ? "" : wasmRes.message);
    assert.equal(readFileSync(wasmOut, "utf8"), wasmOriginal, "wasm --out must write the exact verified buffer, never the swapped file");

    // 3. After the swap, any subsequent copy attempt must fail closed on digest mismatch and write nothing.
    const afterSwapOut = join(tmp, "after-swap.hex");
    const afterSwap = copyVerifiedBundleSource(nativeDir, afterSwapOut);
    assert.equal(afterSwap.ok, false);
    if (!afterSwap.ok) assert.equal(afterSwap.code, "catalog-digest-mismatch");
    assert.equal(existsSync(afterSwapOut), false);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Rosetta aliases auto-expand canonical domain/name entries across arm64, wasm32, legacy wasm/, and SIMD variants", () => {
  // Positive: canonical base aliases expand across all architectures and SIMD variants without static per-arch rows.
  for (const [query, target, profile, expectedId] of [
    ["basename", "linux-x86_64", undefined, "path/basename_off"],
    ["basename", "linux-aarch64", undefined, "path-arm64/basename_off"],
    ["basename", "wasm32-core", undefined, "path-wasm/basename_off"],
    ["json_ws", "wasm32-core", undefined, "wasm/json_skip_ws"],
    ["json_ws", "wasm64-core", undefined, "wasm/json_skip_ws64"],
    ["constant_time_compare", "linux-aarch64", undefined, "crypto-arm64/ct_memeq"],
    ["constant_time_compare", "wasm32-core", undefined, "wasm/ct_memeq"],
    ["memchr", "wasm32-core", "zerolang-wasm32-simd-v1", "core-wasm/memchr_simd128"],
    ["count_byte", "wasm32-core", "zerolang-wasm32-simd-v1", "core-wasm/count_byte_simd128"],
  ] as const) {
    const res = searchCatalog({ query, target, profile });
    assert.equal(res.ok, true, `${query} (${target}): ${JSON.stringify(res)}`);
    if (res.ok) {
      assert.ok(
        res.matches.some((m) => m.id === expectedId),
        `${query} (${target}) expected ${expectedId} in ${JSON.stringify(res.matches.map((m) => m.id))}`,
      );
    }
  }

  // Negative: auto-expanded IDs never bypass target compatibility or invent missing bundles.
  const wrongTarget = searchCatalog({ query: "basename", target: "wasm64-core" });
  assert.equal(wrongTarget.ok, true);
  if (wrongTarget.ok) {
    assert.equal(wrongTarget.matches.length, 0, "wasm64-core must not match x86-64/arm64/wasm32 path bundles");
  }
});

test("prefix match on an ID token cannot outrank an exact Rosetta alias hit even in a large catalog", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-search-alias-rank-"));
  try {
    const coreDir = join(tmp, "core-arm64", "fmt_u64_dec@0.0.0");
    mkdirSync(join(tmp, "core-arm64"), { recursive: true });
    cpSync(join(ROOT, "catalog/core-arm64/fmt_u64_dec@0.0.0"), coreDir, { recursive: true });

    // Competing bundle whose ID contains token "format", which is a prefix of alias query "formatuint".
    const competeDir = join(tmp, "demo-arm64", "format_iso_date@0.0.0");
    mkdirSync(join(tmp, "demo-arm64"), { recursive: true });
    cpSync(join(ROOT, "catalog/core-arm64/fmt_u64_dec@0.0.0"), competeDir, { recursive: true });
    const contract = JSON.parse(readFileSync(join(competeDir, "contract.json"), "utf8")) as { id: string };
    contract.id = "demo-arm64/format_iso_date";
    writeFileSync(join(competeDir, "contract.json"), JSON.stringify(contract, null, 2) + "\n", "utf8");
    writeFileSync(
      join(competeDir, "intent.md"),
      "# demo-arm64/format_iso_date@0.0.0\n\nFormat an ISO date into ASCII YYYY-MM-DD.\n",
      "utf8",
    );
    const manifest = JSON.parse(readFileSync(join(competeDir, "manifest.json"), "utf8")) as {
      schema: string;
      kind?: "routine";
      id: string;
      version: string;
      files: Record<string, string>;
      bundle_digest: string;
      tests_digest?: string | null;
    };
    manifest.id = "demo-arm64/format_iso_date";
    const sortedEntries: { path: string; sha256: string }[] = [];
    for (const rel of Object.keys(manifest.files).sort()) {
      const buf = readFileSync(join(competeDir, rel));
      const sha = "sha256:" + createHash("sha256").update(buf).digest("hex");
      sortedEntries.push({ path: rel, sha256: sha });
    }
    const sortedFiles: Record<string, string> = {};
    for (const e of sortedEntries) sortedFiles[e.path] = e.sha256;
    manifest.files = sortedFiles;
    manifest.bundle_digest = computeBundleDigest(sortedEntries, manifest.kind);
    manifest.tests_digest = computeTestsDigest(sortedEntries);
    writeFileSync(join(competeDir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n", "utf8");
    const checkCompete = validateBundleDir(competeDir);
    assert.equal(checkCompete.ok, true, checkCompete.ok ? "" : JSON.stringify(checkCompete.errors));

    // Inflate corpus size to 602 bundles so df(formatuint)=0 yields a large IDF (> 7.4).
    const fillerDomain = join(tmp, "filler-arm64");
    mkdirSync(fillerDomain, { recursive: true });
    for (let i = 0; i < 600; i++) {
      const fdir = join(fillerDomain, `noop_${String(i)}@0.0.0`);
      mkdirSync(join(fdir, "src", "aarch64"), { recursive: true });
      writeFileSync(join(fdir, "src", "aarch64", "noop.hex"), "c0 03 5f d6\n");
      writeFileSync(
        join(fdir, "manifest.json"),
        JSON.stringify({
          schema: "zerolang-manifest-v2",
          kind: "routine",
          id: `filler-arm64/noop_${String(i)}`,
          version: "0.0.0",
          files: {
            "contract.json": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "intent.md": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "src/aarch64/noop.hex": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
          },
          bundle_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        }),
      );
      writeFileSync(
        join(fdir, "contract.json"),
        JSON.stringify({
          schema: "zerolang-contract-v1",
          id: `filler-arm64/noop_${String(i)}`,
          version: "0.0.0",
          target: "linux-aarch64",
          isa_profile: "zerolang-leaf-arm64-v1",
          code_bytes: 4,
        }),
      );
      writeFileSync(join(fdir, "intent.md"), `# filler-arm64/noop_${String(i)}@0.0.0\n\nNo-op filler bundle.\n`);
    }

    const aliasRes = searchCatalog({ catalogDir: tmp, target: "linux-aarch64", query: "formatuint", limit: 5 });
    assert.equal(aliasRes.ok, true);
    assert.equal(
      aliasRes.matches[0]?.id,
      "core-arm64/fmt_u64_dec",
      `expected exact alias core-arm64/fmt_u64_dec #1, got ${JSON.stringify(aliasRes.matches.map((m) => [m.id, m.score]))}`,
    );

    const directRes = searchCatalog({ catalogDir: tmp, target: "linux-aarch64", query: "format", limit: 5 });
    assert.equal(directRes.ok, true);
    assert.equal(directRes.matches[0]?.id, "demo-arm64/format_iso_date");

    const exactIdRes = searchCatalog({ catalogDir: tmp, target: "linux-aarch64", query: "format_iso_date", limit: 5 });
    assert.equal(exactIdRes.ok, true);
    assert.equal(exactIdRes.matches[0]?.id, "demo-arm64/format_iso_date");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("canonical ID abbreviations keep cli/opt_split_eq ranked #1 on Q06 even when extra split bundles lower idf(split)", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-search-q06-rank-"));
  try {
    mkdirSync(join(tmp, "cli"), { recursive: true });
    cpSync(join(ROOT, "catalog/cli/opt_split_eq@0.0.0"), join(tmp, "cli/opt_split_eq@0.0.0"), { recursive: true });
    cpSync(join(ROOT, "catalog/cli/env_split_eq@0.0.0"), join(tmp, "cli/env_split_eq@0.0.0"), { recursive: true });
    cpSync(join(ROOT, "catalog/cli/env_key_prefix_match@0.0.0"), join(tmp, "cli/env_key_prefix_match@0.0.0"), {
      recursive: true,
    });
    mkdirSync(join(tmp, "rng"), { recursive: true });
    cpSync(join(ROOT, "catalog/rng/splitmix64@0.0.0"), join(tmp, "rng/splitmix64@0.0.0"), { recursive: true });

    // Add 30 unrelated split_* bundles to push idf("split") well below idf("key").
    const splitDomain = join(tmp, "extra");
    mkdirSync(splitDomain, { recursive: true });
    for (let i = 0; i < 30; i++) {
      const sdir = join(splitDomain, `split_line_${String(i)}@0.0.0`);
      mkdirSync(join(sdir, "x86_64"), { recursive: true });
      writeFileSync(join(sdir, "x86_64", "code.hex"), "31 c0 c3\n");
      writeFileSync(
        join(sdir, "manifest.json"),
        JSON.stringify({
          schema: "zerolang-manifest-v1",
          id: `extra/split_line_${String(i)}`,
          version: "0.0.0",
          files: {
            "contract.json": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "intent.md": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "x86_64/code.hex": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
          },
          bundle_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        }),
      );
      writeFileSync(
        join(sdir, "contract.json"),
        JSON.stringify({
          schema: "zerolang-contract-v1",
          id: `extra/split_line_${String(i)}`,
          version: "0.0.0",
          target: "linux-x86_64",
          isa_profile: "zerolang-leaf-v1",
          code_bytes: 3,
        }),
      );
      writeFileSync(join(sdir, "intent.md"), `# extra/split_line_${String(i)}@0.0.0\n\nSplit a line buffer on newline.\n`);
    }

    const res = searchCatalog({
      catalogDir: tmp,
      target: "linux-x86_64",
      profile: "zerolang-leaf-v1",
      query: "split key=value option equals sign",
      limit: 5,
    });
    assert.equal(res.ok, true);
    assert.equal(
      res.matches[0]?.id,
      "cli/opt_split_eq",
      `expected cli/opt_split_eq #1 under diluted idf(split), got ${JSON.stringify(res.matches.map((m) => [m.id, m.score]))}`,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("exact id/name matches always outrank alias+IDF matches even when catalog size crosses 2000 bundles", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-search-exact-tier-"));
  try {
    mkdirSync(join(tmp, "core-wasm"), { recursive: true });
    cpSync(join(ROOT, "catalog/core-wasm/memcmp@0.0.0"), join(tmp, "core-wasm/memcmp@0.0.0"), { recursive: true });
    cpSync(join(ROOT, "catalog/core-wasm/memcmp_simd128@0.0.0"), join(tmp, "core-wasm/memcmp_simd128@0.0.0"), {
      recursive: true,
    });

    // Pad past the old N >= 1861 IDF crossover where alias (60) + 6*idf + 0.5 exceeded 100.
    const fillerDomain = join(tmp, "pad");
    mkdirSync(fillerDomain, { recursive: true });
    const manifestTemplate = (i: number): string =>
      JSON.stringify({
        schema: "zerolang-manifest-v1",
        id: `pad/noop_${String(i)}`,
        version: "0.0.0",
        files: {
          "contract.json": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
          "intent.md": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
          "x86_64/code.hex": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        },
        bundle_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
      });
    const contractTemplate = (i: number): string =>
      JSON.stringify({
        schema: "zerolang-contract-v1",
        id: `pad/noop_${String(i)}`,
        version: "0.0.0",
        target: "linux-x86_64",
        isa_profile: "zerolang-leaf-v1",
        code_bytes: 3,
      });
    for (let i = 0; i < 2000; i++) {
      const fdir = join(fillerDomain, `noop_${String(i)}@0.0.0`);
      mkdirSync(join(fdir, "x86_64"), { recursive: true });
      writeFileSync(join(fdir, "x86_64", "code.hex"), "31 c0 c3\n");
      writeFileSync(join(fdir, "manifest.json"), manifestTemplate(i));
      writeFileSync(join(fdir, "contract.json"), contractTemplate(i));
      writeFileSync(join(fdir, "intent.md"), `# pad/noop_${String(i)}@0.0.0\n\nFiller routine.\n`);
    }

    const byName = searchCatalog({ catalogDir: tmp, target: "wasm32-browser", query: "memcmp", limit: 5 });
    assert.equal(byName.ok, true);
    assert.equal(byName.matches.length, 2);
    assert.equal(
      byName.matches[0]?.id,
      "core-wasm/memcmp",
      `expected exact name core-wasm/memcmp #1, got ${JSON.stringify(byName.matches.map((m) => [m.id, m.score]))}`,
    );
    assert.equal(byName.matches[1]?.id, "core-wasm/memcmp_simd128");
    assert.ok(
      (byName.matches[1]?.score ?? 0) > 100,
      `regression guard: expected alias+IDF score > 100 at N>=2000, got ${String(byName.matches[1]?.score)}`,
    );

    const byId = searchCatalog({ catalogDir: tmp, target: "wasm32-browser", query: "core-wasm/memcmp", limit: 5 });
    assert.equal(byId.ok, true);
    assert.equal(byId.matches[0]?.id, "core-wasm/memcmp");

    const bySimdName = searchCatalog({
      catalogDir: tmp,
      target: "wasm32-browser",
      query: "memcmp_simd128",
      limit: 5,
    });
    assert.equal(bySimdName.ok, true);
    assert.equal(bySimdName.matches[0]?.id, "core-wasm/memcmp_simd128");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
