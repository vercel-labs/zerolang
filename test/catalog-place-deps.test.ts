import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

import { DEPS_SCHEMA, validateDepsManifest } from "../src/catalog/deps.ts";
import { parseJson } from "../src/catalog/json.ts";
import {
  createCatalogSnapshotRegistry,
  readBundle,
  resolveBundleDepGraph,
} from "../src/catalog/place.ts";
import { computeBundleDigest, sha256Buffer, validateBundleDir } from "../src/catalog/validate.ts";
import { copyCatalogBundle, resolveCatalogRef } from "./harness.ts";

const ROOT = resolve(import.meta.dirname, "..");
const ZERO_BIN = process.env["ZERO_BIN"] ?? "";
const STARTER = "31 c0 c3";

function runZero(
  args: readonly string[],
  envExtra?: Readonly<Record<string, string>>,
): { status: number; stdout: string; stderr: string } {
  const env = envExtra !== undefined ? { ...process.env, ...envExtra } : process.env;
  const res =
    ZERO_BIN.length > 0
      ? spawnSync(ZERO_BIN, args, { cwd: ROOT, encoding: "utf8", env })
      : spawnSync(process.execPath, ["src/cli.ts", ...args], { cwd: ROOT, encoding: "utf8", env });
  return { status: res.status ?? 1, stdout: res.stdout, stderr: res.stderr };
}

/**
 * Copies a verified catalog bundle into `catDir/<newId>@0.0.0`, rewrites its id/manifest,
 * optionally seals `deps.json`, and returns its sealed `bundle_digest` and directory.
 */
function makeSealedBundle(
  catDir: string,
  srcRel: string,
  newId: string,
  deps?: readonly { id: string; version: string; bundle_digest: string; slot_index?: number }[],
): { dir: string; digest: string } {
  const [dom, name] = newId.split("/");
  const domDir = join(catDir, dom!);
  mkdirSync(domDir, { recursive: true });
  chmodSync(domDir, 0o755);
  const dstDir = join(domDir, `${name!}@0.0.0`);
  copyCatalogBundle(resolveCatalogRef(srcRel), dstDir);
  chmodSync(dstDir, 0o755);

  // Update contract.json id to match newId.
  const contractPath = join(dstDir, "contract.json");
  const contractObj = JSON.parse(readFileSync(contractPath, "utf8")) as Record<string, unknown>;
  contractObj["id"] = newId;
  writeFileSync(contractPath, JSON.stringify(contractObj, null, 2) + "\n", "utf8");

  const manifestPath = join(dstDir, "manifest.json");
  const manifestObj = JSON.parse(readFileSync(manifestPath, "utf8")) as {
    schema: string;
    kind?: string;
    id: string;
    version: string;
    files: Record<string, string>;
    bundle_digest: string;
    tests_digest?: string;
  };
  manifestObj.id = newId;
  manifestObj.files["contract.json"] = sha256Buffer(readFileSync(contractPath));

  if (deps !== undefined) {
    const depsPath = join(dstDir, "deps.json");
    const depsJson = JSON.stringify({ schema: DEPS_SCHEMA, deps }, null, 2) + "\n";
    writeFileSync(depsPath, depsJson, "utf8");
    chmodSync(depsPath, 0o644);
    manifestObj.files["deps.json"] = sha256Buffer(readFileSync(depsPath));
  }

  const fileEntries: { path: string; sha256: string }[] = [];
  for (const [p, h] of Object.entries(manifestObj.files)) {
    fileEntries.push({ path: p, sha256: h });
  }
  manifestObj.bundle_digest =
    manifestObj.schema === "zerolang-manifest-v2"
      ? computeBundleDigest(
          fileEntries,
          manifestObj.kind === "set" || manifestObj.kind === "data" || manifestObj.kind === "program"
            ? manifestObj.kind
            : "routine",
        )
      : computeBundleDigest(fileEntries);
  writeFileSync(manifestPath, JSON.stringify(manifestObj, null, 2) + "\n", "utf8");
  chmodSync(manifestPath, 0o644);
  return { dir: dstDir, digest: manifestObj.bundle_digest };
}

function validateRawDeps(obj: unknown, selfId?: string, selfVer?: string) {
  const parsed = parseJson(JSON.stringify(obj));
  assert.equal(parsed.ok, true);
  if (!parsed.ok) throw new Error("parse failed");
  return validateDepsManifest(parsed.value, selfId, selfVer);
}

test("validateDepsManifest accepts valid zerolang-deps-v1 manifests and fails closed on invalid shapes", () => {
  const shaA = "sha256:" + "a".repeat(64);
  const shaB = "sha256:" + "b".repeat(64);

  // Positive: valid deps with optional slot_index.
  const ok = validateRawDeps(
    {
      schema: DEPS_SCHEMA,
      deps: [
        { id: "core/memchr", version: "0.0.0", bundle_digest: shaA, slot_index: 0 },
        { id: "core/strlen", version: "0.0.0", bundle_digest: shaB },
      ],
    },
    "codec/top",
    "0.0.0",
  );
  assert.equal(ok.ok, true);

  // Negative 1: unknown top-level field.
  assert.equal(validateRawDeps({ schema: DEPS_SCHEMA, deps: [], extra: 1 }).ok, false);

  // Negative 2: wrong schema.
  assert.equal(validateRawDeps({ schema: "zerolang-deps-v9", deps: [] }).ok, false);

  // Negative 3: self-dependency.
  assert.equal(
    validateRawDeps(
      { schema: DEPS_SCHEMA, deps: [{ id: "codec/top", version: "0.0.0", bundle_digest: shaA }] },
      "codec/top",
      "0.0.0",
    ).ok,
    false,
  );

  // Negative 4: duplicate dependency id@version.
  assert.equal(
    validateRawDeps({
      schema: DEPS_SCHEMA,
      deps: [
        { id: "core/memchr", version: "0.0.0", bundle_digest: shaA },
        { id: "core/memchr", version: "0.0.0", bundle_digest: shaB },
      ],
    }).ok,
    false,
  );

  // Negative 5: duplicate slot_index.
  assert.equal(
    validateRawDeps({
      schema: DEPS_SCHEMA,
      deps: [
        { id: "core/memchr", version: "0.0.0", bundle_digest: shaA, slot_index: 3 },
        { id: "core/strlen", version: "0.0.0", bundle_digest: shaB, slot_index: 3 },
      ],
    }).ok,
    false,
  );

  // Negative 6: slot_index > 63.
  assert.equal(
    validateRawDeps({
      schema: DEPS_SCHEMA,
      deps: [{ id: "core/memchr", version: "0.0.0", bundle_digest: shaA, slot_index: 64 }],
    }).ok,
    false,
  );

  // Negative 7: malformed bundle_digest.
  assert.equal(
    validateRawDeps({
      schema: DEPS_SCHEMA,
      deps: [{ id: "core/memchr", version: "0.0.0", bundle_digest: "sha256:nothex" }],
    }).ok,
    false,
  );
});

test("catalog place --with-deps places a transitive diamond DAG atomically, reuses placed deps, and fails closed on missing/cyclic/overflow cases", () => {
  const tmpRoot = mkdtempSync(join(tmpdir(), "zerolang-place-deps-"));
  chmodSync(tmpRoot, 0o755);
  try {
    const catDir = join(tmpRoot, "catalog");
    mkdirSync(catDir, { recursive: true });
    chmodSync(catDir, 0o755);

    // Build a diamond DAG: top -> [left, right], left -> [leaf], right -> [leaf].
    const leaf = makeSealedBundle(catDir, "core/memchr@0.0.0", "dep/leaf");
    const left = makeSealedBundle(catDir, "core/strlen@0.0.0", "dep/left", [
      { id: "dep/leaf", version: "0.0.0", bundle_digest: leaf.digest, slot_index: 0 },
    ]);
    const right = makeSealedBundle(catDir, "math/rotl_u64@0.0.0", "dep/right", [
      { id: "dep/leaf", version: "0.0.0", bundle_digest: leaf.digest, slot_index: 0 },
    ]);
    const top = makeSealedBundle(catDir, "core/memchr@0.0.0", "dep/top", [
      { id: "dep/left", version: "0.0.0", bundle_digest: left.digest, slot_index: 0 },
      { id: "dep/right", version: "0.0.0", bundle_digest: right.digest, slot_index: 1 },
    ]);

    // Validate sealed bundle with deps.json passes validateBundleDir.
    const topVal = validateBundleDir(top.dir);
    assert.equal(topVal.ok, true, topVal.ok ? "" : JSON.stringify(topVal.errors));

    // Negative: unsealed extra deps.json fails validateBundleDir.
    const unsealedDir = join(tmpRoot, "unsealed");
    cpSync(leaf.dir, unsealedDir, { recursive: true });
    writeFileSync(join(unsealedDir, "deps.json"), JSON.stringify({ schema: DEPS_SCHEMA, deps: [] }), "utf8");
    assert.equal(validateBundleDir(unsealedDir).ok, false);

    // Resolve DAG order: leaf must precede left & right, and top must be last.
    const topBundle = readBundle(top.dir);
    if (!topBundle.ok) assert.fail(topBundle.message);
    const graph = resolveBundleDepGraph(topBundle, { catalogDir: catDir });
    if (!graph.ok) assert.fail(graph.message);
    const ids = graph.order.map((b) => b.id);
    assert.deepEqual(ids, ["dep/leaf", "dep/left", "dep/right", "dep/top"]);

    const env = { ZERO_CATALOG_DIR: catDir };

    // Project 1: auto-assign empty ranges via --with-deps.
    const proj1 = join(tmpRoot, "proj1");
    const c1 = runZero(
      [
        "create", proj1,
        "--range", "main:4096:128",
        "--range", "slot_a:4224:128",
        "--range", "slot_b:4352:128",
        "--range", "slot_c:4480:128",
        "--range", "slot_top:4608:128",
        "--leaf", STARTER,
      ],
      env,
    );
    assert.equal(c1.status, 0, c1.stdout + c1.stderr);

    // Negative: placing dep/top WITHOUT --with-deps MUST refuse with catalog-dep-missing.
    const noWithDeps = runZero(
      ["catalog", "place", "--project", proj1, "--bundle", top.dir, "--range", "slot_top"],
      env,
    );
    assert.equal(noWithDeps.status, 1);
    const noWithDepsJson = JSON.parse(noWithDeps.stdout) as { ok: boolean; code: string };
    assert.equal(noWithDepsJson.ok, false);
    assert.equal(noWithDepsJson.code, "catalog-dep-missing");

    // Negative: --dep-range without --with-deps MUST exit 2.
    const depRangeNoFlag = runZero(
      ["catalog", "place", "--project", proj1, "--bundle", top.dir, "--range", "slot_top", "--dep-range", "dep/leaf=slot_a"],
      env,
    );
    assert.equal(depRangeNoFlag.status, 2);

    // Positive: placing dep/top WITH --with-deps atomically places leaf, left, right, and top!
    const placed1 = runZero(
      ["catalog", "place", "--project", proj1, "--bundle", top.dir, "--range", "slot_top", "--with-deps", "--compact"],
      env,
    );
    assert.equal(placed1.status, 0, placed1.stdout + placed1.stderr);
    const placed1Json = JSON.parse(placed1.stdout) as {
      ok: boolean;
      bundle: string;
      range: string;
      placed_deps: { bundle: string; range: string; reused: boolean }[];
    };
    assert.equal(placed1Json.ok, true);
    assert.equal(placed1Json.bundle, "dep/top@0.0.0");
    assert.equal(placed1Json.range, "slot_top");
    assert.equal(placed1Json.placed_deps.length, 3);
    assert.deepEqual(
      placed1Json.placed_deps.map((d) => [d.bundle, d.reused]),
      [
        ["dep/leaf@0.0.0", false],
        ["dep/left@0.0.0", false],
        ["dep/right@0.0.0", false],
      ],
    );

    // Whole-project verify passes with all 4 pinned bundles and populated `callees`.
    const ver1 = runZero(["verify", "--project", proj1, "--compact"], env);
    assert.equal(ver1.status, 0, ver1.stdout + ver1.stderr);

    // Project 2: explicit --dep-range + reusing already-placed dependency!
    const proj2 = join(tmpRoot, "proj2");
    const c2 = runZero(
      [
        "create", proj2,
        "--range", "main:4096:128",
        "--range", "r_leaf:4224:128",
        "--range", "r_left:4352:128",
        "--range", "r_right:4480:128",
        "--range", "r_top:4608:128",
        "--leaf", STARTER,
      ],
      env,
    );
    assert.equal(c2.status, 0, c2.stdout + c2.stderr);
    const placeLeafFirst = runZero(
      ["catalog", "place", "--project", proj2, "--bundle", leaf.dir, "--range", "r_leaf"],
      env,
    );
    assert.equal(placeLeafFirst.status, 0, placeLeafFirst.stdout + placeLeafFirst.stderr);

    const placeTopReuse = runZero(
      [
        "catalog", "place",
        "--project", proj2,
        "--id", "dep/top@0.0.0",
        "--catalog-dir", catDir,
        "--range", "r_top",
        "--with-deps",
        "--dep-range", "dep/left=r_left",
        "--dep-range", "dep/right=r_right",
        "--no-compact",
      ],
      env,
    );
    assert.equal(placeTopReuse.status, 0, placeTopReuse.stdout + placeTopReuse.stderr);
    const reuseJson = JSON.parse(placeTopReuse.stdout) as {
      ok: boolean;
      placed_deps: { id: string; range: string; reused: boolean }[];
    };
    assert.equal(reuseJson.ok, true);
    assert.deepEqual(
      reuseJson.placed_deps.map((d) => [d.id, d.range, d.reused]),
      [
        ["dep/leaf", "r_leaf", true],
        ["dep/left", "r_left", false],
        ["dep/right", "r_right", false],
      ],
    );

    // Project 2b (Regression): auto-placing an earlier dependency (`dep/leaf`) MUST NOT consume
    // a range explicitly reserved by `--dep-range` for a later dependency (`dep/left`).
    const proj2b = join(tmpRoot, "proj2b");
    const c2b = runZero(
      [
        "create", proj2b,
        "--range", "main:4096:128",
        "--range", "first_slot:4224:128",
        "--range", "second_slot:4352:128",
        "--range", "third_slot:4480:128",
        "--range", "r_top:4608:128",
        "--leaf", STARTER,
      ],
      env,
    );
    assert.equal(c2b.status, 0, c2b.stdout + c2b.stderr);
    const placeReserved = runZero(
      [
        "catalog", "place",
        "--project", proj2b,
        "--bundle", top.dir,
        "--range", "r_top",
        "--with-deps",
        "--dep-range", "dep/left=first_slot",
        "--no-compact",
      ],
      env,
    );
    assert.equal(placeReserved.status, 0, placeReserved.stdout + placeReserved.stderr);
    const reservedJson = JSON.parse(placeReserved.stdout) as {
      ok: boolean;
      placed_deps: { id: string; range: string; reused: boolean }[];
    };
    assert.equal(reservedJson.ok, true);
    assert.deepEqual(
      reservedJson.placed_deps.map((d) => [d.id, d.range]),
      [
        ["dep/leaf", "second_slot"],
        ["dep/left", "first_slot"],
        ["dep/right", "third_slot"],
      ],
    );

    // Project 3 (Negative): insufficient empty ranges MUST fail closed with capacity-overflow without mutating project.json!
    const proj3 = join(tmpRoot, "proj3");
    const c3 = runZero(
      [
        "create", proj3,
        "--range", "main:4096:128",
        "--range", "only_one:4224:128",
        "--range", "slot_top:4352:128",
        "--leaf", STARTER,
      ],
      env,
    );
    assert.equal(c3.status, 0, c3.stdout + c3.stderr);
    const beforeProj3 = readFileSync(join(proj3, "project.json"), "utf8");
    const overflowRes = runZero(
      ["catalog", "place", "--project", proj3, "--bundle", top.dir, "--range", "slot_top", "--with-deps"],
      env,
    );
    assert.equal(overflowRes.status, 1);
    assert.equal((JSON.parse(overflowRes.stdout) as { code: string }).code, "capacity-overflow");
    assert.equal(readFileSync(join(proj3, "project.json"), "utf8"), beforeProj3);

    // Negative: digest mismatch in deps.json fails closed with catalog-digest-mismatch.
    const badDigest = makeSealedBundle(catDir, "core/memchr@0.0.0", "dep/bad_digest", [
      { id: "dep/leaf", version: "0.0.0", bundle_digest: "sha256:" + "0".repeat(64) },
    ]);
    const badDigestBundle = readBundle(badDigest.dir);
    assert.equal(badDigestBundle.ok, true);
    if (badDigestBundle.ok) {
      const badGraph = resolveBundleDepGraph(badDigestBundle, { catalogDir: catDir });
      assert.equal(badGraph.ok, false);
      if (!badGraph.ok) assert.equal(badGraph.code, "catalog-digest-mismatch");
    }

    // Negative: target mismatch (x86-64 bundle depending on aarch64 bundle) fails closed with catalog-dep-target-mismatch.
    const armLeaf = makeSealedBundle(catDir, "core-arm64/memchr@0.0.0", "dep/arm_leaf");
    const crossTarget = makeSealedBundle(catDir, "core/memchr@0.0.0", "dep/cross_target", [
      { id: "dep/arm_leaf", version: "0.0.0", bundle_digest: armLeaf.digest },
    ]);
    const crossBundle = readBundle(crossTarget.dir);
    assert.equal(crossBundle.ok, true);
    if (crossBundle.ok) {
      const crossGraph = resolveBundleDepGraph(crossBundle, { catalogDir: catDir });
      assert.equal(crossGraph.ok, false);
      if (!crossGraph.ok) assert.equal(crossGraph.code, "catalog-dep-target-mismatch");
    }

    // Negative: cycle detection (cyc_a -> cyc_b -> cyc_a) fails closed with catalog-dep-cycle.
    // Note: mutual SHA-256 cycle is impossible under valid digests, so test via a custom resolver check
    // on a self-referencing pair where cyc_b's manifest points to cyc_a after cyc_a is placed, OR
    // verify direct 2-node cycle via `resolveBundleDepGraph` with a pre-populated snapshot registry!
    const cycA = makeSealedBundle(catDir, "core/memchr@0.0.0", "dep/cyc_a");
    const cycB = makeSealedBundle(catDir, "core/strlen@0.0.0", "dep/cyc_b", [
      { id: "dep/cyc_a", version: "0.0.0", bundle_digest: cycA.digest },
    ]);
    const cycABundle = readBundle(cycA.dir);
    const cycBBundle = readBundle(cycB.dir);
    assert.equal(cycABundle.ok, true);
    assert.equal(cycBBundle.ok, true);
    if (cycABundle.ok && cycBBundle.ok) {
      // Rewrite cyc_a's deps.json to point to cyc_b and seed registry with cyc_a's pre-mutation bundle
      // so cyc_b's digest check resolves cyc_a from cache and DFS hits the active cycle!
      const reg = createCatalogSnapshotRegistry(catDir);
      const aDepsPath = join(cycA.dir, "deps.json");
      const aDepsText = JSON.stringify({
        schema: DEPS_SCHEMA,
        deps: [{ id: "dep/cyc_b", version: "0.0.0", bundle_digest: cycB.digest }],
      });
      writeFileSync(aDepsPath, aDepsText, "utf8");
      const aManifestPath = join(cycA.dir, "manifest.json");
      const aManifest = JSON.parse(readFileSync(aManifestPath, "utf8")) as { files: Record<string, string> };
      aManifest.files["deps.json"] = sha256Buffer(Buffer.from(aDepsText, "utf8"));
      writeFileSync(aManifestPath, JSON.stringify(aManifest, null, 2) + "\n", "utf8");
      const cycGraph = resolveBundleDepGraph(cycABundle, { catalogDir: catDir, registry: reg });
      assert.equal(cycGraph.ok, false);
      if (!cycGraph.ok) assert.equal(cycGraph.code, "catalog-dep-cycle");
    }
  } finally {
    rmSync(tmpRoot, { recursive: true, force: true });
  }
});
