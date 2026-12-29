import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

import { parseJson } from "../src/catalog/json.ts";
import { computeBundleDigest, sha256Buffer } from "../src/catalog/validate.ts";
import { copyCatalogBundle, resolveCatalogRef } from "./harness.ts";
import {
  YANKED_SCHEMA,
  findCatalogDependents,
  loadYankedRegistry,
  validateYankedRegistry,
} from "../src/catalog/yanked.ts";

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

function makeSealedBundle(
  catDir: string,
  srcRel: string,
  newId: string,
  deps?: readonly { id: string; version: string; bundle_digest: string }[],
): { dir: string; digest: string } {
  const [dom, name] = newId.split("/");
  const domDir = join(catDir, dom!);
  mkdirSync(domDir, { recursive: true });
  chmodSync(domDir, 0o755);
  const dstDir = join(domDir, `${name!}@0.0.0`);
  copyCatalogBundle(resolveCatalogRef(srcRel), dstDir);
  chmodSync(dstDir, 0o755);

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
  };
  manifestObj.id = newId;
  manifestObj.files["contract.json"] = sha256Buffer(readFileSync(contractPath));

  if (deps !== undefined) {
    const depsPath = join(dstDir, "deps.json");
    const depsText = JSON.stringify({ schema: "zerolang-deps-v1", deps }, null, 2) + "\n";
    writeFileSync(depsPath, depsText, "utf8");
    chmodSync(depsPath, 0o644);
    manifestObj.files["deps.json"] = sha256Buffer(readFileSync(depsPath));
  }

  const fileEntries: { path: string; sha256: string }[] = [];
  for (const [p, h] of Object.entries(manifestObj.files)) {
    fileEntries.push({ path: p, sha256: h });
  }
  manifestObj.bundle_digest = computeBundleDigest(fileEntries);
  writeFileSync(manifestPath, JSON.stringify(manifestObj, null, 2) + "\n", "utf8");
  chmodSync(manifestPath, 0o644);
  return { dir: dstDir, digest: manifestObj.bundle_digest };
}

function checkRawYanked(obj: unknown) {
  const parsed = parseJson(JSON.stringify(obj));
  assert.equal(parsed.ok, true);
  if (!parsed.ok) throw new Error("parse failed");
  return validateYankedRegistry(parsed.value);
}

test("validateYankedRegistry accepts valid zerolang-yanked-v1 registries and fails closed on invalid entries", () => {
  const sha = "sha256:" + "a".repeat(64);
  assert.equal(
    checkRawYanked({
      schema: YANKED_SCHEMA,
      entries: [
        {
          bundle_digest: sha,
          id: "core/memchr",
          version: "0.0.0",
          advisory_id: "ZERO-SA-2026-0001",
          reason: "example security advisory",
          replaced_by: "core/memchr@0.0.1",
        },
      ],
    }).ok,
    true,
  );

  // Live catalog/yanked.json must load cleanly.
  const live = loadYankedRegistry(join(ROOT, "catalog"));
  assert.equal(live.ok, true);

  // Negative 1: unknown top-level field.
  assert.equal(checkRawYanked({ schema: YANKED_SCHEMA, entries: [], extra: true }).ok, false);

  // Negative 2: duplicate bundle_digest.
  assert.equal(
    checkRawYanked({
      schema: YANKED_SCHEMA,
      entries: [
        { bundle_digest: sha, id: "core/a", version: "0.0.0", advisory_id: "SA-01", reason: "r1" },
        { bundle_digest: sha, id: "core/b", version: "0.0.0", advisory_id: "SA-02", reason: "r2" },
      ],
    }).ok,
    false,
  );

  // Negative 3: bad digest, empty reason, bad replaced_by.
  assert.equal(
    checkRawYanked({
      schema: YANKED_SCHEMA,
      entries: [{ bundle_digest: "sha256:short", id: "core/a", version: "0.0.0", advisory_id: "SA-01", reason: "r" }],
    }).ok,
    false,
  );
  assert.equal(
    checkRawYanked({
      schema: YANKED_SCHEMA,
      entries: [{ bundle_digest: sha, id: "core/a", version: "0.0.0", advisory_id: "SA-01", reason: "   " }],
    }).ok,
    false,
  );
  assert.equal(
    checkRawYanked({
      schema: YANKED_SCHEMA,
      entries: [
        {
          bundle_digest: sha,
          id: "core/a",
          version: "0.0.0",
          advisory_id: "SA-01",
          reason: "r",
          replaced_by: "not-a-bundle",
        },
      ],
    }).ok,
    false,
  );
});

test("yanked.json refuses catalog place and verify --project fail-closed, rejects malformed/symlinked yanked.json, and catalog dependents enumerates transitive closures", () => {
  const tmpRoot = mkdtempSync(join(tmpdir(), "zerolang-yanked-"));
  chmodSync(tmpRoot, 0o755);
  try {
    const catDir = join(tmpRoot, "catalog");
    mkdirSync(catDir, { recursive: true });
    chmodSync(catDir, 0o755);

    const leaf = makeSealedBundle(catDir, "core/memchr@0.0.0", "rev/leaf");
    const mid = makeSealedBundle(catDir, "core/strlen@0.0.0", "rev/mid", [
      { id: "rev/leaf", version: "0.0.0", bundle_digest: leaf.digest },
    ]);
    const top = makeSealedBundle(catDir, "core/memchr@0.0.0", "rev/top", [
      { id: "rev/mid", version: "0.0.0", bundle_digest: mid.digest },
    ]);
    const clean = makeSealedBundle(catDir, "core/strlen@0.0.0", "rev/clean");

    const env = { ZERO_CATALOG_DIR: catDir };

    // 1. Place rev/leaf BEFORE yanking it so we can test verify --project AFTER yanking!
    const proj = join(tmpRoot, "proj");
    const created = runZero(
      [
        "create", proj,
        "--range", "main:4096:128",
        "--range", "slot1:4224:128",
        "--range", "slot2:4352:128",
        "--leaf", STARTER,
      ],
      env,
    );
    assert.equal(created.status, 0, created.stdout + created.stderr);

    const placedBefore = runZero(
      ["catalog", "place", "--project", proj, "--bundle", leaf.dir, "--range", "slot1"],
      env,
    );
    assert.equal(placedBefore.status, 0, placedBefore.stdout + placedBefore.stderr);

    // 2. Now yank rev/leaf in yanked.json!
    const yankedPath = join(catDir, "yanked.json");
    writeFileSync(
      yankedPath,
      JSON.stringify(
        {
          schema: YANKED_SCHEMA,
          entries: [
            {
              bundle_digest: leaf.digest,
              id: "rev/leaf",
              version: "0.0.0",
              advisory_id: "ZERO-SA-2026-0099",
              reason: "bounds regression in corner input",
              replaced_by: "rev/leaf@0.0.1",
            },
          ],
        },
        null,
        2,
      ) + "\n",
      "utf8",
    );
    chmodSync(yankedPath, 0o644);

    // 2a. verify --project on the previously placed yanked bundle MUST fail closed with catalog-bundle-yanked!
    const verAfterYank = runZero(["verify", "--project", proj, "--no-compact"], env);
    assert.equal(verAfterYank.status, 1);
    const verJson = JSON.parse(verAfterYank.stdout) as { ok: boolean; code: string; message: string };
    assert.equal(verJson.ok, false);
    assert.equal(verJson.code, "catalog-bundle-yanked");
    assert.match(verJson.message, /ZERO-SA-2026-0099/);

    // 2b. catalog place --bundle on the yanked bundle MUST also fail closed with catalog-bundle-yanked!
    const placeYankedBundle = runZero(
      ["catalog", "place", "--project", proj, "--bundle", leaf.dir, "--range", "slot2"],
      env,
    );
    assert.equal(placeYankedBundle.status, 1);
    const pybJson = JSON.parse(placeYankedBundle.stdout) as { ok: boolean; code: string; message: string };
    assert.equal(pybJson.ok, false);
    assert.equal(pybJson.code, "catalog-bundle-yanked");
    assert.match(pybJson.message, /ZERO-SA-2026-0099/);

    // 2b2. Negative (symlink bypass): when --bundle names a symlink outside the yanked catalog
    // pointing into `catDir/rev/leaf@0.0.0`, while ZERO_CATALOG_DIR points to a separate clean
    // catalog, `catalog place` MUST resolve the symlink's real parent catalog and refuse!
    const otherCat = join(tmpRoot, "other-catalog");
    mkdirSync(join(otherCat, "rev"), { recursive: true });
    chmodSync(otherCat, 0o755);
    chmodSync(join(otherCat, "rev"), 0o755);
    cpSync(leaf.dir, join(otherCat, "rev", "leaf@0.0.0"), { recursive: true });
    const linkDir = join(tmpRoot, "links", "alias");
    mkdirSync(join(tmpRoot, "links"), { recursive: true });
    symlinkSync(leaf.dir, linkDir);
    const projSym = join(tmpRoot, "proj-sym");
    assert.equal(
      runZero(["create", projSym, "--range", "main:4096:128", "--range", "slot1:4224:128", "--leaf", STARTER], {
        ZERO_CATALOG_DIR: otherCat,
      }).status,
      0,
    );
    const placeViaSymlink = runZero(
      ["catalog", "place", "--project", projSym, "--bundle", linkDir, "--range", "slot1"],
      { ZERO_CATALOG_DIR: otherCat },
    );
    assert.equal(placeViaSymlink.status, 1, "placing a yanked bundle via --bundle symlink must be refused");
    const symJson = JSON.parse(placeViaSymlink.stdout) as { ok: boolean; code: string; message: string };
    assert.equal(symJson.ok, false);
    assert.equal(symJson.code, "catalog-bundle-yanked");
    assert.match(symJson.message, /ZERO-SA-2026-0099/);

    // 2c. Unyanked bundle rev/clean still places cleanly into a fresh project!
    const projClean = join(tmpRoot, "proj-clean");
    assert.equal(
      runZero(["create", projClean, "--range", "main:4096:128", "--range", "slot1:4224:128", "--leaf", STARTER], env).status,
      0,
    );
    const placeClean = runZero(
      ["catalog", "place", "--project", projClean, "--bundle", clean.dir, "--range", "slot1"],
      env,
    );
    assert.equal(placeClean.status, 0, placeClean.stdout + placeClean.stderr);

    // 3. zero catalog dependents --digest <leaf.digest> enumerates direct=[rev/mid] and transitive=[rev/mid, rev/top]!
    const depCli = runZero(
      ["catalog", "dependents", "--digest", leaf.digest, "--catalog-dir", catDir, "--no-compact"],
      env,
    );
    assert.equal(depCli.status, 0, depCli.stdout + depCli.stderr);
    const depJson = JSON.parse(depCli.stdout) as {
      ok: boolean;
      yanked: { advisory_id: string } | null;
      direct_dependents: { id: string; depth: number }[];
      transitive_dependents: { id: string; depth: number }[];
    };
    assert.equal(depJson.ok, true);
    assert.equal(depJson.yanked?.advisory_id, "ZERO-SA-2026-0099");
    assert.deepEqual(depJson.direct_dependents.map((d) => [d.id, d.depth]), [["rev/mid", 1]]);
    assert.deepEqual(
      depJson.transitive_dependents.map((d) => [d.id, d.depth]),
      [["rev/mid", 1], ["rev/top", 2]],
    );

    // 3b. --compact + --id mode.
    const depCompact = runZero(
      ["catalog", "dependents", "--id", "rev/leaf@0.0.0", "--catalog-dir", catDir, "--compact"],
      env,
    );
    assert.equal(depCompact.status, 0, depCompact.stdout + depCompact.stderr);
    const dcJson = JSON.parse(depCompact.stdout) as {
      ok: boolean;
      yanked: string | null;
      direct: string[];
      transitive: string[];
    };
    assert.equal(dcJson.ok, true);
    assert.equal(dcJson.yanked, "ZERO-SA-2026-0099");
    assert.deepEqual(dcJson.direct, ["rev/mid@0.0.0"]);
    assert.deepEqual(dcJson.transitive, ["rev/mid@0.0.0", "rev/top@0.0.0"]);

    // 3c. Negative CLI usage: bad digest or both --digest and --id exits 2.
    assert.equal(runZero(["catalog", "dependents", "--digest", "not-a-sha"], env).status, 2);
    assert.equal(runZero(["catalog", "dependents", "--digest", leaf.digest, "--id", "rev/leaf"], env).status, 2);

    // 4. Negative: malformed yanked.json fails closed with catalog-yanked-invalid.
    writeFileSync(yankedPath, "{ invalid json", "utf8");
    const badLoad = loadYankedRegistry(catDir);
    assert.equal(badLoad.ok, false);
    if (!badLoad.ok) assert.equal(badLoad.code, "catalog-yanked-invalid");
    const badDeps = findCatalogDependents(catDir, { digest: leaf.digest });
    assert.equal(badDeps.ok, false);

    // 5. Negative: symlinked yanked.json fails closed with catalog-yanked-invalid.
    const symCat = join(tmpRoot, "sym-cat");
    mkdirSync(symCat, { recursive: true });
    const outsideFile = join(tmpRoot, "outside.json");
    writeFileSync(outsideFile, JSON.stringify({ schema: YANKED_SCHEMA, entries: [] }), "utf8");
    symlinkSync(outsideFile, join(symCat, "yanked.json"));
    const symLoad = loadYankedRegistry(symCat);
    assert.equal(symLoad.ok, false);
    if (!symLoad.ok) assert.equal(symLoad.code, "catalog-yanked-invalid");

    // 6. Negative: oversized (> 1 MiB) yanked.json fails closed on stat/bounded read.
    const bigCat = join(tmpRoot, "big-cat");
    mkdirSync(bigCat, { recursive: true });
    chmodSync(bigCat, 0o755);
    const bigPath = join(bigCat, "yanked.json");
    writeFileSync(bigPath, " ".repeat(1024 * 1024 + 64), "utf8");
    chmodSync(bigPath, 0o644);
    const bigLoad = loadYankedRegistry(bigCat);
    assert.equal(bigLoad.ok, false);
    if (!bigLoad.ok) {
      assert.equal(bigLoad.code, "catalog-yanked-invalid");
      assert.match(bigLoad.message, /exceeds maximum size/);
    }

    // 7. Negative: ancestor lookup for standalone --bundle does not read yanked.json from
    // an untrusted or non-catalog ancestor directory (e.g. world-writable parent or non-matching layout).
    cpSync(clean.dir, join(otherCat, "rev", "clean@0.0.0"), { recursive: true });
    const standaloneParent = join(tmpRoot, "standalone-parent");
    const standaloneSub = join(standaloneParent, "arbitrary");
    mkdirSync(standaloneSub, { recursive: true });
    chmodSync(standaloneParent, 0o755);
    chmodSync(standaloneSub, 0o755);
    writeFileSync(join(standaloneParent, "yanked.json"), "{ invalid json", "utf8");
    chmodSync(join(standaloneParent, "yanked.json"), 0o644);
    const standaloneBundle = join(standaloneSub, "custom-bundle-dir");
    cpSync(clean.dir, standaloneBundle, { recursive: true });
    const projStandalone = join(tmpRoot, "proj-standalone");
    assert.equal(
      runZero(["create", projStandalone, "--range", "main:4096:128", "--range", "slot1:4224:128", "--leaf", STARTER], {
        ZERO_CATALOG_DIR: otherCat,
      }).status,
      0,
    );
    const placeStandalone = runZero(
      ["catalog", "place", "--project", projStandalone, "--bundle", standaloneBundle, "--range", "slot1"],
      { ZERO_CATALOG_DIR: otherCat },
    );
    assert.equal(
      placeStandalone.status,
      0,
      `standalone --bundle should not probe unrelated ancestor yanked.json: ${placeStandalone.stdout}${placeStandalone.stderr}`,
    );
  } finally {
    rmSync(tmpRoot, { recursive: true, force: true });
  }
});
