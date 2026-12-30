import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  buildAuditedCatalogPins,
  PINNED_AUDITED_CATALOG_MANIFEST,
  verifyAuditedBundlePin,
  verifyAuditedCatalogPins,
} from "../src/catalog/audited-pins.ts";
import {
  auditedSyscallPrimitives,
  createCatalogSnapshotRegistry,
  readBundle,
} from "../src/catalog/place.ts";
import { computeBundleDigest } from "../src/catalog/validate.ts";

const CATALOG_DIR = join(import.meta.dirname, "../catalog");

test("buildAuditedCatalogPins and verifyAuditedCatalogPins verify all 37 audited syscall bundles deterministically", () => {
  const m1 = buildAuditedCatalogPins(CATALOG_DIR);
  const m2 = buildAuditedCatalogPins(CATALOG_DIR);
  assert.deepEqual(m1, m2);
  assert.equal(m1.bundle_count, 37);
  assert.match(m1.catalog_root_sha256, /^[0-9a-f]{64}$/);

  const okRes = verifyAuditedCatalogPins(CATALOG_DIR, m1);
  assert.equal(okRes.ok, true);
  if (okRes.ok) assert.equal(okRes.verified_bundles, 37);

  // Canonical root digest MUST be invariant across process locales (e.g. en_US.UTF-8 vs th_TH.UTF-8).
  const runInLocale = (locale: string): string => {
    const out = spawnSync(
      process.execPath,
      [
        "-e",
        'import("./src/catalog/audited-pins.ts").then(m => process.stdout.write(m.buildAuditedCatalogPins("./catalog").catalog_root_sha256))',
      ],
      {
        cwd: join(import.meta.dirname, ".."),
        env: { ...process.env, LC_ALL: locale, LANG: locale },
        encoding: "utf8",
      },
    );
    assert.equal(out.status, 0, out.stderr);
    return out.stdout.trim();
  };
  const enRoot = runInLocale("en_US.UTF-8");
  const thRoot = runInLocale("th_TH.UTF-8");
  assert.equal(enRoot, m1.catalog_root_sha256);
  assert.equal(thRoot, m1.catalog_root_sha256);
});

test("verifyAuditedCatalogPins negative controls reject 1-byte tamper, missing bundle, and self-declared custom syscall primitive", () => {
  const pinned = buildAuditedCatalogPins(CATALOG_DIR);
  const work = mkdtempSync(join(tmpdir(), "zerolang-cat-pins-"));
  try {
    cpSync(join(CATALOG_DIR, "sys"), join(work, "sys"), { recursive: true });
    assert.equal(verifyAuditedCatalogPins(work, pinned).ok, true);

    const evilDir = join(work, "sys/evil@0.0.0/x86_64");
    mkdirSync(evilDir, { recursive: true });
    writeFileSync(join(evilDir, "code.hex"), "c3\n", "utf8");
    const unpinned = verifyAuditedCatalogPins(work, pinned);
    assert.equal(unpinned.ok, false);
    if (!unpinned.ok) {
      assert.equal(unpinned.code, "catalog-bundle-unpinned");
      assert.equal(unpinned.bundle_id, "sys/evil@0.0.0");
    }
    rmSync(join(work, "sys/evil@0.0.0"), { recursive: true, force: true });

    const writeHexPath = join(work, "sys/write@0.0.0/x86_64/code.hex");
    const origWrite = readFileSync(writeHexPath, "utf8");
    writeFileSync(writeHexPath, origWrite + "\n90\n", "utf8");
    const tampered = verifyAuditedCatalogPins(work, pinned);
    assert.equal(tampered.ok, false);
    if (!tampered.ok) {
      assert.equal(tampered.code, "catalog-bundle-tampered");
      assert.equal(tampered.bundle_id, "sys/write@0.0.0");
    }
    writeFileSync(writeHexPath, origWrite, "utf8");

    rmSync(join(work, "sys/write@0.0.0/arm64"), { recursive: true, force: true });
    const missing = verifyAuditedCatalogPins(work, pinned);
    assert.equal(missing.ok, false);
    if (!missing.ok) {
      assert.equal(missing.code, "catalog-bundle-missing");
      assert.equal(missing.bundle_id, "sys-arm64/write@0.0.0");
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("PINNED_AUDITED_CATALOG_MANIFEST matches live checkout catalog and blocks custom ZERO_CATALOG_DIR audited syscall primitives", () => {
  const live = buildAuditedCatalogPins(CATALOG_DIR);
  assert.deepEqual(
    live,
    PINNED_AUDITED_CATALOG_MANIFEST,
    "compiled-in PINNED_AUDITED_CATALOG_MANIFEST must match catalog/sys/* on disk",
  );

  // Positive: pinned audited bundle passes readBundle and auditedSyscallPrimitives.
  const writeBundleDir = join(CATALOG_DIR, "sys/write@0.0.0/x86_64");
  const goodRead = readBundle(writeBundleDir);
  assert.equal(goodRead.ok, true, goodRead.ok ? "" : goodRead.message);
  assert.equal(
    verifyAuditedBundlePin({
      id: "sys/write",
      version: "0.0.0",
      target: "linux-x86_64",
      bytes: goodRead.ok ? goodRead.bytes : [],
    }).ok,
    true,
  );

  // Negative controls: owned custom ZERO_CATALOG_DIR outside workspace (passes POSIX trust checks)
  // attempting to inject (a) a self-declared audited_syscall_primitive or (b) a 1-byte mutated sys/write.
  const customCat = mkdtempSync(join(tmpdir(), "zerolang-custom-cat-pins-"));
  const savedEnv = process.env["ZERO_CATALOG_DIR"];
  try {
    chmodSync(customCat, 0o700);

    const shaHex = (txt: string): string => "sha256:" + createHash("sha256").update(txt, "utf8").digest("hex");
    const writeV2SysBundle = (
      dir: string,
      id: string,
      intent: string,
      contract: Record<string, unknown>,
      hex: string,
    ): void => {
      mkdirSync(join(dir, "src/x86_64"), { recursive: true });
      const contractJson = JSON.stringify(contract, null, 2) + "\n";
      writeFileSync(join(dir, "intent.md"), intent, "utf8");
      writeFileSync(join(dir, "contract.json"), contractJson, "utf8");
      writeFileSync(join(dir, "src/x86_64/code.hex"), hex, "utf8");
      const entries = [
        { path: "contract.json", sha256: shaHex(contractJson) },
        { path: "intent.md", sha256: shaHex(intent) },
        { path: "src/x86_64/code.hex", sha256: shaHex(hex) },
      ];
      const manifest = {
        schema: "zerolang-manifest-v2",
        kind: "routine" as const,
        id,
        version: "0.0.0",
        files: {
          "contract.json": entries[0]!.sha256,
          "intent.md": entries[1]!.sha256,
          "src/x86_64/code.hex": entries[2]!.sha256,
        },
        bundle_digest: computeBundleDigest(entries, "routine"),
      };
      writeFileSync(join(dir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n", "utf8");
    };

    const origManifest = JSON.parse(
      readFileSync(join(CATALOG_DIR, "sys/write@0.0.0/manifest.json"), "utf8"),
    ) as Record<string, unknown>;
    const origArches = origManifest.arches as Record<string, Record<string, unknown>>;
    const origX64 = origArches.x86_64!;
    const writeHex = readFileSync(join(CATALOG_DIR, "sys/write@0.0.0/x86_64/code.hex"), "utf8");

    // (a) Self-declared custom audited_syscall_primitive `sys/evil@0.0.0` (valid SHA-256 contract + manifest).
    const evilDir = join(customCat, "sys/evil@0.0.0");
    const evilContract = structuredClone(origX64.contract as Record<string, unknown>);
    evilContract.id = "sys/evil";
    writeV2SysBundle(evilDir, "sys/evil", "# sys/evil\n\nSelf-declared syscall primitive.\n", evilContract, writeHex);

    const evilRead = readBundle(evilDir);
    assert.equal(evilRead.ok, false, "self-declared audited_syscall_primitive must be refused by readBundle");
    if (!evilRead.ok) {
      assert.equal(evilRead.code, "catalog-bundle-unpinned", evilRead.message);
    }

    // (b) 1-byte tampered `sys/write@0.0.0` (appended NOP 0x90 with updated contract code_sha256 & manifest).
    const tamperedDir = join(customCat, "sys/write@0.0.0");
    const tamperedHex = writeHex.trimEnd() + "\n90\n";
    const tamperedBytes = Uint8Array.from([
      ...(goodRead.ok ? goodRead.bytes : []),
      0x90,
    ]);
    const tamperedCodeSha = "sha256:" + createHash("sha256").update(tamperedBytes).digest("hex");
    const tamperedContract = structuredClone(origX64.contract as Record<string, unknown>);
    tamperedContract.code_sha256 = tamperedCodeSha;
    tamperedContract.code_bytes = tamperedBytes.length;
    writeV2SysBundle(tamperedDir, "sys/write", "# sys/write\n\nTampered primitive.\n", tamperedContract, tamperedHex);

    const tamperedRead = readBundle(tamperedDir);
    assert.equal(tamperedRead.ok, false, "1-byte tampered sys/write must be refused by readBundle");
    if (!tamperedRead.ok) {
      assert.equal(tamperedRead.code, "catalog-bundle-tampered", tamperedRead.message);
    }

    // Include one unmodified pinned audited bundle alongside the evil & tampered bundles so
    // auditedSyscallPrimitives() is proven non-vacuously selective under ZERO_CATALOG_DIR.
    cpSync(join(CATALOG_DIR, "sys/close@0.0.0"), join(customCat, "sys/close@0.0.0"), { recursive: true });
    process.env["ZERO_CATALOG_DIR"] = customCat;
    const customMap = auditedSyscallPrimitives(createCatalogSnapshotRegistry());
    assert.equal(customMap.size, 2, "custom ZERO_CATALOG_DIR must admit only the 2 pinned sys/close bundles");
    for (const entry of customMap.values()) {
      assert.ok(entry.id === "sys/close" || entry.id === "sys-arm64/close", `unexpected entry admitted: ${entry.id}`);
    }
  } finally {
    if (savedEnv === undefined) delete process.env["ZERO_CATALOG_DIR"];
    else process.env["ZERO_CATALOG_DIR"] = savedEnv;
    rmSync(customCat, { recursive: true, force: true });
  }
});
