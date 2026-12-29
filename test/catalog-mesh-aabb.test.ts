import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle, verifyContractBytes } from "../src/catalog/verify.ts";
import { verifyCatalogBundleShadow } from "../src/catalog/verify-ir.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

const ROOT = process.cwd();

test("geom/mesh_aabb and geom-arm64/mesh_aabb validate, verify, and match IR shadow verifier", () => {
  for (const rel of ["catalog/geom/x86_64/mesh_aabb@0.0.0", "catalog/geom/arm64/mesh_aabb@0.0.0"]) {
    const dir = join(ROOT, rel);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${rel} validate failed: ${val.message}`);
    const ver = verifyCatalogBundle(dir);
    assert.equal(ver.ok, true, `${rel} verify failed: ${ver.message}`);
    assert.equal(ver.cases?.failed ?? 0, 0, `${rel} case failures`);
    const shadow = verifyCatalogBundleShadow(dir);
    assert.equal(shadow.oldResult.ok, true, `${rel} old verify failed`);
    assert.equal(shadow.irResult.ok, true, `${rel} IR verify failed`);
    assert.equal(shadow.diff, null, `${rel} shadow diff: ${JSON.stringify(shadow.diff)}`);
  }
});

test("negative: geom/mesh_aabb and geom-arm64/mesh_aabb fail closed when output span shrinks", () => {
  for (const [rel, hexRel, outParamIdx] of [
    ["catalog/geom/x86_64/mesh_aabb@0.0.0", "x86_64/code.hex", 2],
    ["catalog/geom/arm64/mesh_aabb@0.0.0", "aarch64/code.hex", 2],
  ] as const) {
    const dir = join(ROOT, rel);
    const raw = JSON.parse(readFileSync(join(dir, "contract.json"), "utf8"));
    raw.abi.params[outParamIdx].span_bytes = { op: "const", value: 20 };
    const hex = parseHexInput(readFileSync(join(dir, hexRel), "utf8"));
    assert.equal(hex.ok, true);
    if (!hex.ok) throw new Error("hex parse failed");
    const res = verifyContractBytes(raw, hex.bytes);
    assert.equal(res.ok, false, `${rel} should fail closed with 20-byte out_aabb6 span`);
    assert.equal(res.code, "illegal-memory-access");
  }
});
