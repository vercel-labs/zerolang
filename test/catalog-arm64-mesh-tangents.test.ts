import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { sha256Buffer, validateBundleDir } from "../src/catalog/validate.ts";
import { type RoutineContract } from "../src/catalog/schema.ts";
import { verifyCatalogBundle, verifyContractBytes } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { qualifyCatalogBundle } from "../src/xplat/index.ts";
import { ROOT, readCatalogContract } from "./harness.ts";

const ACCUM_DIR = join(ROOT, "catalog/geom/mesh_tangents_accum@0.0.0/arm64");
const ORTHO_DIR = join(ROOT, "catalog/geom/mesh_tangents_ortho@0.0.0/arm64");

test("geom-arm64/mesh_tangents_{accum,ortho} validate, verify, pass emulator cases, and qualify for xplat", () => {
  for (const [dir, expectedCases] of [
    [ACCUM_DIR, 3],
    [ORTHO_DIR, 1],
  ] as const) {
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, val.errors.join("; "));

    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${dir}: ${ver.code}: ${ver.message} at ${ver.offset}`);
    assert.equal(ver.cases?.failed ?? 0, 0, JSON.stringify(ver.cases));
    assert.equal(ver.cases?.executed ?? 0, expectedCases);

    const qual = qualifyCatalogBundle(dir, join(ROOT, "catalog"));
    assert.equal(qual.status, "qualified", `${dir}: ${qual.reason_code}: ${qual.reason_message}`);
    assert.deepEqual(qual.portable_targets, ["linux-aarch64", "darwin-aarch64", "win32-aarch64"]);
  }
});

test("negative: geom-arm64/mesh_tangents_{accum,ortho} fail closed when output span shrinks or index guard is removed", () => {
  const accumHex = parseHexInput(readFileSync(join(ACCUM_DIR, "code.hex"), "utf8"));
  assert.equal(accumHex.ok, true);
  if (!accumHex.ok) return;

  const accumShrunk = readCatalogContract<RoutineContract>(ACCUM_DIR);
  (accumShrunk.abi.params[3] as unknown as { span_bytes: unknown }).span_bytes = { op: "mul", a: { op: "param", reg: "x4" }, b: { op: "const", value: 16 } };
  const r1 = verifyContractBytes(accumShrunk, accumHex.bytes);
  assert.equal(r1.ok, false);
  assert.equal(r1.code, "illegal-memory-access");

  const accumOrig = readCatalogContract<RoutineContract>(ACCUM_DIR);
  const patched = [...accumHex.bytes];
  // Replace `00b4: 22 30 00 54 ; b.hs #1540` with `nop` (`1f 20 03 d5`).
  assert.equal(patched[0xb4], 0x22);
  assert.equal(patched[0xb7], 0x54);
  patched[0xb4] = 0x1f;
  patched[0xb5] = 0x20;
  patched[0xb6] = 0x03;
  patched[0xb7] = 0xd5;
  (accumOrig as unknown as { code_sha256: string }).code_sha256 = sha256Buffer(Buffer.from(patched));
  const r2 = verifyContractBytes(accumOrig, patched);
  assert.equal(r2.ok, false);
  assert.equal(r2.code, "illegal-memory-access");

  const orthoHex = parseHexInput(readFileSync(join(ORTHO_DIR, "code.hex"), "utf8"));
  assert.equal(orthoHex.ok, true);
  if (!orthoHex.ok) return;
  const orthoShrunk = readCatalogContract<RoutineContract>(ORTHO_DIR);
  (orthoShrunk.abi.params[2] as unknown as { span_bytes: unknown }).span_bytes = { op: "mul", a: { op: "param", reg: "x3" }, b: { op: "const", value: 12 } };
  const r3 = verifyContractBytes(orthoShrunk, orthoHex.bytes);
  assert.equal(r3.ok, false);
  assert.equal(r3.code, "illegal-memory-access");
});
