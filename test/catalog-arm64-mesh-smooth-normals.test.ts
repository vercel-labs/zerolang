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

const DIR = join(ROOT, "catalog/geom/mesh_smooth_normals@0.0.0/arm64");

test("geom-arm64/mesh_smooth_normals validates, verifies, passes emulator cases, and qualifies for xplat", () => {
  const val = validateBundleDir(DIR);
  assert.equal(val.ok, true, val.errors.join("; "));

  const ver = verifyCatalogBundle(DIR, true);
  assert.equal(ver.ok, true, `${ver.code}: ${ver.message} at ${ver.offset}`);
  assert.equal(ver.cases?.failed ?? 0, 0, JSON.stringify(ver.cases));
  assert.equal(ver.cases?.executed ?? 0, 4);

  const qual = qualifyCatalogBundle(DIR, join(ROOT, "catalog"));
  assert.equal(qual.status, "qualified", `${qual.reason_code}: ${qual.reason_message}`);
  assert.deepEqual(qual.portable_targets, ["linux-aarch64", "darwin-aarch64", "win32-aarch64"]);
});

test("negative: geom-arm64/mesh_smooth_normals fails closed when output span shrinks or index guard is removed", () => {
  const hex = parseHexInput(readFileSync(join(DIR, "code.hex"), "utf8"));
  assert.equal(hex.ok, true);
  if (!hex.ok) return;

  const shrunk = readCatalogContract<RoutineContract>(DIR);
  (shrunk.abi.params[2] as unknown as { span_bytes: unknown }).span_bytes = { op: "mul", a: { op: "param", reg: "x3" }, b: { op: "const", value: 8 } };
  const r1 = verifyContractBytes(shrunk, hex.bytes);
  assert.equal(r1.ok, false);
  assert.equal(r1.code, "illegal-memory-access");

  const orig = readCatalogContract<RoutineContract>(DIR);
  const patched = [...hex.bytes];
  // Replace `00a0: 02 2d 00 54 ; b.hs #1440` with `nop` (`1f 20 03 d5`).
  assert.equal(patched[0xa0], 0x02);
  assert.equal(patched[0xa3], 0x54);
  patched[0xa0] = 0x1f;
  patched[0xa1] = 0x20;
  patched[0xa2] = 0x03;
  patched[0xa3] = 0xd5;
  (orig as unknown as { code_sha256: string }).code_sha256 = sha256Buffer(Buffer.from(patched));
  const r2 = verifyContractBytes(orig, patched);
  assert.equal(r2.ok, false);
  assert.equal(r2.code, "illegal-memory-access");
});
