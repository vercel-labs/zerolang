import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { sha256Buffer, validateBundleDir } from "../src/catalog/validate.ts";
import { type RoutineContract } from "../src/catalog/schema.ts";
import { verifyCatalogBundle, verifyContractBytes } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { readCatalogContract } from "./harness.ts";

const ROOT = process.cwd();
const DIR = join(ROOT, "catalog/geom/mesh_smooth_normals@0.0.0/x86_64");

test("geom/mesh_smooth_normals validates, verifies, and passes live guest-exec cases", () => {
  const val = validateBundleDir(DIR);
  assert.equal(val.ok, true, val.message);
  const ver = verifyCatalogBundle(DIR);
  assert.equal(ver.ok, true, ver.message);
  assert.equal(ver.cases?.failed ?? 0, 0);
});

test("negative: geom/mesh_smooth_normals fails closed when normals_out span shrinks or index guard is removed", () => {
  const hex = parseHexInput(readFileSync(join(DIR, "code.hex"), "utf8"));
  assert.equal(hex.ok, true);
  if (!hex.ok) throw new Error("hex parse failed");

  const shrunk = readCatalogContract<RoutineContract>(DIR);
  (shrunk.abi.params[2] as unknown as { span_bytes: unknown }).span_bytes = { op: "mul", a: { op: "param", reg: "rcx" }, b: { op: "const", value: 8 } };
  const rShrunk = verifyContractBytes(shrunk, hex.bytes);
  assert.equal(rShrunk.ok, false);
  assert.equal(rShrunk.code, "illegal-memory-access");

  const orig = readCatalogContract<RoutineContract>(DIR);
  const patched = [...hex.bytes];
  assert.equal(patched[0x86], 0x0f);
  assert.equal(patched[0x87], 0x83);
  for (let i = 0x86; i < 0x8c; i++) patched[i] = 0x90;
  (orig as unknown as { code_sha256: string }).code_sha256 = sha256Buffer(Buffer.from(patched));
  const rPatched = verifyContractBytes(orig, patched);
  assert.equal(rPatched.ok, false);
  assert.equal(rPatched.code, "illegal-memory-access");
});
