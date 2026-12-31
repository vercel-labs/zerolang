import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";

import { type RoutineContract } from "../src/catalog/schema.ts";
import { sha256Buffer, validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle, verifyContractBytes } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { qualifyCatalogBundle } from "../src/xplat/index.ts";
import { ROOT, readCatalogContract } from "./harness.ts";

const PR03_BUNDLES = [
  "catalog/img/row_dirty_mask64@0.0.0",
  "catalog/geom/mesh_tangents_accum@0.0.0",
  "catalog/geom/mesh_tangents_ortho@0.0.0",
] as const;

describe("Phase 0 PR-03: x86_64 ports closing all remaining x86_64-missing media routines", () => {
  it("validates 3-arch manifests, statically verifies x86_64, and qualifies for xplat", () => {
    for (const rel of PR03_BUNDLES) {
      const rootDir = join(ROOT, rel);
      const valRoot = validateBundleDir(rootDir);
      assert.equal(valRoot.ok, true, `${rel} root validate: ${valRoot.errors.join("; ")}`);

      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const archDir = join(rootDir, arch);
        const valArch = validateBundleDir(archDir);
        assert.equal(valArch.ok, true, `${rel}/${arch} validate: ${valArch.errors.join("; ")}`);
        const verArch = verifyCatalogBundle(archDir, true);
        assert.equal(verArch.ok, true, `${rel}/${arch} verify: ${verArch.code}: ${verArch.message} at ${String(verArch.offset)}`);
        assert.equal(verArch.cases?.failed ?? 0, 0, `${rel}/${arch} cases: ${JSON.stringify(verArch.cases)}`);
      }

      const qual = qualifyCatalogBundle(join(rootDir, "x86_64"), join(ROOT, "catalog"));
      assert.equal(qual.status, "qualified", `${rel}/x86_64 xplat: ${qual.reason_code}: ${qual.reason_message}`);
    }
  });

  it("negative: fails closed on shrunk output span, removed OOB index guard, and tampered code bytes", () => {
    // 1. Shrunk tan_bitan_out span on mesh_tangents_accum/x86_64 -> illegal-memory-access
    const accumDir = join(ROOT, "catalog/geom/mesh_tangents_accum@0.0.0/x86_64");
    const accumHex = parseHexInput(readFileSync(join(accumDir, "code.hex"), "utf8"));
    assert.equal(accumHex.ok, true);
    if (!accumHex.ok) return;

    const accumShrunk = readCatalogContract<RoutineContract>(accumDir);
    (accumShrunk.abi.params[3] as unknown as { span_bytes: unknown }).span_bytes = {
      op: "mul",
      a: { op: "param", reg: "r8" },
      b: { op: "const", value: 16 },
    };
    const rShrunk = verifyContractBytes(accumShrunk, accumHex.bytes);
    assert.equal(rShrunk.ok, false);
    assert.equal(rShrunk.code, "illegal-memory-access");

    // 2. Removed i0 >= n_verts OOB guard (`007a: 0f 83 a7 02 00 00` -> 6x nop) -> illegal-memory-access
    const accumOrig = readCatalogContract<RoutineContract>(accumDir);
    const patched = [...accumHex.bytes];
    assert.equal(patched[0x7a], 0x0f);
    assert.equal(patched[0x7b], 0x83);
    for (let k = 0; k < 6; k++) patched[0x7a + k] = 0x90;
    (accumOrig as unknown as { code_sha256: string }).code_sha256 = sha256Buffer(Buffer.from(patched));
    const rGuard = verifyContractBytes(accumOrig, patched);
    assert.equal(rGuard.ok, false);
    assert.equal(rGuard.code, "illegal-memory-access");

    // 3. Shrunk tangents_out span on mesh_tangents_ortho/x86_64 -> illegal-memory-access
    const orthoDir = join(ROOT, "catalog/geom/mesh_tangents_ortho@0.0.0/x86_64");
    const orthoHex = parseHexInput(readFileSync(join(orthoDir, "code.hex"), "utf8"));
    assert.equal(orthoHex.ok, true);
    if (!orthoHex.ok) return;

    const orthoShrunk = readCatalogContract<RoutineContract>(orthoDir);
    (orthoShrunk.abi.params[2] as unknown as { span_bytes: unknown }).span_bytes = {
      op: "mul",
      a: { op: "param", reg: "rcx" },
      b: { op: "const", value: 12 },
    };
    const rOrtho = verifyContractBytes(orthoShrunk, orthoHex.bytes);
    assert.equal(rOrtho.ok, false);
    assert.equal(rOrtho.code, "illegal-memory-access");

    // 4. Tampered code byte on img/row_dirty_mask64/x86_64 fails digest check
    const rdmDir = join(ROOT, "catalog/img/row_dirty_mask64@0.0.0/x86_64");
    const rdmHex = parseHexInput(readFileSync(join(rdmDir, "code.hex"), "utf8"));
    assert.equal(rdmHex.ok, true);
    if (!rdmHex.ok) return;
    const rdmContract = readCatalogContract<RoutineContract>(rdmDir);
    const badRdm = [...rdmHex.bytes];
    badRdm[badRdm.length - 2] = (badRdm[badRdm.length - 2] ?? 0) ^ 0x01;
    const rTamper = verifyContractBytes(rdmContract, badRdm);
    assert.equal(rTamper.ok, false);
  });
});
