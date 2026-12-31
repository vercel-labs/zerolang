import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  VAL_I32,
  callExport,
  decodeWasmModule,
  f32BitsVal,
  i32Val,
  instantiateModule,
} from "../src/wasm/interp/index.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const BVH_REFS = [
  "geom-wasm/bvh_traverse@0.0.0",
  "geom-wasm/grid_traverse@0.0.0",
  "geom-wasm/ray_heightfield@0.0.0",
  "geom-wasm/bvh_build_sah@0.0.1",
] as const;

test("all 4 geom ray/BVH wasm32 bundles validate, verify live, and bring catalog/geom/ to 100% wasm32 parity", () => {
  for (const ref of BVH_REFS) {
    const dir = resolveCatalogRef(ref);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${ref} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${ref} verify failed: ${ver.ok ? "" : ver.message}`);
    assert.equal(ver.cases?.failed ?? 0, 0, `${ref} had failing cases`);
    assert.ok((ver.cases?.executed ?? 0) >= 3, `${ref} expected >= 3 executed wasm cases`);
  }

  // Assert 100% wasm32 parity across all catalog/geom/ bundles
  const geomDir = join("catalog", "geom");
  const entries = readdirSync(geomDir).filter((e) => e.includes("@"));
  assert.ok(entries.length >= 40, `expected >= 40 geom bundles, got ${entries.length}`);
  for (const entry of entries) {
    const wasmDir = join(geomDir, entry, "wasm32");
    const val = validateBundleDir(wasmDir);
    assert.equal(val.ok, true, `geom/${entry}/wasm32 missing or invalid`);
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `xplat-qualify failed`);
});

test("composed wasm32 bvh_build_sah -> bvh_traverse builds a multi-node SAH BVH over 4 triangles and traces hits/misses", () => {
  const loadInst = (dir: string) => {
    const parsed = parseHexInput(readFileSync(join(dir, "wasm32", "code.hex"), "utf8"));
    assert.equal(parsed.ok, true);
    const decoded = decodeWasmModule(Uint8Array.from(parsed.bytes));
    assert.equal(decoded.ok, true);
    const inst = instantiateModule(decoded.module);
    assert.equal(inst.ok, true);
    return inst.instance;
  };

  const builder = loadInst(join("catalog", "geom", "bvh_build_sah@0.0.1"));
  const tracer = loadInst(join("catalog", "geom", "bvh_traverse@0.0.0"));

  // Build 4 well-separated XY triangles at x = 0, 10, 20, 30 (z = 0)
  const trisOff = 0x100;
  const nodesOff = 0x400;
  const scratchOff = 0x800;
  const bMem = builder.memories[0]!.bytes;
  const bView = new DataView(bMem.buffer, bMem.byteOffset, bMem.byteLength);
  const xs = [0, 10, 20, 30];
  for (let i = 0; i < xs.length; i++) {
    const off = trisOff + i * 48;
    // v0 = (x, 0, 0), e1 = (1, 0, 0), e2 = (0, 1, 0)
    bView.setFloat32(off + 0, xs[i]!, true);
    bView.setFloat32(off + 16, 1.0, true);
    bView.setFloat32(off + 36, 1.0, true);
  }

  const buildRes = callExport(builder, "bvh_build_sah", [
    i32Val(trisOff),
    i32Val(4),
    i32Val(nodesOff),
    i32Val(scratchOff),
  ]);
  assert.equal(buildRes.status, "returned");
  assert.equal(buildRes.values[0]!.tag, VAL_I32);
  const nNodes = buildRes.values[0]!.a | 0;
  assert.ok(nNodes >= 3, `expected SAH split to produce >= 3 BVH nodes, got ${nNodes}`);

  // Copy built nodes + reordered triangles into tracer's linear memory
  const tMem = tracer.memories[0]!.bytes;
  tMem.set(bMem.subarray(trisOff, trisOff + 4 * 48), trisOff);
  tMem.set(bMem.subarray(nodesOff, nodesOff + nNodes * 32), nodesOff);

  const rayOff = 0x1400;
  const hitOff = 0x1500;
  const stackOff = 0x1600;
  const tView = new DataView(tMem.buffer, tMem.byteOffset, tMem.byteLength);
  const writeRay = (ox: number, oy: number, oz: number) => {
    // dir = (0, 0, 1), inv_dir = (+inf, +inf, 1)
    tView.setFloat32(rayOff + 0, ox, true);
    tView.setFloat32(rayOff + 4, oy, true);
    tView.setFloat32(rayOff + 8, oz, true);
    tView.setFloat32(rayOff + 16, 0.0, true);
    tView.setFloat32(rayOff + 20, 0.0, true);
    tView.setFloat32(rayOff + 24, 1.0, true);
    tView.setFloat32(rayOff + 32, Number.POSITIVE_INFINITY, true);
    tView.setFloat32(rayOff + 36, Number.POSITIVE_INFINITY, true);
    tView.setFloat32(rayOff + 40, 1.0, true);
  };

  // Hit the triangle at x = 20
  writeRay(20.25, 0.25, -2.0);
  const hitRes = callExport(tracer, "bvh_traverse", [
    i32Val(nodesOff),
    i32Val(rayOff),
    i32Val(hitOff),
    i32Val(trisOff),
    i32Val(stackOff),
    i32Val(4),
    f32BitsVal(0x42c80000),
  ]);
  assert.equal(hitRes.status, "returned");
  assert.equal(hitRes.values[0]!.a | 0, 1, "expected hit on x=20 triangle");
  assert.equal(tView.getFloat32(hitOff + 0, true), 2.0, "expected t=2.0");
  assert.equal(tView.getFloat32(hitOff + 24, true), 1.0, "expected normal.z=1.0");

  // Miss between triangles at x = 5.5
  writeRay(5.5, 0.25, -2.0);
  const missRes = callExport(tracer, "bvh_traverse", [
    i32Val(nodesOff),
    i32Val(rayOff),
    i32Val(hitOff),
    i32Val(trisOff),
    i32Val(stackOff),
    i32Val(4),
    f32BitsVal(0x42c80000),
  ]);
  assert.equal(missRes.status, "returned");
  assert.equal(missRes.values[0]!.a | 0, 0, "expected miss at x=5.5");
});
