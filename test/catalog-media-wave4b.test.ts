import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { resolveCatalogBundleDir, resolveV3BundleContext } from "../src/catalog/layout.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { DEFAULT_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { ROOT } from "./harness.ts";

const CATALOG_DIR = join(ROOT, "catalog");

const WAVE4B_ROUTINES: readonly (readonly [string, string])[] = [
  ["mesh3d", "gltf_accessor_stride"],
  ["mesh3d", "glb_header_chunk_parse"],
  ["mesh3d", "stl_classify_and_count"],
  ["mesh3d", "obj_line_classify"],
  ["mesh3d", "obj_face_triplet_parse"],
  ["mesh3d", "ply_header_parse"],
  ["mesh3d", "mikktspace_tri_tangent"],
  ["tex", "ktx2_header_parse"],
  ["tex", "dds_header_parse"],
  ["tex", "mipmap_box2x_rgba8"],
  ["tex", "sample_bilinear_rgba8"],
  ["tex", "sample_trilinear_aniso_rgba8"],
  ["tex", "bc67_mode_decode"],
  ["tex", "bc12345_block_decode"],
  ["tex", "height_to_normal_rgba8"],
  ["tex", "bake_uv_tri_raster"],
  ["mat", "pbr_layer_blend"],
  ["mat", "proc_perlin_fbm_2d"],
  ["mat", "proc_simplex_worley_2d"],
  ["vdb", "openvdb_header_parse"],
  ["vdb", "nanovdb_grid_read"],
];

function isHostUnavailable(error: string): boolean {
  return (
    error === "guest-exec-missing" ||
    error === "guest-build" ||
    error === "arch-mismatch" ||
    error === "namespaces-unavailable" ||
    error === "isolation-unavailable" ||
    error === "guest-spawn" ||
    error === "guest-nonsense" ||
    error === "wsl-missing" ||
    error === "wsl-no-distribution" ||
    error === "wsl-not-wsl2"
  );
}

let cachedX64Probe: { available: boolean; reason: string } | null = null;

function probeNativeX64Guest(): { available: boolean; reason: string } {
  if (cachedX64Probe !== null) return cachedX64Probe;
  const reply = runGuest({
    code: Uint8Array.from([0x31, 0xc0, 0xc3]),
    stdin: new Uint8Array(0),
    limits: DEFAULT_LIMITS,
    maxInput: 4096,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: "linux-x86_64",
  });
  if (reply.error === "" && reply.run.outcome === "returned") {
    cachedX64Probe = { available: true, reason: "" };
  } else if (isHostUnavailable(reply.error)) {
    cachedX64Probe = { available: false, reason: `native x86-64 guest-exec unavailable: ${reply.error}` };
  } else {
    assert.fail(`unexpected x86-64 guest probe error: ${reply.error}: ${reply.detail}`);
  }
  return cachedX64Probe;
}

type NativeCaseFile = {
  schema: string;
  cases: {
    name: string;
    returns: Record<string, number | string>;
    post?: Record<string, string>;
  }[];
};

type WasmCaseFile = {
  schema: string;
  cases: {
    name: string;
    steps: { args: string[]; expected: string }[];
    mem_checks?: { offset: number; hex: string }[];
  }[];
};

function parseExpectedBigInt(val: number | string): bigint {
  if (typeof val === "number") return BigInt(val);
  const colon = val.indexOf(":");
  if (colon >= 0) return BigInt(val.slice(colon + 1));
  return BigInt(val);
}

test("wave 4b: all 21 routines ship valid v3 single-manifest bundles across x86_64, arm64, and wasm32", () => {
  for (const [area, name] of WAVE4B_ROUTINES) {
    const rootDir = join(CATALOG_DIR, area, `${name}@0.0.0`);
    assert.equal(existsSync(join(rootDir, "manifest.json")), true, `missing root manifest for ${area}/${name}`);
    assert.equal(existsSync(join(rootDir, "intent.md")), true, `missing intent.md for ${area}/${name}`);
    assert.equal(existsSync(join(rootDir, "tests", "public.json")), true, `missing tests/public.json for ${area}/${name}`);
    assert.equal(existsSync(join(rootDir, "wasm32", "tests", "public.json")), true, `missing wasm32/tests/public.json for ${area}/${name}`);

    const idPairs: readonly (readonly [string, string])[] = [
      [`${area}/${name}`, "x86_64"],
      [`${area}-arm64/${name}`, "arm64"],
      [`${area}-wasm/${name}`, "wasm32"],
    ];
    for (const [id, arch] of idPairs) {
      const resolved = resolveCatalogBundleDir(CATALOG_DIR, id, "0.0.0");
      const expectedDir = join(rootDir, arch);
      assert.equal(resolved, expectedDir, `resolveCatalogBundleDir(${id}@0.0.0)`);
      const v3 = resolveV3BundleContext(expectedDir);
      assert.ok(v3 !== null, `${id}@0.0.0 must resolve as v3`);
      assert.equal(existsSync(join(expectedDir, "code.hex")), true, `${id} missing code.hex`);
      assert.equal(existsSync(join(expectedDir, "manifest.json")), false, `${id} must not duplicate manifest.json`);
      const val = validateBundleDir(expectedDir);
      assert.equal(val.ok, true, `${id} validateBundleDir failed: ${val.message}`);
    }
  }
});

test("wave 4b: all 21 routines verify and pass live cross-arch cases with identical expected outputs", () => {
  const x64Probe = probeNativeX64Guest();
  let verifiedCount = 0;
  let totalCasesExecuted = 0;

  for (const [area, name] of WAVE4B_ROUTINES) {
    const rootDir = join(CATALOG_DIR, area, `${name}@0.0.0`);

    // Verify native vs wasm32 test case parity (names, expected return values, and post-image hexes agree)
    const nativeCases = JSON.parse(readFileSync(join(rootDir, "tests", "public.json"), "utf8")) as NativeCaseFile;
    const wasmCases = JSON.parse(readFileSync(join(rootDir, "wasm32", "tests", "public.json"), "utf8")) as WasmCaseFile;
    assert.equal(nativeCases.cases.length, wasmCases.cases.length, `${area}/${name} case count mismatch`);
    for (let i = 0; i < nativeCases.cases.length; i++) {
      const nc = nativeCases.cases[i]!;
      const wc = wasmCases.cases[i]!;
      assert.equal(nc.name, wc.name, `${area}/${name} case ${i} name mismatch`);
      const nRetVals = Object.values(nc.returns);
      assert.equal(nRetVals.length, 1);
      assert.equal(
        parseExpectedBigInt(nRetVals[0]!),
        parseExpectedBigInt(wc.steps[0]!.expected),
        `${area}/${name} case ${nc.name} expected return mismatch between native and wasm32`,
      );
      if (nc.post !== undefined) {
        const nHexes = Object.values(nc.post);
        const wHexes = (wc.mem_checks ?? []).map((m) => m.hex);
        assert.deepEqual(wHexes, nHexes, `${area}/${name} case ${nc.name} expected post-buffer mismatch`);
      }
    }

    // Static verification + live case execution on x86_64, arm64, and wasm32
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const runCases = arch !== "x86_64" || x64Probe.available;
      const rep = verifyCatalogBundle(join(rootDir, arch), runCases);
      assert.equal(rep.ok, true, `${area}/${name} (${arch}) verify failed: [${rep.code}] ${rep.message}`);
      verifiedCount += 1;
      if (runCases) {
        const cases = rep.cases;
        assert.ok(cases !== undefined && cases !== null, `${area}/${name} (${arch}) missing case report`);
        assert.equal(cases.executed, nativeCases.cases.length, `${area}/${name} (${arch}) expected ${nativeCases.cases.length} executed cases`);
        assert.equal(cases.failed, 0, `${area}/${name} (${arch}) had failed cases`);
        totalCasesExecuted += cases.executed;
      }
    }
  }

  assert.equal(verifiedCount, WAVE4B_ROUTINES.length * 3);
  assert.ok(totalCasesExecuted >= WAVE4B_ROUTINES.length * 2 * 3);
});
