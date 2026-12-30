import assert from "node:assert/strict";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { resolveCatalogBundleDir, resolveV3BundleContext } from "../src/catalog/layout.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { DEFAULT_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { ROOT } from "./harness.ts";

const CATALOG_DIR = join(ROOT, "catalog");

const WAVE5A_ROUTINES: readonly (readonly [string, string])[] = [
  ["img", "unsharp_mask_u8"],
  ["img", "blur_gaussian_1d_u8"],
  ["img", "blur_box_1d_u8"],
  ["img", "blur_directional_u8"],
  ["img", "blur_radial_u8"],
  ["img", "blur_motion_u8"],
  ["img", "glow_bloom_rgb8"],
  ["img", "film_grain_rgb8"],
  ["img", "halation_rgb8"],
  ["img", "vignette_rgb8"],
  ["img", "chromatic_aberration_rgb8"],
  ["img", "pixelate_mosaic_rgb8"],
  ["img", "lens_distort_bc_f32"],
  ["img", "lens_undistort_bc_f32"],
  ["img", "displace_map_rgb8"],
  ["img", "glitch_scanline_rgb8"],
  ["img", "upscale_bicubic_1d_u8"],
  ["img", "upscale_lanczos3_1d_u8"],
  ["color", "curve_eval_u8"],
  ["color", "white_balance_rgb8"],
  ["color", "cube_lut_parse"],
  ["color", "lut3d_tetrahedral_u8"],
  ["color", "wheels_lgg_f32"],
  ["color", "hlg_eotf_f32"],
  ["color", "hlg_oetf_f32"],
  ["color", "pq_eotf_f32"],
  ["color", "pq_oetf_f32"],
  ["color", "cs_matrix_f32"],
  ["color", "gamut_map_f32"],
  ["color", "hsl_qualifier_rgb8"],
  ["color", "histogram_rgb8"],
  ["color", "waveform_luma_rgb8"],
  ["color", "vectorscope_cbcr_rgb8"],
  ["color", "rgb_parade_rgb8"],
];

interface NativePublicCase {
  name: string;
  returns?: Record<string, number>;
  post?: Record<string, string>;
}

interface WasmPublicCase {
  name: string;
  steps: { args: string[]; expected: string }[];
  mem_checks?: { offset: number; hex: string }[];
}

function isX64GuestAvailable(): boolean {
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
  return reply.error === "" && reply.run.outcome === "returned";
}

test("Wave 5a catalog bundles: all 34 routines (102 arch bundles) resolve, validate, verify, and agree bit-for-bit across x86-64, arm64, and wasm32", () => {
  const x64Available = isX64GuestAvailable();

  for (const [area, name] of WAVE5A_ROUTINES) {
    const bundleRoot = join(CATALOG_DIR, area, `${name}@0.0.0`);
    assert.equal(existsSync(join(bundleRoot, "manifest.json")), true, `missing root manifest for ${area}/${name}`);
    assert.equal(existsSync(join(bundleRoot, "intent.md")), true, `missing intent.md for ${area}/${name}`);
    assert.equal(existsSync(join(bundleRoot, "tests", "public.json")), true, `missing tests/public.json for ${area}/${name}`);
    assert.equal(existsSync(join(bundleRoot, "wasm32", "tests", "public.json")), true, `missing wasm32/tests/public.json for ${area}/${name}`);

    const rootVal = validateBundleDir(bundleRoot);
    assert.equal(rootVal.ok, true, `${area}/${name} root validate failed: ${rootVal.message}`);

    const archIds: readonly (readonly [string, string])[] = [
      ["x86_64", `${area}/${name}`],
      ["arm64", `${area}-arm64/${name}`],
      ["wasm32", `${area}-wasm/${name}`],
    ];

    for (const [archDirName, id] of archIds) {
      const resolved = resolveCatalogBundleDir(CATALOG_DIR, id, "0.0.0");
      const expectedDir = join(bundleRoot, archDirName);
      assert.equal(resolved, expectedDir, `resolveCatalogBundleDir(${id}@0.0.0)`);

      const v3 = resolveV3BundleContext(expectedDir);
      assert.ok(v3 !== null, `${id} must use zerolang-manifest-v3`);

      const val = validateBundleDir(expectedDir);
      assert.equal(val.ok, true, `${id} validate failed: ${val.message}`);

      const runCases = archDirName === "x86_64" ? x64Available : true;
      const ver = verifyCatalogBundle(expectedDir, runCases);
      assert.equal(ver.ok, true, `${id} verify failed: ${ver.message}`);
      if (runCases) {
        assert.ok(ver.cases !== undefined && ver.cases !== null && ver.cases.executed > 0, `${id} executed zero cases`);
        assert.equal(ver.cases.failed, 0, `${id} had failing cases`);
      }
    }

    // Cross-arch test agreement: native (x86-64 + arm64) and wasm32 cases match in name, return code, and output bytes.
    const nativeSuite = JSON.parse(readFileSync(join(bundleRoot, "tests", "public.json"), "utf8")) as {
      cases: NativePublicCase[];
    };
    const wasmSuite = JSON.parse(readFileSync(join(bundleRoot, "wasm32", "tests", "public.json"), "utf8")) as {
      cases: WasmPublicCase[];
    };
    assert.equal(
      wasmSuite.cases.length,
      nativeSuite.cases.length,
      `${area}/${name}: native and wasm32 case counts must match`,
    );

    for (let i = 0; i < nativeSuite.cases.length; i++) {
      const nc = nativeSuite.cases[i]!;
      const wc = wasmSuite.cases[i]!;
      assert.equal(wc.name, nc.name, `${area}/${name}: case #${String(i)} name mismatch`);

      const nativeRc = nc.returns ? Object.values(nc.returns)[0] : 0;
      const wasmExpected = wc.steps[0]?.expected ?? "";
      assert.equal(
        wasmExpected,
        `i32:${String(nativeRc)}`,
        `${area}/${name} case ${nc.name}: return code mismatch (native=${String(nativeRc)}, wasm=${wasmExpected})`,
      );

      const postValues = nc.post ? Object.values(nc.post).filter((hex) => hex.length > 0) : [];
      const wasmChecks = (wc.mem_checks ?? []).map((chk) => chk.hex);
      assert.equal(
        wasmChecks.length,
        postValues.length,
        `${area}/${name} case ${nc.name}: output buffer count mismatch`,
      );
      for (let j = 0; j < postValues.length; j++) {
        assert.equal(
          wasmChecks[j]!.toLowerCase(),
          postValues[j]!.toLowerCase(),
          `${area}/${name} case ${nc.name}: output buffer #${String(j)} mismatch between native and wasm32`,
        );
      }
    }
  }
});

test("Wave 5a negative control: tampering with a sealed code.hex fails validation closed", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-w5a-neg-"));
  try {
    const srcRoot = join(CATALOG_DIR, "color", "pq_eotf_f32@0.0.0");
    const dstRoot = join(tmp, "color", "pq_eotf_f32@0.0.0");
    mkdirSync(join(tmp, "color"), { recursive: true });
    cpSync(srcRoot, dstRoot, { recursive: true });
    assert.equal(validateBundleDir(join(dstRoot, "x86_64")).ok, true);

    const hexPath = join(dstRoot, "x86_64", "code.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n90 ; nop tamper\n", "utf8");
    const tampered = validateBundleDir(join(dstRoot, "x86_64"));
    assert.equal(tampered.ok, false, "tampered code.hex must fail validation closed");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
