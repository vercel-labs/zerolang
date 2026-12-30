import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

const NEW_IMG_WASM = [
  "aa_resolve@0.0.0",
  "bgr24_to_rgb24@0.0.0",
  "bgra32_to_rgba32@0.0.0",
  "bmp_infohdr_parse@0.0.0",
  "box_downsample2x_rgb8@0.0.0",
  "denoise_atrous@0.0.1",
  "exr_header_magic_parse@0.0.0",
  "fmt_ppm_header@0.0.0",
  "gif_lsd_parse@0.0.0",
  "jpeg_dequant_i16@0.0.0",
  "jpeg_sof0_parse@0.0.0",
  "linear_to_srgb@0.0.0",
  "qoi_header_encode@0.0.0",
  "qoi_header_parse@0.0.0",
  "qoi_op_decode_rgba@0.0.0",
  "qoi_pixel_hash@0.0.0",
  "rgb8_to_rgba8@0.0.0",
  "rgb8_to_ycbcr@0.0.0",
  "rgba8_alpha_over@0.0.0",
  "rgba8_to_rgb8@0.0.0",
  "rgbe_to_rgb16_exp@0.0.0",
  "row_dirty_mask64@0.0.0",
  "sse_u8@0.0.0",
  "tga_header_parse@0.0.0",
  "tonemap_agx@0.0.0",
  "webp_vp8x_parse@0.0.0",
  "write_png_stored@0.0.0",
  "write_png_stream@0.0.0",
  "ycbcr_to_rgb8@0.0.0",
] as const;

test("all 29 newly ported img wasm32 bundles validate, statically verify, and execute public cases", () => {
  for (const routine of NEW_IMG_WASM) {
    const dir = join(ROOT, "catalog", "img", routine);
    const v = validateBundleDir(dir);
    assert.equal(v.ok, true, `${routine} validateBundleDir failed: ${JSON.stringify(v.errors)}`);

    const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
      arches: Record<string, unknown>;
    };
    assert.ok(manifest.arches.wasm32, `${routine} missing wasm32 arch`);

    const ver = verifyCatalogBundle(join(dir, "wasm32"), true);
    assert.equal(
      ver.ok,
      true,
      `${routine}/wasm32 verifyCatalogBundle failed: ${ver.code ?? ""} ${ver.message ?? ""}`,
    );
    assert.ok(ver.cases !== undefined && ver.cases !== null, `${routine}/wasm32 missing cases`);
    assert.equal(ver.cases.failed, 0, `${routine}/wasm32 had failing cases`);
    assert.ok(ver.cases.executed > 0, `${routine}/wasm32 executed 0 cases`);
    assert.equal(ver.cases.skipped, 0, `${routine}/wasm32 had skipped cases`);
  }
});

test("img wasm32 negative tamper check fails digest verification", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-img-wasm-tamper-"));
  try {
    const copy = join(tmp, "write_png_stored@0.0.0");
    cpSync(join(ROOT, "catalog", "img", "write_png_stored@0.0.0"), copy, { recursive: true });
    const hexPath = join(copy, "wasm32", "code.hex");
    const orig = readFileSync(hexPath, "utf8");
    writeFileSync(hexPath, orig.replace("0000: 00 61 73 6d", "0000: 00 61 73 6e"));
    const v = validateBundleDir(copy);
    assert.equal(v.ok, false, "tampered wasm32/code.hex must fail digest verification");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
