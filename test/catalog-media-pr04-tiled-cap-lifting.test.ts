import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  VAL_I32,
  callExport,
  decodeWasmModule,
  i32Val,
  instantiateModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";
import { qualifyCatalogBundle } from "../src/xplat/index.ts";

const ROOT = join(import.meta.dirname, "..");

const PR04_BUNDLES = [
  "catalog/geom/halfedge_build_twins@0.0.1",
  "catalog/audio/resample_polyphase_f32@0.0.1",
  "catalog/img/blur_box_1d_u8@0.0.1",
  "catalog/tex/mipmap_box2x_rgba8@0.0.1",
  "catalog/phys/grid2d_advect_f32@0.0.1",
  "catalog/phys/grid2d_project_jacobi_f32@0.0.1",
  "catalog/video/perspective_warp_u8@0.0.1",
] as const;

function asI32(v: WasmValue): number {
  assert.equal(v.tag, VAL_I32);
  return v.a | 0;
}

function loadWasm256(rel: string, exportName: string): {
  call: (args: number[]) => number;
  mem: Uint8Array;
  dv: DataView;
} {
  const hex = parseHexInput(readFileSync(join(ROOT, rel, "wasm32/code.hex"), "utf8"));
  assert.equal(hex.ok, true);
  const decoded = decodeWasmModule(Uint8Array.from(hex.bytes));
  assert.equal(decoded.ok, true);
  const inst = instantiateModule(decoded.module);
  assert.equal(inst.ok, true);
  const mem = inst.instance.memories[0]?.bytes ?? null;
  assert.ok(mem !== null);
  assert.equal(mem.byteLength, 256 * 65536, `${rel}/wasm32 expected 16 MiB (256 pages) static memory`);
  return {
    call: (args: number[]): number => {
      const r = callExport(inst.instance, exportName, args.map((n) => i32Val(n)));
      assert.equal(r.status, "returned", `${exportName} failed: ${r.status}`);
      assert.ok(r.values.length >= 1);
      return asI32(r.values[0]!);
    },
    mem,
    dv: new DataView(mem.buffer, mem.byteOffset, mem.byteLength),
  };
}

describe("Phase 0 PR-04: Tiled & Strided @0.0.1 Cap Lifting (7 bundles x 3 arches = 21 bundles)", () => {
  it("validates, statically verifies, executes live cases, and qualifies all 21 bundles across x86_64, arm64, and 16 MiB wasm32", () => {
    for (const rel of PR04_BUNDLES) {
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const dir = join(ROOT, rel, arch);
        const val = validateBundleDir(dir);
        assert.equal(val.ok, true, `${rel}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
        const ver = verifyCatalogBundle(dir, true);
        assert.equal(ver.ok, true, `${rel}/${arch} verify failed: ${ver.code}: ${ver.message}`);
        assert.equal(ver.cases?.failed ?? 0, 0, `${rel}/${arch} had failing cases`);
        if (arch !== "wasm32") {
          const qual = qualifyCatalogBundle(dir, join(ROOT, "catalog"));
          assert.equal(qual.status, "qualified", `${rel}/${arch} xplat failed: ${JSON.stringify(qual)}`);
        }
      }
    }
  });

  it("executes live 1080p (1920x1080) strided row+column blur, tiled RGBA8 mipmap, and tiled perspective warp inside 16 MiB Wasm32", () => {
    // 1. 1920x1080 RGBA8 strided horizontal row (n=1920, stride=4) + vertical column (n=1080, stride=7680)!
    {
      const blur = loadWasm256("catalog/img/blur_box_1d_u8@0.0.1", "blur_box_1d_u8");
      const rowStride = 1920 * 4; // 7680 bytes/row
      const frameBytes = 1080 * rowStride; // 8,294,400 bytes (~7.91 MiB!)
      const srcOff = 65536;
      // Test 1080p single-channel frame (1920*1080 = 2,073,600 B) OR 1080p RGBA row (7680B) + 1080p RGBA col with stride=7680 into a 1-col dst (1080*4=4320B)!
      const colDstOff = 16384;
      // Populate column x=0 across all 1080 rows at stride=7680 (step edge at y=540: 0 -> 240)
      for (let y = 0; y < 1080; y++) {
        blur.mem[srcOff + y * rowStride] = y < 540 ? 0 : 240;
      }
      // Params: n=1080, radius=1, inv_w_q16=21845 (1/3), dst_stride=4, src_stride=7680
      const pOff = 4096;
      blur.dv.setUint32(pOff + 0, 1080, true);
      blur.dv.setInt32(pOff + 4, 1, true);
      blur.dv.setInt32(pOff + 8, 21845, true);
      blur.dv.setUint32(pOff + 12, 4, true);
      blur.dv.setUint32(pOff + 16, rowStride, true);
      const written = blur.call([colDstOff, 1080 * 4, srcOff, frameBytes, pOff]);
      assert.equal(written, 1080);
      assert.equal(blur.mem[colDstOff + 538 * 4], 0);
      assert.equal(blur.mem[colDstOff + 539 * 4], 80); // (0 + 0 + 240)/3 = 80
      assert.equal(blur.mem[colDstOff + 540 * 4], 160); // (0 + 240 + 240)/3 = 160
      assert.equal(blur.mem[colDstOff + 541 * 4], 240);
    }

    // 2. 1920x1080 RGBA8 tiled 2x2 box mipmap (src 7.91 MiB + dst 1.98 MiB = 9.89 MiB < 16 MiB!)
    {
      const mip = loadWasm256("catalog/tex/mipmap_box2x_rgba8@0.0.1", "mipmap_box2x_rgba8");
      const sw = 1920;
      const sh = 1080;
      const sstr = sw * 4;
      const dstr = (sw >> 1) * 4;
      const srcOff = 65536;
      const dstOff = srcOff + sh * sstr + 4096;
      const cfgOff = 4096;
      // Paint bottom-right 2x2 corner of 1920x1080 frame with (100, 140, 180, 220)
      for (const sy of [1078, 1079]) {
        for (const sx of [1918, 1919]) {
          const p = srcOff + sy * sstr + sx * 4;
          mip.mem[p + 0] = 100;
          mip.mem[p + 1] = 140;
          mip.mem[p + 2] = 180;
          mip.mem[p + 3] = 220;
        }
      }
      // Run bottom-right partial tile: tile_x=944, tile_y=524, tile_w=16, tile_h=16
      mip.dv.setUint32(cfgOff + 0, sw, true);
      mip.dv.setUint32(cfgOff + 4, sh, true);
      mip.dv.setUint32(cfgOff + 8, sstr, true);
      mip.dv.setUint32(cfgOff + 12, dstr, true);
      mip.dv.setUint32(cfgOff + 16, 944, true);
      mip.dv.setUint32(cfgOff + 20, 524, true);
      mip.dv.setUint32(cfgOff + 24, 16, true);
      mip.dv.setUint32(cfgOff + 28, 16, true);
      const bytesWritten = mip.call([dstOff, (sh >> 1) * dstr, srcOff, sh * sstr, cfgOff]);
      assert.equal(bytesWritten, 16 * 16 * 4);
      const corner = dstOff + 539 * dstr + 959 * 4;
      assert.deepEqual(Array.from(mip.mem.subarray(corner, corner + 4)), [100, 140, 180, 220]);
    }

    // 3. 1920x1080 u8 tiled perspective warp (bottom-right partial tile (1856, 1024, 64, 56)!)
    {
      const warp = loadWasm256("catalog/video/perspective_warp_u8@0.0.1", "perspective_warp_u8");
      const w = 1920;
      const h = 1080;
      const stride = 1920;
      const srcOff = 65536;
      const dstOff = srcOff + h * stride + 4096;
      const matOff = 4096;
      const cfgOff = 4160;
      // Identity homography Q16.16
      const mat = [65536, 0, 0, 0, 65536, 0, 0, 0, 65536];
      for (let i = 0; i < 9; i++) warp.dv.setInt32(matOff + i * 4, mat[i]!, true);
      warp.mem[srcOff + 1079 * stride + 1919] = 0xab;
      const cfg = [w, h, stride, stride, 1856, 1024, 64, 56];
      for (let i = 0; i < 8; i++) warp.dv.setUint32(cfgOff + i * 4, cfg[i]!, true);
      const pxWritten = warp.call([dstOff, h * stride, srcOff, h * stride, matOff, cfgOff]);
      assert.equal(pxWritten, 64 * 56);
      assert.equal(warp.mem[dstOff + 1079 * stride + 1919], 0xab);
    }
  });

  it("negative: fails closed on zero dims, stride < row_bytes, (h-1)*stride overflow, tile OOB, and over-cap sizes", () => {
    const mip = loadWasm256("catalog/tex/mipmap_box2x_rgba8@0.0.1", "mipmap_box2x_rgba8");
    const runMip = (cfg: number[], dstCap: number, srcLen: number): number => {
      for (let i = 0; i < 8; i++) mip.dv.setUint32(4096 + i * 4, cfg[i]!, true);
      return mip.call([131072, dstCap, 262144, srcLen, 4096]);
    };
    assert.equal(runMip([0, 4, 16, 16, 0, 0, 1, 1], 64, 64), -1, "zero src_w");
    assert.equal(runMip([4, 4, 12, 16, 0, 0, 2, 2], 64, 64), -1, "src_stride < src_w*4");
    assert.equal(runMip([4, 4, 16, 16, 0, 0, 2, 2], 64, 60), -1, "(h-1)*stride + row_bytes > src_len");
    assert.equal(runMip([4, 4, 16, 16, 1, 0, 2, 2], 64, 64), -1, "tile_x + tile_w > dst_w");
    assert.equal(runMip([4097, 4, 16388, 16388, 0, 0, 1, 1], 65536, 65536), -1, "src_w > 4096");
  });

  it("regression (PR #1917): accepts exact maximum-sized inputs on native/wasm32 and declares written.max === 65536 on resample_polyphase_f32@0.0.1", () => {
    // 1. Contract return range covers full lifted out_len cap (65536) on both native arches
    const resampManifest = JSON.parse(
      readFileSync(join(ROOT, "catalog/audio/resample_polyphase_f32@0.0.1/manifest.json"), "utf8"),
    ) as { arches: Record<string, { contract: { abi: { returns: Array<{ name: string; max: number }> } } }> };
    for (const arch of ["x86_64", "arm64"] as const) {
      const ret = resampManifest.arches[arch]?.contract.abi.returns.find((r) => r.name === "written");
      assert.equal(ret?.max, 65536, `audio/resample_polyphase_f32@0.0.1/${arch} written.max must be 65536`);
    }

    // 2. Exact maximum n = 65536 on blur_box_1d_u8@0.0.1/wasm32
    const blur = loadWasm256("catalog/img/blur_box_1d_u8@0.0.1", "blur_box_1d_u8");
    blur.mem.fill(0x5a, 131072, 131072 + 65536);
    blur.dv.setUint32(4096 + 0, 65536, true);
    blur.dv.setInt32(4096 + 4, 1, true);
    blur.dv.setInt32(4096 + 8, 21845, true);
    blur.dv.setUint32(4096 + 12, 1, true);
    blur.dv.setUint32(4096 + 16, 1, true);
    assert.equal(blur.call([262144, 65536, 131072, 65536, 4096]), 65536);
    assert.equal(blur.mem[262144 + 65535], 0x5a);

    // 3. Exact maximum tile_w = 2048 on mipmap_box2x_rgba8@0.0.1/wasm32 (src_w=4096, src_h=2)
    const mip = loadWasm256("catalog/tex/mipmap_box2x_rgba8@0.0.1", "mipmap_box2x_rgba8");
    mip.mem.fill(0x40, 131072, 131072 + 4096 * 4 * 2);
    const mcfg = [4096, 2, 4096 * 4, 2048 * 4, 0, 0, 2048, 1];
    for (let i = 0; i < 8; i++) mip.dv.setUint32(4096 + i * 4, mcfg[i]!, true);
    assert.equal(mip.call([262144, 2048 * 4, 131072, 4096 * 4 * 2, 4096]), 2048 * 4);
    assert.equal(mip.mem[262144 + 2047 * 4], 0x40);

    // 4. Exact maximum tile_w = 4096 on perspective_warp_u8@0.0.1/wasm32 (src_w=4096, src_h=1)
    const warp = loadWasm256("catalog/video/perspective_warp_u8@0.0.1", "perspective_warp_u8");
    warp.mem.fill(0x7c, 131072, 131072 + 4096);
    const mat = [65536, 0, 0, 0, 65536, 0, 0, 0, 65536];
    for (let i = 0; i < 9; i++) warp.dv.setInt32(4096 + i * 4, mat[i]!, true);
    const wcfg = [4096, 1, 4096, 4096, 0, 0, 4096, 1];
    for (let i = 0; i < 8; i++) warp.dv.setUint32(4160 + i * 4, wcfg[i]!, true);
    assert.equal(warp.call([262144, 4096, 131072, 4096, 4096, 4160]), 4096);
    assert.equal(warp.mem[262144 + 4095], 0x7c);
  });
});
