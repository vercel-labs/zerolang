import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { decodeWasmModule as decodeWasmModuleAst } from "../src/wasm/decode.ts";
import {
  VAL_I32,
  callExport,
  decodeWasmModule,
  i32Val,
  instantiateModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";

const ROOT = join(import.meta.dirname, "..");

const PR13A_BUNDLES = [
  "catalog/vec2d/grad_stop_lut_build@0.0.0",
  "catalog/vec2d/cubic_bezier_flatten_adaptive@0.0.0",
  "catalog/vec2d/path_dash_split@0.0.0",
  "catalog/vec2d/svg_arc_to_cubics@0.0.0",
] as const;

function loadWasm(bundleRel: string, exportName: string) {
  const hex = readFileSync(join(ROOT, bundleRel, "wasm32/code.hex"), "utf8");
  const parsed = parseHexInput(hex);
  assert.ok(parsed.ok, `parse ${bundleRel}/wasm32`);
  const mod = decodeWasmModule(new Uint8Array(parsed.bytes));
  assert.ok(mod.ok, `decode ${bundleRel}/wasm32`);
  const inst = instantiateModule(mod.module);
  assert.ok(inst.ok, `instantiate ${bundleRel}/wasm32`);
  const mem = inst.instance.memories[0]!;
  return {
    mem: mem.bytes,
    dv: new DataView(mem.bytes.buffer, mem.bytes.byteOffset, mem.bytes.byteLength),
    call(args: number[]): number {
      const vals: WasmValue[] = args.map((v) => i32Val(v | 0));
      const res = callExport(inst.instance, exportName, vals);
      assert.equal(res.status, "returned", `${exportName} did not return: ${res.status}`);
      assert.equal(res.values[0]?.tag, VAL_I32);
      return res.values[0]!.a | 0;
    },
  };
}

describe("Phase 2 PR-13a — Deep 2D Vector Curves, Dash Splitting & Gradient Stop LUT", () => {
  it("validates, statically verifies (x86_64, arm64, wasm32), and passes SLEB128 audit for all 4 bundles", () => {
    for (const rel of PR13A_BUNDLES) {
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const archPath = join(ROOT, rel, arch);
        const val = validateBundleDir(archPath);
        assert.equal(val.ok, true, `${rel}/${arch} validate: ${val.ok ? "" : val.message}`);
        const ver = verifyCatalogBundle(archPath);
        assert.equal(ver.ok, true, `${rel}/${arch} verify: ${ver.ok ? "" : ver.message}`);
      }
      // Audit all Wasm32 i32.const immediates against accidental negative SLEB128 encoding
      const parsed = parseHexInput(readFileSync(join(ROOT, rel, "wasm32/code.hex"), "utf8"));
      assert.ok(parsed.ok, `${rel}/wasm32 hex parse`);
      const dec = decodeWasmModuleAst(new Uint8Array(parsed.bytes));
      assert.equal(dec.ok, true, `${rel}/wasm32 ast decode`);
      for (const body of dec.module.codes) {
        for (const ins of body.insns) {
          if (ins.mnemonic === "i32.const") {
            const v = (ins.imm as { value?: number } | undefined)?.value;
            assert.ok(
              typeof v !== "number" || v >= 0 || v === -1 || v === -2,
              `${rel}/wasm32 off ${ins.offset}: unexpected negative i32.const ${v} (${ins.bytesHex})`,
            );
          }
        }
      }
    }
  });

  it("composes svg_arc_to_cubics -> cubic_bezier_flatten_adaptive -> path_dash_split on a R=100 quarter circle", () => {
    const arc = loadWasm("catalog/vec2d/svg_arc_to_cubics@0.0.0", "svg_arc_to_cubics");
    const pArc = 65536;
    const oArc = 131072;
    arc.dv.setFloat32(pArc + 0, 100.0, true);
    arc.dv.setFloat32(pArc + 4, 0.0, true);
    arc.dv.setFloat32(pArc + 8, 100.0, true);
    arc.dv.setFloat32(pArc + 12, 100.0, true);
    arc.dv.setFloat32(pArc + 16, 0.0, true);
    arc.dv.setUint32(pArc + 20, 0, true);
    arc.dv.setUint32(pArc + 24, 1, true);
    arc.dv.setFloat32(pArc + 28, 0.0, true);
    arc.dv.setFloat32(pArc + 32, 100.0, true);
    const nCubics = arc.call([pArc, oArc]);
    assert.equal(nCubics, 1);

    // Flatten the resulting cubic with tol = 0.25 px
    const flat = loadWasm("catalog/vec2d/cubic_bezier_flatten_adaptive@0.0.0", "cubic_bezier_flatten_adaptive");
    const pCtrl = 65536;
    const pPts = 131072;
    const pScr = 196608;
    for (let i = 0; i < 8; i++) {
      flat.dv.setFloat32(pCtrl + i * 4, arc.dv.getFloat32(oArc + i * 4, true), true);
    }
    flat.dv.setFloat32(pCtrl + 32, 0.25, true);
    const nPts = flat.call([pCtrl, pPts, 1024, pScr]);
    assert.ok(nPts >= 8 && nPts <= 64, `expected reasonable adaptive vertex count, got ${nPts}`);

    let maxRadErr = 0;
    for (let i = 0; i < nPts; i++) {
      const x = flat.dv.getFloat32(pPts + i * 8, true);
      const y = flat.dv.getFloat32(pPts + i * 8 + 4, true);
      const err = Math.abs(Math.hypot(x, y) - 100.0);
      if (err > maxRadErr) maxRadErr = err;
    }
    assert.ok(maxRadErr < 0.05, `quarter-circle cubic arc radial error ${maxRadErr} >= 0.05`);

    // Dash-split the flattened arc with [10.0, 10.0] dash array
    const dash = loadWasm("catalog/vec2d/path_dash_split@0.0.0", "path_dash_split");
    const dPts = 65536;
    const dDashes = 131072;
    const dOut = 196608;
    const dParams = 262144;
    dash.mem.set(flat.mem.subarray(pPts, pPts + nPts * 8), dPts);
    dash.dv.setFloat32(dDashes + 0, 10.0, true);
    dash.dv.setFloat32(dDashes + 4, 10.0, true);
    dash.dv.setUint32(dParams + 0, nPts, true);
    dash.dv.setUint32(dParams + 4, 2, true);
    dash.dv.setFloat32(dParams + 8, 0.0, true);
    dash.dv.setUint32(dParams + 12, 0, true);
    const nSegs = dash.call([dPts, nPts * 8, dDashes, dOut, 4096, dParams]);
    assert.ok(nSegs >= 8, `expected >= 8 visible dash sub-segments, got ${nSegs}`);

    let visibleLen = 0;
    for (let i = 0; i < nSegs; i++) {
      const x0 = dash.dv.getFloat32(dOut + i * 16 + 0, true);
      const y0 = dash.dv.getFloat32(dOut + i * 16 + 4, true);
      const x1 = dash.dv.getFloat32(dOut + i * 16 + 8, true);
      const y1 = dash.dv.getFloat32(dOut + i * 16 + 12, true);
      visibleLen += Math.hypot(x1 - x0, y1 - y0);
    }
    assert.ok(visibleLen > 74.0 && visibleLen < 84.0, `unexpected visible dash length ${visibleLen}`);

    // Fail-closed capacity overflow returns -2
    assert.equal(dash.call([dPts, nPts * 8, dDashes, dOut, 16, dParams]), -2);
    assert.equal(flat.call([pCtrl, pPts, 24, pScr]), -2);
  });

  it("grad_stop_lut_build builds exact 256-entry ramps and fails closed on unsorted or NaN stops", () => {
    const grad = loadWasm("catalog/vec2d/grad_stop_lut_build@0.0.0", "grad_stop_lut_build");
    const pStops = 65536;
    const pOut = 131072;
    grad.dv.setFloat32(pStops + 0, 0.0, true);
    grad.mem[pStops + 4] = 0; grad.mem[pStops + 5] = 255; grad.mem[pStops + 6] = 10; grad.mem[pStops + 7] = 255;
    grad.dv.setFloat32(pStops + 8, 1.0, true);
    grad.mem[pStops + 12] = 255; grad.mem[pStops + 13] = 0; grad.mem[pStops + 14] = 210; grad.mem[pStops + 15] = 255;
    assert.equal(grad.call([pStops, 16, 2, pOut, 1024]), 0);
    for (let i = 0; i < 256; i++) {
      assert.equal(grad.mem[pOut + i * 4 + 0], i);
      assert.equal(grad.mem[pOut + i * 4 + 1], 255 - i);
      assert.equal(grad.mem[pOut + i * 4 + 3], 255);
    }
    grad.dv.setFloat32(pStops + 0, 0.8, true);
    grad.dv.setFloat32(pStops + 8, 0.2, true);
    assert.equal(grad.call([pStops, 16, 2, pOut, 1024]), -1);
    grad.dv.setFloat32(pStops + 0, Number.NaN, true);
    assert.equal(grad.call([pStops, 16, 2, pOut, 1024]), -1);
  });
});
