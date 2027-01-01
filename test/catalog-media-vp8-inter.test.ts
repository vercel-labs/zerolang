import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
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
import { qualifyCatalogBundle } from "../src/xplat/index.ts";
import { decodeIvfWithCatalog, loadVp8Kernels } from "./helpers/vp8-catalog-decoder.ts";
import {
  VP8_INTER_PROFILE0_CLIP,
  VP8_INTER_PROFILE1_CLIP,
} from "./helpers/vp8-inter-fixtures.ts";

const ROOT = join(import.meta.dirname, "..");

const VP8_INTER_BUNDLES = [
  "catalog/img/vp8_ref_frame_update@0.0.0",
  "catalog/img/vp8_mv_clamp_chroma@0.0.0",
  "catalog/img/vp8_mv_decode@0.0.0",
  "catalog/img/vp8_ref_border_extend@0.0.0",
  "catalog/img/vp8_subpel_pred@0.0.0",
  "catalog/img/vp8_intra_pred_16x16_4x4@0.0.1",
] as const;

const VP8_PROVED_BUNDLES = [
  "catalog/img/vp8_ref_frame_update@0.0.0",
  "catalog/img/vp8_mv_clamp_chroma@0.0.0",
] as const;

const OFFICIAL_CONFORMANCE_20 = [
  "vp80-00-comprehensive-001",
  "vp80-00-comprehensive-002",
  "vp80-00-comprehensive-003",
  "vp80-00-comprehensive-004",
  "vp80-00-comprehensive-005",
  "vp80-00-comprehensive-006",
  "vp80-00-comprehensive-007",
  "vp80-00-comprehensive-008",
  "vp80-00-comprehensive-009",
  "vp80-00-comprehensive-010",
  "vp80-00-comprehensive-011",
  "vp80-00-comprehensive-012",
  "vp80-00-comprehensive-013",
  "vp80-00-comprehensive-014",
  "vp80-00-comprehensive-015",
  "vp80-00-comprehensive-016",
  "vp80-00-comprehensive-017",
  "vp80-00-comprehensive-018",
  "vp80-02-inter-1402",
  "vp80-02-inter-1418",
] as const;

function loadWasmInterp(relBundle: string, exportName: string) {
  const hex = readFileSync(join(ROOT, relBundle, "wasm32/code.hex"), "utf8");
  const parsed = parseHexInput(hex);
  assert.equal(parsed.ok, true, `parseHexInput failed for ${relBundle}`);
  const dec = decodeWasmModule(new Uint8Array(parsed.bytes));
  assert.equal(dec.ok, true, `decodeWasmModule failed for ${relBundle}`);
  const inst = instantiateModule(dec.module);
  assert.equal(inst.ok, true, `instantiateModule failed for ${relBundle}`);
  const mem = inst.instance.memories[0]!.bytes;
  return {
    mem,
    call: (...args: number[]): number => {
      const vals: WasmValue[] = args.map((v) => i32Val(v | 0));
      const r = callExport(inst.instance, exportName, vals);
      assert.equal(r.status, "returned", `wasm call ${exportName} did not return: ${r.status}`);
      assert.equal(r.values[0]?.tag, VAL_I32);
      return r.values[0]!.a | 0;
    },
  };
}

function writeU32(mem: Uint8Array, off: number, val: number): void {
  const dv = new DataView(mem.buffer, mem.byteOffset, mem.byteLength);
  dv.setUint32(off, val >>> 0, true);
}

describe("VP8 Inter-Frame (P-Frame) Decode Core (6 bundles x 3 arches = 18 bundles)", () => {
  it("validates, statically verifies, executes live cases, audits wasm32 SLEB128 bounds, and qualifies all 18 bundles", () => {
    for (const rel of VP8_INTER_BUNDLES) {
      const dir = join(ROOT, rel);
      const val = validateBundleDir(dir);
      assert.equal(
        val.ok,
        true,
        `${rel} validateBundleDir failed: ${JSON.stringify(val.errors ?? val.message)}`,
      );

      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const adir = join(dir, arch);
        const ver = verifyCatalogBundle(adir, true);
        assert.equal(
          ver.ok,
          true,
          `${rel}/${arch} verifyCatalogBundle failed: ${ver.code} ${ver.message}`,
        );
      }

      // Audit wasm32 i32.const SLEB128 immediates: no accidental negative sign-extended bounds.
      const parsed = parseHexInput(readFileSync(join(dir, "wasm32/code.hex"), "utf8"));
      assert.equal(parsed.ok, true);
      const ast = decodeWasmModuleAst(new Uint8Array(parsed.bytes));
      assert.equal(ast.ok, true);
      for (const body of ast.module.codes) {
        for (const ins of body.insns) {
          if (ins.mnemonic === "i32.const") {
            const v = (ins.imm as { value?: number } | undefined)?.value;
            const allowedNeg =
              typeof v !== "number" ||
              v >= 0 ||
              v === -1 ||
              (rel.includes("vp8_mv_clamp_chroma") && v === -2) ||
              (rel.includes("vp8_subpel_pred") && (v === -2 || v === -128));
            assert.ok(
              allowedNeg,
              `${rel}/wasm32 off ${ins.offset}: unexpected negative i32.const ${String(v)} (${ins.bytesHex})`,
            );
          }
        }
      }

      for (const arch of ["x86_64", "arm64"] as const) {
        const qual = qualifyCatalogBundle(join(dir, arch), join(ROOT, "catalog"));
        assert.equal(
          qual.status,
          "qualified",
          `${rel}/${arch} qualification failed: ${qual.status} ${qual.reason_message ?? ""}`,
        );
      }
    }
  });

  it("includes non-vacuous formal Z3 specs across x86_64, arm64, and wasm32 for provable inter-frame kernels", () => {
    for (const rel of VP8_PROVED_BUNDLES) {
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const specPath = join(ROOT, rel, arch, "spec.json");
        assert.equal(existsSync(specPath), true, `missing ${specPath}`);
        const spec = JSON.parse(readFileSync(specPath, "utf8")) as {
          schema: string;
          ensures: unknown[];
        };
        assert.equal(spec.schema, "zerolang-spec-v1");
        assert.ok(Array.isArray(spec.ensures) && spec.ensures.length > 0);
      }
      assert.equal(existsSync(join(ROOT, rel, "x86_64", "proof.json")), true);
    }
  });

  it("fail-closed security regressions on all 5 new wasm32 inter-frame kernels", () => {
    // 1. vp8_ref_frame_update: rejects flags > 0x3ff and slot index >= 4
    const refUpd = loadWasmInterp("catalog/img/vp8_ref_frame_update@0.0.0", "vp8_ref_frame_update");
    writeU32(refUpd.mem, 0x1000, 0);
    writeU32(refUpd.mem, 0x1004, 1);
    writeU32(refUpd.mem, 0x1008, 2);
    writeU32(refUpd.mem, 0x100c, 3);
    assert.equal(refUpd.call(0x1000, 0x400), -1);
    writeU32(refUpd.mem, 0x1000, 4);
    assert.equal(refUpd.call(0x1000, 0x001), -1);

    // 2. vp8_mv_clamp_chroma: rejects mode > 2 and huge pointer wraparound
    const mvClamp = loadWasmInterp("catalog/img/vp8_mv_clamp_chroma@0.0.0", "vp8_mv_clamp_chroma");
    assert.equal(mvClamp.call(0x1000, 0x1100, 3), -1);
    assert.equal(mvClamp.call(0x00fffffc, 0x1100, 0), -1);

    // 3. vp8_mv_decode: rejects zero probability and oversized in_len
    const mvDec = loadWasmInterp("catalog/img/vp8_mv_decode@0.0.0", "vp8_mv_decode");
    mvDec.mem.fill(128, 0x1100, 0x1100 + 38);
    mvDec.mem[0x1100 + 17] = 0; // zero probability must fail closed
    assert.equal(mvDec.call(0x2000, 64, 0x1000, 0x1100, 0x1200), -1);
    mvDec.mem[0x1100 + 17] = 128;
    assert.equal(mvDec.call(0x2000, 0x100001, 0x1000, 0x1100, 0x1200), -1);

    // 4. vp8_ref_border_extend: rejects OOB origin/border and invalid dimensions
    const border = loadWasmInterp("catalog/img/vp8_ref_border_extend@0.0.0", "vp8_ref_border_extend");
    // cfg: [stride, orig, width, height, left, right, top, bottom]
    const badCfg = [64, 0, 16, 16, 16, 16, 16, 16]; // orig=0 < top*stride+left!
    for (let i = 0; i < 8; i++) writeU32(border.mem, 0x1000 + i * 4, badCfg[i]!);
    assert.equal(border.call(0x10000, 4096, 0x1000), -1);

    // 5. vp8_subpel_pred: rejects invalid frac (mx >= 8), invalid w/h, and huge dst_off wraparound
    const subpel = loadWasmInterp("catalog/img/vp8_subpel_pred@0.0.0", "vp8_subpel_pred");
    const badSp1 = [32, 0, 16, 0, 4, 4, 8, 0, 0]; // mx=8 invalid
    for (let i = 0; i < 9; i++) writeU32(subpel.mem, 0x1000 + i * 4, badSp1[i]!);
    assert.equal(subpel.call(0x10000, 1024, 0x20000, 1024, 0x1000, 0x3000), -1);
    const badSp2 = [32, 0, 16, 0x7fffffff, 4, 4, 0, 0, 0]; // huge dst_off wraparound
    for (let i = 0; i < 9; i++) writeU32(subpel.mem, 0x1000 + i * 4, badSp2[i]!);
    assert.equal(subpel.call(0x10000, 1024, 0x20000, 1024, 0x1000, 0x3000), -1);
  });

  it("decodes self-contained Profile 0 (six-tap + altref) and Profile 1 (bilinear + simple LPF + altref) VP8 P-frame IVF streams bit-exact with libvpx", () => {
    const kernels = loadVp8Kernels(ROOT);
    for (const clip of [VP8_INTER_PROFILE0_CLIP, VP8_INTER_PROFILE1_CLIP]) {
      const ivfBytes = new Uint8Array(Buffer.from(clip.ivfBase64, "base64"));
      const res = decodeIvfWithCatalog(ivfBytes, kernels);
      assert.equal(res.width, clip.width, `${clip.name} width`);
      assert.equal(res.height, clip.height, `${clip.name} height`);
      assert.equal(res.totalFrames, clip.totalFrames, `${clip.name} total coded frames (incl. altref)`);
      assert.equal(res.displayedFrames, clip.displayedFrames, `${clip.name} displayed frames`);
      assert.deepEqual(res.frameMd5s, [...clip.frameMd5s], `${clip.name} bit-exact frame MD5s`);
    }
  });

  const vecDir = process.env["VP8_TEST_VECTORS_DIR"] ?? "/tmp/vp8-test-vectors";
  it(
    "matches 20/20 official WebM VP8 conformance test vectors bit-exact when test vectors are installed",
    { skip: !existsSync(join(vecDir, `${OFFICIAL_CONFORMANCE_20[0]}.ivf`)) },
    () => {
      const kernels = loadVp8Kernels(ROOT);
      let exactVectors = 0;
      let totalDisplayedFrames = 0;
      for (const name of OFFICIAL_CONFORMANCE_20) {
        const ivf = new Uint8Array(readFileSync(join(vecDir, `${name}.ivf`)));
        const expected = readFileSync(join(vecDir, `${name}.ivf.md5`), "utf8")
          .trim()
          .split(/\r?\n/)
          .map((line) => line.trim().split(/\s+/)[0]!);
        const res = decodeIvfWithCatalog(ivf, kernels);
        assert.deepEqual(res.frameMd5s, expected, `conformance vector ${name} frame MD5 mismatch`);
        exactVectors++;
        totalDisplayedFrames += expected.length;
      }
      assert.equal(exactVectors, 20);
      assert.ok(totalDisplayedFrames > 800);
    },
  );
});
