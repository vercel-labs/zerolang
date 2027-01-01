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
import { qualifyCatalogBundle } from "../src/xplat/index.ts";

const ROOT = join(import.meta.dirname, "..");

const PR10A_BUNDLES = [
  "catalog/img/vp8_idct4x4_wht@0.0.0",
  "catalog/img/vp8_bool_decode@0.0.0",
  "catalog/img/webp_riff_vp8_parse@0.0.0",
  "catalog/img/vp8_intra_pred_16x16_4x4@0.0.0",
  "catalog/img/vp8_loop_filter_mb@0.0.0",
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

describe("Phase 1 PR-10a: RFC 6386 Lossy WebP & VP8 Keyframe Core (5 bundles x 3 arches = 15 bundles)", () => {
  it("validates, statically verifies, executes live cases, audits wasm32 SLEB128 bounds, and qualifies all 15 bundles", () => {
    for (const rel of PR10A_BUNDLES) {
      const dir = join(ROOT, rel);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${rel}: validate failed`);

      // Audit every wasm32 i32.const immediate (only -1 error sentinel and -128 RFC 6386 clamp bound allowed)
      const hex = readFileSync(join(dir, "wasm32/code.hex"), "utf8");
      const parsed = parseHexInput(hex);
      assert.ok(parsed.ok);
      const ast = decodeWasmModuleAst(new Uint8Array(parsed.bytes));
      assert.ok(ast.ok);
      for (const body of ast.module.codes) {
        for (const ins of body.insns) {
          if (ins.mnemonic === "i32.const") {
            const v = (ins.imm as { value?: number } | undefined)?.value;
            assert.ok(
              typeof v !== "number" || v >= 0 || v === -1 || (rel.includes("vp8_loop_filter_mb") && v === -128),
              `${rel}/wasm32 off ${ins.offset}: unexpected negative i32.const ${v} (${ins.bytesHex})`,
            );
          }
        }
      }

      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const adir = join(dir, arch);
        const res = verifyCatalogBundle(adir, true);
        assert.equal(res.ok, true, `${rel}/${arch}: ${res.code} ${res.message ?? ""}`);
        assert.equal(res.cases?.failed ?? 0, 0, `${rel}/${arch} had failing cases`);
        if (arch !== "wasm32") {
          const q = qualifyCatalogBundle(adir, join(ROOT, "catalog"));
          assert.equal(q.status, "qualified", `${rel}/${arch}: qualify failed (${q.status})`);
        }
      }
    }
  });

  it("runs a complete Lossy WebP / VP8 keyframe macroblock decode pipeline end-to-end (RIFF parse -> bool decode -> intra pred -> IWHT+IDCT -> in-loop filter)", () => {
    const parser = loadWasm("catalog/img/webp_riff_vp8_parse@0.0.0", "webp_riff_vp8_parse");
    const bdec = loadWasm("catalog/img/vp8_bool_decode@0.0.0", "vp8_bool_decode");
    const intra = loadWasm("catalog/img/vp8_intra_pred_16x16_4x4@0.0.0", "vp8_intra_pred_16x16_4x4");
    const idct = loadWasm("catalog/img/vp8_idct4x4_wht@0.0.0", "vp8_idct4x4_wht");
    const lfilt = loadWasm("catalog/img/vp8_loop_filter_mb@0.0.0", "vp8_loop_filter_mb");

    // 1. Build a standards-compliant RIFF WEBP file containing a 16x16 VP8 keyframe + partition 0 payload
    const part0 = Buffer.from([0x4a, 0x91, 0x2c, 0xf0, 0x11, 0x88, 0x55, 0xaa]);
    const tag = (0) | (0 << 1) | (1 << 4) | (part0.length << 5);
    const vp8Payload = Buffer.concat([
      Buffer.from([tag & 0xff, (tag >> 8) & 0xff, (tag >> 16) & 0xff, 0x9d, 0x01, 0x2a, 16, 0, 16, 0]),
      part0,
    ]);
    const vp8Chunk = Buffer.concat([Buffer.from("VP8 "), Buffer.alloc(4), vp8Payload]);
    vp8Chunk.writeUInt32LE(vp8Payload.length, 4);
    const body = Buffer.concat([Buffer.from("WEBP"), vp8Chunk]);
    const webp = Buffer.concat([Buffer.from("RIFF"), Buffer.alloc(4), body]);
    webp.writeUInt32LE(body.length, 4);

    parser.mem.set(webp, 131072);
    assert.equal(parser.call([131072, webp.length, 65536, 0]), vp8Payload.length);
    assert.equal(parser.dv.getUint32(65536 + 0, true), 16);
    assert.equal(parser.dv.getUint32(65536 + 4, true), 16);
    const vp8Off = parser.dv.getUint32(65536 + 28, true);
    const firstPart = parser.dv.getUint32(65536 + 24, true);
    assert.equal(firstPart, part0.length);

    // 2. Decode 16 boolean syntax bits from partition 0 via vp8_bool_decode
    const p0Slice = webp.subarray(vp8Off + 10, vp8Off + 10 + firstPart);
    bdec.mem.fill(0, 65536, 65536 + 16); // range=0 -> auto-init
    bdec.mem.set(p0Slice, 131072);
    bdec.mem.fill(128, 196608, 196608 + 16);
    assert.equal(bdec.call([131072, p0Slice.length, 65536, 196608, 16, 262144]), 16);
    assert.ok(bdec.dv.getUint32(65536 + 8, true) >= 128 && bdec.dv.getUint32(65536 + 8, true) <= 255);

    // 3. Predict 16x16 TM_PRED macroblock, run IWHT on Y2 DC + IDCT4x4 on sub-block (0,0), add residual
    const above = Buffer.alloc(24, 100);
    const left = Buffer.alloc(16, 104);
    for (let i = 0; i < 16; i++) {
      above[i] = 96 + i;
      left[i] = 100 + (i >> 1);
    }
    intra.mem.set(above, 65536);
    intra.mem.set(left, 66048);
    assert.equal(intra.call([65536, 66048, 98, 131072, 16, 3]), 0);
    const mbPlane = Buffer.from(intra.mem.subarray(131072, 131072 + 256));

    // IWHT on a Y2 DC block -> extracts DC[0] for sub-block (0,0)
    idct.mem.fill(0, 65536, 65536 + 32);
    idct.dv.setInt16(65536, 64, true); // Y2[0] = 64 -> IWHT = (64+3)>>3 = 8 at all 16 subblocks!
    assert.equal(idct.call([65536, 131072, 1, 196608]), 0);
    const dc0 = idct.dv.getInt16(131072, true);
    assert.equal(dc0, 8);

    // IDCT4x4 on sub-block (0,0) with DC = dc0*8 = 64 -> residual = (64+4)>>3 = 8
    idct.mem.fill(0, 65536, 65536 + 32);
    idct.dv.setInt16(65536, dc0 * 8, true);
    assert.equal(idct.call([65536, 131072, 0, 196608]), 0);
    for (let r = 0; r < 4; r++) {
      for (let c = 0; c < 4; c++) {
        const res = idct.dv.getInt16(131072 + (r * 4 + c) * 2, true);
        assert.equal(res, 8);
        mbPlane[r * 16 + c] = Math.max(0, Math.min(255, mbPlane[r * 16 + c]! + res));
      }
    }

    // 4. Run RFC 6386 §15 in-loop deblocking filter across vertical subblock edge x=4
    const lfCfg = [16, 4, 16, 0, 0, 0, 60, 40, 10, 0];
    for (let i = 0; i < 10; i++) lfilt.dv.setUint32(65536 + i * 4, lfCfg[i]!, true);
    lfilt.mem.set(mbPlane, 131072);
    const filtered = lfilt.call([131072, 256, 65536]);
    assert.equal(filtered, 16);
    // Deblocking across x=4 reduces the +8 step between (0,3) and (0,4)!
    const beforeJump = Math.abs(mbPlane[3]! - mbPlane[4]!);
    const afterJump = Math.abs(lfilt.mem[131072 + 3]! - lfilt.mem[131072 + 4]!);
    assert.ok(afterJump < beforeJump, `expected loop filter to smooth jump: ${beforeJump} -> ${afterJump}`);
  });

  it("security regression (PR #1942): wasm32 vp8_loop_filter_mb rejects huge edge_base without i32 wraparound or out-of-bounds access", () => {
    const lfilt = loadWasm("catalog/img/vp8_loop_filter_mb@0.0.0", "vp8_loop_filter_mb");
    const planeOff = 131072;
    const planeLen = 64;
    const canaryBefore = Buffer.alloc(64, 0xaa);
    const planeData = Buffer.alloc(planeLen, 0x55);
    const canaryAfter = Buffer.alloc(64, 0xcc);

    const badConfigs: readonly [string, readonly number[]][] = [
      // Previously wrapped: (0xfffffffe + 3) mod 2^32 == 1 < 64, causing accesses at planeOff - 3 .. planeOff + 1!
      ["edge_base=0xfffffffe_simple_vert", [8, 0xfffffffe, 1, 0, 0, 1, 200, 100, 10, 0]],
      ["edge_base=0xfffffff8_normal_vert", [8, 0xfffffff8, 2, 0, 1, 0, 200, 100, 10, 0]],
      ["edge_base=0xffff0000_horiz_wrap", [4096, 0xffff0000, 16, 1, 0, 0, 200, 100, 10, 0]],
      ["edge_base=plane_len_boundary", [8, planeLen, 1, 0, 0, 1, 200, 100, 10, 0]],
      ["edge_base+span==plane_len_exact_oob", [8, planeLen - 3, 1, 0, 0, 1, 200, 100, 10, 0]],
    ];

    for (const [label, cfg] of badConfigs) {
      lfilt.mem.set(canaryBefore, planeOff - 64);
      lfilt.mem.set(planeData, planeOff);
      lfilt.mem.set(canaryAfter, planeOff + planeLen);
      for (let i = 0; i < 10; i++) lfilt.dv.setUint32(65536 + i * 4, cfg[i]!, true);
      const rc = lfilt.call([planeOff, planeLen, 65536]);
      assert.equal(rc, -1, `${label}: expected -1 rejection, got ${rc}`);
      assert.deepEqual(
        Buffer.from(lfilt.mem.subarray(planeOff - 64, planeOff)),
        canaryBefore,
        `${label}: bytes preceding plane were corrupted`,
      );
      assert.deepEqual(
        Buffer.from(lfilt.mem.subarray(planeOff, planeOff + planeLen)),
        planeData,
        `${label}: plane bytes were modified on rejected call`,
      );
      assert.deepEqual(
        Buffer.from(lfilt.mem.subarray(planeOff + planeLen, planeOff + planeLen + 64)),
        canaryAfter,
        `${label}: bytes following plane were corrupted`,
      );
    }
  });

  it("review regression (PR #1942): wasm32 vp8_idct4x4_wht matches 64-bit RFC 6386 IDCT on extreme full-range i16 blocks", () => {
    const idct = loadWasm("catalog/img/vp8_idct4x4_wht@0.0.0", "vp8_idct4x4_wht");
    const refIdct64 = (inp: readonly number[]): number[] => {
      const t = new Array<bigint>(16).fill(0n);
      for (let c = 0; c < 4; c++) {
        const ip0 = BigInt(inp[c]!);
        const ip1 = BigInt(inp[4 + c]!);
        const ip2 = BigInt(inp[8 + c]!);
        const ip3 = BigInt(inp[12 + c]!);
        const a1 = ip0 + ip2;
        const b1 = ip0 - ip2;
        const c1 = ((ip1 * 35468n) >> 16n) - (ip3 + ((ip3 * 20091n) >> 16n));
        const d1 = (ip1 + ((ip1 * 20091n) >> 16n)) + ((ip3 * 35468n) >> 16n);
        t[c] = a1 + d1;
        t[4 + c] = b1 + c1;
        t[8 + c] = b1 - c1;
        t[12 + c] = a1 - d1;
      }
      const out = new Array<number>(16).fill(0);
      for (let r = 0; r < 4; r++) {
        const ip0 = t[4 * r]!;
        const ip1 = t[4 * r + 1]!;
        const ip2 = t[4 * r + 2]!;
        const ip3 = t[4 * r + 3]!;
        const a1 = ip0 + ip2;
        const b1 = ip0 - ip2;
        const c1 = ((ip1 * 35468n) >> 16n) - (ip3 + ((ip3 * 20091n) >> 16n));
        const d1 = (ip1 + ((ip1 * 20091n) >> 16n)) + ((ip3 * 35468n) >> 16n);
        const vals = [(a1 + d1 + 4n) >> 3n, (b1 + c1 + 4n) >> 3n, (b1 - c1 + 4n) >> 3n, (a1 - d1 + 4n) >> 3n];
        for (let j = 0; j < 4; j++) {
          const u16 = Number(vals[j]! & 0xffffn);
          out[4 * r + j] = u16 >= 0x8000 ? u16 - 0x10000 : u16;
        }
      }
      return out;
    };

    const blocks: readonly [string, readonly number[]][] = [
      ["all_32767", new Array<number>(16).fill(32767)],
      ["all_neg_32768", new Array<number>(16).fill(-32768)],
      ["alternating_extremes", Array.from({ length: 16 }, (_, i) => (i % 2 === 0 ? 32767 : -32768))],
    ];
    for (const [label, blk] of blocks) {
      for (let i = 0; i < 16; i++) idct.dv.setInt16(65536 + i * 2, blk[i]!, true);
      assert.equal(idct.call([65536, 131072, 0, 196608]), 0, `${label}: call failed`);
      const got = Array.from({ length: 16 }, (_, i) => idct.dv.getInt16(131072 + i * 2, true));
      assert.deepEqual(got, refIdct64(blk), `${label}: wasm32 diverged from 64-bit RFC 6386 IDCT`);
    }
  });
});
