import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { stepCpu } from "../src/arm64/emu/cpu.ts";
import { EmuMemory, PERM_R, PERM_W, PERM_X } from "../src/arm64/emu/memory.ts";
import { Arm64Cpu, STEP_OK } from "../src/arm64/emu/state.ts";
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

const ROOT = join(import.meta.dirname, "..");
const ROUTINES = [
  "vp8_frame_hdr_parse",
  "webm_cluster_demux_step",
  "vp8_mc_sixtap_luma_chroma",
  "vp8_mb_mode_mv_decode",
  "yuv420_planar_to_rgba8",
] as const;

function loadHexBytes(relPath: string): Uint8Array {
  const parsed = parseHexInput(readFileSync(join(ROOT, relPath), "utf8"));
  assert.equal(parsed.ok, true, `parseHexInput failed for ${relPath}`);
  return new Uint8Array(parsed.bytes);
}

function loadWasm(name: string) {
  const bytes = loadHexBytes(`catalog/video/${name}@0.0.0/wasm32/code.hex`);
  const mod = decodeWasmModule(bytes);
  assert.ok(mod.ok, `decode ${name}/wasm32`);
  const inst = instantiateModule(mod.module);
  assert.ok(inst.ok, `instantiate ${name}/wasm32`);
  const mem = inst.instance.memories[0]!;
  return {
    u8: mem.bytes,
    dv: new DataView(mem.bytes.buffer, mem.bytes.byteOffset, mem.bytes.byteLength),
    call: (...args: number[]): number => {
      const vals: WasmValue[] = args.map((v) => i32Val(v | 0));
      const res = callExport(inst.instance, name, vals);
      assert.equal(res.status, "returned", `${name} did not return: ${res.status}`);
      assert.equal(res.values[0]?.tag, VAL_I32);
      return res.values[0]!.a | 0;
    },
  };
}

describe("Phase 4a PR-20: Complete VP8 Inter-Frame & WebM Pipeline (5 video/ routines × 3 arches)", () => {
  it("validates and verifies all 15 bundles (5 routines × x86_64/arm64/wasm32)", () => {
    for (const name of ROUTINES) {
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const archPath = join(ROOT, `catalog/video/${name}@0.0.0`, arch);
        const val = validateBundleDir(archPath);
        assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.ok ? "" : val.message}`);
        const ver = verifyCatalogBundle(archPath);
        assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
      }
    }
  });

  it("all 5 wasm32 bundles have zero non-canonical SLEB128 i32.const encodings", () => {
    for (const name of ROUTINES) {
      const bytes = loadHexBytes(`catalog/video/${name}@0.0.0/wasm32/code.hex`);
      let i = 8;
      while (i < bytes.length) {
        const id = bytes[i++] ?? 0;
        let sz = 0, sh = 0, b = 0;
        do { b = bytes[i++] ?? 0; sz |= (b & 0x7f) << sh; sh += 7; } while (b & 0x80);
        if (id === 10) {
          const end = i + sz;
          let p = i;
          do { b = bytes[p++] ?? 0; } while (b & 0x80);
          do { b = bytes[p++] ?? 0; } while (b & 0x80);
          let ng = 0; sh = 0;
          do { b = bytes[p++] ?? 0; ng |= (b & 0x7f) << sh; sh += 7; } while (b & 0x80);
          for (let g = 0; g < ng; g++) { do { b = bytes[p++] ?? 0; } while (b & 0x80); p++; }
          while (p < end) {
            const op = bytes[p++] ?? 0;
            if (op === 0x41) {
              const st = p;
              let val = 0, s2 = 0, bb = 0;
              do { bb = bytes[p++] ?? 0; val |= (bb & 0x7f) << s2; s2 += 7; } while (bb & 0x80);
              if (s2 < 32 && (bb & 0x40)) val |= (~0 << s2);
              let v = val;
              const enc: number[] = [];
              while (true) {
                const nb = v & 0x7f;
                v >>= 7;
                if ((v === 0 && (nb & 0x40) === 0) || (v === -1 && (nb & 0x40) !== 0)) { enc.push(nb); break; }
                enc.push(nb | 0x80);
              }
              assert.equal(p - st, enc.length, `${name}: non-canonical i32.const ${val}`);
            } else if (op === 0x43) p += 4;
            else if (op === 0x44) p += 8;
            else if (op === 0x02 || op === 0x03 || op === 0x04) p += 1;
            else if (op === 0x0c || op === 0x0d || op === 0x10 || (op >= 0x20 && op <= 0x24) || op === 0x3f || op === 0x40) {
              do { b = bytes[p++] ?? 0; } while (b & 0x80);
            } else if (op >= 0x28 && op <= 0x3e) {
              do { b = bytes[p++] ?? 0; } while (b & 0x80);
              do { b = bytes[p++] ?? 0; } while (b & 0x80);
            }
          }
        }
        i += sz;
      }
    }
  });

  it("all 5 arm64 bundles pass every public.json case bit-exact under the built-in ARM64 emulator", () => {
    let totalCases = 0;
    for (const name of ROUTINES) {
      const dir = join(ROOT, `catalog/video/${name}@0.0.0`);
      const mf = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
      const pub = JSON.parse(readFileSync(join(dir, "tests", "public.json"), "utf8"));
      const code = loadHexBytes(`catalog/video/${name}@0.0.0/arm64/code.hex`);
      for (const c of pub.cases) {
        const mem = new EmuMemory(16 * 1024 * 1024);
        const CODE = 0x10000000;
        const RET = 0x18000000;
        const DATA = 0x20000000;
        const SP = 0x30010000;
        mem.mapPages(CODE, 0x10000, PERM_R | PERM_X);
        mem.loadBytes(CODE, code);
        mem.mapPages(DATA, 0x40000, PERM_R | PERM_W);
        mem.mapPages(0x30000000, 0x10000, PERM_R | PERM_W);
        const bufMap = new Map<string, { addr: number; len: number }>();
        let off = 0;
        for (const b of c.buffers) {
          const data = b.hex ? Buffer.from(b.hex, "hex") : Buffer.alloc(b.size);
          mem.loadBytes(DATA + off, new Uint8Array(data));
          bufMap.set(b.name, { addr: DATA + off, len: data.length });
          off = (off + data.length + 63) & ~63;
        }
        const cpu = new Arm64Cpu();
        cpu.pcLo = CODE;
        cpu.pcHi = 0;
        cpu.setReg(30, RET, 0, true, false);
        cpu.setReg(31, SP, 0, true, true);
        for (const p of mf.arches.arm64.contract.abi.params) {
          const v = c.params[p.name];
          const reg = Number(p.reg.slice(1));
          const val = p.kind === "ptr" ? bufMap.get(v)!.addr : v;
          cpu.setReg(reg, val >>> 0, Math.floor(val / 4294967296) >>> 0, true, false);
        }
        let steps = 0;
        while (cpu.pcLo !== RET && steps < 200000) {
          const st = stepCpu(cpu, mem);
          assert.equal(st, STEP_OK, `${name}/${c.name}: trap ${st}`);
          steps++;
        }
        const ret = (cpu.getRegHi(0, false) | 0) * 4294967296 + (cpu.getRegLo(0, false) >>> 0);
        assert.equal(ret, c.expected.status, `${name}/${c.name}: return mismatch`);
        for (const [bname, expHex] of Object.entries(c.expected_buffers ?? {})) {
          const info = bufMap.get(bname)!;
          const out = Buffer.alloc(info.len);
          for (let i = 0; i < info.len; i++) out[i] = mem.peekByte(info.addr + i);
          assert.equal(out.toString("hex"), expHex, `${name}/${c.name}: buffer ${bname} mismatch`);
        }
        totalCases++;
      }
    }
    assert.ok(totalCases >= 27, `expected >= 27 arm64 emulator cases, got ${totalCases}`);
  });

  it("end-to-end WebM Cluster -> VP8 Frame Header -> 6-Tap MC -> BT.601 YUV420p->RGBA8 pipeline", () => {
    const demux = loadWasm("webm_cluster_demux_step");
    const hdr = loadWasm("vp8_frame_hdr_parse");
    const mc = loadWasm("vp8_mc_sixtap_luma_chroma");
    const yuv = loadWasm("yuv420_planar_to_rgba8");

    const vp8Pub = JSON.parse(readFileSync(join(ROOT, "catalog/video/vp8_frame_hdr_parse@0.0.0/tests/public.json"), "utf8"));
    const vp8Frame = Buffer.from(vp8Pub.cases[0].buffers[0].hex, "hex");
    const sbBody = Buffer.concat([Buffer.from([0x81, 0x00, 0x21, 0x80]), vp8Frame]);
    const clusterBody = Buffer.concat([
      Buffer.from([0xe7, 0x82, 0x03, 0xe8]),
      Buffer.from([0xa3, 0x80 | sbBody.length]),
      sbBody,
    ]);
    const webm = Buffer.concat([Buffer.from([0x1f, 0x43, 0xb6, 0x75, 0x80 | clusterBody.length]), clusterBody]);

    demux.u8.set(webm, 65536);
    let pos = demux.call(65536, webm.length, 0, 131072);
    assert.equal(demux.dv.getInt32(131076, true), 1);
    pos = demux.call(65536, webm.length, pos, 131072);
    assert.equal(demux.dv.getInt32(131080, true), 1000);
    pos = demux.call(65536, webm.length, pos, 131072);
    assert.equal(demux.dv.getInt32(131076, true), 3);
    const payOff = demux.dv.getInt32(131092, true);
    const payLen = demux.dv.getInt32(131096, true);
    assert.equal(payLen, vp8Frame.length);

    hdr.u8.set(webm.subarray(payOff, payOff + payLen), 65536);
    const fpOff = hdr.call(65536, payLen, 131072);
    assert.ok(fpOff > 10);
    assert.equal(hdr.dv.getInt32(131072, true), 0);
    assert.equal(hdr.dv.getInt32(131092, true), 320);
    assert.equal(hdr.dv.getInt32(131096, true), 240);

    const refY = new Uint8Array(64).fill(180);
    mc.u8.set(refY, 65536);
    const pr = [8, 8, 8, 0, 0, 4, 4, 8, 8, 0];
    pr.forEach((v, i) => mc.dv.setInt32(73728 + i * 4, v, true));
    assert.equal(mc.call(65536, 64, 73728, 81920, 131072), 64);
    const yPlane = mc.u8.slice(131072, 131072 + 64);
    assert.equal(yPlane[0], 180);

    const yuvBuf = new Uint8Array(64 + 16 + 16);
    yuvBuf.set(yPlane, 0);
    yuvBuf.fill(128, 64);
    yuv.u8.set(yuvBuf, 65536);
    assert.equal(yuv.call(65536, yuvBuf.length, 8, 8, 0, 131072), 64);
    const expGray = (298 * (180 - 16) + 128) >> 8;
    assert.equal(yuv.u8[131072], expGray);
    assert.equal(yuv.u8[131073], expGray);
    assert.equal(yuv.u8[131074], expGray);
    assert.equal(yuv.u8[131075], 255);
  });
});
