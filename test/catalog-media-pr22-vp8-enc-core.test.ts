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
  "vp8_ftx_4x4_wht_quant",
  "vp8_hadamard_satd",
  "vp8_me_diamond_subpel",
  "vp8_mb_mode_decide",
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

describe("Phase 5 PR-22: VP8 Encoder Core (4 video/vp8_* routines × 3 arches)", () => {
  it("validates and verifies all 12 bundles (4 routines × x86_64/arm64/wasm32)", () => {
    for (const name of ROUTINES) {
      const dir = join(ROOT, `catalog/video/${name}@0.0.0`);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${name} validate: ${JSON.stringify(val)}`);
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const res = verifyCatalogBundle(join(dir, arch));
        assert.equal(res.ok, true, `${name}/${arch} verify: ${JSON.stringify(res)}`);
      }
    }
  });

  it("all 4 wasm32 bundles have zero non-canonical SLEB128 i32.const encodings", () => {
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
            } else if (op === 0x42) {
              do { b = bytes[p++] ?? 0; } while (b & 0x80);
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

  it("all 4 arm64 bundles pass every public.json case bit-exact under the built-in ARM64 emulator", () => {
    let totalCases = 0;
    for (const name of ROUTINES) {
      const dir = join(ROOT, `catalog/video/${name}@0.0.0`);
      const mf = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
      const pub = JSON.parse(readFileSync(join(dir, "tests/public.json"), "utf8"));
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
        while (cpu.pcLo !== RET && steps < 4000000) {
          const st = stepCpu(cpu, mem);
          assert.equal(st, STEP_OK, `${name}/${c.name}: arm64 emu trap ${st}`);
          steps++;
        }
        const ret = (cpu.getRegHi(0, false) | 0) * 4294967296 + (cpu.getRegLo(0, false) >>> 0);
        assert.equal(ret, c.expected.status, `${name}/${c.name} status mismatch`);
        for (const [bname, expHex] of Object.entries(c.expected_buffers || {})) {
          const info = bufMap.get(bname)!;
          const got = Buffer.alloc(info.len);
          for (let i = 0; i < info.len; i++) got[i] = mem.readU8(info.addr + i);
          assert.equal(got.toString("hex"), expHex, `${name}/${c.name} buffer ${bname} mismatch`);
        }
        totalCases++;
      }
    }
    assert.ok(totalCases >= 21, `expected >=21 arm64 emu cases, got ${totalCases}`);
  });

  it("end-to-end closed-loop VP8 inter encoder pipeline (ME -> SATD -> RD Mode Decide -> FTX+Quant)", () => {
    const me = loadWasm("vp8_me_diamond_subpel");
    const rw = 32;
    const rh = 32;
    const st = 32;
    const refPlane = new Uint8Array(rw * rh);
    for (let y = 0; y < rh; y++) {
      for (let x = 0; x < rw; x++) {
        refPlane[y * st + x] = (y * 13 + x * 29 + (x ^ y) * 7) & 0xff;
      }
    }
    const srcBlk = new Uint8Array(256);
    for (let r = 0; r < 16; r++) {
      for (let c = 0; c < 16; c++) {
        srcBlk[r * 16 + c] = (refPlane[(9 + r) * st + (10 + c)]! + refPlane[(9 + r) * st + (11 + c)]! + 1) >> 1;
      }
    }
    me.u8.set(srcBlk, 65536);
    me.u8.set(refPlane, 73728);
    const meParams = [rw, rh, st, 8, 8, 12, 0, 1];
    for (let i = 0; i < meParams.length; i++) me.dv.setInt32(196608 + i * 4, meParams[i]!, true);
    const interSad = me.call(65536, 73728, refPlane.length, 196608, 204800);
    assert.equal(interSad, 0);
    assert.equal(me.dv.getInt32(204800, true), 20);
    assert.equal(me.dv.getInt32(204804, true), 8);

    const satd = loadWasm("vp8_hadamard_satd");
    const intraDc = new Uint8Array(256).fill(128);
    satd.u8.set(srcBlk, 65536);
    satd.u8.set(intraDc, 73728);
    const intraSatd = satd.call(65536, 73728, 81920, 16);
    assert.ok(intraSatd > 1000, `expected textured intra SATD > 1000, got ${intraSatd}`);

    const rd = loadWasm("vp8_mb_mode_decide");
    const cands = [
      [0, 0, intraSatd, 64],
      [7, 1, interSad, 120],
    ];
    for (let i = 0; i < cands.length; i++) {
      for (let k = 0; k < 4; k++) rd.dv.setUint32(65536 + i * 16 + k * 4, cands[i]![k]!, true);
    }
    const rdParams = [256, 32, 0, interSad, 8, 1];
    for (let i = 0; i < rdParams.length; i++) rd.dv.setUint32(73728 + i * 4, rdParams[i]!, true);
    const bestIdx = rd.call(65536, cands.length, 73728, 81920);
    assert.equal(bestIdx, 1);
    assert.equal(rd.dv.getUint32(81920 + 4, true), 7);
    assert.equal(rd.dv.getUint32(81920 + 8, true), 1);
    assert.equal(rd.dv.getUint32(81920 + 16, true), 1);

    const ftx = loadWasm("vp8_ftx_4x4_wht_quant");
    for (let i = 0; i < 16; i++) ftx.dv.setInt32(65536 + i * 4, srcBlk[i]! - 128, true);
    const qp = [0, 4096, 3277, 4, 6, 16, 20];
    for (let i = 0; i < qp.length; i++) ftx.dv.setInt32(73728 + i * 4, qp[i]!, true);
    const nz = ftx.call(65536, 73728, 81920, 90112);
    assert.ok(nz >= 1 && nz <= 16, `expected 1..16 non-zero coeffs, got ${nz}`);
    assert.equal(ftx.dv.getInt32(90112 + 64, true), ftx.dv.getInt32(90112, true) * 16);
  });
});
