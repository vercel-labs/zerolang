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
  "icc_tag_table_parse",
  "bradford_cat_matrix",
  "icc_trc_curv_para_eval",
  "xyz_lab_oklab_convert",
] as const;

function loadHexBytes(relPath: string): Uint8Array {
  const parsed = parseHexInput(readFileSync(join(ROOT, relPath), "utf8"));
  assert.equal(parsed.ok, true, `parseHexInput failed for ${relPath}`);
  return new Uint8Array(parsed.bytes);
}

function loadWasm(name: string) {
  const bytes = loadHexBytes(`catalog/color/${name}@0.0.0/wasm32/code.hex`);
  const mod = decodeWasmModule(bytes);
  assert.ok(mod.ok, `decode ${name}/wasm32`);
  const inst = instantiateModule(mod.module);
  assert.ok(inst.ok, `instantiate ${name}/wasm32`);
  const mem = inst.instance.memories[0]!;
  return {
    mem: mem.bytes,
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

describe("Phase 2 PR-16: Full ICC Color Engine (4 color/ routines × 3 arches)", () => {
  it("validates and verifies all 12 bundles (4 routines × x86_64/arm64/wasm32)", () => {
    for (const name of ROUTINES) {
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const archPath = join(ROOT, `catalog/color/${name}@0.0.0`, arch);
        const val = validateBundleDir(archPath);
        assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.ok ? "" : val.message}`);
        const ver = verifyCatalogBundle(archPath);
        assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
      }
    }
  });

  it("all 4 wasm32 bundles have zero non-canonical SLEB128 i32.const encodings", () => {
    for (const name of ROUTINES) {
      const bytes = loadHexBytes(`catalog/color/${name}@0.0.0/wasm32/code.hex`);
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

  it("all 4 arm64 bundles pass every public.json case bit-exact under the built-in ARM64 emulator", () => {
    let totalCases = 0;
    for (const name of ROUTINES) {
      const dir = join(ROOT, `catalog/color/${name}@0.0.0`);
      const mf = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
        arches: { arm64: { contract: { abi: { params: Array<{ name: string; reg: string; kind: string }> } } } };
      };
      const pub = JSON.parse(readFileSync(join(dir, "tests/public.json"), "utf8")) as {
        cases: Array<{
          name: string;
          buffers: Array<{ name: string; hex?: string; size?: number }>;
          params: Record<string, string | number>;
          expected: { status: number };
          expected_buffers?: Record<string, string>;
        }>;
      };
      const code = loadHexBytes(`catalog/color/${name}@0.0.0/arm64/code.hex`);
      for (const c of pub.cases) {
        const mem = new EmuMemory(16 * 1024 * 1024);
        const CODE = 0x10000000, RET = 0x18000000, DATA = 0x20000000, SP = 0x30010000;
        mem.mapPages(CODE, 0x10000, PERM_R | PERM_X);
        mem.loadBytes(CODE, code);
        mem.mapPages(DATA, 0x40000, PERM_R | PERM_W);
        mem.mapPages(0x30000000, 0x10000, PERM_R | PERM_W);
        const bufMap = new Map<string, { addr: number; len: number }>();
        let off = 0;
        for (const b of c.buffers) {
          const data = b.hex ? Buffer.from(b.hex, "hex") : Buffer.alloc(b.size ?? 0);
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
          const val = p.kind === "ptr" ? bufMap.get(String(v))!.addr : Number(v);
          const bv = BigInt.asUintN(64, BigInt(val));
          cpu.setReg(reg, Number(bv & 0xffffffffn), Number((bv >> 32n) & 0xffffffffn), true, false);
        }
        let steps = 0;
        while (cpu.pcLo !== RET && steps < 100000) {
          const st = stepCpu(cpu, mem);
          assert.equal(st, STEP_OK, `${name}/${c.name}: emulator trap ${st} at pc=0x${(cpu.pcLo - CODE).toString(16)}`);
          steps++;
        }
        assert.equal(cpu.pcLo, RET, `${name}/${c.name}: did not return`);
        const ret = (cpu.getRegHi(0, false) | 0) * 4294967296 + (cpu.getRegLo(0, false) >>> 0);
        assert.equal(ret, c.expected.status, `${name}/${c.name}: return status mismatch`);
        for (const [bname, expHex] of Object.entries(c.expected_buffers ?? {})) {
          const info = bufMap.get(bname)!;
          const out = Buffer.alloc(info.len);
          for (let i = 0; i < info.len; i++) out[i] = mem.peekByte(info.addr + i);
          assert.equal(out.toString("hex"), expHex, `${name}/${c.name}: buffer ${bname} mismatch`);
        }
        totalCases++;
      }
    }
    assert.ok(totalCases >= 22, `expected >= 22 emulator cases, ran ${totalCases}`);
  });

  it("Kill Gate 2: end-to-end ICC v4 tag -> sRGB para TRC -> Bradford D65->D50 -> XYZ/Lab/OKLab roundtrip (ΔE < 0.01)", () => {
    const icc = loadWasm("icc_tag_table_parse");
    const trc = loadWasm("icc_trc_curv_para_eval");
    const brad = loadWasm("bradford_cat_matrix");
    const cvt = loadWasm("xyz_lab_oklab_convert");

    // 1. Build a valid 1-tag ICC v4 profile carrying an IEC 61966-2.1 sRGB 'para' type-3 TRC tag
    const s15f16 = (v: number): number => Math.round(v * 65536);
    const pIcc = 65536, pTags = 131072;
    const tagOff = 144, tagSize = 32, profSize = tagOff + tagSize;
    icc.mem.fill(0, pIcc, pIcc + profSize);
    icc.dv.setUint32(pIcc + 0, profSize, false);
    icc.mem.set([0x61, 0x63, 0x73, 0x70], pIcc + 36); // 'acsp'
    icc.dv.setUint32(pIcc + 128, 1, false);
    icc.dv.setUint32(pIcc + 132, 0x72545243, false); // 'rTRC'
    icc.dv.setUint32(pIcc + 136, tagOff, false);
    icc.dv.setUint32(pIcc + 140, tagSize, false);
    icc.mem.set([0x70, 0x61, 0x72, 0x61], pIcc + tagOff); // 'para'
    icc.dv.setUint16(pIcc + tagOff + 8, 3, false);
    icc.dv.setInt32(pIcc + tagOff + 12, s15f16(2.4), false);
    icc.dv.setInt32(pIcc + tagOff + 16, s15f16(1 / 1.055), false);
    icc.dv.setInt32(pIcc + tagOff + 20, s15f16(0.055 / 1.055), false);
    icc.dv.setInt32(pIcc + tagOff + 24, s15f16(1 / 12.92), false);
    icc.dv.setInt32(pIcc + tagOff + 28, s15f16(0.04045), false);
    assert.equal(icc.call(pIcc, profSize, pTags), 1);
    const parsedOff = icc.dv.getUint32(pTags + 4, true);
    const parsedSz = icc.dv.getUint32(pTags + 8, true);
    assert.equal(parsedOff, tagOff);
    assert.equal(parsedSz, tagSize);

    // 2. Evaluate parsed sRGB TRC tag on sRGB RGB=(0.75, 0.5, 0.25)
    const pTag = 65536, pIn = 81920, pLin = 131072;
    trc.mem.set(icc.mem.subarray(pIcc + parsedOff, pIcc + parsedOff + parsedSz), pTag);
    const srgb = [0.75, 0.5, 0.25];
    srgb.forEach((v, idx) => trc.dv.setFloat32(pIn + idx * 4, v, true));
    assert.equal(trc.call(pTag, parsedSz, pIn, 3, pLin), 3);
    const lin = [0, 1, 2].map((idx) => trc.dv.getFloat32(pLin + idx * 4, true));
    assert.ok(Math.abs(lin[1]! - 0.214041) < 2e-4);

    // 3. Verify Bradford D65 -> D50 maps D65 whitepoint to D50 whitepoint within < 1e-5!
    const pWp = 65536, pMat = 131072;
    const wps = [0.95047, 1.0, 1.08883, 0.96422, 1.0, 0.82521];
    wps.forEach((v, idx) => brad.dv.setFloat32(pWp + idx * 4, v, true));
    assert.equal(brad.call(pWp, pMat), 0);
    const m = Array.from({ length: 9 }, (_, idx) => brad.dv.getFloat32(pMat + idx * 4, true));
    const d50x = m[0]! * 0.95047 + m[1]! * 1.0 + m[2]! * 1.08883;
    const d50y = m[3]! * 0.95047 + m[4]! * 1.0 + m[5]! * 1.08883;
    const d50z = m[6]! * 0.95047 + m[7]! * 1.0 + m[8]! * 1.08883;
    assert.ok(Math.abs(d50x - 0.96422) < 1e-5 && Math.abs(d50y - 1.0) < 1e-5 && Math.abs(d50z - 0.82521) < 1e-5);

    // 4. Linear sRGB -> XYZ(D65) -> Lab -> XYZ -> OKLab -> XYZ round-trip ΔE < 0.01!
    const X = 0.4124564 * lin[0]! + 0.3575761 * lin[1]! + 0.1804375 * lin[2]!;
    const Y = 0.2126729 * lin[0]! + 0.7151522 * lin[1]! + 0.0721750 * lin[2]!;
    const Z = 0.0193339 * lin[0]! + 0.1191920 * lin[1]! + 0.9503041 * lin[2]!;
    const pC0 = 65536, pC1 = 131072, pC2 = 196608;
    cvt.dv.setFloat32(pC0 + 0, X, true);
    cvt.dv.setFloat32(pC0 + 4, Y, true);
    cvt.dv.setFloat32(pC0 + 8, Z, true);
    assert.equal(cvt.call(pC0, 1, 0, pC1), 1); // XYZ -> Lab
    const L0 = cvt.dv.getFloat32(pC1 + 0, true);
    const a0 = cvt.dv.getFloat32(pC1 + 4, true);
    const b0 = cvt.dv.getFloat32(pC1 + 8, true);
    assert.equal(cvt.call(pC1, 1, 1, pC2), 1); // Lab -> XYZ
    assert.equal(cvt.call(pC2, 1, 2, pC1), 1); // XYZ -> OKLab
    assert.equal(cvt.call(pC1, 1, 3, pC2), 1); // OKLab -> XYZ
    assert.equal(cvt.call(pC2, 1, 0, pC1), 1); // XYZ -> Lab again
    const dL = cvt.dv.getFloat32(pC1 + 0, true) - L0;
    const da = cvt.dv.getFloat32(pC1 + 4, true) - a0;
    const db = cvt.dv.getFloat32(pC1 + 8, true) - b0;
    const dE76 = Math.sqrt(dL * dL + da * da + db * db);
    assert.ok(dE76 < 0.01, `expected roundtrip ΔE < 0.01, got ${dE76}`);
  });
});
