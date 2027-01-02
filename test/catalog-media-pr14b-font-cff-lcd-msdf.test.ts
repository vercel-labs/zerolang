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
  "glyf_compound_decode",
  "cff_charstring_eval",
  "subpixel_lcd_filter_rgb8",
  "glyph_msdf_gen",
] as const;

function loadHexBytes(relPath: string): Uint8Array {
  const parsed = parseHexInput(readFileSync(join(ROOT, relPath), "utf8"));
  assert.equal(parsed.ok, true, `parseHexInput failed for ${relPath}`);
  return new Uint8Array(parsed.bytes);
}

function loadWasm(name: string) {
  const bytes = loadHexBytes(`catalog/font/${name}@0.0.0/wasm32/code.hex`);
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

describe("Phase 2 PR-14b: Compound glyf, CFF Type-2 Charstrings, Subpixel LCD Filter & Glyph MSDF (4 routines × 3 arches)", () => {
  it("validates and verifies all 12 bundles (4 routines × x86_64/arm64/wasm32)", () => {
    for (const name of ROUTINES) {
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const archPath = join(ROOT, `catalog/font/${name}@0.0.0`, arch);
        const val = validateBundleDir(archPath);
        assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.ok ? "" : val.message}`);
        const ver = verifyCatalogBundle(archPath);
        assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
      }
    }
  });

  it("all 4 wasm32 bundles have zero non-canonical SLEB128 i32.const encodings", () => {
    for (const name of ROUTINES) {
      const bytes = loadHexBytes(`catalog/font/${name}@0.0.0/wasm32/code.hex`);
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
      const dir = join(ROOT, `catalog/font/${name}@0.0.0`);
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
      const code = loadHexBytes(`catalog/font/${name}@0.0.0/arm64/code.hex`);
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
        while (cpu.pcLo !== RET && steps < 500000) {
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
    assert.ok(totalCases >= 21, `expected >= 21 emulator cases, ran ${totalCases}`);
  });

  it("composes cff_charstring_eval -> glyph_msdf_gen (sharp corner median) and verifies LCD FIR energy conservation", () => {
    const cff = loadWasm("cff_charstring_eval");
    const msdf = loadWasm("glyph_msdf_gen");
    const lcd = loadWasm("subpixel_lcd_filter_rgb8");

    // 1. Evaluate a CCW 4x4 square [2..6]x[2..6] CFF charstring:
    //    (2, 2) rmoveto, (4, 4, -4) hlineto, endchar -> 4 closed directed edges!
    const cs = [139 + 2, 139 + 2, 21, 139 + 4, 139 + 4, 139 - 4, 6, 14];
    const pCs = 65536, pWork = 73728, pEdges = 131072;
    cs.forEach((b, i) => { cff.mem[pCs + i] = b; });
    const nEdges = cff.call(pCs, cs.length, 4, pWork, pEdges, 256);
    assert.equal(nEdges, 4);

    // 2. Color edges (cyan=6, magenta=5, yellow=3, cyan=6) and generate 8x8 MSDF!
    const colors = [6, 5, 3, 6];
    const pME = 65536, pMP = 73728, pOut = 131072;
    for (let i = 0; i < 4; i++) {
      msdf.dv.setFloat32(pME + i * 20 + 0, cff.dv.getFloat32(pEdges + i * 16 + 0, true), true);
      msdf.dv.setFloat32(pME + i * 20 + 4, cff.dv.getFloat32(pEdges + i * 16 + 4, true), true);
      msdf.dv.setFloat32(pME + i * 20 + 8, cff.dv.getFloat32(pEdges + i * 16 + 8, true), true);
      msdf.dv.setFloat32(pME + i * 20 + 12, cff.dv.getFloat32(pEdges + i * 16 + 12, true), true);
      msdf.dv.setUint32(pME + i * 20 + 16, colors[i]!, true);
    }
    msdf.dv.setUint32(pMP + 0, 4, true);
    msdf.dv.setUint32(pMP + 4, 8, true);
    msdf.dv.setUint32(pMP + 8, 8, true);
    msdf.dv.setFloat32(pMP + 12, 2.0, true);
    msdf.dv.setFloat32(pMP + 16, 0.0, true);
    msdf.dv.setFloat32(pMP + 20, 0.0, true);
    assert.equal(msdf.call(pME, pMP, pOut, 192), 192);
    const medianAt = (px: number, py: number): number => {
      const idx = pOut + (py * 8 + px) * 3;
      const a = [msdf.mem[idx]!, msdf.mem[idx + 1]!, msdf.mem[idx + 2]!].sort((x, y) => x - y);
      return a[1]!;
    };
    assert.ok(medianAt(3, 3) > 200, "interior pixel median must be strongly inside");
    assert.ok(medianAt(2, 2) > 140, "inside corner pixel must stay sharp");
    assert.ok(medianAt(1, 1) < 100, "outside corner pixel must stay outside");

    // 3. FreeType 5-tap LCD FIR energy conservation: single impulse 255 spreads to [8,77,86,77,8] (sum=256-1=255!)
    const pSrc = 65536, pDst = 131072;
    lcd.mem.fill(0, pSrc, pSrc + 15);
    lcd.mem[pSrc + 7] = 255;
    assert.equal(lcd.call(pSrc, 15, pDst), 5);
    let sum = 0;
    for (let i = 0; i < 15; i++) sum += lcd.mem[pDst + i]!;
    assert.equal(sum, 256); // 8+77+86+77+8 = 256 (exact rounded energy conservation)
  });
});
