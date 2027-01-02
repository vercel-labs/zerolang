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
  "fvar_table_parse",
  "avar_axis_map",
  "gvar_packed_deltas_decode",
  "glyf_contour_flatten",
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

describe("Phase 2 PR-14a: OpenType variable font & TrueType outline routines (4 routines × 3 arches)", () => {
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
    assert.ok(totalCases >= 24, `expected >= 24 emulator cases, ran ${totalCases}`);
  });

  it("end-to-end variable font pipeline: fvar -> avar -> gvar -> glyf_contour_flatten (wasm32)", () => {
    const fvar = loadWasm("fvar_table_parse");
    const avar = loadWasm("avar_axis_map");
    const gvar = loadWasm("gvar_packed_deltas_decode");
    const glyf = loadWasm("glyf_contour_flatten");

    const pF = 65536, pOutA = 131072;
    fvar.dv.setUint16(pF + 0, 1, false);
    fvar.dv.setUint16(pF + 2, 0, false);
    fvar.dv.setUint16(pF + 4, 16, false);
    fvar.dv.setUint16(pF + 6, 2, false);
    fvar.dv.setUint16(pF + 8, 1, false);
    fvar.dv.setUint16(pF + 10, 20, false);
    fvar.dv.setUint16(pF + 12, 0, false);
    fvar.dv.setUint16(pF + 14, 0, false);
    fvar.dv.setUint32(pF + 16, 0x77676874, false);
    fvar.dv.setInt32(pF + 20, 100 * 65536, false);
    fvar.dv.setInt32(pF + 24, 400 * 65536, false);
    fvar.dv.setInt32(pF + 28, 900 * 65536, false);
    fvar.dv.setUint16(pF + 32, 0, false);
    fvar.dv.setUint16(pF + 34, 256, false);
    assert.equal(fvar.call(pF, 36, pOutA), 1);
    assert.equal(fvar.dv.getUint32(pOutA, true), 0x77676874);

    const pA = 65536;
    avar.dv.setUint16(pA + 0, 1, false);
    avar.dv.setUint16(pA + 2, 0, false);
    avar.dv.setUint16(pA + 4, 0, false);
    avar.dv.setUint16(pA + 6, 1, false);
    avar.dv.setUint16(pA + 8, 4, false);
    const pairs: Array<[number, number]> = [[-16384, -16384], [0, 0], [8192, 12288], [16384, 16384]];
    pairs.forEach(([f, t], idx) => {
      avar.dv.setInt16(pA + 10 + idx * 4, f, false);
      avar.dv.setInt16(pA + 12 + idx * 4, t, false);
    });
    const mapped = avar.call(pA, 26, 0, 8192 + 16384);
    assert.equal(mapped, 12288);

    const pG = 65536, pDx = 131072, pDy = 139264;
    const packed = [0x80, 0x01, 16, 16, 0x80, 0x81, 0x01, 16, 16];
    packed.forEach((b, i) => { gvar.mem[pG + i] = b; });
    const consX = gvar.call(pG, packed.length, 4, pDx);
    assert.equal(consX, 5);
    const consY = gvar.call(pG + consX, packed.length - consX, 4, pDy);
    assert.equal(consY, 4);

    const basePts: Array<[number, number]> = [[0, 0], [100, 0], [100, 100], [0, 100]];
    const scale = mapped / 16384;
    const pPts = 65536, pFl = 73728, pEnd = 77824, pPr = 81920, pEdges = 131072;
    basePts.forEach(([x, y], i) => {
      const dx = gvar.dv.getInt16(pDx + i * 2, true) * scale;
      const dy = gvar.dv.getInt16(pDy + i * 2, true) * scale;
      glyf.dv.setFloat32(pPts + i * 8, x + dx, true);
      glyf.dv.setFloat32(pPts + i * 8 + 4, y + dy, true);
      glyf.mem[pFl + i] = 0;
    });
    glyf.dv.setUint16(pEnd, 3, true);
    glyf.dv.setUint32(pPr + 0, 4, true);
    glyf.dv.setUint32(pPr + 4, 1, true);
    glyf.dv.setUint32(pPr + 8, 4, true);
    const edgeCount = glyf.call(pPts, pFl, pEnd, pPr, pEdges, 512);
    assert.equal(edgeCount, 16);
    const firstX = glyf.dv.getFloat32(pEdges + 0, true);
    const firstY = glyf.dv.getFloat32(pEdges + 4, true);
    const lastX = glyf.dv.getFloat32(pEdges + (edgeCount - 1) * 16 + 8, true);
    const lastY = glyf.dv.getFloat32(pEdges + (edgeCount - 1) * 16 + 12, true);
    assert.ok(Math.abs(firstX - lastX) < 1e-4 && Math.abs(firstY - lastY) < 1e-4, "flattened glyph contour must close");
  });
});
