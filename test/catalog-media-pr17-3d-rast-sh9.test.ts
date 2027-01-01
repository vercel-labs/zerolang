import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { stepCpu } from "../src/arm64/emu/cpu.ts";
import { EmuMemory, PERM_R, PERM_W, PERM_X } from "../src/arm64/emu/memory.ts";
import { Arm64Cpu, STEP_OK } from "../src/arm64/emu/state.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { arm64ProfileById } from "../src/verify/isa-arm64.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { verifyLeafShadow } from "../src/verify/shadow-ir.ts";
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
  { area: "rast", name: "msaa4x_resolve_rgba8" },
  { area: "shade", name: "sh9_irradiance_eval" },
  { area: "rast", name: "tri_raster_depth_only" },
  { area: "rast", name: "clip_tri_frustum_6plane" },
] as const;

function loadHexBytes(relPath: string): Uint8Array {
  const parsed = parseHexInput(readFileSync(join(ROOT, relPath), "utf8"));
  assert.equal(parsed.ok, true, `parseHexInput failed for ${relPath}`);
  return new Uint8Array(parsed.bytes);
}

function loadWasm(area: string, name: string) {
  const bytes = loadHexBytes(`catalog/${area}/${name}@0.0.0/wasm32/code.hex`);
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

describe("Phase 3 PR-17: 3D Software Rasterizer Core & SH9 Irradiance (4 routines × 3 arches)", () => {
  it("validates and verifies all 12 bundles (4 routines × x86_64/arm64/wasm32), 4/4 arm64 PROVES_V1, 0 shadow-IR diffs", () => {
    for (const r of ROUTINES) {
      const dir = join(ROOT, `catalog/${r.area}/${r.name}@0.0.0`);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${r.name} validate: ${JSON.stringify(val)}`);
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const res = verifyCatalogBundle(join(dir, arch));
        assert.equal(res.ok, true, `${r.name}/${arch} verify: ${JSON.stringify(res)}`);
      }
      const mf = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
      const parsed = parseJson(JSON.stringify(mf.arches.arm64.contract));
      assert.equal(parsed.ok, true);
      const cval = validateContract(parsed.value);
      assert.equal(cval.ok, true);
      const a64Bytes = Array.from(loadHexBytes(`catalog/${r.area}/${r.name}@0.0.0/arm64/code.hex`));
      const leafRes = verifyLeaf(a64Bytes, arm64ProfileById(cval.value.isa_profile)!, null, cval.value);
      assert.equal(leafRes.ok, true, `${r.area}-arm64/${r.name} v1: ${leafRes.code} ${leafRes.message}`);

      for (const arch of ["x86_64", "arm64"] as const) {
        const bytes = Array.from(loadHexBytes(`catalog/${r.area}/${r.name}@0.0.0/${arch}/code.hex`));
        const id = arch === "x86_64" ? `${r.area}/${r.name}` : `${r.area}-arm64/${r.name}`;
        const sh = verifyLeafShadow(id, bytes);
        assert.equal(sh.diff, null, `${r.name}/${arch} shadow diff: ${JSON.stringify(sh.diff)}`);
      }
    }
  });

  it("all 4 wasm32 bundles have zero non-canonical SLEB128 i32.const encodings", () => {
    for (const r of ROUTINES) {
      const bytes = loadHexBytes(`catalog/${r.area}/${r.name}@0.0.0/wasm32/code.hex`);
      let i = 8;
      while (i < bytes.length) {
        const id = bytes[i++] ?? 0;
        let sz = 0, sh = 0, b = 0;
        do { b = bytes[i++] ?? 0; sz |= (b & 0x7f) << sh; sh += 7; } while (b & 0x80);
        if (id === 10) {
          const end = i + sz;
          let p = i;
          let nfn = 0; sh = 0;
          do { b = bytes[p++] ?? 0; nfn |= (b & 0x7f) << sh; sh += 7; } while (b & 0x80);
          for (let f = 0; f < nfn; f++) {
            let bsz = 0; sh = 0;
            do { b = bytes[p++] ?? 0; bsz |= (b & 0x7f) << sh; sh += 7; } while (b & 0x80);
            const fend = p + bsz;
            let ng = 0; sh = 0;
            do { b = bytes[p++] ?? 0; ng |= (b & 0x7f) << sh; sh += 7; } while (b & 0x80);
            for (let g = 0; g < ng; g++) { do { b = bytes[p++] ?? 0; } while (b & 0x80); p++; }
            while (p < fend) {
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
                assert.equal(p - st, enc.length, `${r.name}: non-canonical i32.const ${val}`);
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
              } else if (op === 0x0e) {
                let cnt = 0; sh = 0;
                do { b = bytes[p++] ?? 0; cnt |= (b & 0x7f) << sh; sh += 7; } while (b & 0x80);
                for (let k = 0; k <= cnt; k++) { do { b = bytes[p++] ?? 0; } while (b & 0x80); }
              }
            }
          }
          assert.equal(p, end);
          break;
        }
        i += sz;
      }
    }
  });

  it("all 4 arm64 bundles pass every public.json case bit-exact under the built-in ARM64 emulator", () => {
    let totalCases = 0;
    for (const r of ROUTINES) {
      const base = join(ROOT, `catalog/${r.area}/${r.name}@0.0.0`);
      const mf = JSON.parse(readFileSync(join(base, "manifest.json"), "utf8"));
      const pub = JSON.parse(readFileSync(join(base, "tests/public.json"), "utf8"));
      const cb = loadHexBytes(`catalog/${r.area}/${r.name}@0.0.0/arm64/code.hex`);
      for (const c of pub.cases) {
        const mem = new EmuMemory(16 * 1024 * 1024);
        const CODE = 0x10000000, RET = 0x18000000, DATA = 0x20000000, SP = 0x30010000;
        mem.mapPages(CODE, 0x10000, PERM_R | PERM_X);
        mem.loadBytes(CODE, cb);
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
        while (cpu.pcLo !== RET && steps < 400000) {
          const st = stepCpu(cpu, mem);
          assert.equal(st, STEP_OK, `${r.name}/${c.name} trap ${st}`);
          steps++;
        }
        const ret = (cpu.getRegHi(0, false) | 0) * 4294967296 + (cpu.getRegLo(0, false) >>> 0);
        assert.equal(ret, c.expected.status, `${r.name}/${c.name} ret mismatch`);
        for (const [bname, expHex] of Object.entries<string>(c.expected_buffers ?? {})) {
          const info = bufMap.get(bname)!;
          const out = Buffer.alloc(info.len);
          for (let k = 0; k < info.len; k++) out[k] = mem.readU8(info.addr + k);
          assert.equal(out.toString("hex"), expHex, `${r.name}/${c.name} buf ${bname} mismatch`);
        }
        totalCases++;
      }
    }
    assert.ok(totalCases >= 18, `expected >= 18 ARM64 emu cases, got ${totalCases}`);
  });

  it("end-to-end 3D pipeline wasm32 integration (6-plane near-behind clip + watertight 256px shared-edge Z + 4x MSAA + SH9)", () => {
    // 1. 6-plane homogeneous clip with vertex 0 behind camera (w = -0.5, z = -1.5) -> 4 vertices all satisfying |x,y,z| <= w
    const clip = loadWasm("rast", "clip_tri_frustum_6plane");
    const Q = 65536;
    const verts = [
      [0, 0, -98304, -32768, 0, 0, Q, 0],
      [32768, -32768, 32768, 131072, Q, 0, 0, Q],
      [-32768, 32768, 32768, 131072, 0, Q, Q, Q],
    ];
    verts.forEach((vt, vi) => vt.forEach((val, ci) => clip.dv.setInt32(65536 + vi * 32 + ci * 4, val, true)));
    const nOut = clip.call(65536, 73728, 81920);
    assert.equal(nOut, 4);
    for (let i = 0; i < nOut; i++) {
      const x = clip.dv.getInt32(81920 + i * 32, true);
      const y = clip.dv.getInt32(81920 + i * 32 + 4, true);
      const z = clip.dv.getInt32(81920 + i * 32 + 8, true);
      const w = clip.dv.getInt32(81920 + i * 32 + 12, true);
      assert.ok(w > 0 && Math.abs(x) <= w + 1 && Math.abs(y) <= w + 1 && Math.abs(z) <= w + 1);
    }

    // 2. Watertight shared-edge depth rasterization: two triangles splitting 16x16 tile cover EXACTLY 256 pixels (0 cracks, 0 double-draws!)
    const rast = loadWasm("rast", "tri_raster_depth_only");
    for (let i = 0; i < 256; i++) rast.dv.setUint16(73728 + i * 2, 65535, true);
    const writeTri = (t: [number, number, number][]) => {
      t.forEach(([x, y, z], i) => {
        rast.dv.setInt32(65536 + i * 16, x, true);
        rast.dv.setInt32(65536 + i * 16 + 4, y, true);
        rast.dv.setUint32(65536 + i * 16 + 8, z, true);
        rast.dv.setUint32(65536 + i * 16 + 12, 0, true);
      });
    };
    writeTri([[0, 0, 1000], [256, 0, 2000], [0, 256, 3000]]);
    const cA = rast.call(65536, 0, 73728);
    writeTri([[256, 0, 2000], [256, 256, 4000], [0, 256, 3000]]);
    const cB = rast.call(65536, 0, 73728);
    assert.equal(cA + cB, 256);

    // 3. 4x MSAA resolve + SH9 diffuse irradiance
    const msaa = loadWasm("rast", "msaa4x_resolve_rgba8");
    msaa.u8.set([100, 100, 100, 255, 200, 100, 50, 255, 100, 200, 50, 255, 200, 200, 200, 255], 65536);
    assert.equal(msaa.call(65536, 1, 73728), 1);
    assert.deepEqual(Array.from(msaa.u8.slice(73728, 73732)), [150, 150, 100, 255]);

    const sh9 = loadWasm("shade", "sh9_irradiance_eval");
    [0, 32768, 0].forEach((v, i) => sh9.dv.setInt32(65536 + i * 4, v, true));
    for (let i = 0; i < 27; i++) sh9.dv.setInt32(73728 + i * 4, i < 3 ? 4096 : 0, true);
    assert.equal(sh9.call(65536, 73728, 81920), 0);
    assert.equal(sh9.dv.getUint32(81920, true), 4096);
  });
});
