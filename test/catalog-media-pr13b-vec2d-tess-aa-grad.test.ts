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

const PR13B_BUNDLES = [
  "catalog/vec2d/scanline_aa_coverage_span@0.0.0",
  "catalog/vec2d/grad_radial_conic_span@0.0.0",
  "catalog/vec2d/polygon_tessellate_earclip@0.0.0",
  "catalog/vec2d/polygon_boolean_clip@0.0.0",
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

describe("Phase 2 PR-13b — Deep 2D Polygon Tessellation, Boolean Clip, Analytic AA Coverage & Radial/Conic Gradients", () => {
  it("validates, statically verifies (x86_64, arm64, wasm32), and passes SLEB128 audit for all 4 bundles", () => {
    for (const rel of PR13B_BUNDLES) {
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const archPath = join(ROOT, rel, arch);
        const val = validateBundleDir(archPath);
        assert.equal(val.ok, true, `${rel}/${arch} validate: ${val.ok ? "" : val.message}`);
        const ver = verifyCatalogBundle(archPath);
        assert.equal(ver.ok, true, `${rel}/${arch} verify: ${ver.ok ? "" : ver.message}`);
      }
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

  it("executes all 4 arm64 bundles 100% bit-exact on the built-in ARM64 emulator", () => {
    for (const rel of PR13B_BUNDLES) {
      const m = JSON.parse(readFileSync(join(ROOT, rel, "manifest.json"), "utf8")) as {
        arches: { arm64: { contract: { abi: { params: Array<{ name: string; reg: string; kind: string }> } } } };
      };
      const pub = JSON.parse(readFileSync(join(ROOT, rel, "tests/public.json"), "utf8")) as {
        cases: Array<{
          name: string;
          buffers: Array<{ name: string; hex?: string; size?: number }>;
          params: Record<string, string | number>;
          expected: { status: number };
          expected_buffers?: Record<string, string>;
        }>;
      };
      const parsed = parseHexInput(readFileSync(join(ROOT, rel, "arm64/code.hex"), "utf8"));
      assert.ok(parsed.ok, `parse ${rel}/arm64`);
      const codeBytes = new Uint8Array(parsed.bytes);

      for (const c of pub.cases) {
        const mem = new EmuMemory(16 * 1024 * 1024);
        const CODE = 0x10000000;
        const RET = 0x18000000;
        const DATA = 0x20000000;
        const SP = 0x30010000;
        mem.mapPages(CODE, 0x10000, PERM_R | PERM_X);
        mem.loadBytes(CODE, codeBytes);
        mem.mapPages(DATA, 0x40000, PERM_R | PERM_W);
        mem.mapPages(0x30000000, 0x10000, PERM_R | PERM_W);

        const bufMap = new Map<string, { addr: number; len: number }>();
        let off = 0;
        for (const b of c.buffers) {
          const data = b.hex !== undefined ? Buffer.from(b.hex, "hex") : Buffer.alloc(b.size ?? 0);
          mem.loadBytes(DATA + off, new Uint8Array(data));
          bufMap.set(b.name, { addr: DATA + off, len: data.length });
          off = (off + data.length + 63) & ~63;
        }

        const cpu = new Arm64Cpu();
        cpu.pcLo = CODE;
        cpu.pcHi = 0;
        cpu.setReg(30, RET, 0, true, false);
        cpu.setReg(31, SP, 0, true, true);
        for (const p of m.arches.arm64.contract.abi.params) {
          const v = c.params[p.name]!;
          const reg = Number(p.reg.slice(1));
          const val = p.kind === "ptr" ? bufMap.get(String(v))!.addr : Number(v);
          cpu.setReg(reg, val >>> 0, Math.floor(val / 4294967296) >>> 0, true, false);
        }

        let steps = 0;
        while (cpu.pcLo !== RET && steps < 500_000) {
          const st = stepCpu(cpu, mem);
          assert.equal(st, STEP_OK, `${rel}/arm64 ${c.name}: trap ${st} at pc=0x${(cpu.pcLo - CODE).toString(16)}`);
          steps++;
        }
        assert.equal(cpu.pcLo, RET, `${rel}/arm64 ${c.name}: exceeded step limit`);
        const ret = (cpu.getRegHi(0, false) | 0) * 4294967296 + (cpu.getRegLo(0, false) >>> 0);
        assert.equal(ret, c.expected.status, `${rel}/arm64 ${c.name}: status mismatch`);
        for (const [bname, expHex] of Object.entries(c.expected_buffers ?? {})) {
          const info = bufMap.get(bname)!;
          const out = Buffer.alloc(info.len);
          for (let i = 0; i < info.len; i++) out[i] = mem.peekByte(info.addr + i);
          assert.equal(out.toString("hex"), expHex, `${rel}/arm64 ${c.name}: buffer ${bname} mismatch`);
        }
      }
    }
  });

  it("composes polygon_boolean_clip -> polygon_tessellate_earclip -> scanline_aa_coverage_span + grad_radial_conic_span", () => {
    // 1. Clip [0..10]x[0..10] against [4.5..15]x[4.5..15] => [4.5..10]x[4.5..10] (area = 30.25)
    const clip = loadWasm("catalog/vec2d/polygon_boolean_clip@0.0.0", "polygon_boolean_clip");
    const subj = [[0, 0], [10, 0], [10, 10], [0, 10]];
    const clp = [[4.5, 4.5], [15, 4.5], [15, 15], [4.5, 15]];
    for (let i = 0; i < 4; i++) {
      clip.dv.setFloat32(65536 + i * 8, subj[i]![0]!, true);
      clip.dv.setFloat32(65536 + i * 8 + 4, subj[i]![1]!, true);
      clip.dv.setFloat32(131072 + i * 8, clp[i]![0]!, true);
      clip.dv.setFloat32(131072 + i * 8 + 4, clp[i]![1]!, true);
    }
    const nOut = clip.call([65536, 4, 131072, 4, 196608, 262144]);
    assert.equal(nOut, 4);

    // 2. Triangulate the clipped polygon with polygon_tessellate_earclip
    const ear = loadWasm("catalog/vec2d/polygon_tessellate_earclip@0.0.0", "polygon_tessellate_earclip");
    ear.mem.set(clip.mem.subarray(196608, 196608 + nOut * 8), 65536);
    const nTri = ear.call([65536, nOut, 131072, 64, 196608]);
    assert.equal(nTri, 2);
    let areaSum = 0;
    for (let t = 0; t < nTri; t++) {
      const i0 = ear.dv.getUint16(131072 + t * 6, true);
      const i1 = ear.dv.getUint16(131072 + t * 6 + 2, true);
      const i2 = ear.dv.getUint16(131072 + t * 6 + 4, true);
      const ax = ear.dv.getFloat32(65536 + i0 * 8, true);
      const ay = ear.dv.getFloat32(65536 + i0 * 8 + 4, true);
      const bx = ear.dv.getFloat32(65536 + i1 * 8, true);
      const by = ear.dv.getFloat32(65536 + i1 * 8 + 4, true);
      const cx = ear.dv.getFloat32(65536 + i2 * 8, true);
      const cy = ear.dv.getFloat32(65536 + i2 * 8 + 4, true);
      areaSum += 0.5 * ((bx - ax) * (cy - ay) - (by - ay) * (cx - ax));
    }
    assert.ok(Math.abs(areaSum - 30.25) < 1e-4, `expected area 30.25, got ${areaSum}`);

    // 3. Rasterize clipped polygon edges on scanline y = 7.0 with scanline_aa_coverage_span
    const aa = loadWasm("catalog/vec2d/scanline_aa_coverage_span@0.0.0", "scanline_aa_coverage_span");
    for (let i = 0; i < nOut; i++) {
      const j = (i + 1) % nOut;
      aa.dv.setFloat32(65536 + i * 16 + 0, clip.dv.getFloat32(196608 + i * 8, true), true);
      aa.dv.setFloat32(65536 + i * 16 + 4, clip.dv.getFloat32(196608 + i * 8 + 4, true), true);
      aa.dv.setFloat32(65536 + i * 16 + 8, clip.dv.getFloat32(196608 + j * 8, true), true);
      aa.dv.setFloat32(65536 + i * 16 + 12, clip.dv.getFloat32(196608 + j * 8 + 4, true), true);
    }
    aa.dv.setUint32(131072 + 0, nOut, true);
    aa.dv.setUint32(131072 + 4, 0, true);
    aa.dv.setFloat32(131072 + 8, 7.0, true);
    aa.dv.setUint32(131072 + 12, 0, true);
    assert.equal(aa.call([65536, nOut * 16, 131072, 196608, 16, 262144]), 0);
    assert.equal(aa.mem[196608 + 3], 0);
    assert.equal(aa.mem[196608 + 4], 128);
    assert.equal(aa.mem[196608 + 5], 255);
    assert.equal(aa.mem[196608 + 9], 255);
    assert.equal(aa.mem[196608 + 10], 0);

    // 4. Radial + conic gradient span check
    const grad = loadWasm("catalog/vec2d/grad_radial_conic_span@0.0.0", "grad_radial_conic_span");
    for (let i = 0; i < 256; i++) {
      grad.mem[65536 + i * 4 + 0] = i;
      grad.mem[65536 + i * 4 + 1] = 255 - i;
      grad.mem[65536 + i * 4 + 2] = 0;
      grad.mem[65536 + i * 4 + 3] = 255;
    }
    grad.dv.setUint32(131072 + 0, 0, true); // radial
    grad.dv.setUint32(131072 + 4, 2, true); // reflect
    grad.dv.setFloat32(131072 + 8, 0.0, true);
    grad.dv.setFloat32(131072 + 12, 0.0, true);
    grad.dv.setFloat32(131072 + 16, 4.0, true);
    grad.dv.setFloat32(131072 + 20, 0.0, true);
    grad.dv.setFloat32(131072 + 24, 0.0, true);
    grad.dv.setUint32(131072 + 28, 9, true);
    assert.equal(grad.call([65536, 131072, 196608, 36]), 0);
    assert.equal(grad.mem[196608 + 0 * 4], 0);
    assert.equal(grad.mem[196608 + 4 * 4], 255);
    assert.equal(grad.mem[196608 + 8 * 4], 0);
  });
});
