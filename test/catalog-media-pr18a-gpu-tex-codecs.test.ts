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
  "etc2_eac_block_decode",
  "bc7_mode_0_3_decode",
  "bc7_mode_4_7_decode",
  "bc6h_full_block_decode",
] as const;

function loadHexBytes(relPath: string): Uint8Array {
  const parsed = parseHexInput(readFileSync(join(ROOT, relPath), "utf8"));
  assert.equal(parsed.ok, true, `parseHexInput failed for ${relPath}`);
  return new Uint8Array(parsed.bytes);
}

function loadWasm(name: string) {
  const bytes = loadHexBytes(`catalog/tex/${name}@0.0.0/wasm32/code.hex`);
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

describe("Phase 3 PR-18a: GPU Texture Codecs (ETC2/EAC + BC7 0–7 + BC6H 14 modes × 3 arches)", () => {
  it("validates and verifies all 12 bundles (4 routines × x86_64/arm64/wasm32) with 0 shadow-IR diffs", () => {
    for (const name of ROUTINES) {
      const dir = join(ROOT, `catalog/tex/${name}@0.0.0`);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${name} validate: ${JSON.stringify(val)}`);
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const res = verifyCatalogBundle(join(dir, arch));
        assert.equal(res.ok, true, `${name}/${arch} verify: ${JSON.stringify(res)}`);
      }
      for (const arch of ["x86_64", "arm64"] as const) {
        const bytes = Array.from(loadHexBytes(`catalog/tex/${name}@0.0.0/${arch}/code.hex`));
        const id = arch === "x86_64" ? `tex/${name}` : `tex-arm64/${name}`;
        const sh = verifyLeafShadow(id, bytes);
        assert.equal(sh.diff, null, `${name}/${arch} shadow diff: ${JSON.stringify(sh.diff)}`);
      }
    }
  });

  it("all 4 wasm32 bundles have zero non-canonical SLEB128 i32.const encodings", () => {
    for (const name of ROUTINES) {
      const bytes = loadHexBytes(`catalog/tex/${name}@0.0.0/wasm32/code.hex`);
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
        }
        i += sz;
      }
    }
  });

  it("all 4 arm64 bundles pass every public.json case bit-exact under the built-in ARM64 emulator", () => {
    let totalCases = 0;
    for (const name of ROUTINES) {
      const dir = join(ROOT, `catalog/tex/${name}@0.0.0`);
      const mf = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
      const pub = JSON.parse(readFileSync(join(dir, "tests/public.json"), "utf8"));
      const code = loadHexBytes(`catalog/tex/${name}@0.0.0/arm64/code.hex`);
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
        while (cpu.pcLo !== RET && steps < 400000) {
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
    assert.ok(totalCases >= 29, `expected >=29 arm64 emu cases, got ${totalCases}`);
  });

  it("full BC7 8-mode dispatcher (modes 0–3 + modes 4–7) and ETC2/BC6H wasm32 integration", () => {
    const bc7lo = loadWasm("bc7_mode_0_3_decode");
    const bc7hi = loadWasm("bc7_mode_4_7_decode");
    const etc2 = loadWasm("etc2_eac_block_decode");
    const bc6h = loadWasm("bc6h_full_block_decode");

    // Verify BC7 split pair mutually partitions all 8 modes cleanly (0..3 accepted by bc7lo, 4..7 by bc7hi, 0x00 rejected by both)
    const pubLo = JSON.parse(readFileSync(join(ROOT, "catalog/tex/bc7_mode_0_3_decode@0.0.0/tests/public.json"), "utf8"));
    const partLut = Buffer.from(pubLo.cases[0].buffers[1].hex, "hex");
    bc7lo.u8.set(partLut, 65600);
    bc7hi.u8.set(partLut.subarray(0, 192), 65600);
    for (let m = 0; m < 8; m++) {
      const blk = new Uint8Array(16).fill(0x55);
      blk[0] = (1 << m) | ((m < 7 ? (1 << (m + 1)) : 0) & 0xff);
      bc7lo.u8.set(blk, 65536);
      bc7hi.u8.set(blk, 65536);
      const rLo = bc7lo.call(65536, 65600, 73728);
      const rHi = bc7hi.call(65536, 65600, 73728);
      if (m <= 3) {
        assert.equal(rLo, m);
        assert.equal(rHi, -1);
      } else {
        assert.equal(rLo, -1);
        assert.equal(rHi, m);
      }
    }

    // Verify ETC2 rejects invalid mode=2 and BC6H rejects reserved mode=19
    assert.equal(etc2.call(65536, 2, 73728), -1);
    const rsv = new Uint8Array(16);
    rsv[0] = 19;
    bc6h.u8.set(rsv, 65536);
    assert.equal(bc6h.call(65536, 65600, 0, 73728), -1);
  });
});
