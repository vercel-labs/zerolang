import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { stepCpu } from "../src/arm64/emu/cpu.ts";
import { EmuMemory, PERM_R, PERM_W, PERM_X } from "../src/arm64/emu/memory.ts";
import { Arm64Cpu, STEP_OK } from "../src/arm64/emu/state.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import {
  addU64,
  createConcreteState,
  evalX64Program,
  writeRegPlace,
} from "../src/verify/eval-x64-ir.ts";
import { u64FromLoHi, u64FromSignedInt } from "../src/verify/ir-x64.ts";
import { gprIndex } from "../src/verify/isa-profile.ts";
import { liftAndCheckX64 } from "../src/verify/lift-x64.ts";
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
  "av1_obu_parse",
  "av1_cdf_symbol_decode",
  "av1_tx_4x4_16x16_add",
  "av1_intra_pred_block",
  "av1_cdef_filter_block",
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

describe("Phase 4b PR-21: AV1 Main Profile Decode Foundation (5 video/av1_* routines × 3 arches)", () => {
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
    assert.ok(totalCases >= 31, `expected >= 31 arm64 emulator cases, got ${totalCases}`);
  });

  it("end-to-end AV1 Intra/AVIF keyframe pipeline (OBU -> CDF -> Intra -> 2D TX Add -> CDEF)", () => {
    const obu = loadWasm("av1_obu_parse");
    const cdf = loadWasm("av1_cdf_symbol_decode");
    const intra = loadWasm("av1_intra_pred_block");
    const tx = loadWasm("av1_tx_4x4_16x16_add");
    const cdef = loadWasm("av1_cdef_filter_block");

    // 1. Parse reduced-still AV1 Sequence Header (1920x1080)
    const obuPub = JSON.parse(readFileSync(join(ROOT, "catalog/video/av1_obu_parse@0.0.0/tests/public.json"), "utf8"));
    const stream = Buffer.from(obuPub.cases[1].buffers[0].hex, "hex");
    obu.u8.set(stream, 65536);
    const next = obu.call(65536, stream.length, 2, 131072);
    assert.ok(next > 2);
    assert.equal(obu.dv.getInt32(131072, true), 1); // OBU_SEQUENCE_HEADER
    assert.equal(obu.dv.getInt32(131112, true), 1920);
    assert.equal(obu.dv.getInt32(131116, true), 1080);

    // 2. Decode an adaptive intra mode symbol via AV1 §8.2 CDF decoder
    cdf.u8.set(new Uint8Array([0x9c, 0x35, 0xe1, 0x4b]), 65536);
    [0, 32768, 20000, 0, 0, 0].forEach((v, i) => cdf.dv.setUint32(73728 + i * 4, v, true));
    [8192, 16384, 24576, 32768, 0].forEach((v, i) => cdf.dv.setUint16(81920 + i * 2, v, true));
    const sym = cdf.call(65536, 4, 73728, 81920, 4);
    assert.equal(sym, 1); // V_PRED
    assert.equal(cdf.dv.getUint16(81920 + 4 * 2, true), 1); // count incremented 0 -> 1

    // 3. Predict 8x8 block using decoded mode (V_PRED), apply 4x 4x4 DCT_DCT DC=+20 residual, then CDEF filter!
    const ref64 = new Uint8Array(64).fill(100);
    intra.u8.set(ref64, 65536);
    assert.equal(intra.call(65536, 3, sym, 131072), 64);
    const pred8x8 = intra.u8.slice(131072, 131072 + 64);
    assert.equal(pred8x8[0], 100);

    const coeffs = new Int32Array(256);
    for (let b = 0; b < 4; b++) coeffs[b * 16] = 640; // +20 DC residual per 4x4 block
    tx.u8.set(new Uint8Array(coeffs.buffer), 65536);
    tx.u8.set(pred8x8, 73728);
    assert.equal(tx.call(65536, 73728, 81920, 4, 0, 131072), 64);
    const recon8x8 = tx.u8.slice(131072, 131072 + 64);
    assert.equal(recon8x8[0], 120);

    // 4. Pad reconstructed 8x8 (all 120) to 12x12 and pass through CDEF (flat constant block stays 120!)
    const pad12 = new Uint8Array(144).fill(120);
    for (let r = 0; r < 8; r++) {
      for (let c = 0; c < 8; c++) pad12[(r + 2) * 12 + (c + 2)] = recon8x8[r * 8 + c]!;
    }
    cdef.u8.set(pad12, 65536);
    [6, 16, 4, 5, 5].forEach((v, i) => cdef.dv.setUint32(73728 + i * 4, v, true));
    assert.equal(cdef.call(65536, 73728, 131072), 64);
    assert.equal(cdef.u8[131072], 120);
    assert.equal(cdef.u8[131072 + 63], 120);
  });

  it("av1_obu_parse rejects truncated mid-header at 64 KiB boundary and oversized payloads across all 3 arches", () => {
    const x64Bytes = loadHexBytes("catalog/video/av1_obu_parse@0.0.0/x86_64/code.hex");
    const decX64 = decodeLeaf(Array.from(x64Bytes));
    assert.equal(decX64.ok, true);
    const liftedX64 = liftAndCheckX64(decX64.insns);
    assert.equal(liftedX64.ok, true);

    const a64Bytes = loadHexBytes("catalog/video/av1_obu_parse@0.0.0/arm64/code.hex");
    const w32 = loadWasm("av1_obu_parse");

    // 3 boundary regression vectors at 64 KiB (with valid decoy header bytes at offset 0..1 to catch any 16-bit wrap):
    const bufTruncExt = new Uint8Array(65536);
    bufTruncExt[0] = 0x00; bufTruncExt[1] = 0x04; bufTruncExt[65535] = 0x36; // OBU_FRAME has_ext=1, has_size=1 at EOF

    const bufTruncLeb = new Uint8Array(65536);
    bufTruncLeb[0] = 0x01; bufTruncLeb[65534] = 0x32; bufTruncLeb[65535] = 0x80; // continuation bit set at EOF

    const bufOversizePay = new Uint8Array(65536);
    bufOversizePay[65533] = 0x32; bufOversizePay[65534] = 0x05; bufOversizePay[65535] = 0xaa; // pay_sz=5, rem=1

    const vectors = [
      { name: "64k_trunc_ext", buf: bufTruncExt, len: 65536, pos: 65535 },
      { name: "64k_trunc_leb128", buf: bufTruncLeb, len: 65536, pos: 65534 },
      { name: "64k_payload_gt_rem", buf: bufOversizePay, len: 65536, pos: 65533 },
      { name: "gt_64k_len_rejected", buf: bufTruncExt, len: 65537, pos: 65535 },
    ];

    for (const v of vectors) {
      // 1. x86_64 via concrete IR evaluator
      const st = createConcreteState(65536 + 4096);
      st.mem.set(v.buf, 0);
      writeRegPlace(st, { reg: "rdi", width: 64, sub: "full64" }, addU64(st.memBase, u64FromLoHi(0, 0)));
      writeRegPlace(st, { reg: "rsi", width: 64, sub: "full64" }, u64FromSignedInt(v.len));
      writeRegPlace(st, { reg: "rdx", width: 64, sub: "full64" }, u64FromSignedInt(v.pos));
      writeRegPlace(st, { reg: "rcx", width: 64, sub: "full64" }, addU64(st.memBase, u64FromLoHi(65536 + 64, 0)));
      const rx = evalX64Program(liftedX64.lifted, st, 2000);
      assert.equal(rx.ok, true, `x86_64 ${v.name}: ${rx.ok ? "" : rx.message}`);
      assert.deepEqual(rx.state.regs[gprIndex("rax")], u64FromSignedInt(-1), `x86_64 ${v.name} must return -1`);

      // 2. arm64 via built-in ARM64 emulator
      const mem = new EmuMemory(16 * 1024 * 1024);
      const CODE = 0x10000000, RET = 0x18000000, DATA = 0x20000000, SP = 0x30010000;
      mem.mapPages(CODE, 0x10000, PERM_R | PERM_X); mem.loadBytes(CODE, a64Bytes);
      mem.mapPages(DATA, 0x20000, PERM_R | PERM_W); mem.mapPages(0x30000000, 0x10000, PERM_R | PERM_W);
      mem.loadBytes(DATA, v.buf);
      const cpu = new Arm64Cpu(); cpu.pcLo = CODE; cpu.pcHi = 0;
      cpu.setReg(30, RET, 0, true, false); cpu.setReg(31, SP, 0, true, true);
      cpu.setReg(0, DATA >>> 0, 0, true, false);
      cpu.setReg(1, v.len >>> 0, 0, true, false);
      cpu.setReg(2, v.pos >>> 0, 0, true, false);
      cpu.setReg(3, (DATA + 0x10100) >>> 0, 0, true, false);
      let steps = 0;
      while (cpu.pcLo !== RET && steps < 50000) {
        assert.equal(stepCpu(cpu, mem), STEP_OK, `arm64 ${v.name} trapped`);
        steps++;
      }
      const ra = (cpu.getRegHi(0, false) | 0) * 4294967296 + (cpu.getRegLo(0, false) >>> 0);
      assert.equal(ra, -1, `arm64 ${v.name} must return -1`);

      // 3. wasm32 via interpreter
      w32.u8.set(v.buf, 65536);
      const rw = w32.call(65536, v.len, v.pos, 196608);
      assert.equal(rw, -1, `wasm32 ${v.name} must return -1`);
    }
  });
});
