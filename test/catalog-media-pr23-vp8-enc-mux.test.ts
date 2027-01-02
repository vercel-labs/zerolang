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
  "vp8_bool_encode_seq",
  "vp8_frame_hdr_write",
  "vp8_rc_qp_step",
  "webm_mux_write",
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

function rfc6386BoolDecode(data: Uint8Array, probs: number[]): number[] {
  let rng = 255;
  let val = ((data[0] ?? 0) << 8) | (data[1] ?? 0);
  let pos = 2;
  let bits = 0;
  const out: number[] = [];
  for (const prob of probs) {
    const split = 1 + (((rng - 1) * prob) >> 8);
    const bigSplit = split << 8;
    if (val >= bigSplit) {
      out.push(1);
      val -= bigSplit;
      rng -= split;
    } else {
      out.push(0);
      rng = split;
    }
    while (rng < 128) {
      rng <<= 1;
      val <<= 1;
      bits++;
      if (bits === 8) {
        bits = 0;
        val |= pos < data.length ? (data[pos] as number) : 0;
        pos++;
      }
    }
  }
  return out;
}

describe("Phase 5 PR-23: VP8 Entropy Encoder, Frame Header Writer, RC QP & WebM Muxer (4 video/* × 3 arches)", () => {
  it("validates and verifies all 12 bundles (4 routines × x86_64/arm64/wasm32), 4/4 arm64 PROVES_V1, 0 shadow-IR diffs", () => {
    for (const name of ROUTINES) {
      const dir = join(ROOT, `catalog/video/${name}@0.0.0`);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${name} validate: ${JSON.stringify(val)}`);
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const res = verifyCatalogBundle(join(dir, arch));
        assert.equal(res.ok, true, `${name}/${arch} verify: ${JSON.stringify(res)}`);
      }
      const mf = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
      const parsed = parseJson(JSON.stringify(mf.arches.arm64.contract));
      assert.equal(parsed.ok, true);
      const cval = validateContract(parsed.value);
      assert.equal(cval.ok, true);
      const a64Bytes = Array.from(loadHexBytes(`catalog/video/${name}@0.0.0/arm64/code.hex`));
      const leafRes = verifyLeaf(a64Bytes, arm64ProfileById(cval.value.isa_profile)!, null, cval.value);
      assert.equal(leafRes.ok, true, `video-arm64/${name} v1: ${leafRes.code} ${leafRes.message}`);

      for (const arch of ["x86_64", "arm64"] as const) {
        const bytes = Array.from(loadHexBytes(`catalog/video/${name}@0.0.0/${arch}/code.hex`));
        const id = arch === "x86_64" ? `video/${name}` : `video-arm64/${name}`;
        const sh = verifyLeafShadow(id, bytes);
        assert.equal(sh.diff, null, `${name}/${arch} shadow diff: ${JSON.stringify(sh.diff)}`);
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
    for (const name of ROUTINES) {
      const base = join(ROOT, `catalog/video/${name}@0.0.0`);
      const mf = JSON.parse(readFileSync(join(base, "manifest.json"), "utf8"));
      const pub = JSON.parse(readFileSync(join(base, "tests/public.json"), "utf8"));
      const cb = loadHexBytes(`catalog/video/${name}@0.0.0/arm64/code.hex`);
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
          assert.equal(st, STEP_OK, `${name}/${c.name} trap ${st}`);
          steps++;
        }
        const ret = (cpu.getRegHi(0, false) | 0) * 4294967296 + (cpu.getRegLo(0, false) >>> 0);
        assert.equal(ret, c.expected.status, `${name}/${c.name} ret mismatch`);
        for (const [bname, expHex] of Object.entries<string>(c.expected_buffers ?? {})) {
          const info = bufMap.get(bname)!;
          const out = Buffer.alloc(info.len);
          for (let k = 0; k < info.len; k++) out[k] = mem.readU8(info.addr + k);
          assert.equal(out.toString("hex"), expHex, `${name}/${c.name} buf ${bname} mismatch`);
        }
        totalCases++;
      }
    }
    assert.ok(totalCases >= 20, `expected >= 20 ARM64 emu cases, got ${totalCases}`);
  });

  it("end-to-end VP8 encode pipeline (RC QP -> Bool Sequence Encode & RFC 6386 Decode Round-Trip -> Frame Header -> WebM Mux)", () => {
    // 1. Rate-control step selects frame Q-index
    const rc = loadWasm("vp8_rc_qp_step");
    [50000, 262144, 19, 32, 8, 100, 6, 0].forEach((v, idx) => rc.dv.setUint32(65536 + idx * 4, v, true));
    const q = rc.call(65536, 120000);
    assert.ok(q >= 32 && q <= 38);

    // 2. Boolean arithmetic sequence encode (100 symbols incl. carry chain) + exact RFC 6386 decode round-trip!
    const be = loadWasm("vp8_bool_encode_seq");
    const bits: number[] = [];
    const probs: number[] = [];
    for (let i = 0; i < 100; i++) {
      const bit = i < 40 ? 1 : (i * 5 + 1) & 1;
      const prob = i < 40 ? 250 : 1 + ((i * 29 + 11) % 255);
      bits.push(bit);
      probs.push(prob);
      be.u8[65536 + i * 2] = bit;
      be.u8[65536 + i * 2 + 1] = prob;
    }
    const part0Len = be.call(65536, 100, 73728, 512);
    assert.ok(part0Len >= 8 && part0Len <= 512);
    const part0 = be.u8.slice(73728, 73728 + part0Len);
    assert.deepEqual(rfc6386BoolDecode(part0, probs), bits);

    // 3. Write 10-byte VP8 keyframe header + append partition 0
    const fh = loadWasm("vp8_frame_hdr_write");
    [0, 0, 1, part0Len, 320, 240, 0, 0].forEach((v, idx) => fh.dv.setUint32(65536 + idx * 4, v, true));
    const hdrLen = fh.call(65536, 73728);
    assert.equal(hdrLen, 10);
    const vp8Frame = new Uint8Array(hdrLen + part0Len);
    vp8Frame.set(fh.u8.slice(73728, 73728 + hdrLen), 0);
    vp8Frame.set(part0, hdrLen);

    // 4. Mux into a complete RFC 8794 WebM container
    const wm = loadWasm("webm_mux_write");
    wm.u8.set(vp8Frame, 65536);
    [320, 240, 0, 1].forEach((v, idx) => wm.dv.setUint32(73728 + idx * 4, v, true));
    const webmLen = wm.call(65536, vp8Frame.length, 73728, 81920, 4096);
    assert.equal(webmLen, 113 + vp8Frame.length);
    const webm = wm.u8.slice(81920, 81920 + webmLen);
    assert.equal(webm[0], 0x1a);
    assert.equal(webm[1], 0x45);
    assert.equal(webm[2], 0xdf);
    assert.equal(webm[3], 0xa3);
    assert.deepEqual(webm.slice(113), vp8Frame);
  });
});
