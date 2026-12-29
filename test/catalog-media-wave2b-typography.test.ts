import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { DEFAULT_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  DEFAULT_LIMITS as WASM_LIMITS,
  callExport,
  decodeWasmModule,
  instantiateModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";
import { parseWasmTypedArg, serializeWasmValue } from "../src/wasm/trace.ts";
import { ROOT } from "./harness.ts";

type NativeArch = "x86_64" | "arm64";
type AllArch = "x86_64" | "arm64" | "wasm32";

const WAVE2B_ROUTINES: readonly string[] = [
  "sfnt_table_find",
  "cmap_fmt4_lookup",
  "cmap_fmt12_lookup",
  "loca_glyph_span",
  "glyf_header_parse",
  "glyf_simple_decode",
  "hmtx_lookup",
  "kern_fmt0_lookup",
  "cff_index_entry",
  "cff_t2_num_decode",
  "woff2_header_parse",
  "woff2_u128_decode",
  "fvar_axis_normalize",
  "gvar_tuple_scalar",
  "gvar_delta_apply",
  "glyph_edge_coverage_row",
  "coverage_to_alpha_u8",
  "latin_ligature_sub",
  "latin_shape_positions",
  "uax14_break_class",
  "line_wrap_greedy",
  "path_polyline_sample",
];

function isHostUnavailable(error: string): boolean {
  return (
    error === "guest-exec-missing" ||
    error === "guest-build" ||
    error === "arch-mismatch" ||
    error === "namespaces-unavailable" ||
    error === "isolation-unavailable" ||
    error === "guest-spawn" ||
    error === "guest-nonsense" ||
    error === "wsl-missing" ||
    error === "wsl-no-distribution" ||
    error === "wsl-not-wsl2"
  );
}

let cachedX64Probe: { available: boolean; reason: string } | null = null;

function probeNativeX64Guest(): { available: boolean; reason: string } {
  if (cachedX64Probe !== null) return cachedX64Probe;
  const reply = runGuest({
    code: Uint8Array.from([0x31, 0xc0, 0xc3]),
    stdin: new Uint8Array(0),
    limits: DEFAULT_LIMITS,
    maxInput: 4096,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: "linux-x86_64",
  });
  if (reply.error === "" && reply.run.outcome === "returned") {
    cachedX64Probe = { available: true, reason: "" };
  } else if (isHostUnavailable(reply.error)) {
    cachedX64Probe = { available: false, reason: `native x86-64 guest-exec unavailable: ${reply.error}` };
  } else {
    assert.fail(`unexpected x86-64 guest probe error: ${reply.error}: ${reply.detail}`);
  }
  return cachedX64Probe;
}

function loadFontCode(name: string, arch: AllArch): Uint8Array {
  const rel = `catalog/font/${name}@0.0.0/${arch}/code.hex`;
  const parsed = parseHexInput(readFileSync(join(ROOT, rel), "utf8"));
  assert.equal(parsed.ok, true, `failed to parse ${rel}`);
  return Uint8Array.from(parsed.bytes);
}

function u64Hex(n: number | bigint): string {
  const v = typeof n === "bigint" ? n : BigInt(n);
  return "0x" + BigInt.asUintN(64, v).toString(16);
}

function packBuffers(buffers: readonly Uint8Array[]): { image: Uint8Array; offsets: number[] } {
  const offsets: number[] = [];
  let total = 16;
  for (const buf of buffers) {
    const aligned = (total + 15) & ~15;
    offsets.push(aligned);
    total = aligned + Math.max(buf.length, 16);
  }
  const image = new Uint8Array(total);
  for (let i = 0; i < buffers.length; i++) {
    image.set(buffers[i]!, offsets[i]!);
  }
  return { image, offsets };
}

function archRegs(arch: NativeArch): readonly [string, string, string, string, string, string] {
  return arch === "arm64" ? ["x0", "x1", "x2", "x3", "x4", "x5"] : ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
}

function callNative(
  arch: NativeArch,
  name: string,
  buffers: readonly Uint8Array[],
  args: readonly (number | bigint | { buf: number })[],
  rwInput: boolean,
): { result: bigint; buffersAfter: Uint8Array[] } {
  const { image, offsets } = packBuffers(buffers);
  const rnames = archRegs(arch);
  const regs: Record<string, string> = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (typeof a === "object") {
      regs[rnames[i]!] = `input+0x${offsets[a.buf]!.toString(16)}`;
    } else {
      regs[rnames[i]!] = u64Hex(a);
    }
  }
  const reply = runGuest({
    code: loadFontCode(name, arch),
    stdin: image,
    limits: DEFAULT_LIMITS,
    maxInput: 1 << 20,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: arch === "arm64" ? "linux-aarch64" : "linux-x86_64",
    regs,
    rwInput,
    dumpInput: rwInput,
  });
  assert.equal(reply.error, "", `native run failed (${arch} ${name}): ${reply.error}: ${reply.detail}`);
  assert.equal(reply.run.outcome, "returned", `native outcome=${reply.run.outcome} (${arch} ${name}): ${reply.detail}`);
  const after = reply.inputAfter ?? image;
  const buffersAfter = buffers.map((b, idx) => after.slice(offsets[idx]!, offsets[idx]! + b.length));
  return { result: BigInt.asIntN(64, BigInt(reply.run.result)), buffersAfter };
}

function callWasm(
  name: string,
  buffers: readonly Uint8Array[],
  args: readonly (number | bigint | { buf: number })[],
): { result: bigint; buffersAfter: Uint8Array[] } {
  const decoded = decodeWasmModule(loadFontCode(name, "wasm32"));
  assert.equal(decoded.ok, true, `wasm decode failed for ${name}`);
  const inst = instantiateModule(decoded.module, { limits: WASM_LIMITS, imports: [], hooks: null });
  assert.equal(inst.ok, true, `wasm instantiate failed for ${name}`);
  const mem = inst.instance.memories[0]!;
  const { image, offsets } = packBuffers(buffers);
  mem.bytes.set(image, 0);

  const wArgs: WasmValue[] = args.map((a) => {
    const n = typeof a === "object"
      ? offsets[a.buf]! | 0
      : (typeof a === "bigint" ? Number(BigInt.asIntN(32, a)) : a | 0);
    const parsed = parseWasmTypedArg(`i32:${String(n)}`);
    assert.ok(parsed !== null, `parseWasmTypedArg failed for ${String(n)}`);
    return parsed;
  });

  const res = callExport(inst.instance, name, wArgs);
  assert.equal(res.status, "returned", `wasm call failed for ${name}: ${res.status}`);
  const rv = res.values[0]!;
  const ser = serializeWasmValue(rv);
  assert.ok(ser.type === "i32" || ser.type === "i64", `unexpected wasm return type ${ser.type}`);
  const result = BigInt(ser.dec);
  const buffersAfter = buffers.map((b, idx) => mem.bytes.slice(offsets[idx]!, offsets[idx]! + b.length));
  return { result, buffersAfter };
}

function callAny(
  arch: AllArch,
  name: string,
  buffers: readonly Uint8Array[],
  args: readonly (number | bigint | { buf: number })[],
  rwInput: boolean = false,
): { result: bigint; buffersAfter: Uint8Array[] } {
  if (arch === "wasm32") return callWasm(name, buffers, args);
  return callNative(arch, name, buffers, args, rwInput);
}

function i32ArrayBytes(vals: readonly number[]): Uint8Array {
  const buf = new Uint8Array(vals.length * 4);
  const dv = new DataView(buf.buffer);
  for (let i = 0; i < vals.length; i++) dv.setInt32(i * 4, vals[i]!, true);
  return buf;
}

function readI32Array(buf: Uint8Array): number[] {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const out: number[] = [];
  for (let i = 0; i < buf.length; i += 4) out.push(dv.getInt32(i, true));
  return out;
}

test("Wave 2b catalog seals: all 22 typography routines validate and statically verify across x86_64, arm64, and wasm32", () => {
  for (const name of WAVE2B_ROUTINES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, "catalog", "font", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `validate failed for font/${name}@0.0.0/${arch}: ${val.message}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `verify failed for font/${name}@0.0.0/${arch}: ${ver.message}`);
    }
  }
});

test("Wave 2b TTF/OTF + CFF + WOFF2 parsing pipeline matches bit-for-bit across x86-64, AArch64, and wasm32", () => {
  const x64 = probeNativeX64Guest();
  const arches: readonly AllArch[] = x64.available ? ["x86_64", "arm64", "wasm32"] : ["arm64", "wasm32"];

  // Synthetic SFNT directory with cmap, loca, glyf, hmtx, kern tables
  const sfntDir = Buffer.from(
    "000100000002002000010000" +
    "636d617011223344000001000000002e" +
    "676c7966556677880000020000000018",
    "hex",
  );
  const cmap4 = Buffer.from(
    "0004002e00000006000400010002005a0063ffff000000410061ffffffc200000001000000040000002a002b002c",
    "hex",
  );
  const cmap12 = Buffer.from(
    "000c0000000000280000000000000002000000410000005a000000030001f6000001f64f00000064",
    "hex",
  );
  const locaShort = Buffer.from("0000000c0018", "hex");
  const simpleGlyf = Buffer.from("000100000000006400c800020002b0003f012300643200c8", "hex");
  const hmtx = Buffer.from("0258003201f4fff00014ffec", "hex");
  const kern0 = Buffer.from("0002000c0001000000010002ffb0000200030014", "hex");
  const cffIdx = Buffer.from("0002010104064142434445", "hex");
  const cffNum = Buffer.from("ff00018000", "hex");
  const woff2Hdr = Buffer.from(
    "774f463200010000000000400005000000000200000000100001000000000000" +
    "0000000000000000000000000000000000000000000000000000000000000000",
    "hex",
  );
  const woff2Var = Buffer.from("8fffffff7f", "hex");

  const digests: Record<string, string> = {};
  for (const arch of arches) {
    const rSfnt = callAny(arch, "sfnt_table_find", [sfntDir], [{ buf: 0 }, sfntDir.length, 0x636d6170]);
    assert.equal(rSfnt.result, (0x100n << 32n) | 0x2en);

    const rC4a = callAny(arch, "cmap_fmt4_lookup", [cmap4], [{ buf: 0 }, cmap4.length, 65]);
    const rC4b = callAny(arch, "cmap_fmt4_lookup", [cmap4], [{ buf: 0 }, cmap4.length, 98]);
    assert.equal(rC4a.result, 3n);
    assert.equal(rC4b.result, 43n);

    const rC12 = callAny(arch, "cmap_fmt12_lookup", [cmap12], [{ buf: 0 }, cmap12.length, 0x1f602]);
    assert.equal(rC12.result, 102n);

    const rLoca = callAny(arch, "loca_glyph_span", [locaShort], [{ buf: 0 }, locaShort.length, 0, 1]);
    assert.equal(rLoca.result, (24n << 32n) | 24n);

    const rGh = callAny(arch, "glyf_header_parse", [new Uint8Array(20), simpleGlyf], [{ buf: 0 }, { buf: 1 }, simpleGlyf.length], true);
    assert.equal(rGh.result, 1n);
    assert.deepEqual(readI32Array(rGh.buffersAfter[0]!), [1, 0, 0, 100, 200]);

    const rGs = callAny(arch, "glyf_simple_decode", [new Uint8Array(24), simpleGlyf], [{ buf: 0 }, 3, { buf: 1 }, simpleGlyf.length], true);
    assert.equal(rGs.result, 3n);

    const rHmtx = callAny(arch, "hmtx_lookup", [hmtx], [{ buf: 0 }, hmtx.length, 2, 3]);
    assert.equal(rHmtx.result, (500n << 16n) | 0xffecn);

    const rKern = callAny(arch, "kern_fmt0_lookup", [kern0], [{ buf: 0 }, kern0.length, 1, 2]);
    assert.equal(rKern.result, -80n);

    const rCffIdx = callAny(arch, "cff_index_entry", [cffIdx], [{ buf: 0 }, cffIdx.length, 1]);
    assert.equal(rCffIdx.result, (9n << 32n) | 2n);

    const rCffNum = callAny(arch, "cff_t2_num_decode", [new Uint8Array(4), cffNum], [{ buf: 0 }, { buf: 1 }, cffNum.length], true);
    assert.equal(rCffNum.result, 5n);
    assert.deepEqual(readI32Array(rCffNum.buffersAfter[0]!), [0x00018000]);

    const rW2h = callAny(arch, "woff2_header_parse", [new Uint8Array(32), woff2Hdr], [{ buf: 0 }, { buf: 1 }, woff2Hdr.length], true);
    assert.equal(rW2h.result, 5n);

    const rW2u = callAny(arch, "woff2_u128_decode", [new Uint8Array(4), woff2Var], [{ buf: 0 }, { buf: 1 }, woff2Var.length], true);
    assert.equal(rW2u.result, 5n);

    digests[arch] = [
      rSfnt.result, rC4a.result, rC4b.result, rC12.result, rLoca.result,
      rGh.result, Buffer.from(rGh.buffersAfter[0]!).toString("hex"),
      rGs.result, Buffer.from(rGs.buffersAfter[0]!).toString("hex"),
      rHmtx.result, rKern.result, rCffIdx.result,
      rCffNum.result, Buffer.from(rCffNum.buffersAfter[0]!).toString("hex"),
      rW2h.result, Buffer.from(rW2h.buffersAfter[0]!).toString("hex"),
      rW2u.result, Buffer.from(rW2u.buffersAfter[0]!).toString("hex"),
    ].join("|");
  }

  for (let i = 1; i < arches.length; i++) {
    assert.equal(digests[arches[i]!], digests[arches[0]!], `${arches[i]} must match ${arches[0]} bit-for-bit`);
  }
});

test("Wave 2b variable-font interpolation + analytic outline-to-coverage rasterization pipeline matches bit-for-bit across x86-64, AArch64, and wasm32", () => {
  const x64 = probeNativeX64Guest();
  const arches: readonly AllArch[] = x64.available ? ["x86_64", "arm64", "wasm32"] : ["arm64", "wasm32"];

  const digests: Record<string, string> = {};
  for (const arch of arches) {
    // 1. Normalize wght=650 on [100, 400, 900] -> +0.5 (8192)
    const rNorm = callAny(arch, "fvar_axis_normalize", [], [650 << 16, 100 << 16, 400 << 16, 900 << 16]);
    assert.equal(rNorm.result, 8192n);

    // 2. Compute gvar tuple scalar for peak=1.0, region=[0, 1.0] -> 8192
    const rSc = callAny(arch, "gvar_tuple_scalar", [], [Number(rNorm.result), 16384, 0, 16384]);
    assert.equal(rSc.result, 8192n);

    // 3. Apply bold deltas to box left/right x-coords in Q8: [320, 960] + 0.5*[-64, +64] -> [288, 992]
    const basePts = i32ArrayBytes([320, 960]);
    const deltas = i32ArrayBytes([-64, 64]);
    const rDel = callAny(arch, "gvar_delta_apply", [basePts, deltas], [{ buf: 0 }, { buf: 1 }, 2, Number(rSc.result)], true);
    assert.equal(rDel.result, 2n);
    const [xLeft, xRight] = readI32Array(rDel.buffersAfter[0]!) as [number, number];
    assert.equal(xLeft, 288);
    assert.equal(xRight, 992);

    // 4. Rasterize both vertical edges onto scanline y=0 (width 6) and resolve to 8-bit alpha
    const leftEdge = i32ArrayBytes([xLeft, 0, xLeft, 256]);
    const rightEdge = i32ArrayBytes([xRight, 256, xRight, 0]);
    const rE1 = callAny(arch, "glyph_edge_coverage_row", [new Uint8Array(24), leftEdge], [{ buf: 0 }, 6, { buf: 1 }, 0], true);
    assert.equal(rE1.result, 1n);
    const rE2 = callAny(arch, "glyph_edge_coverage_row", [rE1.buffersAfter[0]!, rightEdge], [{ buf: 0 }, 6, { buf: 1 }, 0], true);
    assert.equal(rE2.result, 1n);

    const rAlpha = callAny(arch, "coverage_to_alpha_u8", [new Uint8Array(6), rE2.buffersAfter[0]!], [{ buf: 0 }, { buf: 1 }, 6], true);
    assert.equal(rAlpha.result, 6n);
    // xLeft = 288 = 1.125 -> pixel 1 = 0.875*256 = 224 (0xe0); pixel 2 = 255; xRight = 992 = 3.875 -> pixel 3 = 224 (0xe0)
    assert.deepEqual(Array.from(rAlpha.buffersAfter[0]!), [0, 224, 255, 224, 0, 0]);

    digests[arch] = [
      rNorm.result, rSc.result, xLeft, xRight,
      Buffer.from(rE2.buffersAfter[0]!).toString("hex"),
      Buffer.from(rAlpha.buffersAfter[0]!).toString("hex"),
    ].join("|");
  }

  for (let i = 1; i < arches.length; i++) {
    assert.equal(digests[arches[i]!], digests[arches[0]!], `${arches[i]} must match ${arches[0]} bit-for-bit`);
  }
});

test("Wave 2b shaping + UAX#14 wrapping + text-on-a-path pipeline matches bit-for-bit across x86-64, AArch64, and wasm32", () => {
  const x64 = probeNativeX64Guest();
  const arches: readonly AllArch[] = x64.available ? ["x86_64", "arm64", "wasm32"] : ["arm64", "wasm32"];

  // Input "office" -> ligature sub ("ffi" -> 0xfb03) -> 4 glyphs -> shape with kern -> UAX#14 wrap -> sample on 3-4-5 path
  const inp = i32ArrayBytes([0x6f, 0x66, 0x66, 0x69, 0x63, 0x65]);
  const rules = i32ArrayBytes([
    0x66, 0x66, 0x69, 0xfb03,
    0x66, 0x69, 0x00, 0xfb01,
  ]);
  const adv4 = i32ArrayBytes([600, 900, 500, 550]);
  const kern0 = Buffer.from("0001000600000000006ffb03ffd8", "hex"); // ('o', 'ffi') -> -40
  const wrapCps = [0x41, 0x42, 0x20, 0x43, 0x44, 0x2e]; // "AB CD."
  const wrapAdvs = i32ArrayBytes([10, 10, 5, 10, 10, 5]);
  const pathPts = i32ArrayBytes([0, 0, 768, 1024, 1536, 1024]);

  const digests: Record<string, string> = {};
  for (const arch of arches) {
    // 1. Ligature substitution
    const rLig = callAny(arch, "latin_ligature_sub", [new Uint8Array(24), inp, rules], [{ buf: 0 }, 6, { buf: 1 }, 6, { buf: 2 }, 2], true);
    assert.equal(rLig.result, 4n);
    const shapedGids = rLig.buffersAfter[0]!.slice(0, 16);
    assert.deepEqual(readI32Array(shapedGids), [0x6f, 0xfb03, 0x63, 0x65]);

    // 2. Shaped glyph positions with pair kerning
    const rPos = callAny(arch, "latin_shape_positions", [new Uint8Array(16), shapedGids, adv4, kern0], [{ buf: 0 }, { buf: 1 }, { buf: 2 }, 4, { buf: 3 }, kern0.length], true);
    assert.equal(rPos.result, 2510n);
    assert.deepEqual(readI32Array(rPos.buffersAfter[0]!), [0, 560, 1460, 1960]);

    // 3. UAX#14 break classification + greedy wrap
    const clsBytes = new Uint8Array(wrapCps.length);
    for (let i = 0; i < wrapCps.length; i++) {
      const rCls = callAny(arch, "uax14_break_class", [], [wrapCps[i]!]);
      clsBytes[i] = Number(rCls.result);
    }
    assert.deepEqual(Array.from(clsBytes), [0, 0, 1, 0, 0, 6]);
    const rWrap = callAny(arch, "line_wrap_greedy", [clsBytes, wrapAdvs], [{ buf: 0 }, { buf: 1 }, wrapCps.length, 35]);
    assert.equal(rWrap.result, 3n);

    // 4. Text on a path: sample shaped glyph positions along polyline
    const rPath = callAny(arch, "path_polyline_sample", [new Uint8Array(16), pathPts], [{ buf: 0 }, { buf: 1 }, 3, 640], true);
    assert.equal(rPath.result, 1n);
    assert.deepEqual(readI32Array(rPath.buffersAfter[0]!), [384, 512, 9830, 13107]);

    const rPath2 = callAny(arch, "path_polyline_sample", [new Uint8Array(16), pathPts], [{ buf: 0 }, { buf: 1 }, 3, 1536], true);
    assert.equal(rPath2.result, 1n);
    assert.deepEqual(readI32Array(rPath2.buffersAfter[0]!), [1024, 1024, 16384, 0]);

    digests[arch] = [
      rLig.result, Buffer.from(shapedGids).toString("hex"),
      rPos.result, Buffer.from(rPos.buffersAfter[0]!).toString("hex"),
      Buffer.from(clsBytes).toString("hex"), rWrap.result,
      rPath.result, Buffer.from(rPath.buffersAfter[0]!).toString("hex"),
      rPath2.result, Buffer.from(rPath2.buffersAfter[0]!).toString("hex"),
    ].join("|");
  }

  for (let i = 1; i < arches.length; i++) {
    assert.equal(digests[arches[i]!], digests[arches[0]!], `${arches[i]} must match ${arches[0]} bit-for-bit`);
  }
});
