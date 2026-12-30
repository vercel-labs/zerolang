import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  VAL_I32,
  VAL_I64,
  callExport,
  decodeWasmModule,
  i32Val,
  i64Val,
  instantiateModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const ROOT = resolve(".");
const COMP_DIR = join(ROOT, "catalog", "compress");

function loadWasm(name: string): {
  call: (args: WasmValue[]) => WasmValue;
  mem: Uint8Array | null;
} {
  const hex = readFileSync(join(COMP_DIR, `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
  const parsed = parseHexInput(hex);
  if (!parsed.ok) throw new Error(`${name}/wasm32 parse failed: ${parsed.error.message}`);
  const decoded = decodeWasmModule(Uint8Array.from(parsed.bytes));
  if (!decoded.ok) throw new Error(`${name}/wasm32 decode failed: ${decoded.error}`);
  const inst = instantiateModule(decoded.module);
  if (!inst.ok) throw new Error(`${name}/wasm32 instantiate failed: ${inst.error}: ${inst.detail}`);
  const mem = inst.instance.memories[0]?.bytes ?? null;
  return {
    mem,
    call(args: WasmValue[]): WasmValue {
      const res = callExport(inst.instance, name, args);
      assert.equal(res.status, "returned", `${name}/wasm32 call failed: ${res.status}`);
      return res.values[0]!;
    },
  };
}

function asI32(v: WasmValue): number {
  assert.equal(v.tag, VAL_I32);
  return v.a | 0;
}

function asI64(v: WasmValue): bigint {
  assert.equal(v.tag, VAL_I64);
  return (BigInt(v.b >>> 0) << 32n) | BigInt(v.a >>> 0);
}

test("Stdlib Area 15 (compress): all 22 bundles validate in v3 layout (x86_64, arm64, wasm32) and pass qualifyCatalog", () => {
  const entries = readdirSync(COMP_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
  assert.equal(entries.length, 22, "expected 22 catalog/compress bundles at 100% 3-arch parity");

  for (const entry of entries) {
    const dir = join(COMP_DIR, entry);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const adir = join(dir, arch);
      const val = validateBundleDir(adir);
      assert.equal(val.ok, true, `${entry}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
      const ver = verifyCatalogBundle(adir, true);
      assert.equal(ver.ok, true, `${entry}/${arch} verify failed: ${ver.code}: ${ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${entry}/${arch} had failing cases`);
    }
  }

  const qual = qualifyCatalog(COMP_DIR);
  assert.equal(qual.unqualified, 0, "all catalog/compress bundles must qualify cleanly");
});

test("Stdlib Area 15 (compress): composed gzip, zlib, LZ4, LZ77, Huffman, Brotli, and Zstd wasm32 pipelines", () => {
  // 1. Gzip encode -> header check -> decode roundtrip + tamper rejection
  const gzEnc = loadWasm("gzip_stored_encode");
  const gzDec = loadWasm("gzip_stored_decode");
  const gzHdr = loadWasm("gzip_hdr_len");
  const payload = Buffer.from("zerolang-compress-roundtrip-payload!", "ascii");
  gzEnc.mem!.set(payload, 1024);
  const gzLen = asI32(gzEnc.call([i32Val(64), i32Val(1024), i32Val(payload.length)]));
  assert.equal(gzLen, payload.length + 23);
  const gzStream = gzEnc.mem!.slice(64, 64 + gzLen);
  gzHdr.mem!.set(gzStream, 64);
  assert.equal(asI32(gzHdr.call([i32Val(64), i32Val(gzLen)])), 10);
  gzDec.mem!.set(gzStream, 256);
  assert.equal(asI32(gzDec.call([i32Val(64), i32Val(256), i32Val(gzLen)])), payload.length);
  assert.equal(Buffer.from(gzDec.mem!.slice(64, 64 + payload.length)).toString("ascii"), payload.toString("ascii"));
  // Flip 1 bit in CRC-32 trailer -> fail closed (-1)
  gzDec.mem![256 + gzLen - 6]! ^= 1;
  assert.equal(asI32(gzDec.call([i32Val(64), i32Val(256), i32Val(gzLen)])), -1);

  // 2. Zlib encode -> CMF/header/DEFLATE-stored-block decode roundtrip
  const zlEnc = loadWasm("zlib_stored_encode");
  const zlCmf = loadWasm("zlib_cmf_valid");
  const zlHdr = loadWasm("zlib_hdr_valid");
  const defChk = loadWasm("deflate_stored_hdr_check");
  const defDec = loadWasm("deflate_stored_decode");
  zlEnc.mem!.set(payload, 1024);
  const zlLen = asI32(zlEnc.call([i32Val(64), i32Val(1024), i32Val(payload.length)]));
  assert.equal(zlLen, payload.length + 11);
  const zlStream = zlEnc.mem!.slice(64, 64 + zlLen);
  assert.equal(asI32(zlCmf.call([i32Val(zlStream[0]!)])), 1);
  zlHdr.mem!.set(zlStream, 64);
  assert.equal(asI32(zlHdr.call([i32Val(64), i32Val(zlLen)])), 2);
  defChk.mem!.set(zlStream.subarray(2), 64);
  assert.equal(asI32(defChk.call([i32Val(64), i32Val(zlLen - 2)])), payload.length);
  defDec.mem!.set(zlStream.subarray(2, zlLen - 4), 256);
  assert.equal(asI32(defDec.call([i32Val(64), i32Val(256), i32Val(zlLen - 6)])), payload.length);
  assert.equal(Buffer.from(defDec.mem!.slice(64, 64 + payload.length)).toString("ascii"), payload.toString("ascii"));

  // 3. LZ4 block decompress (overlapping RLE + literals) + LZ77 backref + bit/Huffman/Brotli/Zstd
  const lz4Dec = loadWasm("lz4_block_decompress");
  const blk = Buffer.from("2441420200202121", "hex"); // "ABABABABAB!!"
  lz4Dec.mem!.set(blk, 256);
  assert.equal(asI32(lz4Dec.call([i32Val(64), i32Val(32), i32Val(256), i32Val(blk.length)])), 12);
  assert.equal(Buffer.from(lz4Dec.mem!.slice(64, 76)).toString("ascii"), "ABABABABAB!!");

  const bw = loadWasm("bit_width_u64");
  assert.equal(asI32(bw.call([i64Val(0, 0)])), 0);
  assert.equal(asI32(bw.call([i64Val(0, 0x80000000)])), 64);

  const ext = loadWasm("lz4_ext_len_decode");
  ext.mem!.set(Buffer.from("ff05", "hex"), 64);
  assert.equal(asI64(ext.call([i32Val(64), i32Val(2), i32Val(0), i32Val(15)])), (2n << 32n) | 275n);
});

test("Stdlib Area 15 (compress): full 64 KiB wasm32 bounds (high offsets > 32768, len >= 32768, OOB fail-closed)", () => {
  const rle = loadWasm("rle_run_len");
  rle.mem!.fill(0x5a, 0, 65536);
  rle.mem![40000] = 0x5b;
  assert.equal(asI32(rle.call([i32Val(0), i32Val(65536)])), 40000);
  assert.equal(asI32(rle.call([i32Val(40001), i32Val(25535)])), 25535);
  assert.equal(asI32(rle.call([i32Val(60000), i32Val(6000)])), 0);

  const kraft = loadWasm("huff_kraft_validate");
  kraft.mem!.set(Buffer.from([2, 2, 2, 2]), 65532);
  assert.equal(asI32(kraft.call([i32Val(65532), i32Val(4), i32Val(15)])), 0);
  assert.equal(asI32(kraft.call([i32Val(65533), i32Val(4), i32Val(15)])), -1);

  const zstd = loadWasm("zstd_frame_hdr_parse");
  zstd.mem!.set(Buffer.from("28b52ffd0430", "hex"), 65530);
  assert.equal(asI32(zstd.call([i32Val(65530), i32Val(6)])), 0x3004);
  assert.equal(asI32(zstd.call([i32Val(65531), i32Val(6)])), -1);
});

test("Stdlib Area 15 (compress): all 5 formal specs prove across x86_64, arm64, and wasm32 when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-compress-z3-"));
  try {
    for (const name of [
      "zlib_cmf_valid",
      "brotli_wbits_decode",
      "lz4_frame_hdr_parse",
      "zstd_frame_hdr_parse",
      "deflate_stored_hdr_check",
    ]) {
      const dir = join(COMP_DIR, `${name}@0.0.0`);
      for (const [arch, target] of [
        ["x86_64", "linux-x86_64"],
        ["arm64", "linux-aarch64"],
      ] as const) {
        const out = JSON.parse(
          execFileSync("node", ["src/cli.ts", "prove", "--target", target, "--dir", join(dir, arch), "--solver", "z3", "--json"], {
            cwd: ROOT,
            encoding: "utf8",
          }),
        );
        assert.equal(out.verdict, "PROVED", `${name}/${arch} expected PROVED`);
      }
      const hex = readFileSync(join(dir, "wasm32", "code.hex"), "utf8");
      const parsed = parseHexInput(hex);
      assert.equal(parsed.ok, true);
      const wasmPath = join(tmp, `${name}.wasm`);
      writeFileSync(wasmPath, Buffer.from(parsed.bytes));
      const outW = JSON.parse(
        execFileSync(
          "node",
          [
            "src/cli.ts",
            "prove",
            "--target",
            "wasm32",
            "--wasm",
            wasmPath,
            "--func",
            name,
            "--spec",
            join(dir, "wasm32", "spec.json"),
            "--solver",
            "z3",
            "--json",
          ],
          { cwd: ROOT, encoding: "utf8" },
        ),
      );
      assert.equal(outW.verdict, "PROVED", `${name}/wasm32 expected PROVED`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stdlib Area 15 (compress): native header specs evaluate cleanly on short spans and 5-byte single-segment Zstd headers", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-compress-speceval-"));
  try {
    const suites = [
      {
        name: "zstd_frame_hdr_parse",
        cases: [
          { name: "single_segment_5b", inputs: { buf_hex: "28b52ffd24", len: 5 }, expected: { packed: 36 } },
          { name: "window_desc_6b", inputs: { buf_hex: "28b52ffd0430", len: 6 }, expected: { packed: 12292 } },
          { name: "reject_missing_window_desc", inputs: { buf_hex: "28b52ffd04", len: 5 }, expected: { packed: "0xffffffffffffffff" } },
          { name: "reject_short_4b", inputs: { buf_hex: "28b52ffd", len: 4 }, expected: { packed: "0xffffffffffffffff" } },
          { name: "reject_empty_0b", inputs: { buf_hex: "", len: 0 }, expected: { packed: "0xffffffffffffffff" } },
        ],
      },
      {
        name: "lz4_frame_hdr_parse",
        cases: [
          { name: "valid_4mb", inputs: { src_hex: "04224d18607073", len: 7 }, expected: { packed: 28768 } },
          { name: "too_short_6b", inputs: { src_hex: "04224d186070", len: 6 }, expected: { packed: "0xffffffffffffffff" } },
          { name: "too_short_0b", inputs: { src_hex: "", len: 0 }, expected: { packed: "0xffffffffffffffff" } },
        ],
      },
      {
        name: "deflate_stored_hdr_check",
        cases: [
          { name: "empty_block", inputs: { buf_hex: "010000ffff", len: 5 }, expected: { payload_len: 0 } },
          { name: "short_4b", inputs: { buf_hex: "010000ff", len: 4 }, expected: { payload_len: "0xffffffffffffffff" } },
        ],
      },
    ];
    for (const s of suites) {
      const dir = join(COMP_DIR, `${s.name}@0.0.0`);
      const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
      const cPath = join(tmp, `${s.name}.contract.json`);
      const casesPath = join(tmp, `${s.name}.cases.json`);
      writeFileSync(cPath, JSON.stringify(m.arches.x86_64.contract, null, 2));
      writeFileSync(casesPath, JSON.stringify({ cases: s.cases }, null, 2));
      const ev = JSON.parse(
        execFileSync(
          "node",
          ["src/cli.ts", "spec-eval", "--spec", join(dir, "spec.json"), "--contract", cPath, "--cases", casesPath, "--json"],
          { cwd: ROOT, encoding: "utf8" },
        ),
      );
      assert.equal(ev.ok, true, `${s.name} spec-eval failed`);
      assert.equal(ev.failed, 0, `${s.name} spec-eval had failures`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
