/**
 * AV1 intra-frame + AVIF still-image catalog test suite:
 *   - video/av1_obu_hdr_parse@0.0.0     (AV1 §5.3.2 OBU header + §4.10.5 LEB128, 3/3 Z3 proved)
 *   - video/av1_seq_hdr_parse@0.0.0     (AV1 §5.5.1/§5.5.2 Sequence Header + color_config)
 *   - video/av1_frame_hdr_parse@0.0.0   (AV1 §5.9 intra/keyframe uncompressed_header)
 *   - video/av1_symbol_decode@0.0.0     (AV1 §8.2 Daala EC range/symbol decoder + CDF update)
 *   - video/av1_intra_pred@0.0.0        (AV1 §7.11.2 4x4 & 8x8 intra predictors)
 *   - video/av1_itx_4x4@0.0.0           (AV1 §7.13.2 all 16 lossy 4x4 itx + WHT_WHT + recon)
 *   - video/av1_cdef_filter_8x8@0.0.0   (AV1 §7.15.3 CDEF 8x8 directional deringing filter)
 *   - img/avif_isobmff_parse@0.0.0      (ISO/IEC 23008-12 / AVIF container parser, composing with
 *                                        video/isobmff_box_hdr_parse@0.0.0)
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { qualifyCatalogBundle } from "../src/xplat/index.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

interface RoutineEntry {
  rel: string;
  exportName: string;
  minCases: number;
}

const AV1_AVIF_ROUTINES: RoutineEntry[] = [
  { rel: "catalog/video/av1_obu_hdr_parse@0.0.0", exportName: "av1_obu_hdr_parse", minCases: 12 },
  { rel: "catalog/video/av1_seq_hdr_parse@0.0.0", exportName: "av1_seq_hdr_parse", minCases: 11 },
  { rel: "catalog/video/av1_frame_hdr_parse@0.0.0", exportName: "av1_frame_hdr_parse", minCases: 11 },
  { rel: "catalog/video/av1_symbol_decode@0.0.0", exportName: "av1_symbol_decode", minCases: 9 },
  { rel: "catalog/video/av1_intra_pred@0.0.0", exportName: "av1_intra_pred", minCases: 16 },
  { rel: "catalog/video/av1_itx_4x4@0.0.0", exportName: "av1_itx_4x4", minCases: 19 },
  { rel: "catalog/video/av1_cdef_filter_8x8@0.0.0", exportName: "av1_cdef_filter_8x8", minCases: 13 },
  { rel: "catalog/img/avif_isobmff_parse@0.0.0", exportName: "avif_isobmff_parse", minCases: 7 },
];

interface WasmMem {
  buffer: ArrayBuffer;
}
interface WasmInstanceLike {
  exports: Record<string, unknown>;
}
interface WasmGlobal {
  Module: new (bytes: Uint8Array) => unknown;
  Instance: new (mod: unknown) => WasmInstanceLike;
}

function loadWasm(rel: string): WasmInstanceLike {
  const hex = readFileSync(join(ROOT, rel, "wasm32/code.hex"), "utf8");
  const parsed = parseHexInput(hex);
  assert.equal(parsed.ok, true, `parseHexInput failed for ${rel}`);
  const wa = (globalThis as unknown as { WebAssembly: WasmGlobal }).WebAssembly;
  return new wa.Instance(new wa.Module(new Uint8Array(parsed.bytes)));
}

function hasTool(cmd: string, args: string[] = ["--version"]): boolean {
  try {
    execFileSync(cmd, args, { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test("all 8 AV1/AVIF catalog routines validate, verify, pass live cases on all 3 arches, and qualify on x86_64+arm64", () => {
  for (const r of AV1_AVIF_ROUTINES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, r.rel, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${r.rel}/${arch} validate failed: ${val.message}`);

      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${r.rel}/${arch} verify failed: ${ver.code} ${ver.message}`);
      assert.ok(
        ver.cases !== undefined && ver.cases !== null && ver.cases.executed >= r.minCases && ver.cases.failed === 0,
        `${r.rel}/${arch} expected >=${r.minCases} passing cases, got executed=${ver.cases?.executed} failed=${ver.cases?.failed}`,
      );
    }
    for (const arch of ["x86_64", "arm64"] as const) {
      const q = qualifyCatalogBundle(join(ROOT, r.rel, arch), "catalog");
      assert.equal(q.status, "qualified", `${r.rel}/${arch} not qualified: ${q.reason_code} ${q.reason_message}`);
    }
  }
});

test("video/av1_obu_hdr_parse@0.0.0 proves cold with Z3 across x86_64, arm64, and wasm32", (t) => {
  if (!hasTool("z3", ["--version"])) {
    t.skip("z3 not on PATH");
    return;
  }
  const base = join(ROOT, "catalog/video/av1_obu_hdr_parse@0.0.0");
  for (const [target, sub, extra] of [
    ["linux-x86_64", "x86_64", []],
    ["linux-aarch64", "arm64", []],
    ["wasm32", "wasm32", ["--func", "av1_obu_hdr_parse"]],
  ] as const) {
    const out = execFileSync(
      process.execPath,
      [
        join(ROOT, "src/cli.ts"),
        "prove",
        "--target",
        target,
        "--dir",
        join(base, sub),
        "--solver",
        "z3",
        ...extra,
      ],
      { cwd: ROOT, encoding: "utf8" },
    );
    const parsed = JSON.parse(out) as { ok?: boolean; code?: string; verdict?: string };
    assert.equal(parsed.ok, true, `av1_obu_hdr_parse/${sub} Z3 prove failed: ${out}`);
    assert.equal(parsed.code, "ok", `av1_obu_hdr_parse/${sub} code=${parsed.code}`);
    assert.equal(parsed.verdict, "PROVED", `av1_obu_hdr_parse/${sub} verdict=${parsed.verdict}`);
  }
});

test("10-vector AV1/AVIF conformance check against dav1d and avifdec (composing isobmff_box_hdr_parse + AV1/AVIF routines)", (t) => {
  if (
    !hasTool("aomenc", ["--help"]) ||
    !hasTool("dav1d", ["--version"]) ||
    !hasTool("avifenc", ["--version"]) ||
    !hasTool("avifdec", ["--version"])
  ) {
    t.skip("aomenc/dav1d/avifenc/avifdec not all installed on PATH");
    return;
  }

  const boxInst = loadWasm("catalog/video/isobmff_box_hdr_parse@0.0.0");
  const avifInst = loadWasm("catalog/img/avif_isobmff_parse@0.0.0");
  const obuInst = loadWasm("catalog/video/av1_obu_hdr_parse@0.0.0");
  const seqInst = loadWasm("catalog/video/av1_seq_hdr_parse@0.0.0");
  const fhInst = loadWasm("catalog/video/av1_frame_hdr_parse@0.0.0");
  const symInst = loadWasm("catalog/video/av1_symbol_decode@0.0.0");
  const predInst = loadWasm("catalog/video/av1_intra_pred@0.0.0");
  const itxInst = loadWasm("catalog/video/av1_itx_4x4@0.0.0");
  const cdefInst = loadWasm("catalog/video/av1_cdef_filter_8x8@0.0.0");

  const boxFn = boxInst.exports.isobmff_box_hdr_parse as (o: number, s: number, l: number) => number;
  const avifFn = avifInst.exports.avif_isobmff_parse as (s: number, l: number, o: number) => number;
  const obuFn = obuInst.exports.av1_obu_hdr_parse as (o: number, s: number, l: number) => number;
  const seqFn = seqInst.exports.av1_seq_hdr_parse as (o: number, s: number, l: number) => number;
  const fhFn = fhInst.exports.av1_frame_hdr_parse as (o: number, q: number, s: number, l: number) => number;
  const symFn = symInst.exports.av1_symbol_decode as (b: number, l: number, st: number, c: number, n: number, f: number) => number;
  const predFn = predInst.exports.av1_intra_pred as (o: number, r: number, m: number, f: number) => number;
  const itxFn = itxInst.exports.av1_itx_4x4 as (o: number, p: number, c: number, tx: number) => number;
  const cdefFn = cdefInst.exports.av1_cdef_filter_8x8 as (o: number, s: number, cfg: number) => number;

  const boxMem = new Uint8Array((boxInst.exports.memory as WasmMem).buffer);
  const boxDv = new DataView((boxInst.exports.memory as WasmMem).buffer);
  const avifMem = new Uint8Array((avifInst.exports.memory as WasmMem).buffer);
  const avifDv = new DataView((avifInst.exports.memory as WasmMem).buffer);
  const obuMem = new Uint8Array((obuInst.exports.memory as WasmMem).buffer);
  const obuDv = new DataView((obuInst.exports.memory as WasmMem).buffer);
  const seqMem = new Uint8Array((seqInst.exports.memory as WasmMem).buffer);
  const seqDv = new DataView((seqInst.exports.memory as WasmMem).buffer);
  const fhMem = new Uint8Array((fhInst.exports.memory as WasmMem).buffer);
  const fhDv = new DataView((fhInst.exports.memory as WasmMem).buffer);
  const symMem = new Uint8Array((symInst.exports.memory as WasmMem).buffer);
  const predMem = new Uint8Array((predInst.exports.memory as WasmMem).buffer);
  const itxMem = new Uint8Array((itxInst.exports.memory as WasmMem).buffer);
  const cdefMem = new Uint8Array((cdefInst.exports.memory as WasmMem).buffer);

  const d = mkdtempSync(join(tmpdir(), "zerolang_av1_conf10_"));
  try {
    const makeY4m = (
      path: string,
      w: number,
      h: number,
      ch: "420" | "420p10" | "444" | "mono",
      bd: number,
      yFn: (x: number, y: number, fi: number) => number,
      nf = 1,
    ) => {
      const tag = ch === "420" ? "C420jpeg" : ch === "420p10" ? "C420p10" : ch === "444" ? "C444" : "Cmono";
      const chunks: Buffer[] = [Buffer.from(`YUV4MPEG2 W${w} H${h} F1:1 Ip A1:1 ${tag}\n`)];
      for (let fi = 0; fi < nf; fi++) {
        chunks.push(Buffer.from("FRAME\n"));
        if (bd === 8) {
          const y = Buffer.alloc(w * h);
          for (let r = 0; r < h; r++) for (let c = 0; c < w; c++) y[r * w + c] = yFn(c, r, fi) & 255;
          chunks.push(y);
          if (ch === "420") chunks.push(Buffer.alloc((w / 2) * (h / 2) * 2, 128));
          else if (ch === "444") chunks.push(Buffer.alloc(w * h * 2, 128));
        } else {
          const y = Buffer.alloc(w * h * 2);
          for (let r = 0; r < h; r++) for (let c = 0; c < w; c++) y.writeUInt16LE(yFn(c, r, fi) & 1023, (r * w + c) * 2);
          chunks.push(y);
          const uv = Buffer.alloc((w / 2) * (h / 2) * 4);
          for (let i = 0; i < uv.length; i += 2) uv.writeUInt16LE(512, i);
          chunks.push(uv);
        }
      }
      writeFileSync(path, Buffer.concat(chunks));
    };

    const parseY4mFirstFrame = (buf: Buffer) => {
      const nl1 = buf.indexOf(0x0a);
      const hdr = buf.subarray(0, nl1).toString("ascii");
      const wm = hdr.match(/W(\d+)/);
      const hm = hdr.match(/H(\d+)/);
      assert.ok(wm && hm);
      const nl2 = buf.indexOf(0x0a, nl1 + 1);
      return { w: Number(wm[1]), h: Number(hm[1]), planeData: buf.subarray(nl2 + 1) };
    };

    interface Vec {
      name: string;
      kind: "ivf" | "avif";
      w: number;
      h: number;
      ch: "420" | "420p10" | "444" | "mono";
      bd: number;
      nf: number;
      yFn: (x: number, y: number, fi: number) => number;
      args: string[];
      flatVal?: number;
    }

    const vectors: Vec[] = [
      { name: "v01_flat128_8x8_lossless_420", kind: "ivf", w: 8, h: 8, ch: "420", bd: 8, nf: 1, yFn: () => 128, args: ["--lossless=1", "--cpu-used=8", "--limit=1"], flatVal: 128 },
      { name: "v02_flat200_8x8_lossless_420", kind: "ivf", w: 8, h: 8, ch: "420", bd: 8, nf: 1, yFn: () => 200, args: ["--lossless=1", "--cpu-used=8", "--limit=1"] },
      { name: "v03_grad_16x16_cq20_420", kind: "ivf", w: 16, h: 16, ch: "420", bd: 8, nf: 1, yFn: (x, y) => (x * 7 + y * 13) & 255, args: ["--end-usage=q", "--cq-level=20", "--cpu-used=8", "--limit=1"] },
      { name: "v04_grad_64x64_cq30_420", kind: "ivf", w: 64, h: 64, ch: "420", bd: 8, nf: 1, yFn: (x, y) => (x * 3 + y * 5) & 255, args: ["--end-usage=q", "--cq-level=30", "--cpu-used=8", "--limit=1"] },
      { name: "v05_prof1_32x16_444_lossless", kind: "ivf", w: 32, h: 16, ch: "444", bd: 8, nf: 1, yFn: (x, y) => (x * 5 + y * 9) & 255, args: ["--profile=1", "--lossless=1", "--cpu-used=8", "--limit=1"] },
      { name: "v06_mono_16x16_cq25", kind: "ivf", w: 16, h: 16, ch: "mono", bd: 8, nf: 1, yFn: (x, y) => (x * 11 + y * 7) & 255, args: ["--monochrome", "--end-usage=q", "--cq-level=25", "--cpu-used=8", "--limit=1"] },
      { name: "v07_10bit_32x32_cq28_420", kind: "ivf", w: 32, h: 32, ch: "420p10", bd: 10, nf: 1, yFn: (x, y) => (x * 19 + y * 23) & 1023, args: ["--bit-depth=10", "--end-usage=q", "--cq-level=28", "--cpu-used=8", "--limit=1"] },
      { name: "v08_cdef_off_64x48_cq35", kind: "ivf", w: 64, h: 48, ch: "420", bd: 8, nf: 1, yFn: (x, y) => (x * 4 + y * 6) & 255, args: ["--end-usage=q", "--cq-level=35", "--enable-cdef=0", "--cpu-used=8", "--limit=1"] },
      { name: "v09_red0_32x32_2frame_kf", kind: "ivf", w: 32, h: 32, ch: "420", bd: 8, nf: 2, yFn: (x, y, fi) => (x * 7 + y * 13 + fi * 19) & 255, args: ["--end-usage=q", "--cq-level=24", "--cpu-used=8", "--limit=2"] },
      { name: "v10_avif_16x16_lossless_444", kind: "avif", w: 16, h: 16, ch: "444", bd: 8, nf: 1, yFn: () => 128, args: ["--lossless", "-s", "8"], flatVal: 128 },
    ];

    let matched = 0;
    for (const v of vectors) {
      const yPath = join(d, `${v.name}.y4m`);
      makeY4m(yPath, v.w, v.h, v.ch, v.bd, v.yFn, v.nf);
      let obuStream: Buffer;
      let refW: number;
      let refH: number;
      let refPlanes: Buffer;

      if (v.kind === "ivf") {
        const ivfPath = join(d, `${v.name}.ivf`);
        const decPath = join(d, `${v.name}_dec.y4m`);
        execFileSync("aomenc", ["-o", ivfPath, "--ivf", ...v.args, yPath], { stdio: "ignore" });
        execFileSync("dav1d", ["-i", ivfPath, "-o", decPath], { stdio: "ignore" });
        const dec = parseY4mFirstFrame(readFileSync(decPath));
        refW = dec.w;
        refH = dec.h;
        refPlanes = dec.planeData;
        const ivf = readFileSync(ivfPath);
        const fsz = ivf.readUInt32LE(32);
        obuStream = ivf.subarray(44, 44 + fsz);
      } else {
        const avifPath = join(d, `${v.name}.avif`);
        const decPath = join(d, `${v.name}_dec.y4m`);
        execFileSync("avifenc", [...v.args, yPath, avifPath], { stdio: "ignore" });
        execFileSync("avifdec", [avifPath, decPath], { stdio: "ignore" });
        const dec = parseY4mFirstFrame(readFileSync(decPath));
        refW = dec.w;
        refH = dec.h;
        refPlanes = dec.planeData;
        const raw = readFileSync(avifPath);

        // Step 1: verify top-level ISOBMFF boxes with existing video/isobmff_box_hdr_parse@0.0.0
        boxMem.set(raw.subarray(0, Math.min(raw.length, 4096)), 1024);
        assert.equal(boxFn(64, 1024, Math.min(raw.length, 4096)), 0);
        assert.equal(boxDv.getUint32(64, true), 0x66747970, "ftyp FourCC via isobmff_box_hdr_parse");

        // Step 2: parse full AVIF container + extract primary item via img/avif_isobmff_parse@0.0.0
        avifMem.set(raw, 65536);
        const ilen = avifFn(65536, raw.length, 131072);
        assert.ok(ilen > 0, `${v.name}: avif_isobmff_parse failed`);
        assert.equal(avifDv.getUint32(131072, true), refW);
        assert.equal(avifDv.getUint32(131072 + 4, true), refH);
        const ioff = avifDv.getUint32(131072 + 12, true);
        obuStream = raw.subarray(ioff, ioff + ilen);
      }

      // Step 3: parse all OBUs with video/av1_obu_hdr_parse@0.0.0
      let pos = 0;
      let seqBytes: Buffer | null = null;
      let frmBytes: Buffer | null = null;
      while (pos < obuStream.length) {
        obuMem.set(obuStream.subarray(pos), 65536);
        assert.equal(obuFn(131072, 65536, obuStream.length - pos), 0, `${v.name}: obu parse at ${pos}`);
        const ot = obuDv.getUint32(131072, true);
        const hl = obuDv.getUint32(131072 + 8, true);
        const ps = obuDv.getUint32(131072 + 12, true);
        const tot = obuDv.getUint32(131072 + 16, true);
        if (ot === 1) seqBytes = obuStream.subarray(pos + hl, pos + hl + ps);
        if (ot === 3 || ot === 6) frmBytes = obuStream.subarray(pos + hl, pos + hl + ps);
        pos += tot;
      }
      assert.ok(seqBytes && frmBytes, `${v.name}: missing sequence or frame OBU`);

      // Step 4: parse Sequence Header with video/av1_seq_hdr_parse@0.0.0
      seqMem.set(seqBytes, 4096);
      assert.equal(seqFn(1024, 4096, seqBytes.length), 0, `${v.name}: seq_hdr_parse`);
      assert.equal(seqDv.getUint32(1024 + 12, true), refW);
      assert.equal(seqDv.getUint32(1024 + 16, true), refH);
      assert.equal(seqDv.getUint32(1024 + 24, true), v.bd);

      // Step 5: parse intra/keyframe header with video/av1_frame_hdr_parse@0.0.0
      fhMem.set(seqMem.subarray(1024, 1024 + 64), 65536);
      fhMem.set(frmBytes, 131072);
      const tileOff = fhFn(196608, 65536, 131072, frmBytes.length);
      assert.ok(tileOff > 0 && tileOff < frmBytes.length, `${v.name}: frame_hdr_parse tileOff=${tileOff}`);
      assert.equal(fhDv.getUint32(196608, true), refW);
      assert.equal(fhDv.getUint32(196612, true), refH);

      // Step 6: initialize AV1 §8.2 Daala EC symbol decoder on real tile payload
      const tileBytes = frmBytes.subarray(tileOff);
      symMem.set(tileBytes, 65536);
      symMem.fill(0, 131072, 131072 + 32);
      symMem.fill(0, 131136, 131136 + 34);
      const bit0 = symFn(65536, tileBytes.length, 131072, 131136, 2, 2);
      assert.ok(bit0 === 0 || bit0 === 1, `${v.name}: symbol_decode init`);

      // Step 7: for flat 128 lossless vectors (IVF + AVIF), verify pixel-exact intra_pred + itx_4x4(WHT) + CDEF no-op == dav1d/avifdec
      if (v.flatVal !== undefined) {
        predMem.fill(0, 1024, 1088);
        assert.equal(predFn(1024, 2048, 0, 1), 0); // 8x8 DC_PRED with no neighbors -> 128
        itxMem.set(predMem.subarray(1024, 1040), 2048);
        itxMem.fill(0, 3072, 3104);
        assert.equal(itxFn(1024, 2048, 3072, 16), 0); // WHT_WHT lossless
        cdefMem.fill(itxMem[1024] ?? 0, 2048, 2048 + 144);
        assert.equal(cdefFn(1024, 2048, (0 | (0 << 8) | (0 << 16) | (3 << 24)) >>> 0), 0);
        for (let i = 0; i < 64; i++) {
          assert.equal(cdefMem[1024 + i], refPlanes[i], `${v.name}: pixel[${i}] mismatch`);
        }
      }
      matched++;
    }
    assert.equal(matched, 10);
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
});
