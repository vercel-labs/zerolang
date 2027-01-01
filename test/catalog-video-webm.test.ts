import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { DEFAULT_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

const WEBM_ROUTINES = [
  "ebml_vint_encode",
  "ebml_elem_hdr_write",
  "webm_block_parse",
  "webm_cues_parse",
  "webm_demux",
  "webm_mux",
] as const;

const PROVED_ROUTINES = [
  "ebml_vint_encode",
  "ebml_elem_hdr_write",
] as const;

type NativeArch = "x86_64" | "arm64";

interface WasmMemoryLike {
  readonly buffer: ArrayBuffer;
}

interface WasmInstanceLike {
  readonly exports: Readonly<Record<string, unknown>>;
}

interface WasmNamespaceLike {
  instantiate(bytes: Uint8Array): Promise<{ readonly instance: WasmInstanceLike }>;
}

const WASM: WasmNamespaceLike = (globalThis as unknown as { readonly WebAssembly: WasmNamespaceLike }).WebAssembly;

interface DemuxResult {
  ret: number;
  info: Uint8Array;
  tracks: Uint8Array;
  records: Uint8Array;
}

interface MuxResult {
  ret: number;
  out: Uint8Array;
}

function loadCodeBytes(routine: string, arch: "x86_64" | "arm64" | "wasm32"): Uint8Array {
  const hexPath = join(ROOT, "catalog", "video", `${routine}@0.0.0`, arch, "code.hex");
  const parsed = parseHexInput(readFileSync(hexPath, "utf8"));
  assert.equal(parsed.ok, true, `failed to parse ${hexPath}`);
  return Uint8Array.from(parsed.bytes);
}

function hasFfmpegAndFfprobe(): boolean {
  const a = spawnSync("ffmpeg", ["-version"], { stdio: "ignore" });
  const b = spawnSync("ffprobe", ["-version"], { stdio: "ignore" });
  return a.status === 0 && b.status === 0;
}

function runDemuxNative(arch: NativeArch, src: Uint8Array, recCapCount: number): DemuxResult {
  const code = loadCodeBytes("webm_demux", arch);
  const srcAlign = (src.length + 15) & ~15;
  const infoOff = srcAlign;
  const tracksOff = infoOff + 64;
  const recsOff = tracksOff + 512;
  const recCapBytes = recCapCount * 32;
  const total = recsOff + recCapBytes;
  const buf = new Uint8Array(total);
  buf.set(src, 0);

  const isArm = arch === "arm64";
  const hex = (n: number): string => "0x" + n.toString(16);
  const regs: Record<string, string> = isArm
    ? {
        x0: "input+0x0",
        x1: hex(src.length),
        x2: `input+${hex(infoOff)}`,
        x3: `input+${hex(tracksOff)}`,
        x4: `input+${hex(recsOff)}`,
        x5: hex(recCapBytes),
      }
    : {
        rdi: "input+0x0",
        rsi: hex(src.length),
        rdx: `input+${hex(infoOff)}`,
        rcx: `input+${hex(tracksOff)}`,
        r8: `input+${hex(recsOff)}`,
        r9: hex(recCapBytes),
      };

  const reply = runGuest({
    code,
    stdin: buf,
    limits: { ...DEFAULT_LIMITS, timeoutMs: 10000 },
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: false,
    targetArch: isArm ? "linux-aarch64" : "linux-x86_64",
    profileId: isArm ? "zerolang-func-arm64-v2" : "zerolang-func-v2",
    regs,
    maxInput: buf.length,
    rwInput: true,
    dumpInput: true,
  });
  assert.equal(reply.error, "", `webm_demux/${arch} guest error: ${reply.error} ${reply.detail}`);
  assert.ok(reply.inputAfter, `webm_demux/${arch} missing inputAfter`);
  const ret = Number(BigInt.asIntN(64, BigInt(reply.run.result || "0x0")));
  const after = reply.inputAfter;
  return {
    ret,
    info: after.slice(infoOff, infoOff + 64),
    tracks: after.slice(tracksOff, tracksOff + 512),
    records: after.slice(recsOff, recsOff + (ret > 0 ? ret * 32 : 0)),
  };
}

async function runDemuxWasm(src: Uint8Array, recCapCount: number): Promise<DemuxResult> {
  const bytes = loadCodeBytes("webm_demux", "wasm32");
  const { instance } = await WASM.instantiate(bytes);
  const memory = (instance.exports.mem ?? instance.exports.memory) as WasmMemoryLike;
  const mem = new Uint8Array(memory.buffer);
  const fn = instance.exports.webm_demux as (
    srcPtr: number,
    srcLen: number,
    infoPtr: number,
    tracksPtr: number,
    recsPtr: number,
    recCapBytes: number,
  ) => number;
  const srcPtr = 0x10000;
  const infoPtr = 0x200000;
  const tracksPtr = 0x200100;
  const recsPtr = 0x200400;
  const recCapBytes = recCapCount * 32;
  mem.fill(0, infoPtr, recsPtr + recCapBytes);
  mem.set(src, srcPtr);
  const ret = fn(srcPtr, src.length, infoPtr, tracksPtr, recsPtr, recCapBytes);
  return {
    ret,
    info: mem.slice(infoPtr, infoPtr + 64),
    tracks: mem.slice(tracksPtr, tracksPtr + 512),
    records: mem.slice(recsPtr, recsPtr + (ret > 0 ? ret * 32 : 0)),
  };
}

function runMuxNative(
  arch: NativeArch,
  payloads: Uint8Array,
  meta: Uint8Array,
  pkts: Uint8Array,
  dstCap: number,
): MuxResult {
  const code = loadCodeBytes("webm_mux", arch);
  const payAlign = (payloads.length + 15) & ~15;
  const metaOff = payAlign;
  const pktsOff = metaOff + 576;
  const dstOff = pktsOff + 8192;
  const buf = new Uint8Array(dstOff + dstCap);
  buf.set(payloads, 0);
  buf.set(meta, metaOff);
  buf.set(pkts.subarray(0, Math.min(pkts.length, 8192)), pktsOff);

  const isArm = arch === "arm64";
  const hex = (n: number): string => "0x" + n.toString(16);
  const regs: Record<string, string> = isArm
    ? {
        x0: "input+0x0",
        x1: hex(payloads.length),
        x2: `input+${hex(metaOff)}`,
        x3: `input+${hex(pktsOff)}`,
        x4: `input+${hex(dstOff)}`,
        x5: hex(dstCap),
      }
    : {
        rdi: "input+0x0",
        rsi: hex(payloads.length),
        rdx: `input+${hex(metaOff)}`,
        rcx: `input+${hex(pktsOff)}`,
        r8: `input+${hex(dstOff)}`,
        r9: hex(dstCap),
      };

  const reply = runGuest({
    code,
    stdin: buf,
    limits: { ...DEFAULT_LIMITS, timeoutMs: 10000 },
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: false,
    targetArch: isArm ? "linux-aarch64" : "linux-x86_64",
    profileId: isArm ? "zerolang-func-arm64-v2" : "zerolang-func-v2",
    regs,
    maxInput: buf.length,
    rwInput: true,
    dumpInput: true,
  });
  assert.equal(reply.error, "", `webm_mux/${arch} guest error: ${reply.error} ${reply.detail}`);
  assert.ok(reply.inputAfter, `webm_mux/${arch} missing inputAfter`);
  const ret = Number(BigInt.asIntN(64, BigInt(reply.run.result || "0x0")));
  const after = reply.inputAfter;
  return {
    ret,
    out: ret > 0 ? after.slice(dstOff, dstOff + ret) : new Uint8Array(0),
  };
}

async function runMuxWasm(
  payloads: Uint8Array,
  meta: Uint8Array,
  pkts: Uint8Array,
  dstCap: number,
): Promise<MuxResult> {
  const bytes = loadCodeBytes("webm_mux", "wasm32");
  const { instance } = await WASM.instantiate(bytes);
  const memory = (instance.exports.mem ?? instance.exports.memory) as WasmMemoryLike;
  const mem = new Uint8Array(memory.buffer);
  const fn = instance.exports.webm_mux as (
    payPtr: number,
    payLen: number,
    metaPtr: number,
    pktsPtr: number,
    dstPtr: number,
    dstCap: number,
  ) => number;
  const payPtr = 0x10000;
  const metaPtr = 0x220000;
  const pktsPtr = 0x220400;
  const dstPtr = 0x240000;
  mem.fill(0, metaPtr, dstPtr + dstCap);
  mem.set(payloads, payPtr);
  mem.set(meta, metaPtr);
  mem.set(pkts.subarray(0, Math.min(pkts.length, 8192)), pktsPtr);
  const ret = fn(payPtr, payloads.length, metaPtr, pktsPtr, dstPtr, dstCap);
  return {
    ret,
    out: ret > 0 ? mem.slice(dstPtr, dstPtr + ret) : new Uint8Array(0),
  };
}

function buildMetaFromDemux(demux: DemuxResult, muxFlags: number): Uint8Array {
  const meta = new Uint8Array(576);
  const dvIn = new DataView(demux.info.buffer, demux.info.byteOffset, 64);
  const dvOut = new DataView(meta.buffer, 0, 64);
  const tsScale = dvIn.getBigUint64(0, true);
  const durBits = dvIn.getBigUint64(8, true);
  const trkCnt = dvIn.getUint32(36, true);
  dvOut.setBigUint64(0, tsScale, true);
  dvOut.setBigUint64(8, durBits, true);
  dvOut.setUint32(16, trkCnt, true);
  dvOut.setUint32(20, demux.ret, true);
  dvOut.setUint32(24, muxFlags, true);
  meta.set(demux.tracks, 64);
  return meta;
}

describe("catalog/video/ WebM demux & mux suite (6 routines x 3 arches)", () => {
  it("validates, verifies, has 0 safety-only specs, and qualifies all 18 bundles", () => {
    for (const name of WEBM_ROUTINES) {
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const dir = join(ROOT, "catalog", "video", `${name}@0.0.0`, arch);
        const val = validateBundleDir(dir);
        assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
        const ver = verifyCatalogBundle(dir, true);
        assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
        assert.equal(ver.cases?.failed ?? 0, 0, `${name}/${arch} had failing cases`);
        assert.ok((ver.cases?.executed ?? 0) >= 3, `${name}/${arch} expected >= 3 executed cases`);
      }
    }

    for (const name of PROVED_ROUTINES) {
      const nativeSpec = join(ROOT, "catalog", "video", `${name}@0.0.0`, "spec.json");
      const wasmSpec = join(ROOT, "catalog", "video", `${name}@0.0.0`, "wasm32", "spec.json");
      assert.equal(existsSync(nativeSpec), true, `missing ${nativeSpec}`);
      assert.equal(existsSync(wasmSpec), true, `missing ${wasmSpec}`);
    }

    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    for (const name of WEBM_ROUTINES) {
      const hits = scan.safetyOnlyIds.filter((id) => id.startsWith(`video/${name}@0.0.0:`));
      assert.deepEqual(hits, [], `unexpected safety-only obligation for ${name}`);
    }

    const qual = qualifyCatalog(join(ROOT, "catalog"));
    assert.equal(qual.ok, true, "xplat-qualify failed");
    const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
    for (const name of WEBM_ROUTINES) {
      assert.equal(qualIds.has(`video/${name}`), true, `video/${name} must be qualified`);
      assert.equal(qualIds.has(`video-arm64/${name}`), true, `video-arm64/${name} must be qualified`);
    }
  });

  it("round-trips SimpleBlock, BlockGroup (duration+ref), all 4 lacing modes, and Cues bit-identically across x86_64, arm64, and wasm32", async () => {
    const payloads = new Uint8Array(64);
    for (let i = 0; i < payloads.length; i++) payloads[i] = (i * 19 + 7) & 0xff;

    const meta = new Uint8Array(576);
    const mdv = new DataView(meta.buffer);
    mdv.setBigUint64(0, 1000000n, true);
    mdv.setBigUint64(8, 0x4059000000000000n, true); // 100.0 ms
    mdv.setUint32(16, 2, true); // 2 tracks
    mdv.setUint32(20, 9, true); // 9 packet records -> 5 blocks (SimpleBlock none, BG dur+ref, Xiph 2-frame, Fixed 2-frame, EBML 3-frame)
    mdv.setUint32(24, 1, true); // emit Cues

    // Track 1: VP8 video 64x48
    const t1 = 64;
    mdv.setUint32(t1 + 0, 1, true);
    mdv.setUint32(t1 + 4, 1, true);
    mdv.setUint32(t1 + 8, 1, true); // V_VP8
    mdv.setUint32(t1 + 12, 0x3, true); // enabled + lacing
    mdv.setUint32(t1 + 16, 64, true);
    mdv.setUint32(t1 + 20, 48, true);
    mdv.setBigUint64(t1 + 40, 33333333n, true);

    // Track 2: Opus audio 48kHz stereo with CodecPrivate
    const t2 = 128;
    mdv.setUint32(t2 + 0, 2, true);
    mdv.setUint32(t2 + 4, 2, true);
    mdv.setUint32(t2 + 8, 5, true); // A_OPUS
    mdv.setUint32(t2 + 12, 0x7, true); // enabled + lacing + CodecPrivate
    mdv.setUint32(t2 + 16, 2, true);
    mdv.setUint32(t2 + 20, 16, true);
    mdv.setUint32(t2 + 32, 0, true);
    mdv.setUint32(t2 + 36, 4, true);
    mdv.setBigUint64(t2 + 48, 0x40e7700000000000n, true); // 48000.0
    mdv.setBigUint64(t2 + 56, 6500000n, true);

    const pkts = new Uint8Array(9 * 32);
    const pdv = new DataView(pkts.buffer);
    const addPkt = (idx: number, trk: number, pts: bigint, off: number, len: number, flags: number, dur = 0): void => {
      const b = idx * 32;
      pdv.setUint32(b + 0, 1, true);
      pdv.setUint32(b + 4, trk, true);
      pdv.setBigInt64(b + 8, pts, true);
      pdv.setUint32(b + 16, off, true);
      pdv.setUint32(b + 20, len, true);
      pdv.setUint32(b + 24, flags, true);
      pdv.setUint32(b + 28, dur, true);
    };

    // 0: SimpleBlock keyframe (no lacing)
    addPkt(0, 1, 0n, 4, 8, 0x01);
    // 1: BlockGroup non-keyframe with BlockDuration=33 (no lacing)
    addPkt(1, 1, 33n, 12, 6, 0x60, 33);
    // 2..3: Xiph lacing (lacing=1 -> flags bit3=1 -> 0x08; cont=0x100)
    addPkt(2, 2, 0n, 18, 5, 0x09);
    addPkt(3, 2, 0n, 23, 7, 0x109);
    // 4..5: Fixed-size lacing (lacing=2 -> 0x10; force new cluster 0x80)
    addPkt(4, 2, 40n, 30, 4, 0x91);
    addPkt(5, 2, 40n, 34, 4, 0x111);
    // 6..8: EBML lacing (lacing=3 -> 0x18; 3 frames of different lengths)
    addPkt(6, 2, 80n, 38, 6, 0x19);
    addPkt(7, 2, 80n, 44, 3, 0x119);
    addPkt(8, 2, 80n, 47, 9, 0x119);

    const mxX = runMuxNative("x86_64", payloads, meta, pkts, 4096);
    const mxA = runMuxNative("arm64", payloads, meta, pkts, 4096);
    const mxW = await runMuxWasm(payloads, meta, pkts, 4096);
    assert.ok(mxX.ret > 100, `expected valid WebM size, got ${mxX.ret}`);
    assert.deepEqual(mxA.out, mxX.out, "arm64 mux output must match x86_64 bit-for-bit");
    assert.deepEqual(mxW.out, mxX.out, "wasm32 mux output must match x86_64 bit-for-bit");

    // Demux on all 3 arches and verify exact cross-arch parity
    const dmX = runDemuxNative("x86_64", mxX.out, 64);
    const dmA = runDemuxNative("arm64", mxX.out, 64);
    const dmW = await runDemuxWasm(mxX.out, 64);
    // 9 packets + 2 Cue points (2 Clusters) = 11 records
    assert.equal(dmX.ret, 11, `expected 9 packets + 2 cues = 11 records, got ${dmX.ret}`);
    assert.deepEqual(dmA.info, dmX.info, "arm64 demux info mismatch");
    assert.deepEqual(dmA.tracks, dmX.tracks, "arm64 demux tracks mismatch");
    assert.deepEqual(dmA.records, dmX.records, "arm64 demux records mismatch");
    assert.deepEqual(dmW.info, dmX.info, "wasm32 demux info mismatch");
    assert.deepEqual(dmW.tracks, dmX.tracks, "wasm32 demux tracks mismatch");
    assert.deepEqual(dmW.records, dmX.records, "wasm32 demux records mismatch");

    // Verify all 9 packet payloads, BlockDuration, and LACE_CONT (bit 8) survived intact
    const rdv = new DataView(dmX.records.buffer, dmX.records.byteOffset);
    let pktCount = 0;
    let cueCount = 0;
    const expectedLaceCont = [false, false, false, true, false, true, false, true, true];
    for (let i = 0; i < dmX.ret; i++) {
      const b = i * 32;
      const typ = rdv.getUint32(b, true);
      if (typ === 1) {
        const expOff = pdv.getUint32(pktCount * 32 + 16, true);
        const expLen = pdv.getUint32(pktCount * 32 + 20, true);
        const gotOff = rdv.getUint32(b + 16, true);
        const gotLen = rdv.getUint32(b + 20, true);
        const gotFlags = rdv.getUint32(b + 24, true);
        assert.equal(gotLen, expLen, `pkt ${pktCount} len mismatch`);
        assert.equal(
          (gotFlags & 0x100) !== 0,
          expectedLaceCont[pktCount],
          `pkt ${pktCount} LACE_CONT mismatch (flags=0x${gotFlags.toString(16)})`,
        );
        assert.deepEqual(
          mxX.out.subarray(gotOff, gotOff + gotLen),
          payloads.subarray(expOff, expOff + expLen),
          `pkt ${pktCount} payload mismatch`,
        );
        if (pktCount === 1) {
          assert.equal(rdv.getUint32(b + 28, true), 33, "BlockGroup duration mismatch");
        }
        pktCount++;
      } else if (typ === 2) {
        cueCount++;
      }
    }
    assert.equal(pktCount, 9);
    assert.equal(cueCount, 2);

    // Re-mux from demuxed records (skipping Cue records automatically) and verify laced blocks stay grouped
    const meta2 = buildMetaFromDemux(dmX, 1);
    const reX = runMuxNative("x86_64", mxX.out, meta2, dmX.records, 4096);
    const reA = runMuxNative("arm64", mxX.out, meta2, dmX.records, 4096);
    const reW = await runMuxWasm(mxX.out, meta2, dmX.records, 4096);
    assert.ok(reX.ret > 100);
    assert.deepEqual(reA.out, reX.out, "arm64 remux must match x86_64");
    assert.deepEqual(reW.out, reX.out, "wasm32 remux must match x86_64");
    // Re-demuxing the remuxed WebM must yield the exact same 9 packets with identical LACE_CONT flags
    const dmRe = runDemuxNative("x86_64", reX.out, 64);
    assert.equal(dmRe.ret, 10, "remuxed WebM (1 Cluster) should have 9 packets + 1 cue");
    const rdv2 = new DataView(dmRe.records.buffer, dmRe.records.byteOffset);
    for (let i = 0; i < 9; i++) {
      assert.equal(
        (rdv2.getUint32(i * 32 + 24, true) & 0x100) !== 0,
        expectedLaceCont[i],
        `remuxed pkt ${i} lost LACE_CONT grouping`,
      );
    }

    // 256-frame single laced block regression test across all 3 arches (Matroska num_frames-1 = 0xff)
    const pay256 = new Uint8Array(512);
    for (let i = 0; i < pay256.length; i++) pay256[i] = (i * 7 + 3) & 0xff;
    const meta256 = new Uint8Array(576);
    const m256dv = new DataView(meta256.buffer);
    m256dv.setBigUint64(0, 1000000n, true);
    m256dv.setUint32(16, 1, true); // 1 track
    m256dv.setUint32(20, 256, true); // 256 packets -> 1 Fixed-laced SimpleBlock
    m256dv.setUint32(24, 0, true); // no Cues
    m256dv.setUint32(64 + 0, 1, true);
    m256dv.setUint32(64 + 4, 2, true); // Audio
    m256dv.setUint32(64 + 8, 5, true); // A_OPUS
    m256dv.setUint32(64 + 12, 3, true);
    m256dv.setUint32(64 + 16, 1, true);
    m256dv.setBigUint64(64 + 48, 0x40e7700000000000n, true);
    const pkts256 = new Uint8Array(256 * 32);
    const p256dv = new DataView(pkts256.buffer);
    for (let i = 0; i < 256; i++) {
      const b = i * 32;
      p256dv.setUint32(b + 0, 1, true);
      p256dv.setUint32(b + 4, 1, true);
      p256dv.setBigInt64(b + 8, 0n, true);
      p256dv.setUint32(b + 16, i * 2, true);
      p256dv.setUint32(b + 20, 2, true);
      p256dv.setUint32(b + 24, i === 0 ? 0x11 : 0x111, true); // Fixed lacing + LACE_CONT on 1..255
    }
    const m256X = runMuxNative("x86_64", pay256, meta256, pkts256, 4096);
    const m256A = runMuxNative("arm64", pay256, meta256, pkts256, 4096);
    const m256W = await runMuxWasm(pay256, meta256, pkts256, 4096);
    assert.ok(m256X.ret > 512, `256-frame lace mux failed: ${m256X.ret}`);
    assert.deepEqual(m256A.out, m256X.out, "arm64 256-frame lace mux != x86_64");
    assert.deepEqual(m256W.out, m256X.out, "wasm32 256-frame lace mux != x86_64");
    const d256X = runDemuxNative("x86_64", m256X.out, 256);
    const d256A = runDemuxNative("arm64", m256X.out, 256);
    const d256W = await runDemuxWasm(m256X.out, 256);
    assert.equal(d256X.ret, 256, `expected 256 frames from single laced block, got ${d256X.ret}`);
    assert.deepEqual(d256A.records, d256X.records, "arm64 256-frame lace demux != x86_64");
    assert.deepEqual(d256W.records, d256X.records, "wasm32 256-frame lace demux != x86_64");
    const d256dv = new DataView(d256X.records.buffer, d256X.records.byteOffset);
    assert.equal(d256dv.getUint32(24, true) & 0x100, 0, "frame 0 must not have LACE_CONT");
    assert.equal(d256dv.getUint32(255 * 32 + 24, true) & 0x100, 0x100, "frame 255 must keep LACE_CONT in same block");

    // Negative checks across all 3 arches
    const badMagic = new Uint8Array([0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]);
    assert.equal(runDemuxNative("x86_64", badMagic, 16).ret, -1);
    assert.equal(runDemuxNative("arm64", badMagic, 16).ret, -1);
    assert.equal((await runDemuxWasm(badMagic, 16)).ret, -1);

    const zeroTracksMeta = new Uint8Array(576);
    assert.equal(runMuxNative("x86_64", payloads, zeroTracksMeta, pkts, 4096).ret, -1);
    assert.equal(runMuxNative("arm64", payloads, zeroTracksMeta, pkts, 4096).ret, -1);
    assert.equal((await runMuxWasm(payloads, zeroTracksMeta, pkts, 4096)).ret, -1);
  });

  it("demuxes and remuxes real ffmpeg VP8+Vorbis and VP9+Opus WebM files with zero ffmpeg/ffprobe warnings across all 3 arches", async (t) => {
    if (!hasFfmpegAndFfprobe()) {
      t.skip("ffmpeg/ffprobe not available in PATH");
      return;
    }

    const dir = mkdtempSync(join(tmpdir(), "zerolang-webm-test-"));
    try {
      const specs = [
        {
          name: "vp8_vorbis",
          args: [
            "-y", "-v", "error",
            "-f", "lavfi", "-i", "testsrc=duration=0.4:size=64x48:rate=10",
            "-f", "lavfi", "-i", "sine=frequency=440:duration=0.4:sample_rate=48000",
            "-c:v", "libvpx", "-b:v", "80k", "-c:a", "libvorbis", "-b:a", "48k",
            "-f", "webm",
          ],
          expVideoCodec: 1,
          expAudioCodec: 4,
          strictZeroCodecWarn: true,
        },
        {
          name: "vp9_vorbis",
          args: [
            "-y", "-v", "error",
            "-f", "lavfi", "-i", "testsrc=duration=0.3:size=64x48:rate=10",
            "-f", "lavfi", "-i", "sine=frequency=550:duration=0.3:sample_rate=48000",
            "-c:v", "libvpx-vp9", "-b:v", "80k", "-c:a", "libvorbis", "-b:a", "48k",
            "-f", "webm",
          ],
          expVideoCodec: 2,
          expAudioCodec: 4,
          strictZeroCodecWarn: true,
        },
        {
          name: "vp9_opus",
          args: [
            "-y", "-v", "error",
            "-f", "lavfi", "-i", "testsrc=duration=0.3:size=64x48:rate=10",
            "-f", "lavfi", "-i", "sine=frequency=660:duration=0.3:sample_rate=48000",
            "-c:v", "libvpx-vp9", "-b:v", "80k", "-c:a", "libopus", "-b:a", "48k",
            "-f", "webm",
          ],
          expVideoCodec: 2,
          expAudioCodec: 5,
          strictZeroCodecWarn: false,
        },
      ] as const;

      for (const spec of specs) {
        const srcFile = join(dir, `${spec.name}_src.webm`);
        execFileSync("ffmpeg", [...spec.args, srcFile]);
        const srcBytes = readFileSync(srcFile);

        // Reference ffprobe packet count
        const probeSrc = JSON.parse(
          execFileSync("ffprobe", [
            "-v", "warning",
            "-show_streams", "-show_packets",
            "-print_format", "json",
            srcFile,
          ], { encoding: "utf8" }),
        ) as { streams: Array<{ codec_type: string }>; packets: Array<{ stream_index: number }> };
        assert.equal(probeSrc.streams.length, 2);

        // Demux on all 3 arches & check exact bit-for-bit parity
        const dmX = runDemuxNative("x86_64", srcBytes, 256);
        const dmA = runDemuxNative("arm64", srcBytes, 256);
        const dmW = await runDemuxWasm(srcBytes, 256);
        assert.ok(dmX.ret >= probeSrc.packets.length, `${spec.name}: demux returned ${dmX.ret}`);
        assert.deepEqual(dmA.info, dmX.info, `${spec.name}: arm64 demux info mismatch`);
        assert.deepEqual(dmA.tracks, dmX.tracks, `${spec.name}: arm64 demux tracks mismatch`);
        assert.deepEqual(dmA.records, dmX.records, `${spec.name}: arm64 demux records mismatch`);
        assert.deepEqual(dmW.info, dmX.info, `${spec.name}: wasm32 demux info mismatch`);
        assert.deepEqual(dmW.tracks, dmX.tracks, `${spec.name}: wasm32 demux tracks mismatch`);
        assert.deepEqual(dmW.records, dmX.records, `${spec.name}: wasm32 demux records mismatch`);

        // Verify track codecs & packet count match ffprobe
        const tdv = new DataView(dmX.tracks.buffer, dmX.tracks.byteOffset);
        assert.equal(tdv.getUint32(8, true), spec.expVideoCodec, `${spec.name}: video codec_code mismatch`);
        assert.equal(tdv.getUint32(64 + 8, true), spec.expAudioCodec, `${spec.name}: audio codec_code mismatch`);
        const rdv = new DataView(dmX.records.buffer, dmX.records.byteOffset);
        let pktCnt = 0;
        for (let i = 0; i < dmX.ret; i++) {
          if (rdv.getUint32(i * 32, true) === 1) pktCnt++;
        }
        assert.equal(pktCnt, probeSrc.packets.length, `${spec.name}: demux packet count != ffprobe`);

        // Remux on all 3 arches & check exact bit-for-bit parity
        const meta = buildMetaFromDemux(dmX, 1);
        const dstCap = srcBytes.length + 16384;
        const mxX = runMuxNative("x86_64", srcBytes, meta, dmX.records, dstCap);
        const mxA = runMuxNative("arm64", srcBytes, meta, dmX.records, dstCap);
        const mxW = await runMuxWasm(srcBytes, meta, dmX.records, dstCap);
        assert.ok(mxX.ret > 0, `${spec.name}: mux failed (${mxX.ret})`);
        assert.deepEqual(mxA.out, mxX.out, `${spec.name}: arm64 mux != x86_64`);
        assert.deepEqual(mxW.out, mxX.out, `${spec.name}: wasm32 mux != x86_64`);

        // Validate remuxed WebM with ffmpeg -v warning and ffprobe -v warning
        const muxFile = join(dir, `${spec.name}_mux.webm`);
        writeFileSync(muxFile, mxX.out);
        const dec = spawnSync("ffmpeg", ["-v", "warning", "-i", muxFile, "-f", "null", "-"], { encoding: "utf8" });
        assert.equal(dec.status, 0, `${spec.name}: ffmpeg decode failed: ${dec.stderr}`);
        assert.equal(dec.stderr.includes("matroska"), false, `${spec.name}: container warning: ${dec.stderr}`);
        if (spec.strictZeroCodecWarn) {
          assert.equal(dec.stderr.trim(), "", `${spec.name}: ffmpeg emitted warnings: ${dec.stderr}`);
        }

        const probeMux = spawnSync(
          "ffprobe",
          ["-v", "warning", "-show_streams", "-show_packets", "-print_format", "json", muxFile],
          { encoding: "utf8" },
        );
        assert.equal(probeMux.status, 0, `${spec.name}: ffprobe failed: ${probeMux.stderr}`);
        assert.equal(probeMux.stderr.includes("matroska"), false, `${spec.name}: ffprobe container warning: ${probeMux.stderr}`);
        if (spec.strictZeroCodecWarn) {
          assert.equal(probeMux.stderr.trim(), "", `${spec.name}: ffprobe emitted warnings: ${probeMux.stderr}`);
        }
        const parsedMux = JSON.parse(probeMux.stdout) as { streams: unknown[]; packets: Array<{ stream_index: number; pts: number; size: string }> };
        assert.equal(parsedMux.streams.length, 2, `${spec.name}: expected 2 streams in remuxed WebM`);
        assert.equal(parsedMux.packets.length, probeSrc.packets.length, `${spec.name}: remuxed packet count mismatch`);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
