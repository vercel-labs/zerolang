import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { DEFAULT_LIMITS as GUEST_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import {
  DEFAULT_LIMITS as WASM_LIMITS,
  VAL_I32,
  callExport,
  decodeWasmModule,
  i32Val,
  instantiateModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";
import { ROOT } from "./harness.ts";

type ArchKind = "x64" | "arm64" | "wasm32";

const WAVE3B_BUNDLES: readonly string[] = [
  "catalog/caption/srt_time_parse@0.0.0",
  "catalog/caption/vtt_time_parse@0.0.0",
  "catalog/caption/ass_time_parse@0.0.0",
  "catalog/caption/cue_timing_parse@0.0.0",
  "catalog/caption/ass_dialogue_parse@0.0.0",
  "catalog/riff/wav_fmt_parse@0.0.0",
  "catalog/riff/wav_hdr_write@0.0.0",
  "catalog/riff/aiff_comm_parse@0.0.0",
  "catalog/riff/chunk_find@0.0.0",
  "catalog/riff/chunk_write@0.0.0",
  "catalog/flac/streaminfo_parse@0.0.0",
  "catalog/flac/frame_hdr_parse@0.0.0",
  "catalog/flac/subframe_lpc_restore@0.0.0",
  "catalog/flac/rice_residual_decode@0.0.0",
  "catalog/ogg/page_parse@0.0.0",
  "catalog/ogg/vorbis_id_hdr_parse@0.0.0",
  "catalog/ogg/vorbis_imdct_overlap@0.0.0",
  "catalog/ogg/vorbis_floor1_curve@0.0.0",
  "catalog/mp3/frame_hdr_parse@0.0.0",
  "catalog/mp3/ms_stereo_f32@0.0.0",
  "catalog/mp3/alias_reduce_f32@0.0.0",
  "catalog/mp3/side_info_parse@0.0.0",
  "catalog/audio/dither_tpdf_s16@0.0.0",
  "catalog/audio/channel_mix_f32@0.0.0",
  "catalog/audio/resample_polyphase_f32@0.0.0",
  "catalog/midi/vlq_decode@0.0.0",
  "catalog/midi/smf_hdr_parse@0.0.0",
  "catalog/midi/event_parse@0.0.0",
  "catalog/music/tempo_tick_to_us@0.0.0",
  "catalog/music/quantize_ticks@0.0.0",
  "catalog/music/pianoroll_note_ops@0.0.0",
  "catalog/music/onset_flux_f32@0.0.0",
  "catalog/music/beat_peak_pick@0.0.0",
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
    limits: GUEST_LIMITS,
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

function loadCode(relBundle: string, arch: ArchKind): Uint8Array {
  const subdir = arch === "x64" ? "x86_64" : arch;
  const relHex = `${relBundle}/${subdir}/code.hex`;
  const parsed = parseHexInput(readFileSync(join(ROOT, relHex), "utf8"));
  assert.equal(parsed.ok, true, `failed to parse ${relHex}`);
  return Uint8Array.from(parsed.bytes);
}

function u64Hex(n: number | bigint): string {
  const v = typeof n === "bigint" ? n : BigInt(n);
  return "0x" + BigInt.asUintN(64, v).toString(16);
}

function packBuffers(buffers: readonly Uint8Array[], baseOffset = 0): { image: Uint8Array; offsets: number[] } {
  const offsets: number[] = [];
  let total = baseOffset;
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

type CallArg =
  | { kind: "buf"; index: number }
  | { kind: "int"; value: number };

function callRoutine(
  arch: ArchKind,
  relBundle: string,
  exportName: string,
  buffers: readonly Uint8Array[],
  args: readonly CallArg[],
  rwInput = true,
): { result: number; bufsAfter: Uint8Array[] } {
  const code = loadCode(relBundle, arch);
  if (arch === "wasm32") {
    const { image, offsets } = packBuffers(buffers, 16);
    const decoded = decodeWasmModule(code);
    assert.equal(decoded.ok, true, `wasm decode failed for ${relBundle}`);
    const inst = instantiateModule(decoded.module, { limits: WASM_LIMITS, imports: null, hooks: null });
    assert.equal(inst.ok, true, `wasm instantiate failed for ${relBundle}`);
    const mem = inst.instance.memories[0]!;
    mem.bytes.set(image, 0);
    const wArgs: WasmValue[] = args.map((a) =>
      a.kind === "buf" ? i32Val(offsets[a.index]!) : i32Val(a.value),
    );
    const res = callExport(inst.instance, exportName, wArgs);
    assert.equal(res.status, "returned", `wasm call failed for ${relBundle}: ${res.status}`);
    assert.equal(res.values.length, 1);
    const retVal = res.values[0]!;
    assert.equal(retVal.tag, VAL_I32);
    const bufsAfter = buffers.map((b, i) => mem.bytes.slice(offsets[i]!, offsets[i]! + b.length));
    return { result: retVal.a | 0, bufsAfter };
  }

  const { image, offsets } = packBuffers(buffers, 0);
  const regNames =
    arch === "arm64" ? ["x0", "x1", "x2", "x3", "x4", "x5"] : ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
  const regs: Record<string, string> = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    regs[regNames[i]!] = a.kind === "buf" ? `input+0x${offsets[a.index]!.toString(16)}` : u64Hex(a.value >>> 0);
  }
  const reply = runGuest({
    code,
    stdin: image,
    limits: GUEST_LIMITS,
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
  assert.equal(reply.error, "", `${arch} ${relBundle}: ${reply.error}: ${reply.detail}`);
  assert.equal(reply.run.outcome, "returned", `${arch} ${relBundle} outcome=${reply.run.outcome}`);
  const raw = BigInt.asIntN(64, BigInt(reply.run.result));
  const after = reply.inputAfter ?? image;
  const bufsAfter = buffers.map((b, i) => after.slice(offsets[i]!, offsets[i]! + b.length));
  return { result: Number(raw), bufsAfter };
}

function activeArches(): readonly ArchKind[] {
  const x64 = probeNativeX64Guest();
  return x64.available ? ["x64", "arm64", "wasm32"] : ["arm64", "wasm32"];
}

function u32Bytes(values: readonly number[]): Uint8Array {
  const out = new Uint8Array(values.length * 4);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < values.length; i++) dv.setUint32(i * 4, values[i]! >>> 0, true);
  return out;
}

function f32Bytes(values: readonly number[]): Uint8Array {
  const out = new Uint8Array(values.length * 4);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < values.length; i++) dv.setFloat32(i * 4, values[i]!, true);
  return out;
}

test("Wave 3b catalog validation: all 33 bundles validate in v3 layout with x86_64, arm64, and wasm32 and zero AAC routines", () => {
  assert.equal(WAVE3B_BUNDLES.length, 33);
  for (const rel of WAVE3B_BUNDLES) {
    assert.equal(rel.includes("aac"), false, `unexpected AAC routine: ${rel}`);
    const v = validateBundleDir(join(ROOT, rel));
    assert.equal(v.ok, true, `${rel} failed validateBundleDir: ${JSON.stringify(v.errors)}`);
    assert.ok(v.checkedFiles >= 9, `${rel} should seal at least 9 files across 3 arches, got ${String(v.checkedFiles)}`);
  }
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `xplat-qualify failed with ${String(qual.unqualified)} unqualified entries`);
  assert.equal(qual.unqualified, 0);
});

test("Wave 3b RIFF/WAV + AIFF pipeline parity across x86-64, AArch64, and wasm32", () => {
  const arches = activeArches();
  const digests: Record<string, string> = {};

  for (const arch of arches) {
    // 1. Write 44-byte stereo 44.1kHz 16-bit PCM WAV header
    const hdrCall = callRoutine(
      arch,
      "catalog/riff/wav_hdr_write@0.0.0",
      "wav_hdr_write",
      [new Uint8Array(44), u32Bytes([1, 2, 44100, 16])],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: 44 },
        { kind: "buf", index: 1 },
        { kind: "int", value: 8 },
      ],
    );
    assert.equal(hdrCall.result, 44);
    const wav = new Uint8Array(52);
    wav.set(hdrCall.bufsAfter[0]!, 0);

    // 2. Find "fmt " chunk (0x20746d66 LE) and parse it back via wav_fmt_parse
    const findFmt = callRoutine(
      arch,
      "catalog/riff/chunk_find@0.0.0",
      "chunk_find",
      [wav],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: wav.length },
        { kind: "int", value: 0x20746d66 },
        { kind: "int", value: 0 },
      ],
      false,
    );
    assert.equal(findFmt.result, 12);
    const fmtOff = findFmt.result + 8;
    const fmtSize = new DataView(wav.buffer).getUint32(findFmt.result + 4, true);
    assert.equal(fmtOff, 20);
    assert.equal(fmtSize, 16);

    const parsedFmt = callRoutine(
      arch,
      "catalog/riff/wav_fmt_parse@0.0.0",
      "wav_fmt_parse",
      [wav.slice(fmtOff, fmtOff + fmtSize), new Uint8Array(24)],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: fmtSize },
        { kind: "buf", index: 1 },
      ],
    );
    assert.equal(parsedFmt.result, 0);

    // 3. Write odd-length chunk with pad byte + parse AIFF COMM
    const chunkW = callRoutine(
      arch,
      "catalog/riff/chunk_write@0.0.0",
      "chunk_write",
      [new Uint8Array(12), Uint8Array.from([0x41, 0x42, 0x43])],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: 12 },
        { kind: "int", value: 0x4b4e554a },
        { kind: "buf", index: 1 },
        { kind: "int", value: 3 },
        { kind: "int", value: 0 },
      ],
    );
    assert.equal(chunkW.result, 12);

    const aiffComm = Buffer.from("0002000100000010400eac44000000000000", "hex");
    const parsedAiff = callRoutine(
      arch,
      "catalog/riff/aiff_comm_parse@0.0.0",
      "aiff_comm_parse",
      [aiffComm, new Uint8Array(16)],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: aiffComm.length },
        { kind: "buf", index: 1 },
      ],
    );
    assert.equal(parsedAiff.result, 0);

    digests[arch] = Buffer.concat([
      hdrCall.bufsAfter[0]!,
      parsedFmt.bufsAfter[1]!,
      chunkW.bufsAfter[0]!,
      parsedAiff.bufsAfter[1]!,
    ]).toString("hex");
  }

  for (const arch of arches) {
    assert.equal(digests[arch], digests[arches[0]!], `RIFF/WAV/AIFF mismatch on ${arch}`);
  }
});

test("Wave 3b FLAC + Ogg/Vorbis + MP3 pipeline parity across x86-64, AArch64, and wasm32", () => {
  const arches = activeArches();
  const digests: Record<string, string> = {};

  for (const arch of arches) {
    // 1. FLAC: Rice decode residuals -> LPC restore in-place
    const riceOut = new Uint8Array(24);
    const dv = new DataView(riceOut.buffer);
    dv.setInt32(0, 10, true);
    dv.setInt32(4, 20, true);
    const rice = callRoutine(
      arch,
      "catalog/flac/rice_residual_decode@0.0.0",
      "rice_residual_decode",
      [Uint8Array.from([0xad, 0x00]), new Uint8Array(16)],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: 2 },
        { kind: "int", value: 0 },
        { kind: "int", value: 0 },
        { kind: "int", value: 4 },
        { kind: "buf", index: 1 },
      ],
    );
    assert.equal(rice.result, 6);
    riceOut.set(rice.bufsAfter[1]!, 8);

    const coeffs = u32Bytes([2, 0xffffffff]); // FIXED order-2: 2*s[i-1] - s[i-2]
    const lpc = callRoutine(
      arch,
      "catalog/flac/subframe_lpc_restore@0.0.0",
      "subframe_lpc_restore",
      [riceOut, coeffs],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: 6 },
        { kind: "buf", index: 1 },
        { kind: "int", value: 2 },
        { kind: "int", value: 0 },
      ],
    );
    assert.equal(lpc.result, 6);

    // 2. Ogg/Vorbis: floor1 curve + IMDCT overlap-add
    const pts = u32Bytes([0, 0, 5, 10]);
    const flr = callRoutine(
      arch,
      "catalog/ogg/vorbis_floor1_curve@0.0.0",
      "vorbis_floor1_curve",
      [pts, new Uint8Array(20)],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: 2 },
        { kind: "buf", index: 1 },
        { kind: "int", value: 5 },
      ],
    );
    assert.equal(flr.result, 5);

    const ovl = callRoutine(
      arch,
      "catalog/ogg/vorbis_imdct_overlap@0.0.0",
      "vorbis_imdct_overlap",
      [new Uint8Array(16), f32Bytes([2, 4, 6, 8]), f32Bytes([1, 2, 3, 4]), f32Bytes([0.5, 0.5, 0.5, 0.5]), f32Bytes([0.25, 0.25, 0.25, 0.25])],
      [
        { kind: "buf", index: 0 },
        { kind: "buf", index: 1 },
        { kind: "buf", index: 2 },
        { kind: "buf", index: 3 },
        { kind: "buf", index: 4 },
        { kind: "int", value: 4 },
      ],
    );
    assert.equal(ovl.result, 4);

    // 3. MP3: frame header + M/S stereo + alias reduction
    const mp3Hdr = callRoutine(
      arch,
      "catalog/mp3/frame_hdr_parse@0.0.0",
      "frame_hdr_parse",
      [Uint8Array.from([0xff, 0xfb, 0x90, 0x00]), new Uint8Array(24)],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: 4 },
        { kind: "buf", index: 1 },
      ],
    );
    assert.equal(mp3Hdr.result, 417);

    const ms = callRoutine(
      arch,
      "catalog/mp3/ms_stereo_f32@0.0.0",
      "ms_stereo_f32",
      [f32Bytes([2, 1]), f32Bytes([0, 1])],
      [
        { kind: "buf", index: 0 },
        { kind: "buf", index: 1 },
        { kind: "int", value: 2 },
      ],
    );
    assert.equal(ms.result, 2);

    const xr = new Uint8Array(36 * 4);
    new DataView(xr.buffer).setFloat32(17 * 4, 1.0, true);
    new DataView(xr.buffer).setFloat32(18 * 4, 2.0, true);
    const alias = callRoutine(
      arch,
      "catalog/mp3/alias_reduce_f32@0.0.0",
      "alias_reduce_f32",
      [xr, f32Bytes([0.8574929, 1, 1, 1, 1, 1, 1, 1]), f32Bytes([-0.5144958, 0, 0, 0, 0, 0, 0, 0])],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: 36 },
        { kind: "buf", index: 1 },
        { kind: "buf", index: 2 },
      ],
    );
    assert.equal(alias.result, 1);

    digests[arch] = Buffer.concat([
      lpc.bufsAfter[0]!,
      flr.bufsAfter[1]!,
      ovl.bufsAfter[0]!,
      mp3Hdr.bufsAfter[1]!,
      ms.bufsAfter[0]!,
      ms.bufsAfter[1]!,
      alias.bufsAfter[0]!,
    ]).toString("hex");
  }

  for (const arch of arches) {
    assert.equal(digests[arch], digests[arches[0]!], `FLAC/Ogg/MP3 mismatch on ${arch}`);
  }
});

test("Wave 3b Audio DSP pipeline parity (resample -> channel_mix -> TPDF dither) across x86-64, AArch64, and wasm32", () => {
  const arches = activeArches();
  const digests: Record<string, string> = {};

  const coeffs = new Uint8Array(1024);
  coeffs.set(f32Bytes([1.0, 0.0, 0.5, 0.5]), 0);
  const resCfg = u32Bytes([2, 2, 0, 0x8000]);
  const mixMat = new Uint8Array(256);
  mixMat.set(f32Bytes([0.5, 0.5]), 0);

  for (const arch of arches) {
    // 1. 2x polyphase upsample 4 samples -> 4 output samples (2 stereo frames)
    const rs = callRoutine(
      arch,
      "catalog/audio/resample_polyphase_f32@0.0.0",
      "resample_polyphase_f32",
      [new Uint8Array(16), f32Bytes([0.0, 0.5, 1.0, 0.5]), coeffs, resCfg],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: 4 },
        { kind: "buf", index: 1 },
        { kind: "int", value: 4 },
        { kind: "buf", index: 2 },
        { kind: "buf", index: 3 },
      ],
    );
    assert.equal(rs.result, 4);

    // 2. Mix 2 stereo frames (4 floats) -> 2 mono frames (2 floats)
    const mix = callRoutine(
      arch,
      "catalog/audio/channel_mix_f32@0.0.0",
      "channel_mix_f32",
      [new Uint8Array(8), rs.bufsAfter[0]!, mixMat],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: 2 },
        { kind: "buf", index: 1 },
        { kind: "int", value: 4 },
        { kind: "buf", index: 2 },
        { kind: "int", value: (2 << 8) | (2 << 4) | 1 },
      ],
    );
    assert.equal(mix.result, 2);

    // Regression: oversized frames=1025 must fail closed without touching dst on every arch
    const sentinel = Uint8Array.from([0xaa, 0xaa, 0xaa, 0xaa]);
    const mixOob = callRoutine(
      arch,
      "catalog/audio/channel_mix_f32@0.0.0",
      "channel_mix_f32",
      [sentinel, f32Bytes([1.0, 3.0]), mixMat],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: 1 },
        { kind: "buf", index: 1 },
        { kind: "int", value: 2 },
        { kind: "buf", index: 2 },
        { kind: "int", value: (1025 << 8) | (2 << 4) | 1 },
      ],
    );
    assert.equal(mixOob.result, -1);
    assert.deepEqual(Array.from(mixOob.bufsAfter[0]!), [0xaa, 0xaa, 0xaa, 0xaa]);

    // Regression: FLAC frame header with reserved bit 1 set and valid CRC-8 must fail closed on every arch
    const flacRes = callRoutine(
      arch,
      "catalog/flac/frame_hdr_parse@0.0.0",
      "frame_hdr_parse",
      [Buffer.from("fffa19100069", "hex"), new Uint8Array(24).fill(0xaa)],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: 6 },
        { kind: "buf", index: 1 },
      ],
    );
    assert.equal(flacRes.result, -1);
    assert.equal(Buffer.from(flacRes.bufsAfter[1]!).toString("hex"), "aa".repeat(24));

    // 3. TPDF dither 2 mono f32 samples -> s16 LE
    const dith = callRoutine(
      arch,
      "catalog/audio/dither_tpdf_s16@0.0.0",
      "dither_tpdf_s16",
      [new Uint8Array(4), mix.bufsAfter[0]!, u32Bytes([0x12345678])],
      [
        { kind: "buf", index: 0 },
        { kind: "buf", index: 1 },
        { kind: "int", value: 2 },
        { kind: "buf", index: 2 },
      ],
    );
    assert.equal(dith.result, 2);

    digests[arch] = Buffer.concat([rs.bufsAfter[0]!, mix.bufsAfter[0]!, dith.bufsAfter[0]!, dith.bufsAfter[2]!]).toString("hex");
  }

  for (const arch of arches) {
    assert.equal(digests[arch], digests[arches[0]!], `Audio DSP mismatch on ${arch}`);
  }
});

test("Wave 3b MIDI + Music + Captions pipeline parity across x86-64, AArch64, and wasm32", () => {
  const arches = activeArches();
  const digests: Record<string, string> = {};

  for (const arch of arches) {
    // 1. MIDI: SMF header + running-status event sequencing
    const smf = Buffer.from("4d546864000000060001000201e0", "hex");
    const hdr = callRoutine(
      arch,
      "catalog/midi/smf_hdr_parse@0.0.0",
      "smf_hdr_parse",
      [smf, new Uint8Array(16)],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: smf.length },
        { kind: "buf", index: 1 },
      ],
    );
    assert.equal(hdr.result, 14);

    const track = Buffer.from("00903c648100407f", "hex");
    const ev1 = callRoutine(
      arch,
      "catalog/midi/event_parse@0.0.0",
      "event_parse",
      [track, new Uint8Array(24)],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: track.length },
        { kind: "int", value: 0 },
        { kind: "int", value: 0 },
        { kind: "buf", index: 1 },
      ],
    );
    assert.equal(ev1.result, 4);
    const ev2 = callRoutine(
      arch,
      "catalog/midi/event_parse@0.0.0",
      "event_parse",
      [track, new Uint8Array(24)],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: track.length },
        { kind: "int", value: ev1.result },
        { kind: "int", value: 0x90 },
        { kind: "buf", index: 1 },
      ],
    );
    assert.equal(ev2.result, 8);

    // 2. Music: tempo map + quantize + piano-roll + onset flux + beat peak pick
    const tempo = callRoutine(
      arch,
      "catalog/music/tempo_tick_to_us@0.0.0",
      "tempo_tick_to_us",
      [u32Bytes([0, 500000, 480, 1000000]), new Uint8Array(8)],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: 2 },
        { kind: "int", value: 480 },
        { kind: "int", value: 960 },
        { kind: "buf", index: 1 },
      ],
    );
    assert.equal(tempo.result, 0);

    const quant = callRoutine(
      arch,
      "catalog/music/quantize_ticks@0.0.0",
      "quantize_ticks",
      [u32Bytes([10, 120, 250, 360])],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: 4 },
        { kind: "int", value: 120 },
        { kind: "int", value: 60 },
        { kind: "int", value: 128 },
      ],
    );
    assert.equal(quant.result, 4);

    const notes = Buffer.from(
      "00000000e00100003c64000000000000f0000000e00100003c64000000000000",
      "hex",
    );
    const pr = callRoutine(
      arch,
      "catalog/music/pianoroll_note_ops@0.0.0",
      "pianoroll_note_ops",
      [notes],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: 2 },
        { kind: "int", value: 12 },
        { kind: "int", value: 128 },
        { kind: "int", value: 1 },
      ],
    );
    assert.equal(pr.result, 2);

    const flux = callRoutine(
      arch,
      "catalog/music/onset_flux_f32@0.0.0",
      "onset_flux_f32",
      [f32Bytes([1.0, 2.5, 0.5, 4.0]), f32Bytes([0.5, 3.0, 0.5, 1.0]), new Uint8Array(4)],
      [
        { kind: "buf", index: 0 },
        { kind: "buf", index: 1 },
        { kind: "int", value: 4 },
        { kind: "buf", index: 2 },
      ],
    );
    assert.equal(flux.result, 4);

    const peaks = callRoutine(
      arch,
      "catalog/music/beat_peak_pick@0.0.0",
      "beat_peak_pick",
      [u32Bytes([10, 12, 100, 15, 10, 10, 90, 85, 10, 10]), new Uint8Array(16), u32Bytes([2, 20, 3, 0])],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: 10 },
        { kind: "buf", index: 1 },
        { kind: "int", value: 4 },
        { kind: "buf", index: 2 },
      ],
    );
    assert.equal(peaks.result, 2);

    // 3. Captions: SRT, VTT, ASS cue & dialogue parsers + fail-closed check
    const cueLine = Buffer.from("00:00:01,500 --> 00:00:04,250");
    const cue = callRoutine(
      arch,
      "catalog/caption/cue_timing_parse@0.0.0",
      "cue_timing_parse",
      [cueLine, new Uint8Array(8)],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: cueLine.length },
        { kind: "buf", index: 1 },
      ],
    );
    assert.equal(cue.result, 29);

    const assLine = Buffer.from("Dialogue: 0,0:00:01.50,0:00:04.25,Default,,0,0,0,,Hi");
    const ass = callRoutine(
      arch,
      "catalog/caption/ass_dialogue_parse@0.0.0",
      "ass_dialogue_parse",
      [assLine, new Uint8Array(24)],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: assLine.length },
        { kind: "buf", index: 1 },
      ],
    );
    assert.equal(ass.result, 0);

    const badSrt = Buffer.from("00:60:00,000");
    const srtBad = callRoutine(
      arch,
      "catalog/caption/srt_time_parse@0.0.0",
      "srt_time_parse",
      [badSrt],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: badSrt.length },
      ],
      false,
    );
    assert.equal(srtBad.result, -1);

    digests[arch] = Buffer.concat([
      hdr.bufsAfter[1]!,
      ev1.bufsAfter[1]!,
      ev2.bufsAfter[1]!,
      tempo.bufsAfter[1]!,
      quant.bufsAfter[0]!,
      pr.bufsAfter[0]!,
      flux.bufsAfter[2]!,
      peaks.bufsAfter[1]!,
      cue.bufsAfter[1]!,
      ass.bufsAfter[1]!,
    ]).toString("hex");
  }

  for (const arch of arches) {
    assert.equal(digests[arch], digests[arches[0]!], `MIDI/Music/Caption mismatch on ${arch}`);
  }
});
