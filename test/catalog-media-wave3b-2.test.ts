import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { DEFAULT_LIMITS as GUEST_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  DEFAULT_LIMITS as WASM_LIMITS,
  VAL_I32,
  VAL_I64,
  callExport,
  decodeWasmModule,
  i32Val,
  i64Val,
  instantiateModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";

const ROOT = resolve(".");

const WAVE3B_BATCH2_BUNDLES: readonly string[] = [
  "catalog/riff/pcm_s24_to_f32@0.0.0",
  "catalog/riff/pcm_f32_to_s24@0.0.0",
  "catalog/riff/aiff_hdr_write@0.0.0",
  "catalog/flac/crc16_frame@0.0.0",
  "catalog/flac/subframe_fixed_restore@0.0.0",
  "catalog/flac/channel_decorrelate@0.0.0",
  "catalog/ogg/crc32_page@0.0.0",
  "catalog/ogg/opus_head_parse@0.0.0",
  "catalog/ogg/vorbis_comment_parse@0.0.0",
  "catalog/mp3/id3v2_hdr_parse@0.0.0",
  "catalog/mp3/xing_hdr_parse@0.0.0",
  "catalog/mp3/crc16_frame@0.0.0",
  "catalog/midi/vlq_encode@0.0.0",
  "catalog/midi/smf_hdr_write@0.0.0",
  "catalog/midi/event_write@0.0.0",
  "catalog/music/us_to_tempo_tick@0.0.0",
  "catalog/music/note_chord_classify@0.0.0",
  "catalog/music/scale_snap_notes@0.0.0",
  "catalog/caption/srt_time_format@0.0.0",
  "catalog/caption/vtt_time_format@0.0.0",
];

type ArchKind = "x64" | "arm64" | "wasm32";
type CallArg =
  | { kind: "buf"; index: number }
  | { kind: "int"; value: number | bigint; wasmType?: "i32" | "i64" };

function isHostUnavailable(error: string): boolean {
  return (
    error === "unsupported-host" ||
    error === "guest-exec-missing" ||
    error === "host-arch-mismatch" ||
    error === "unprivileged-userns-blocked" ||
    error === "seccomp-unavailable" ||
    error === "wsl-not-wsl2"
  );
}

let cachedX64Available: boolean | null = null;

function activeArches(): readonly ArchKind[] {
  if (cachedX64Available === null) {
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
      cachedX64Available = true;
    } else if (isHostUnavailable(reply.error)) {
      cachedX64Available = false;
    } else {
      assert.fail(`unexpected x86-64 guest probe error: ${reply.error}: ${reply.detail}`);
    }
  }
  return cachedX64Available ? ["x64", "arm64", "wasm32"] : ["arm64", "wasm32"];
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
  const image = new Uint8Array(Math.max(total, 64));
  for (let i = 0; i < buffers.length; i++) {
    image.set(buffers[i]!, offsets[i]!);
  }
  return { image, offsets };
}

function callRoutine(
  arch: ArchKind,
  relBundle: string,
  exportName: string,
  buffers: readonly Uint8Array[],
  args: readonly CallArg[],
  wasmRetType: "i32" | "i64" = "i32",
): { result: number | bigint; buffers: Uint8Array[] } {
  const code = loadCode(relBundle, arch);
  if (arch === "wasm32") {
    const { image, offsets } = packBuffers(buffers, 16);
    const decoded = decodeWasmModule(code);
    assert.equal(decoded.ok, true, `wasm decode failed for ${relBundle}`);
    const inst = instantiateModule(decoded.module, { limits: WASM_LIMITS, imports: null, hooks: null });
    assert.equal(inst.ok, true, `wasm instantiate failed for ${relBundle}`);
    const mem = inst.instance.memories[0]!;
    mem.bytes.set(image, 0);
    const wArgs: WasmValue[] = args.map((a) => {
      if (a.kind === "buf") return i32Val(offsets[a.index]!);
      if (a.wasmType === "i64") {
        const v = BigInt.asUintN(64, BigInt(a.value));
        return i64Val(Number(v & 0xffffffffn) | 0, Number((v >> 32n) & 0xffffffffn) | 0);
      }
      return i32Val(Number(a.value));
    });
    const res = callExport(inst.instance, exportName, wArgs);
    assert.equal(res.status, "returned", `wasm call failed for ${relBundle}: ${res.status}`);
    const retVal = res.values[0]!;
    const outBufs = buffers.map((b, i) => mem.bytes.slice(offsets[i]!, offsets[i]! + b.length));
    if (wasmRetType === "i64") {
      assert.equal(retVal.tag, VAL_I64);
      const u = (BigInt(retVal.b >>> 0) << 32n) | BigInt(retVal.a >>> 0);
      return { result: BigInt.asIntN(64, u), buffers: outBufs };
    }
    assert.equal(retVal.tag, VAL_I32);
    return { result: retVal.a | 0, buffers: outBufs };
  }

  const { image, offsets } = packBuffers(buffers, 0);
  const regNames =
    arch === "arm64" ? ["x0", "x1", "x2", "x3", "x4", "x5"] : ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
  const regs: Record<string, string> = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    regs[regNames[i]!] = a.kind === "buf" ? `input+0x${offsets[a.index]!.toString(16)}` : u64Hex(a.value);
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
    rwInput: true,
    dumpInput: true,
  });
  assert.equal(reply.error, "", `${arch} ${relBundle}: ${reply.error}: ${reply.detail}`);
  assert.equal(reply.run.outcome, "returned", `${arch} ${relBundle} outcome=${reply.run.outcome}`);
  const raw = BigInt.asIntN(64, BigInt(reply.run.result));
  const after = reply.inputAfter ?? image;
  const outBufs = buffers.map((b, i) => after.slice(offsets[i]!, offsets[i]! + b.length));
  return { result: wasmRetType === "i64" ? raw : Number(raw), buffers: outBufs };
}

function f32Bytes(vals: readonly number[]): Uint8Array {
  const b = new Uint8Array(vals.length * 4);
  const v = new DataView(b.buffer);
  for (let i = 0; i < vals.length; i++) v.setFloat32(i * 4, vals[i]!, true);
  return b;
}

function i32Bytes(vals: readonly number[]): Uint8Array {
  const b = new Uint8Array(vals.length * 4);
  const v = new DataView(b.buffer);
  for (let i = 0; i < vals.length; i++) v.setInt32(i * 4, vals[i]!, true);
  return b;
}

function u32Bytes(vals: readonly number[]): Uint8Array {
  const b = new Uint8Array(vals.length * 4);
  const v = new DataView(b.buffer);
  for (let i = 0; i < vals.length; i++) v.setUint32(i * 4, vals[i]! >>> 0, true);
  return b;
}

function hex(u: Uint8Array): string {
  return Buffer.from(u).toString("hex");
}

test("Wave 3b Batch 2 validation: all 20 bundles validate in v3 layout (x86_64, arm64, wasm32) and pass qualifyCatalog", () => {
  assert.equal(WAVE3B_BATCH2_BUNDLES.length, 20);
  for (const rel of WAVE3B_BATCH2_BUNDLES) {
    assert.equal(rel.includes("aac"), false, `unexpected AAC routine: ${rel}`);
    const v = validateBundleDir(join(ROOT, rel));
    assert.equal(v.ok, true, `validateBundleDir failed for ${rel}: ${v.message}`);
    const m = JSON.parse(readFileSync(join(ROOT, rel, "manifest.json"), "utf8")) as {
      schema: string;
      version: string;
      arches: Record<string, unknown>;
    };
    assert.equal(m.schema, "zerolang-manifest-v3");
    assert.equal(m.version, "0.0.0");
    assert.ok(m.arches.x86_64 && m.arches.arm64 && m.arches.wasm32);
  }
  const q = qualifyCatalog(join(ROOT, "catalog"));
  assert.equal(q.ok, true, `qualifyCatalog failed: unqualified=${String(q.unqualified)}`);
  assert.equal(q.unqualified, 0);
});

test("Wave 3b Batch 2 RIFF/PCM24 + AIFF roundtrip parity across x86-64, AArch64, and wasm32", () => {
  const arches = activeArches();
  const results = new Map<ArchKind, string>();
  for (const arch of arches) {
    const srcF32 = f32Bytes([0.0, 0.5, -0.5, -1.0, 1.0, Number.NaN]);
    const enc = callRoutine(arch, "catalog/riff/pcm_f32_to_s24@0.0.0", "pcm_f32_to_s24", [srcF32, new Uint8Array(18)], [
      { kind: "buf", index: 0 },
      { kind: "int", value: 6 },
      { kind: "buf", index: 1 },
    ]);
    assert.equal(enc.result, 6);
    assert.equal(hex(enc.buffers[1]!.slice(15, 18)), "000000");
    const dec = callRoutine(arch, "catalog/riff/pcm_s24_to_f32@0.0.0", "pcm_s24_to_f32", [enc.buffers[1]!, new Uint8Array(24)], [
      { kind: "buf", index: 0 },
      { kind: "int", value: 6 },
      { kind: "buf", index: 1 },
    ]);
    assert.equal(dec.result, 6);

    const aiff = callRoutine(arch, "catalog/riff/aiff_hdr_write@0.0.0", "aiff_hdr_write", [new Uint8Array(54)], [
      { kind: "buf", index: 0 },
      { kind: "int", value: 54 },
      { kind: "int", value: 96000 },
      { kind: "int", value: 2 },
      { kind: "int", value: 24 },
      { kind: "int", value: 512 },
    ]);
    assert.equal(aiff.result, 54);
    const commPayload = aiff.buffers[0]!.slice(20, 38);
    const parsed = callRoutine(arch, "catalog/riff/aiff_comm_parse@0.0.0", "aiff_comm_parse", [commPayload, new Uint8Array(16)], [
      { kind: "buf", index: 0 },
      { kind: "int", value: 18 },
      { kind: "buf", index: 1 },
    ]);
    assert.equal(parsed.result, 0);
    const dv = new DataView(parsed.buffers[1]!.buffer);
    assert.equal(dv.getUint32(0, true), 2);
    assert.equal(dv.getUint32(4, true), 512);
    assert.equal(dv.getUint32(8, true), 24);
    assert.equal(dv.getUint32(12, true), 96000);

    results.set(arch, `${hex(enc.buffers[1]!)}|${hex(dec.buffers[1]!)}|${hex(aiff.buffers[0]!)}`);
  }
  const ref = results.get(arches[0]!)!;
  for (const arch of arches) assert.equal(results.get(arch), ref, `mismatch on ${arch}`);
});

test("Wave 3b Batch 2 FLAC + Ogg/Opus/Vorbis + MP3/ID3 parity across x86-64, AArch64, and wasm32", () => {
  const arches = activeArches();
  const results = new Map<ArchKind, string>();
  for (const arch of arches) {
    const f4 = callRoutine(arch, "catalog/flac/subframe_fixed_restore@0.0.0", "subframe_fixed_restore", [i32Bytes([0, 1, 16, 81, 0, 24])], [
      { kind: "buf", index: 0 },
      { kind: "int", value: 6 },
      { kind: "int", value: 4 },
    ]);
    assert.equal(f4.result, 6);
    const ms = callRoutine(arch, "catalog/flac/channel_decorrelate@0.0.0", "channel_decorrelate", [i32Bytes([100, -5, 0, 50]), i32Bytes([1, 3, -2, 0])], [
      { kind: "buf", index: 0 },
      { kind: "buf", index: 1 },
      { kind: "int", value: 4 },
      { kind: "int", value: 3 },
    ]);
    assert.equal(ms.result, 4);
    const flacCrc = callRoutine(arch, "catalog/flac/crc16_frame@0.0.0", "crc16_frame", [Buffer.from("123456789")], [
      { kind: "buf", index: 0 },
      { kind: "int", value: 9 },
    ]);
    assert.equal(flacCrc.result, 0xfee8);

    const oggCrc = callRoutine(
      arch,
      "catalog/ogg/crc32_page@0.0.0",
      "crc32_page",
      [Buffer.from("123456789")],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: 9 },
      ],
      "i64",
    );
    assert.equal(oggCrc.result, 0x89a1897fn);

    const opus = callRoutine(
      arch,
      "catalog/ogg/opus_head_parse@0.0.0",
      "opus_head_parse",
      [Buffer.from("4f707573486561640102380180bb000000ff00", "hex"), new Uint8Array(28)],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: 19 },
        { kind: "buf", index: 1 },
      ],
    );
    assert.equal(opus.result, 19);

    const vc = callRoutine(
      arch,
      "catalog/ogg/vorbis_comment_parse@0.0.0",
      "vorbis_comment_parse",
      [Buffer.from("040000007a65726f02000000070000004152543d414243050000004b3d56414c", "hex"), new Uint8Array(20)],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: 32 },
        { kind: "buf", index: 1 },
      ],
    );
    assert.equal(vc.result, 32);

    const id3 = callRoutine(
      arch,
      "catalog/mp3/id3v2_hdr_parse@0.0.0",
      "id3v2_hdr_parse",
      [Buffer.from("49443304011000010000", "hex"), new Uint8Array(20)],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: 10 },
        { kind: "buf", index: 1 },
      ],
    );
    assert.equal(id3.result, 16404);

    const xing = callRoutine(
      arch,
      "catalog/mp3/xing_hdr_parse@0.0.0",
      "xing_hdr_parse",
      [Buffer.from("58696e670000000b000010000008000000000050", "hex"), new Uint8Array(28)],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: 20 },
        { kind: "buf", index: 1 },
      ],
    );
    assert.equal(xing.result, 20);

    const mp3Crc = callRoutine(arch, "catalog/mp3/crc16_frame@0.0.0", "crc16_frame", [Buffer.from("123456789")], [
      { kind: "buf", index: 0 },
      { kind: "int", value: 9 },
    ]);
    assert.equal(mp3Crc.result, 0xaee7);

    results.set(
      arch,
      [
        hex(f4.buffers[0]!),
        hex(ms.buffers[0]!),
        hex(ms.buffers[1]!),
        String(flacCrc.result),
        String(oggCrc.result),
        hex(opus.buffers[1]!),
        hex(vc.buffers[1]!),
        hex(id3.buffers[1]!),
        hex(xing.buffers[1]!),
        String(mp3Crc.result),
      ].join("|"),
    );
  }
  const ref = results.get(arches[0]!)!;
  for (const arch of arches) assert.equal(results.get(arch), ref, `mismatch on ${arch}`);
});

test("Wave 3b Batch 2 MIDI + Music + Captions roundtrip parity across x86-64, AArch64, and wasm32", () => {
  const arches = activeArches();
  const results = new Map<ArchKind, string>();
  for (const arch of arches) {
    const ve = callRoutine(arch, "catalog/midi/vlq_encode@0.0.0", "vlq_encode", [new Uint8Array(4)], [
      { kind: "int", value: 0x0fffffff },
      { kind: "buf", index: 0 },
      { kind: "int", value: 4 },
    ]);
    assert.equal(ve.result, 4);
    const vd = callRoutine(arch, "catalog/midi/vlq_decode@0.0.0", "vlq_decode", [ve.buffers[0]!, new Uint8Array(4)], [
      { kind: "buf", index: 0 },
      { kind: "int", value: 4 },
      { kind: "buf", index: 1 },
    ]);
    assert.equal(vd.result, 4);
    assert.equal(new DataView(vd.buffers[1]!.buffer).getUint32(0, true), 0x0fffffff);

    const hw = callRoutine(arch, "catalog/midi/smf_hdr_write@0.0.0", "smf_hdr_write", [new Uint8Array(14)], [
      { kind: "buf", index: 0 },
      { kind: "int", value: 14 },
      { kind: "int", value: 1 },
      { kind: "int", value: 4 },
      { kind: "int", value: 480 },
    ]);
    assert.equal(hw.result, 14);
    const hp = callRoutine(arch, "catalog/midi/smf_hdr_parse@0.0.0", "smf_hdr_parse", [hw.buffers[0]!, new Uint8Array(20)], [
      { kind: "buf", index: 0 },
      { kind: "int", value: 14 },
      { kind: "buf", index: 1 },
    ]);
    assert.equal(hp.result, 14);

    const ew = callRoutine(arch, "catalog/midi/event_write@0.0.0", "event_write", [new Uint8Array(8)], [
      { kind: "buf", index: 0 },
      { kind: "int", value: 8 },
      { kind: "int", value: 480 },
      { kind: "int", value: 0x90 },
      { kind: "int", value: 60 },
      { kind: "int", value: 100 },
    ]);
    assert.equal(ew.result, 5);
    const ep = callRoutine(arch, "catalog/midi/event_parse@0.0.0", "event_parse", [ew.buffers[0]!.slice(0, 5), new Uint8Array(24)], [
      { kind: "buf", index: 0 },
      { kind: "int", value: 5 },
      { kind: "int", value: 0 },
      { kind: "int", value: 0 },
      { kind: "buf", index: 1 },
    ]);
    assert.equal(ep.result, 5);

    const map = u32Bytes([0, 500000, 480, 1000000]);
    const t2u = callRoutine(arch, "catalog/music/tempo_tick_to_us@0.0.0", "tempo_tick_to_us", [map, new Uint8Array(8)], [
      { kind: "buf", index: 0 },
      { kind: "int", value: 2 },
      { kind: "int", value: 480 },
      { kind: "int", value: 960 },
      { kind: "buf", index: 1 },
    ]);
    assert.equal(t2u.result, 0);
    const usVal = new DataView(t2u.buffers[1]!.buffer).getBigUint64(0, true);
    assert.equal(usVal, 1500000n);
    const u2t = callRoutine(arch, "catalog/music/us_to_tempo_tick@0.0.0", "us_to_tempo_tick", [map, new Uint8Array(8)], [
      { kind: "buf", index: 0 },
      { kind: "int", value: 2 },
      { kind: "int", value: 480 },
      { kind: "int", value: usVal, wasmType: "i64" },
      { kind: "buf", index: 1 },
    ]);
    assert.equal(u2t.result, 0);
    assert.equal(new DataView(u2t.buffers[1]!.buffer).getBigUint64(0, true), 960n);

    const chord = callRoutine(arch, "catalog/music/note_chord_classify@0.0.0", "note_chord_classify", [], [
      { kind: "int", value: 0x8a4 },
      { kind: "int", value: 7 },
    ]);
    assert.equal(chord.result, 9);
    const snapped = callRoutine(
      arch,
      "catalog/music/scale_snap_notes@0.0.0",
      "scale_snap_notes",
      [Uint8Array.from([0, 1, 62, 63, 64, 127])],
      [
        { kind: "buf", index: 0 },
        { kind: "int", value: 6 },
        { kind: "int", value: 2 },
        { kind: "int", value: 0x4a9 },
      ],
    );
    assert.equal(snapped.result, 6);

    const srtF = callRoutine(arch, "catalog/caption/srt_time_format@0.0.0", "srt_time_format", [new Uint8Array(12)], [
      { kind: "int", value: 5025678 },
      { kind: "buf", index: 0 },
      { kind: "int", value: 12 },
    ]);
    assert.equal(srtF.result, 12);
    const srtP = callRoutine(arch, "catalog/caption/srt_time_parse@0.0.0", "srt_time_parse", [srtF.buffers[0]!], [
      { kind: "buf", index: 0 },
      { kind: "int", value: 12 },
    ]);
    assert.equal(srtP.result, 5025678);

    const vttF = callRoutine(arch, "catalog/caption/vtt_time_format@0.0.0", "vtt_time_format", [new Uint8Array(12)], [
      { kind: "int", value: 5025678 },
      { kind: "buf", index: 0 },
      { kind: "int", value: 12 },
    ]);
    assert.equal(vttF.result, 12);
    const vttP = callRoutine(arch, "catalog/caption/vtt_time_parse@0.0.0", "vtt_time_parse", [vttF.buffers[0]!], [
      { kind: "buf", index: 0 },
      { kind: "int", value: 12 },
    ]);
    assert.equal(vttP.result, 5025678);

    results.set(
      arch,
      [
        hex(ve.buffers[0]!),
        hex(hw.buffers[0]!),
        hex(ew.buffers[0]!),
        hex(u2t.buffers[1]!),
        String(chord.result),
        hex(snapped.buffers[0]!),
        hex(srtF.buffers[0]!),
        hex(vttF.buffers[0]!),
      ].join("|"),
    );
  }
  const ref = results.get(arches[0]!)!;
  for (const arch of arches) assert.equal(results.get(arch), ref, `mismatch on ${arch}`);
});
