import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalogBundle } from "../src/xplat/index.ts";
import { DEFAULT_LIMITS as GUEST_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  VAL_I32,
  callExport,
  decodeWasmModule,
  i32Val,
  instantiateModule,
} from "../src/wasm/interp/index.ts";
import { ROOT } from "./harness.ts";

type ArchKind = "x86_64" | "arm64" | "wasm32";

export const WAVE3A_AUDIO_ROUTINES = [
  "biquad_coeffs_eq_f32",
  "biquad_filter_mono_f32",
  "comp_limiter_f32",
  "noise_gate_f32",
  "deesser_split_f32",
  "sidechain_duck_f32",
  "delay_line_fb_f32",
  "reverb_comb_lp_f32",
  "reverb_allpass_f32",
  "reverb_fdn4_mix_f32",
  "chorus_flanger_f32",
  "phaser_4stage_f32",
  "waveshape_overdrive_f32",
  "pan_stereo_law_f32",
  "osc_polyblep_f32",
  "env_adsr_f32",
  "noise_white_pink_f32",
  "synth_additive_voice_f32",
  "granular_grain_add_f32",
  "lufs_kweight_energy_f32",
  "true_peak_4x_f32",
  "fft_mag_phase_f32",
  "window_hann_f32",
  "pvoc_phase_advance_f32",
  "stereo_ms_width_f32",
  "ambisonics_foa_encode_f32",
  "clip_detect_count_f32",
  "distance_atten_rolloff_f32",
  "loudness_gain_norm_f32",
  "multiband_comp_2band_f32",
  "spectral_noise_gate_f32",
  "pvoc_resynth_bin_f32",
  "doppler_delay_shift_f32",
  "binaural_hrtf_itd_ild_f32",
] as const;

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

function resolveRoutineHexPath(name: string, arch: ArchKind): string {
  // Supports both single-manifest v3 (`catalog/audio/<name>@0.0.0/<arch>/code.hex`)
  // and split area layout (`catalog/audio/<arch>/<name>@0.0.0/...`).
  const v3 = join(ROOT, "catalog/audio", `${name}@0.0.0`, arch, "code.hex");
  if (existsSync(v3)) return v3;
  if (arch === "x86_64") return join(ROOT, "catalog/audio/x86_64", `${name}@0.0.0/x86_64/code.hex`);
  if (arch === "arm64") return join(ROOT, "catalog/audio/arm64", `${name}@0.0.0/aarch64/code.hex`);
  return join(ROOT, "catalog/audio/wasm32", `${name}@0.0.0/src/wasm32/${name}.hex`);
}

function resolveBundleDirForArch(name: string, arch: ArchKind): string {
  const v3 = join(ROOT, "catalog/audio", `${name}@0.0.0`);
  if (existsSync(join(v3, "manifest.json"))) return v3;
  return join(ROOT, "catalog/audio", arch, `${name}@0.0.0`);
}

function loadCodeBytes(name: string, arch: ArchKind): Uint8Array {
  const hexPath = resolveRoutineHexPath(name, arch);
  const parsed = parseHexInput(readFileSync(hexPath, "utf8"));
  assert.equal(parsed.ok, true, `failed to parse ${hexPath}`);
  return Uint8Array.from(parsed.bytes);
}

function f32Buf(vals: readonly number[]): Uint8Array {
  const b = Buffer.alloc(vals.length * 4);
  for (let i = 0; i < vals.length; i++) b.writeFloatLE(Math.fround(vals[i]!), i * 4);
  return new Uint8Array(b);
}

function structBuf(fields: ReadonlyArray<readonly ["f32" | "u32", number]>): Uint8Array {
  const b = Buffer.alloc(fields.length * 4);
  for (let i = 0; i < fields.length; i++) {
    const [k, v] = fields[i]!;
    if (k === "f32") b.writeFloatLE(Math.fround(v), i * 4);
    else b.writeUInt32LE(v >>> 0, i * 4);
  }
  return new Uint8Array(b);
}

function readF32s(buf: Uint8Array, offset: number, count: number): number[] {
  const view = Buffer.from(buf.buffer, buf.byteOffset + offset, count * 4);
  const out: number[] = [];
  for (let i = 0; i < count; i++) out.push(view.readFloatLE(i * 4));
  return out;
}

function packBuffers(buffers: readonly Uint8Array[]): { image: Uint8Array; offsets: number[] } {
  const offsets: number[] = [];
  let total = 0;
  for (const buf of buffers) {
    const aligned = (total + 15) & ~15;
    offsets.push(aligned);
    total = aligned + Math.max(buf.length, 16);
  }
  const image = new Uint8Array(total);
  for (let i = 0; i < buffers.length; i++) image.set(buffers[i]!, offsets[i]!);
  return { image, offsets };
}

type ArgSpec = { kind: "buf"; index: number } | { kind: "imm"; value: number };

function invokeRoutine(
  name: string,
  arch: ArchKind,
  buffers: readonly Uint8Array[],
  args: readonly ArgSpec[],
): { result: number; outputs: Uint8Array[] } {
  const { image, offsets } = packBuffers(buffers);
  const code = loadCodeBytes(name, arch);

  if (arch === "wasm32") {
    const dec = decodeWasmModule(code);
    assert.equal(dec.ok, true, `wasm decode failed for ${name}`);
    const inst = instantiateModule(dec.module, null);
    assert.equal(inst.ok, true, `wasm instantiate failed for ${name}`);
    const mem = inst.instance.memories[0]!;
    mem.bytes.set(image, 0);
    const wasmArgs = args.map((a) => i32Val(a.kind === "buf" ? offsets[a.index]! : a.value));
    const res = callExport(inst.instance, name, wasmArgs);
    assert.equal(res.status, "returned", `wasm call ${name} status=${res.status}`);
    const retVal = res.values[0]!;
    assert.equal(retVal.tag, VAL_I32);
    const outputs = buffers.map((b, i) => mem.bytes.slice(offsets[i]!, offsets[i]! + b.length));
    return { result: retVal.a >>> 0, outputs };
  }

  const regNames =
    arch === "arm64" ? ["x0", "x1", "x2", "x3", "x4", "x5"] : ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
  const regs: Record<string, string> = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    regs[regNames[i]!] =
      a.kind === "buf"
        ? `input+${String(offsets[a.index]!)}`
        : "0x" + BigInt.asUintN(64, BigInt(a.value)).toString(16);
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
  assert.equal(reply.error, "", `guest ${name} (${arch}) failed: ${reply.error}: ${reply.detail}`);
  assert.equal(reply.run.outcome, "returned", `guest ${name} (${arch}) outcome=${reply.run.outcome}`);
  const after = reply.inputAfter ?? image;
  const outputs = buffers.map((b, i) => after.slice(offsets[i]!, offsets[i]! + b.length));
  return { result: Number(BigInt(reply.run.result)), outputs };
}

function assertThreeWayParity(
  name: string,
  arches: readonly ArchKind[],
  buffers: readonly Uint8Array[],
  args: readonly ArgSpec[],
  expectedResult?: number,
): { result: number; outputs: Uint8Array[] } {
  const runs = arches.map((arch) => ({
    arch,
    run: invokeRoutine(name, arch, buffers.map((b) => new Uint8Array(b)), args),
  }));
  const ref = runs[0]!;
  if (expectedResult !== undefined) {
    assert.equal(ref.run.result, expectedResult, `${name} (${ref.arch}) return value`);
  }
  for (let i = 1; i < runs.length; i++) {
    const cur = runs[i]!;
    assert.equal(cur.run.result, ref.run.result, `${name}: return mismatch ${ref.arch} vs ${cur.arch}`);
    for (let j = 0; j < ref.run.outputs.length; j++) {
      assert.deepEqual(
        cur.run.outputs[j],
        ref.run.outputs[j],
        `${name}: buffer[${j}] bit mismatch between ${ref.arch} and ${cur.arch}`,
      );
    }
  }
  return ref.run;
}

test("All 34 Wave 3a audio routines validate, self-verify, and xplat-qualify across x86-64, AArch64, and Wasm32", () => {
  for (const name of WAVE3A_AUDIO_ROUTINES) {
    const dir = join(ROOT, "catalog/audio", `${name}@0.0.0`);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const archDir = join(dir, arch);
      const val = validateBundleDir(archDir);
      assert.equal(val.ok, true, `${name} [${arch}] validate failed: ${val.message}`);
      const ver = verifyCatalogBundle(archDir);
      assert.equal(ver.ok, true, `${name} [${arch}] verify failed: ${ver.message}`);
      if (arch !== "wasm32") {
        const qual = qualifyCatalogBundle(archDir, join(ROOT, "catalog"));
        assert.equal(qual.status, "qualified", `${name} [${arch}] xplat-qualify failed: ${qual.reason_message ?? ""}`);
      }
    }
  }
});

test("Wave 3a Pipeline 1 (Mastering & EQ): RBJ 8-mode EQ -> mono biquad -> compressor/limiter -> BS.1770 LUFS + 4x true-peak match bit-for-bit across x86-64, AArch64, and Wasm32", () => {
  const x64 = probeNativeX64Guest();
  const arches: readonly ArchKind[] = x64.available ? ["x86_64", "arm64", "wasm32"] : ["arm64", "wasm32"];

  // Compute all 8 RBJ EQ filter modes and verify bit-identical coefficients
  let peakCoeffs: Uint8Array = new Uint8Array(20);
  for (let mode = 0; mode < 8; mode++) {
    const p = structBuf([["f32", 0.70710677], ["f32", 0.70710677], ["f32", 0.85], ["f32", 1.2], ["u32", mode]]);
    const r = assertThreeWayParity("biquad_coeffs_eq_f32", arches, [new Uint8Array(20), p], [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }], 1);
    if (mode === 5) peakCoeffs = r.outputs[0]!;
  }

  // Feed 16-sample test signal through peaking EQ -> compressor/limiter -> LUFS K-weight + true-peak
  const sig = f32Buf([0.9, 1.0, -1.0, -0.9, 0.4, 0.8, -0.7, 0.2, 1.1, -1.2, 0.6, -0.3, 0.5, -0.5, 0.95, -0.95]);
  const eq = assertThreeWayParity(
    "biquad_filter_mono_f32",
    arches,
    [sig, peakCoeffs, new Uint8Array(8)],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 16 }],
    16,
  );

  const compParams = f32Buf([0.5, 0.25, 0.4, 0.1, 1.15, 0.95]);
  const comp = assertThreeWayParity(
    "comp_limiter_f32",
    arches,
    [eq.outputs[0]!, compParams, new Uint8Array(4)],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 16 }],
    16,
  );

  // Every output sample respects the brickwall ceiling <= 0.95
  for (const s of readF32s(comp.outputs[0]!, 0, 16)) {
    assert.ok(Math.abs(s) <= 0.950001, `limiter ceiling exceeded: ${s}`);
  }

  const c1 = f32Buf([1.5351249, -2.6916962, 1.1983928, -1.6906593, 0.73248077]);
  const c2 = f32Buf([1.0, -2.0, 1.0, -1.9900475, 0.99007225]);
  const lufs = assertThreeWayParity(
    "lufs_kweight_energy_f32",
    arches,
    [comp.outputs[0]!, c1, c2, new Uint8Array(20)],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "buf", index: 3 }, { kind: "imm", value: 16 }],
    16,
  );
  assert.ok(readF32s(lufs.outputs[3]!, 16, 1)[0]! > 0, "LUFS energy should be positive");

  const tp = assertThreeWayParity(
    "true_peak_4x_f32",
    arches,
    [comp.outputs[0]!, new Uint8Array(16)],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "imm", value: 16 }],
    16,
  );
  assert.ok(readF32s(tp.outputs[1]!, 12, 1)[0]! > 0.5, "True peak should track signal peak");
});

test("Wave 3a Pipeline 2 (Synth & Modulation FX): PolyBLEP + ADSR + Additive + White/Pink Noise -> Overdrive -> Chorus/Flanger -> 4-Stage Phaser -> Stereo Pan Laws match bit-for-bit across all 3 ISAs", () => {
  const x64 = probeNativeX64Guest();
  const arches: readonly ArchKind[] = x64.available ? ["x86_64", "arm64", "wasm32"] : ["arm64", "wasm32"];

  let sawBuf: Uint8Array = new Uint8Array(64);
  for (let mode = 0; mode < 3; mode++) {
    const r = assertThreeWayParity(
      "osc_polyblep_f32",
      arches,
      [new Uint8Array(64), structBuf([["f32", 0.13], ["f32", 0.35], ["u32", mode]]), f32Buf([0.02, 0.0])],
      [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 16 }],
      16,
    );
    if (mode === 0) sawBuf = r.outputs[0]!;
  }

  assertThreeWayParity(
    "env_adsr_f32",
    arches,
    [new Uint8Array(64), structBuf([["f32", 0.3], ["f32", 0.15], ["f32", 0.6], ["f32", 0.2], ["u32", 1]]), structBuf([["u32", 0], ["f32", 0.0]])],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 16 }],
    16,
  );

  assertThreeWayParity(
    "synth_additive_voice_f32",
    arches,
    [
      new Uint8Array(64),
      structBuf([["u32", 0x08000000], ["u32", 0x10000000], ["u32", 0x18000000], ["u32", 0x20000000], ["f32", 0.5], ["f32", 0.25], ["f32", 0.125], ["f32", 0.0625]]),
      structBuf([["u32", 0], ["u32", 0x04000000], ["u32", 0x08000000], ["u32", 0x0c000000]]),
    ],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 16 }],
    16,
  );

  for (const mode of [0, 1]) {
    assertThreeWayParity(
      "noise_white_pink_f32",
      arches,
      [new Uint8Array(64), structBuf([["f32", 0.5], ["u32", mode]]), structBuf([["u32", 0x13579bdf], ["f32", 0], ["f32", 0], ["f32", 0]])],
      [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 16 }],
      16,
    );
  }

  const drv = assertThreeWayParity(
    "waveshape_overdrive_f32",
    arches,
    [sawBuf, f32Buf([3.5, 0.2, 0.8, 0.9])],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "imm", value: 16 }],
    16,
  );

  const chorus = assertThreeWayParity(
    "chorus_flanger_f32",
    arches,
    [
      drv.outputs[0]!,
      new Uint8Array(32),
      structBuf([["f32", 2.0], ["f32", 3.0], ["f32", 0.3], ["f32", 0.5], ["f32", 0.8], ["u32", 0x10000000], ["u32", 0], ["u32", 0x08000000]]),
    ],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "imm", value: 8 }, { kind: "buf", index: 2 }, { kind: "imm", value: 16 }],
    16,
  );

  const phaser = assertThreeWayParity(
    "phaser_4stage_f32",
    arches,
    [chorus.outputs[0]!, f32Buf([0.45, 0.3, 0.6, 0.7]), new Uint8Array(20)],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 16 }],
    16,
  );

  for (const law of [0, 1, 2]) {
    assertThreeWayParity(
      "pan_stereo_law_f32",
      arches,
      [new Uint8Array(128), phaser.outputs[0]!, structBuf([["f32", 0.35], ["u32", law]])],
      [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 16 }],
      16,
    );
  }
});

test("Wave 3a Pipeline 3 (Dynamics, Delay & Schroeder/FDN Reverb): Gate -> De-esser -> Sidechain -> Delay -> Comb -> Allpass -> FDN4 match bit-for-bit across all 3 ISAs", () => {
  const x64 = probeNativeX64Guest();
  const arches: readonly ArchKind[] = x64.available ? ["x86_64", "arm64", "wasm32"] : ["arm64", "wasm32"];

  const sig = f32Buf([0.02, 0.8, -0.9, 0.85, -0.7, 0.1, 0.05, 0.01, 0.6, -0.6, 0.4, -0.3]);
  const gated = assertThreeWayParity(
    "noise_gate_f32",
    arches,
    [sig, f32Buf([0.2, 0.08, 0.5, 0.2, 0.05]), structBuf([["f32", 0], ["f32", 0.05], ["u32", 0]])],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 12 }],
    12,
  );

  const deessed = assertThreeWayParity(
    "deesser_split_f32",
    arches,
    [gated.outputs[0]!, f32Buf([0.8, 0.25, 0.2, 0.5, 0.15, 0.25]), new Uint8Array(12)],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 12 }],
    12,
  );

  const key = f32Buf([0.9, 0.8, 0.4, 0.1, 0.05, 0.02, 0.95, 0.7, 0.3, 0.1, 0.05, 0.02]);
  const ducked = assertThreeWayParity(
    "sidechain_duck_f32",
    arches,
    [deessed.outputs[0]!, key, f32Buf([0.3, 0.2, 0.6, 0.15, 0.15]), new Uint8Array(4)],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "buf", index: 3 }, { kind: "imm", value: 12 }],
    12,
  );

  const delayed = assertThreeWayParity(
    "delay_line_fb_f32",
    arches,
    [ducked.outputs[0]!, new Uint8Array(32), structBuf([["u32", 3], ["f32", 0.45], ["f32", 0.5], ["f32", 0.9]]), structBuf([["u32", 0]])],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "imm", value: 8 }, { kind: "buf", index: 2 }, { kind: "buf", index: 3 }, { kind: "imm", value: 12 }],
    12,
  );

  const comb = assertThreeWayParity(
    "reverb_comb_lp_f32",
    arches,
    [new Uint8Array(48), delayed.outputs[0]!, new Uint8Array(20), structBuf([["f32", 0.82], ["f32", 0.25], ["f32", 0.75], ["u32", 0], ["f32", 0]])],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 5 }, { kind: "buf", index: 3 }, { kind: "imm", value: 12 }],
    12,
  );

  const ap = assertThreeWayParity(
    "reverb_allpass_f32",
    arches,
    [comb.outputs[0]!, new Uint8Array(16), structBuf([["f32", 0.5], ["u32", 0]])],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "imm", value: 4 }, { kind: "buf", index: 2 }, { kind: "imm", value: 12 }],
    12,
  );

  // Treat 12 samples as 3 four-channel FDN frames
  assertThreeWayParity(
    "reverb_fdn4_mix_f32",
    arches,
    [ap.outputs[0]!, f32Buf([0.85])],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "imm", value: 3 }],
    3,
  );
});

test("Wave 3a Pipeline 4 (Spectral STFT, Granular & Phase Vocoder): Hann Window -> FFT Mag/Power -> Phase Vocoder + Granular Grain match bit-for-bit across all 3 ISAs", () => {
  const x64 = probeNativeX64Guest();
  const arches: readonly ArchKind[] = x64.available ? ["x86_64", "arm64", "wasm32"] : ["arm64", "wasm32"];

  const N = 8;
  const sig = f32Buf([0.5, -0.25, 0.75, 1.0, -0.5, 0.25, -0.75, 0.125]);
  assertThreeWayParity(
    "window_hann_f32",
    arches,
    [new Uint8Array(32), sig, f32Buf([Math.cos(2 * Math.PI / N), Math.sin(2 * Math.PI / N)])],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: N }],
    N,
  );

  const fftBins = f32Buf([3, 4, -5, 12, 0.5, -0.5, 1, 0, 0, -2, 8, 15, -0.25, 0.25, 0, 0]);
  assertThreeWayParity(
    "fft_mag_phase_f32",
    arches,
    [new Uint8Array(32), new Uint8Array(32), fftBins],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 8 }],
    8,
  );

  assertThreeWayParity(
    "pvoc_phase_advance_f32",
    arches,
    [
      f32Buf([0, 0.1, -0.2, 0.3, 1.0, -1.0, 0.5, 0]),
      f32Buf([0.2, 2.5, -3.1, 5.8, -2.2, 4.1, 0.9, -0.4]),
      f32Buf([0.0, 0.3, 2.8, -2.1, 1.9, -3.0, -0.8, 0.7]),
      f32Buf([Math.PI * 0.5, 1.25, 2 * Math.PI, 1 / (2 * Math.PI)]),
    ],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "buf", index: 3 }, { kind: "imm", value: 8 }],
    8,
  );

  assertThreeWayParity(
    "granular_grain_add_f32",
    arches,
    [
      f32Buf([0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8]),
      sig,
      structBuf([["f32", 0.85], ["f32", 0.15], ["f32", 0.75], ["f32", 0.25], ["f32", 0.1], ["u32", 1]]),
    ],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "imm", value: 8 }, { kind: "buf", index: 2 }, { kind: "imm", value: 8 }],
  );

  // Boundary regression: fractional positions in (src_len - 2, src_len - 1) = (6.0, 7.0) interpolate src[6]..src[7]
  // before deactivating once rpos reaches src_len - 1 (7.0).
  const grainEdge = assertThreeWayParity(
    "granular_grain_add_f32",
    arches,
    [
      new Uint8Array(24),
      f32Buf([0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 1.0, 2.0]),
      structBuf([["f32", 0.25], ["f32", 0.05], ["f32", 1.0], ["f32", 6.25], ["f32", 0.5], ["u32", 1]]),
    ],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "imm", value: 8 }, { kind: "buf", index: 2 }, { kind: "imm", value: 6 }],
    3,
  );
  const grainStateDv = new DataView(grainEdge.outputs[2]!.buffer, grainEdge.outputs[2]!.byteOffset, grainEdge.outputs[2]!.byteLength);
  assert.equal(grainStateDv.getUint32(20, true), 0, "grain must deactivate once rpos reaches src_len - 1");

  const gatedFft = assertThreeWayParity(
    "spectral_noise_gate_f32",
    arches,
    [fftBins, f32Buf([0.5, 2.0, 0.5, 0.5, 1.0, 20.0, 0.1, 0.1]), f32Buf([2.0, 0.1, 1.0])],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 8 }],
    8,
  );
  assert.equal(gatedFft.outputs[0]!.length, 64);

  assertThreeWayParity(
    "pvoc_resynth_bin_f32",
    arches,
    [
      new Uint8Array(64),
      f32Buf([1.0, 2.0, 0.5, 1.5, 0.8, 0.3, 1.2, 0.0]),
      f32Buf([0.0, 1.5707964, 3.1415927, -0.7853982, 2.2, -2.5, 5.1, -4.0]),
      f32Buf([1 / (2 * Math.PI), 0.225]),
    ],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "buf", index: 3 }, { kind: "imm", value: 8 }],
    8,
  );
});

test("Wave 3a Pipeline 5 (Multiband Mastering & Spatial 3D): Multiband Comp -> Loudness Norm -> Clip Detect + M/S Width + Distance Atten -> Doppler -> Binaural HRTF + Ambisonics FOA match bit-for-bit across all 3 ISAs", () => {
  const x64 = probeNativeX64Guest();
  const arches: readonly ArchKind[] = x64.available ? ["x86_64", "arm64", "wasm32"] : ["arm64", "wasm32"];

  const sig = f32Buf([0.9, -1.1, 0.8, 0.5, -0.6, 0.3, 1.2, -0.95, 0.4, -0.2, 0.7, -0.8]);
  const mb = assertThreeWayParity(
    "multiband_comp_2band_f32",
    arches,
    [sig, f32Buf([0.25, 0.3, 0.25, 0.2, 0.2, 0.5, 0.125, 1.15]), new Uint8Array(12)],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 12 }],
    12,
  );

  const norm = assertThreeWayParity(
    "loudness_gain_norm_f32",
    arches,
    [mb.outputs[0]!, f32Buf([0.25, 0.1, 0.25, 4.0, 0.5, 0.98]), f32Buf([1.0])],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 12 }],
    12,
  );

  assertThreeWayParity(
    "clip_detect_count_f32",
    arches,
    [sig, f32Buf([0.9]), new Uint8Array(12)],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 12 }],
    4,
  );

  const att = assertThreeWayParity(
    "distance_atten_rolloff_f32",
    arches,
    [norm.outputs[0]!, f32Buf([4.0, 1.0, 12.0, 1.0, 0.2]), new Uint8Array(4)],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 12 }],
    12,
  );

  const dop = assertThreeWayParity(
    "doppler_delay_shift_f32",
    arches,
    [att.outputs[0]!, new Uint8Array(32), structBuf([["f32", 1.5], ["f32", 0.25], ["f32", 0.5], ["f32", 5.0], ["u32", 0]])],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "imm", value: 8 }, { kind: "buf", index: 2 }, { kind: "imm", value: 12 }],
    12,
  );

  const bin = assertThreeWayParity(
    "binaural_hrtf_itd_ild_f32",
    arches,
    [
      new Uint8Array(96),
      dop.outputs[0]!,
      new Uint8Array(32),
      structBuf([["f32", 0.95], ["f32", 0.65], ["f32", 0.5], ["f32", 2.25], ["f32", 0.1], ["f32", 0.45], ["f32", 0], ["f32", 0], ["u32", 0]]),
    ],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 8 }, { kind: "buf", index: 3 }, { kind: "imm", value: 12 }],
    12,
  );

  assertThreeWayParity(
    "stereo_ms_width_f32",
    arches,
    [bin.outputs[0]!, f32Buf([1.35, 1.0, 1.0])],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "imm", value: 12 }],
    12,
  );

  assertThreeWayParity(
    "ambisonics_foa_encode_f32",
    arches,
    [new Uint8Array(192), dop.outputs[0]!, f32Buf([0.6, 0.8, 0.0, 0.75])],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 12 }],
    12,
  );
});
