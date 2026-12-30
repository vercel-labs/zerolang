import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { DEFAULT_LIMITS as GUEST_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  VAL_I32,
  callExport,
  decodeWasmModule,
  i32Val,
  instantiateModule,
} from "../src/wasm/interp/index.ts";
import { qualifyCatalogBundle } from "../src/xplat/index.ts";
import { ROOT } from "./harness.ts";

const BATCH2_ROUTINES = [
  "dc_block_f32",
  "svf_cytomic_f32",
  "linkwitz_riley_split_f32",
  "moog_ladder_4pole_f32",
  "env_follower_rms_f32",
  "expander_downward_f32",
  "transient_shaper_f32",
  "lookahead_gain_smooth_f32",
  "lfo_waveform_f32",
  "bitcrusher_decimate_f32",
  "ring_mod_tremolo_f32",
  "stereo_widener_haas_f32",
  "crossfade_equal_power_f32",
  "gain_ramp_smooth_f32",
  "deinterleave_stereo_f32",
  "interleave_stereo_f32",
  "zero_crossing_rate_f32",
  "stereo_correlation_f32",
  "window_blackman_f32",
  "spectral_centroid_flux_f32",
] as const;

type ArchKind = "x86_64" | "arm64" | "wasm32";
type ArgSpec = { kind: "buf"; index: number } | { kind: "imm"; value: number };

const X64_ARG_REGS = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"] as const;
const ARM_ARG_REGS = ["x0", "x1", "x2", "x3", "x4", "x5"] as const;

function hexBytesOf(relPath: string): Uint8Array {
  const parsed = parseHexInput(readFileSync(join(ROOT, relPath), "utf8"));
  assert.equal(parsed.ok, true, `parseHexInput failed for ${relPath}`);
  return Uint8Array.from(parsed.bytes);
}

function f32Buf(values: readonly number[]): Uint8Array {
  const out = new Uint8Array(values.length * 4);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < values.length; i++) dv.setFloat32(i * 4, values[i]!, true);
  return out;
}

function structBuf(fields: ReadonlyArray<readonly ["f32" | "u32", number]>): Uint8Array {
  const out = new Uint8Array(fields.length * 4);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < fields.length; i++) {
    const [kind, val] = fields[i]!;
    if (kind === "f32") dv.setFloat32(i * 4, val, true);
    else dv.setUint32(i * 4, val >>> 0, true);
  }
  return out;
}

function probeNativeX64Guest(): boolean {
  if (process.platform !== "linux" || process.arch !== "x64") return false;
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
  return reply.error === "" && reply.run.outcome === "returned";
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

function runOnArch(
  name: string,
  arch: ArchKind,
  buffers: readonly Uint8Array[],
  args: readonly ArgSpec[],
): { ret: number; outputs: Uint8Array[] } {
  const { image, offsets } = packBuffers(buffers);
  const code = hexBytesOf(`catalog/audio/${name}@0.0.0/${arch}/code.hex`);
  if (arch === "wasm32") {
    const dec = decodeWasmModule(code);
    assert.equal(dec.ok, true, `wasm decode failed for ${name}`);
    const inst = instantiateModule(dec.module, null);
    assert.equal(inst.ok, true, `wasm instantiate failed for ${name}`);
    const mem = inst.instance.memories[0]!;
    mem.bytes.set(image, 0);
    const wasmArgs = args.map((a) => i32Val(a.kind === "buf" ? offsets[a.index]! : a.value));
    const res = callExport(inst.instance, name, wasmArgs);
    assert.equal(res.status, "returned", `wasm call failed for ${name}: ${JSON.stringify(res)}`);
    const retVal = res.values[0]!;
    assert.equal(retVal.tag, VAL_I32);
    const outputs = buffers.map((b, i) => mem.bytes.slice(offsets[i]!, offsets[i]! + b.length));
    return { ret: retVal.a >>> 0, outputs };
  }

  const regNames = arch === "arm64" ? ARM_ARG_REGS : X64_ARG_REGS;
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
  return { ret: Number(BigInt(reply.run.result)), outputs };
}

function assertThreeWayParity(
  name: string,
  arches: readonly ArchKind[],
  buffers: readonly Uint8Array[],
  args: readonly ArgSpec[],
  expectedRet?: number,
): { ret: number; outputs: Uint8Array[] } {
  const results = arches.map((arch) => ({ arch, ...runOnArch(name, arch, buffers, args) }));
  const ref = results[0]!;
  if (expectedRet !== undefined) {
    assert.equal(ref.ret, expectedRet, `${name} [${ref.arch}] return mismatch`);
  }
  for (let i = 1; i < results.length; i++) {
    const cur = results[i]!;
    assert.equal(cur.ret, ref.ret, `${name} return mismatch: ${ref.arch}=${ref.ret} vs ${cur.arch}=${cur.ret}`);
    for (let j = 0; j < ref.outputs.length; j++) {
      assert.deepEqual(
        Buffer.from(cur.outputs[j]!).toString("hex"),
        Buffer.from(ref.outputs[j]!).toString("hex"),
        `${name} buffer[${j}] bit mismatch: ${ref.arch} vs ${cur.arch}`,
      );
    }
  }
  return { ret: ref.ret, outputs: ref.outputs };
}

test("All 20 Wave 3a Batch 2 audio routines validate, self-verify, and xplat-qualify across x86-64, AArch64, and Wasm32", () => {
  for (const name of BATCH2_ROUTINES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const archDir = join(ROOT, "catalog/audio", `${name}@0.0.0`, arch);
      const val = validateBundleDir(archDir);
      assert.equal(val.ok, true, `${name} [${arch}] validate failed: ${val.message}`);
      const ver = verifyCatalogBundle(archDir);
      assert.equal(ver.ok, true, `${name} [${arch}] verify failed: ${ver.message}`);
      if (arch !== "wasm32") {
        const qual = qualifyCatalogBundle(archDir);
        assert.equal(qual.status, "qualified", `${name} [${arch}] xplat-qualify failed`);
      }
    }
  }
});

test("Wave 3a Batch 2 Pipeline 1 (Filters & Crossover): DC Block -> Cytomic SVF (LP/BP/HP/Notch) -> Moog 4-Pole Ladder -> Linkwitz-Riley Split match 0-ULP across all 3 ISAs", () => {
  const arches: readonly ArchKind[] = probeNativeX64Guest() ? ["x86_64", "arm64", "wasm32"] : ["arm64", "wasm32"];
  const sig = f32Buf([0.9, 0.7, 0.4, -0.3, -0.8, 0.2, 0.6, -0.5]);

  const dc = assertThreeWayParity(
    "dc_block_f32",
    arches,
    [sig, f32Buf([0.995]), new Uint8Array(8)],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 8 }],
    8,
  );

  let svfBuf: Uint8Array = dc.outputs[0]!;
  for (const mode of [0, 1, 2, 3]) {
    const r = assertThreeWayParity(
      "svf_cytomic_f32",
      arches,
      [dc.outputs[0]!, structBuf([["f32", 0.3], ["f32", 0.8], ["u32", mode]]), new Uint8Array(8)],
      [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 8 }],
      8,
    );
    if (mode === 0) svfBuf = r.outputs[0]!;
  }

  const moog = assertThreeWayParity(
    "moog_ladder_4pole_f32",
    arches,
    [svfBuf, f32Buf([0.35, 1.4]), new Uint8Array(16)],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 8 }],
    8,
  );

  assertThreeWayParity(
    "linkwitz_riley_split_f32",
    arches,
    [new Uint8Array(32), new Uint8Array(32), moog.outputs[0]!, f32Buf([0.25]), new Uint8Array(8)],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "buf", index: 3 }, { kind: "buf", index: 4 }, { kind: "imm", value: 8 }],
    8,
  );
});

test("Wave 3a Batch 2 Pipeline 2 (Dynamics & Mastering): Peak/RMS Envelope Follower -> Lookahead Gain Smoother -> Downward Expander -> Transient Shaper match 0-ULP across all 3 ISAs", () => {
  const arches: readonly ArchKind[] = probeNativeX64Guest() ? ["x86_64", "arm64", "wasm32"] : ["arm64", "wasm32"];
  const sig = f32Buf([0.05, 0.95, 0.8, 0.2, 0.1, -0.9, -0.4, 0.08]);

  const peakEnv = assertThreeWayParity(
    "env_follower_rms_f32",
    arches,
    [new Uint8Array(32), sig, structBuf([["f32", 0.6], ["f32", 0.15], ["u32", 0]]), new Uint8Array(4)],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "buf", index: 3 }, { kind: "imm", value: 8 }],
    8,
  );

  assertThreeWayParity(
    "env_follower_rms_f32",
    arches,
    [new Uint8Array(32), sig, structBuf([["f32", 0.6], ["f32", 0.15], ["u32", 1]]), new Uint8Array(4)],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "buf", index: 3 }, { kind: "imm", value: 8 }],
    8,
  );

  assertThreeWayParity(
    "lookahead_gain_smooth_f32",
    arches,
    [new Uint8Array(32), peakEnv.outputs[0]!, f32Buf([0.4, 0.25, 0.5, 0.125, 1.15]), f32Buf([1.0])],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "buf", index: 3 }, { kind: "imm", value: 8 }],
    8,
  );

  const exp = assertThreeWayParity(
    "expander_downward_f32",
    arches,
    [sig, f32Buf([0.35, 0.8, 0.5, 0.2, 0.1]), new Uint8Array(4)],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 8 }],
    8,
  );

  assertThreeWayParity(
    "transient_shaper_f32",
    arches,
    [exp.outputs[0]!, f32Buf([0.8, 0.2, 0.1, 0.05, 1.4, 0.6]), new Uint8Array(8)],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 8 }],
    8,
  );
});

test("Wave 3a Batch 2 Pipeline 3 (Synth, FX, Crossfade & Stereo Routing): 4-Wave LFO + Bitcrusher + RingMod/Tremolo -> Crossfade -> Gain Ramp -> Interleave -> Stereo Widener -> Deinterleave match 0-ULP across all 3 ISAs", () => {
  const arches: readonly ArchKind[] = probeNativeX64Guest() ? ["x86_64", "arm64", "wasm32"] : ["arm64", "wasm32"];

  let lfoA: Uint8Array = new Uint8Array(32);
  let lfoB: Uint8Array = new Uint8Array(32);
  for (const w of [0, 1, 2, 3]) {
    const r = assertThreeWayParity(
      "lfo_waveform_f32",
      arches,
      [new Uint8Array(32), structBuf([["f32", 0.18], ["f32", 0.8], ["f32", 0.05], ["u32", w]]), new Uint8Array(4)],
      [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 8 }],
      8,
    );
    if (w === 0) lfoA = r.outputs[0]!;
    if (w === 1) lfoB = r.outputs[0]!;
  }

  const crush = assertThreeWayParity(
    "bitcrusher_decimate_f32",
    arches,
    [lfoA, structBuf([["f32", 12.0], ["f32", 1 / 12], ["u32", 2], ["f32", 0.85]]), structBuf([["f32", 0], ["u32", 0]])],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 8 }],
    8,
  );

  // Regression: quantization scale 2^31 must not overflow signed 32-bit conversion on x86-64 (+1.0 must stay positive ~+1.0).
  const scale2p31 = 2147483648.0;
  const crushEdge = assertThreeWayParity(
    "bitcrusher_decimate_f32",
    arches,
    [f32Buf([1.0, -1.0, 0.5, -0.5]), structBuf([["f32", scale2p31], ["f32", 1 / scale2p31], ["u32", 1], ["f32", 1.0]]), structBuf([["f32", 0], ["u32", 0]])],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 4 }],
    4,
  );
  const crushEdgeDv = new DataView(crushEdge.outputs[0]!.buffer, crushEdge.outputs[0]!.byteOffset, crushEdge.outputs[0]!.byteLength);
  assert.ok(crushEdgeDv.getFloat32(0, true) > 0.999, "full-scale +1.0 must remain positive at levels = 2^31");
  assert.ok(crushEdgeDv.getFloat32(4, true) < -0.999, "full-scale -1.0 must remain negative at levels = 2^31");

  const trem = assertThreeWayParity(
    "ring_mod_tremolo_f32",
    arches,
    [lfoB, structBuf([["f32", 0.2], ["f32", 0.7], ["f32", 0.9], ["u32", 0]]), new Uint8Array(4)],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 8 }],
    8,
  );

  const rm = assertThreeWayParity(
    "ring_mod_tremolo_f32",
    arches,
    [lfoB, structBuf([["f32", 0.2], ["f32", 0.7], ["f32", 0.9], ["u32", 1]]), new Uint8Array(4)],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 8 }],
    8,
  );

  assertThreeWayParity(
    "crossfade_equal_power_f32",
    arches,
    [new Uint8Array(32), crush.outputs[0]!, trem.outputs[0]!, structBuf([["f32", 0.0], ["f32", 0.125], ["u32", 0]])],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "buf", index: 3 }, { kind: "imm", value: 8 }],
    8,
  );

  const xf = assertThreeWayParity(
    "crossfade_equal_power_f32",
    arches,
    [new Uint8Array(32), crush.outputs[0]!, rm.outputs[0]!, structBuf([["f32", 0.0], ["f32", 0.125], ["u32", 1]])],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "buf", index: 3 }, { kind: "imm", value: 8 }],
    8,
  );

  const rampL = assertThreeWayParity(
    "gain_ramp_smooth_f32",
    arches,
    [xf.outputs[0]!, structBuf([["f32", 1.0], ["f32", 0.3], ["u32", 0]]), f32Buf([0.2])],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 8 }],
    8,
  );

  const rampR = assertThreeWayParity(
    "gain_ramp_smooth_f32",
    arches,
    [trem.outputs[0]!, structBuf([["f32", 1.0], ["f32", 0.15], ["u32", 1]]), f32Buf([0.2])],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 8 }],
    8,
  );

  const stereo = assertThreeWayParity(
    "interleave_stereo_f32",
    arches,
    [new Uint8Array(64), rampL.outputs[0]!, rampR.outputs[0]!],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 8 }],
    8,
  );

  const wide = assertThreeWayParity(
    "stereo_widener_haas_f32",
    arches,
    [stereo.outputs[0]!, f32Buf([0.2, 1.4, 1.05]), new Uint8Array(4)],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 8 }],
    8,
  );

  const deint = assertThreeWayParity(
    "deinterleave_stereo_f32",
    arches,
    [new Uint8Array(32), new Uint8Array(32), wide.outputs[0]!],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 8 }],
    8,
  );
  assert.equal(deint.outputs[0]!.length, 32);
  assert.equal(deint.outputs[1]!.length, 32);
});

test("Wave 3a Batch 2 Pipeline 4 (Metering & Spectral Analysis): Zero-Crossing Rate + Stereo Correlation + Blackman Window + Spectral Centroid/Flux match 0-ULP across all 3 ISAs", () => {
  const arches: readonly ArchKind[] = probeNativeX64Guest() ? ["x86_64", "arm64", "wasm32"] : ["arm64", "wasm32"];
  const mono = f32Buf([0.4, -0.2, -0.6, 0.5, 0.1, -0.3, 0.8, -0.1]);

  assertThreeWayParity(
    "zero_crossing_rate_f32",
    arches,
    [mono, f32Buf([-0.1])],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "imm", value: 8 }],
    6,
  );

  assertThreeWayParity(
    "stereo_correlation_f32",
    arches,
    [f32Buf([0.8, 0.7, -0.4, 0.5, 0.3, 0.3, -0.9, -0.8, 0.2, -0.1, 0.6, 0.6]), new Uint8Array(12)],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "imm", value: 6 }],
    6,
  );

  assertThreeWayParity(
    "window_blackman_f32",
    arches,
    [new Uint8Array(32), mono, f32Buf([Math.cos((2 * Math.PI) / 8), Math.sin((2 * Math.PI) / 8)])],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 8 }],
    8,
  );

  assertThreeWayParity(
    "spectral_centroid_flux_f32",
    arches,
    [f32Buf([0.2, 1.5, 0.8, 2.4, 0.3, 0.9, 1.1, 0.4]), f32Buf([0.5, 1.0, 1.0, 1.2, 0.4, 0.2, 1.1, 0.1]), new Uint8Array(12)],
    [{ kind: "buf", index: 0 }, { kind: "buf", index: 1 }, { kind: "buf", index: 2 }, { kind: "imm", value: 8 }],
    8,
  );
});
