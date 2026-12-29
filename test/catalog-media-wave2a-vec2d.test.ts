import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync, cpSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { DEFAULT_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { callExport, decodeWasmModule, i32Val, instantiateModule, valTypeName, type WasmValue } from "../src/wasm/interp/index.ts";
import { ROOT } from "./harness.ts";

type ArchKind = "x64" | "arm64" | "wasm32";

const VEC2D_ROUTINES: readonly string[] = [
  "quad_bezier_eval",
  "cubic_bezier_eval",
  "cubic_bezier_split",
  "quad_bezier_flatten",
  "cubic_flatness_l1",
  "point_in_poly_winding",
  "seg_intersect_2d",
  "path_bool_combine",
  "stroke_cap_quad",
  "stroke_join_eval",
  "grad_linear_span",
  "grad_radial_t",
  "grad_conic_t",
  "raster_edge_accum",
  "raster_scanline_sweep",
  "porter_duff_rgba8",
  "blend_separable_rgba8",
  "blend_hsl_rgba8",
  "clip_mask_apply_rgba8",
  "clip_mask_combine",
  "svg_path_next_cmd",
  "svg_path_parse_num",
  "svg_path_parse_flag",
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

function loadCode(routine: string, arch: ArchKind): Uint8Array {
  const dir = arch === "x64" ? "x86_64" : arch;
  const rel = `catalog/vec2d/${routine}@0.0.0/${dir}/code.hex`;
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
  let total = 0;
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

type ArgSpec =
  | { kind: "ptr"; bufIndex: number }
  | { kind: "int"; value: number };

function invokeRoutine(
  arch: ArchKind,
  routine: string,
  buffers: readonly Uint8Array[],
  argSpecs: readonly ArgSpec[],
  rwInput: boolean,
): { result: number; bufsAfter: Uint8Array[] } {
  const code = loadCode(routine, arch);
  if (arch === "wasm32") {
    const dec = decodeWasmModule(code);
    assert.equal(dec.ok, true, `wasm decode failed (${routine})`);
    const instRes = instantiateModule(dec.module, {
      limits: { fuel: 5_000_000, timeoutMs: 5_000 },
      imports: null,
      hooks: null,
    });
    assert.equal(instRes.ok, true, `wasm instantiate failed (${routine})`);
    const mem0 = instRes.instance.memories[0];
    assert.ok(mem0 !== undefined, `wasm memory missing (${routine})`);
    const offsets: number[] = [];
    let cursor = 64;
    for (const buf of buffers) {
      cursor = (cursor + 15) & ~15;
      offsets.push(cursor);
      mem0.bytes.set(buf, cursor);
      cursor += Math.max(buf.length, 16);
    }
    const callArgs: WasmValue[] = argSpecs.map((a) =>
      i32Val(a.kind === "ptr" ? (offsets[a.bufIndex]! | 0) : (a.value | 0)),
    );
    const callRes = callExport(instRes.instance, routine, callArgs);
    assert.equal(callRes.status, "returned", `wasm call failed (${routine}): ${callRes.status}`);
    const ret0 = callRes.values[0];
    assert.ok(ret0 !== undefined && valTypeName(ret0.tag) === "i32", `wasm missing i32 result (${routine})`);
    const bufsAfter = buffers.map((b, idx) => new Uint8Array(mem0.bytes.slice(offsets[idx]!, offsets[idx]! + b.length)));
    return { result: ret0.a | 0, bufsAfter };
  }

  const { image, offsets } = packBuffers(buffers);
  const regNames = arch === "arm64" ? ["x0", "x1", "x2", "x3", "x4", "x5"] : ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
  const regs: Record<string, string> = {};
  for (let i = 0; i < argSpecs.length; i++) {
    const a = argSpecs[i]!;
    if (a.kind === "ptr") {
      regs[regNames[i]!] = `input+0x${offsets[a.bufIndex]!.toString(16)}`;
    } else {
      regs[regNames[i]!] = u64Hex(a.value);
    }
  }
  const reply = runGuest({
    code,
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
  assert.equal(reply.error, "", `guest run failed (${arch}/${routine}): ${reply.error}: ${reply.detail}`);
  assert.equal(reply.run.outcome, "returned", `guest outcome=${reply.run.outcome} (${arch}/${routine}): ${reply.detail}`);
  const after = reply.inputAfter ?? image;
  const bufsAfter = buffers.map((b, idx) => after.slice(offsets[idx]!, offsets[idx]! + b.length));
  const res32 = Number(BigInt.asIntN(32, BigInt(reply.run.result)));
  return { result: res32, bufsAfter };
}

function packI32(vals: readonly number[]): Uint8Array {
  const buf = new Uint8Array(vals.length * 4);
  const dv = new DataView(buf.buffer);
  for (let i = 0; i < vals.length; i++) dv.setInt32(i * 4, vals[i]!, true);
  return buf;
}

function unpackI32(buf: Uint8Array): number[] {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const out: number[] = [];
  for (let i = 0; i < buf.byteLength; i += 4) out.push(dv.getInt32(i, true));
  return out;
}

test("Wave 2a vec2d catalog: all 23 routines x 3 architectures (x86_64, arm64, wasm32) pass v3 static verification and public cases, and refuse tampering", () => {
  const x64Host = probeNativeX64Guest();
  for (const name of VEC2D_ROUTINES) {
    for (const archDir of ["x86_64", "arm64", "wasm32"] as const) {
      const fullDir = join(ROOT, "catalog/vec2d", `${name}@0.0.0`, archDir);
      const rep = verifyCatalogBundle(fullDir, true);
      assert.equal(rep.ok, true, `${name}/${archDir} failed verify: ${rep.code}: ${rep.message}`);
      assert.equal(rep.cases?.failed ?? 0, 0, `${name}/${archDir} had failed cases`);
      if (archDir !== "x86_64" || x64Host.available) {
        assert.equal(rep.cases?.skipped ?? 0, 0, `${name}/${archDir} had skipped cases`);
        assert.ok((rep.cases?.executed ?? 0) > 0, `${name}/${archDir} executed 0 cases`);
      }
    }
  }

  // Tamper refusal check on a v3 vec2d bundle
  const tmp = mkdtempSync(join(tmpdir(), "zl-vec2d-tamper-"));
  try {
    const copyRoot = join(tmp, "quad_bezier_eval@0.0.0");
    cpSync(join(ROOT, "catalog/vec2d/quad_bezier_eval@0.0.0"), copyRoot, { recursive: true });
    const hexPath = join(copyRoot, "x86_64/code.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n; tampered\n", "utf8");
    const tampered = verifyCatalogBundle(join(copyRoot, "x86_64"), false);
    assert.equal(tampered.ok, false, "tampered v3 bundle must be refused");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Wave 2a cross-arch parity: SVG path parse -> Bezier eval/split/flatten -> winding & segment intersection agree bit-for-bit across x86-64, arm64, and wasm32", () => {
  const x64Host = probeNativeX64Guest();
  const arches: readonly ArchKind[] = x64Host.available ? ["x64", "arm64", "wasm32"] : ["arm64", "wasm32"];

  const svgStr = Buffer.from("M 0,0 Q 100,200 200,0 A 25,25 0 0150,25 Z", "ascii");
  const snapshots: Record<string, string> = {};

  for (const arch of arches) {
    // 1. Tokenize M, parse (0,0), tokenize Q, parse (100,200) and (200,0), tokenize A, parse flags 0,1
    const tM = invokeRoutine(arch, "svg_path_next_cmd", [svgStr], [{ kind: "ptr", bufIndex: 0 }, { kind: "int", value: svgStr.length }, { kind: "int", value: 0 }], false);
    assert.equal(tM.result >>> 24, 1); // M
    let pos = tM.result & 0x7ffff;

    const coords: number[] = [];
    for (let k = 0; k < 2; k++) {
      const r = invokeRoutine(arch, "svg_path_parse_num", [new Uint8Array(8), svgStr], [{ kind: "ptr", bufIndex: 0 }, { kind: "ptr", bufIndex: 1 }, { kind: "int", value: svgStr.length }, { kind: "int", value: pos }], true);
      assert.equal(r.result, 0);
      const [val, next] = unpackI32(r.bufsAfter[0]!);
      coords.push(val!);
      pos = next!;
    }
    const tQ = invokeRoutine(arch, "svg_path_next_cmd", [svgStr], [{ kind: "ptr", bufIndex: 0 }, { kind: "int", value: svgStr.length }, { kind: "int", value: pos }], false);
    assert.equal(tQ.result >>> 24, 8); // Q
    pos = tQ.result & 0x7ffff;
    for (let k = 0; k < 4; k++) {
      const r = invokeRoutine(arch, "svg_path_parse_num", [new Uint8Array(8), svgStr], [{ kind: "ptr", bufIndex: 0 }, { kind: "ptr", bufIndex: 1 }, { kind: "int", value: svgStr.length }, { kind: "int", value: pos }], true);
      assert.equal(r.result, 0);
      const [val, next] = unpackI32(r.bufsAfter[0]!);
      coords.push(val!);
      pos = next!;
    }
    const tA = invokeRoutine(arch, "svg_path_next_cmd", [svgStr], [{ kind: "ptr", bufIndex: 0 }, { kind: "int", value: svgStr.length }, { kind: "int", value: pos }], false);
    assert.equal(tA.result >>> 24, 10); // A
    pos = tA.result & 0x7ffff;
    for (let k = 0; k < 3; k++) {
      const r = invokeRoutine(arch, "svg_path_parse_num", [new Uint8Array(8), svgStr], [{ kind: "ptr", bufIndex: 0 }, { kind: "ptr", bufIndex: 1 }, { kind: "int", value: svgStr.length }, { kind: "int", value: pos }], true);
      assert.equal(r.result, 0);
      pos = unpackI32(r.bufsAfter[0]!)[1]!;
    }
    const f0 = invokeRoutine(arch, "svg_path_parse_flag", [svgStr], [{ kind: "ptr", bufIndex: 0 }, { kind: "int", value: svgStr.length }, { kind: "int", value: pos }], false);
    const f1 = invokeRoutine(arch, "svg_path_parse_flag", [svgStr], [{ kind: "ptr", bufIndex: 0 }, { kind: "int", value: svgStr.length }, { kind: "int", value: f0.result & 0xffff }], false);
    assert.equal(f0.result >>> 16, 0);
    assert.equal(f1.result >>> 16, 1);

    // 2. Flatten parsed quadratic Bezier (in Q8 coords) into 8 segments (9 vertices)
    const ctrlBuf = packI32(coords);
    const flat = invokeRoutine(
      arch,
      "quad_bezier_flatten",
      [new Uint8Array(9 * 8), ctrlBuf],
      [{ kind: "ptr", bufIndex: 0 }, { kind: "ptr", bufIndex: 1 }, { kind: "int", value: 8 }, { kind: "int", value: 2048 }],
      true,
    );
    assert.equal(flat.result, 9);
    const polyPts = unpackI32(flat.bufsAfter[0]!);

    // Verify midpoint matches quad_bezier_eval
    const midY = invokeRoutine(
      arch,
      "quad_bezier_eval",
      [],
      [{ kind: "int", value: coords[1]! }, { kind: "int", value: coords[3]! }, { kind: "int", value: coords[5]! }, { kind: "int", value: 8192 }],
      false,
    );
    assert.equal(midY.result, polyPts[4 * 2 + 1]);

    // 3. Winding number of interior vs exterior point inside flattened parabolic arch
    const wnIn = invokeRoutine(
      arch,
      "point_in_poly_winding",
      [flat.bufsAfter[0]!],
      [{ kind: "ptr", bufIndex: 0 }, { kind: "int", value: 9 }, { kind: "int", value: 100 * 256 }, { kind: "int", value: 50 * 256 }],
      false,
    );
    const wnOut = invokeRoutine(
      arch,
      "point_in_poly_winding",
      [flat.bufsAfter[0]!],
      [{ kind: "ptr", bufIndex: 0 }, { kind: "int", value: 9 }, { kind: "int", value: 100 * 256 }, { kind: "int", value: 150 * 256 }],
      false,
    );
    assert.equal(wnIn.result, -1);
    assert.equal(wnOut.result, 0);

    // 4. Cubic eval, flatness, split, and segment intersection
    const cCtrl = packI32([0, 0, 0, 1000, 1000, 1000, 1000, 0]);
    const cFlat = invokeRoutine(arch, "cubic_flatness_l1", [cCtrl], [{ kind: "ptr", bufIndex: 0 }], false);
    const cSplit = invokeRoutine(arch, "cubic_bezier_split", [new Uint8Array(56), cCtrl], [{ kind: "ptr", bufIndex: 0 }, { kind: "ptr", bufIndex: 1 }, { kind: "int", value: 1024 }], true);
    const cEval = invokeRoutine(arch, "cubic_bezier_eval", [], [{ kind: "int", value: 0 }, { kind: "int", value: 1000 }, { kind: "int", value: 1000 }, { kind: "int", value: 0 }, { kind: "int", value: 1024 }], false);
    assert.equal(cEval.result, unpackI32(cSplit.bufsAfter[0]!)[7]); // M.y matches cubic_bezier_eval!

    const segs = packI32([0, 0, 200, 100, 50, 100, 150, 0]);
    const ix = invokeRoutine(arch, "seg_intersect_2d", [new Uint8Array(32), segs], [{ kind: "ptr", bufIndex: 0 }, { kind: "ptr", bufIndex: 1 }], true);
    assert.equal(ix.result, 1);

    snapshots[arch] = JSON.stringify({
      coords,
      polyPts,
      wnIn: wnIn.result,
      wnOut: wnOut.result,
      cFlat: cFlat.result,
      cSplit: unpackI32(cSplit.bufsAfter[0]!),
      ix: Buffer.from(ix.bufsAfter[0]!).toString("hex"),
    });
  }

  for (let i = 1; i < arches.length; i++) {
    assert.equal(snapshots[arches[i]!]!, snapshots[arches[0]!]!, `mismatch between ${arches[0]} and ${arches[i]}`);
  }
});

test("Wave 2a cross-arch parity: strokes, AA scanline rasterizer, gradients, clipping masks, all 13 Porter-Duff, all 12 separable & 4 HSL blend modes agree bit-for-bit across x86-64, arm64, and wasm32", () => {
  const x64Host = probeNativeX64Guest();
  const arches: readonly ArchKind[] = x64Host.available ? ["x64", "arm64", "wasm32"] : ["arm64", "wasm32"];

  const ramp = new Uint8Array(1024);
  for (let k = 0; k < 256; k++) {
    ramp[4 * k] = k;
    ramp[4 * k + 1] = 255 - k;
    ramp[4 * k + 2] = (k * 3) & 255;
    ramp[4 * k + 3] = 255;
  }
  const srcPix = Uint8Array.from([200, 120, 40, 192, 60, 180, 240, 128, 255, 0, 128, 255, 10, 20, 30, 64]);
  const dstPix = Uint8Array.from([80, 160, 220, 200, 240, 80, 40, 255, 128, 128, 128, 128, 200, 100, 50, 255]);

  const snapshots: Record<string, string> = {};

  for (const arch of arches) {
    // Strokes: caps (0,1,2) + joins (0,1,2)
    const seg = packI32([10, 20, 70, 100]);
    const capRes = [0, 1, 2].map((c) => {
      const r = invokeRoutine(arch, "stroke_cap_quad", [new Uint8Array(48), seg], [{ kind: "ptr", bufIndex: 0 }, { kind: "ptr", bufIndex: 1 }, { kind: "int", value: 15 }, { kind: "int", value: c }], true);
      return { n: r.result, v: unpackI32(r.bufsAfter[0]!).slice(0, r.result * 2) };
    });
    const jPts = packI32([0, 0, 100, 0, 60, 80]);
    const joinRes = [0, 1, 2].map((j) => {
      const r = invokeRoutine(arch, "stroke_join_eval", [new Uint8Array(32), jPts], [{ kind: "ptr", bufIndex: 0 }, { kind: "ptr", bufIndex: 1 }, { kind: "int", value: 12 }, { kind: "int", value: j }, { kind: "int", value: 1024 }], true);
      return { n: r.result, v: unpackI32(r.bufsAfter[0]!).slice(0, r.result * 2) };
    });
    // Long segments (> 65535 units within [-32768, 32767]) must use full 64-bit isqrt
    const longCap = invokeRoutine(arch, "stroke_cap_quad", [new Uint8Array(48), packI32([-32768, -32768, 32767, 32767])], [{ kind: "ptr", bufIndex: 0 }, { kind: "ptr", bufIndex: 1 }, { kind: "int", value: 1000 }, { kind: "int", value: 0 }], true);
    assert.equal(longCap.result, 4);
    const longCapV = unpackI32(longCap.bufsAfter[0]!).slice(0, 8);
    assert.deepEqual(longCapV, [-32061, -33475, 33474, 32060, 32060, 33474, -33475, -32061]);
    const longJoin = invokeRoutine(arch, "stroke_join_eval", [new Uint8Array(32), packI32([-32768, -32768, 32767, 32767, -32768, 32767])], [{ kind: "ptr", bufIndex: 0 }, { kind: "ptr", bufIndex: 1 }, { kind: "int", value: 1000 }, { kind: "int", value: 0 }, { kind: "int", value: 1024 }], true);
    assert.equal(longJoin.result, 4);
    const longJoinV = unpackI32(longJoin.bufsAfter[0]!).slice(0, 8);
    assert.deepEqual(longJoinV, [32767, 32767, 33474, 32060, 35179, 33767, 32767, 33767]);

    // AA scanline rasterizer: accumulate left downward edge + right upward edge, sweep nonzero & evenodd
    let deltas: Uint8Array = new Uint8Array(9 * 4);
    deltas = invokeRoutine(arch, "raster_edge_accum", [deltas], [{ kind: "ptr", bufIndex: 0 }, { kind: "int", value: 128 }, { kind: "int", value: 640 }, { kind: "int", value: 256 }, { kind: "int", value: 8 }], true).bufsAfter[0]!;
    deltas = invokeRoutine(arch, "raster_edge_accum", [deltas], [{ kind: "ptr", bufIndex: 0 }, { kind: "int", value: 1408 }, { kind: "int", value: 1664 }, { kind: "int", value: -256 }, { kind: "int", value: 8 }], true).bufsAfter[0]!;
    const covNz = invokeRoutine(arch, "raster_scanline_sweep", [new Uint8Array(8), deltas], [{ kind: "ptr", bufIndex: 0 }, { kind: "ptr", bufIndex: 1 }, { kind: "int", value: 8 }, { kind: "int", value: 0 }], true).bufsAfter[0]!;
    const covEo = invokeRoutine(arch, "raster_scanline_sweep", [new Uint8Array(8), deltas], [{ kind: "ptr", bufIndex: 0 }, { kind: "ptr", bufIndex: 1 }, { kind: "int", value: 8 }, { kind: "int", value: 1 }], true).bufsAfter[0]!;

    // Path boolean combine + clip mask combine
    const maskB = Uint8Array.from([0, 64, 128, 192, 255, 192, 128, 64]);
    const boolOps = [0, 1, 2, 3].map((op) =>
      Buffer.from(invokeRoutine(arch, "path_bool_combine", [new Uint8Array(8), covNz, maskB], [{ kind: "ptr", bufIndex: 0 }, { kind: "ptr", bufIndex: 1 }, { kind: "ptr", bufIndex: 2 }, { kind: "int", value: 8 }, { kind: "int", value: op }], true).bufsAfter[0]!).toString("hex"),
    );
    const clipOps = [0, 1, 2, 3].map((op) =>
      Buffer.from(invokeRoutine(arch, "clip_mask_combine", [Uint8Array.from(covNz), maskB], [{ kind: "ptr", bufIndex: 0 }, { kind: "ptr", bufIndex: 1 }, { kind: "int", value: 8 }, { kind: "int", value: op }], true).bufsAfter[0]!).toString("hex"),
    );

    // Gradients: linear (pad/repeat/reflect), radial, conic
    const linSpans = [0, 1, 2].map((sp) =>
      Buffer.from(invokeRoutine(arch, "grad_linear_span", [new Uint8Array(16), ramp], [{ kind: "ptr", bufIndex: 0 }, { kind: "ptr", bufIndex: 1 }, { kind: "int", value: 4 }, { kind: "int", value: -1024 }, { kind: "int", value: 25000 }, { kind: "int", value: sp }], true).bufsAfter[0]!).toString("hex"),
    );
    const radT = unpackI32(invokeRoutine(arch, "grad_radial_t", [new Uint8Array(24), packI32([-64, 48, 32, 16, 1024])], [{ kind: "ptr", bufIndex: 0 }, { kind: "ptr", bufIndex: 1 }, { kind: "int", value: 6 }], true).bufsAfter[0]!);
    const radFar = unpackI32(invokeRoutine(arch, "grad_radial_t", [new Uint8Array(16), packI32([65536, 0, 16384, 0, 16])], [{ kind: "ptr", bufIndex: 0 }, { kind: "ptr", bufIndex: 1 }, { kind: "int", value: 4 }], true).bufsAfter[0]!);
    assert.deepEqual(radFar, [65536, 81920, 98304, 114688]);
    const conT = unpackI32(invokeRoutine(arch, "grad_conic_t", [new Uint8Array(24), packI32([-30, 15, 15, 4096])], [{ kind: "ptr", bufIndex: 0 }, { kind: "ptr", bufIndex: 1 }, { kind: "int", value: 6 }], true).bufsAfter[0]!);

    // Clip mask apply
    const clipApplied = Buffer.from(
      invokeRoutine(arch, "clip_mask_apply_rgba8", [Uint8Array.from(dstPix), srcPix, covNz.slice(0, 4)], [{ kind: "ptr", bufIndex: 0 }, { kind: "ptr", bufIndex: 1 }, { kind: "ptr", bufIndex: 2 }, { kind: "int", value: 4 }], true).bufsAfter[0]!,
    ).toString("hex");

    // Exhaustive sweep: ALL 13 Porter-Duff, ALL 12 separable, ALL 4 HSL blend modes
    const pdAll = Array.from({ length: 13 }, (_, m) =>
      Buffer.from(invokeRoutine(arch, "porter_duff_rgba8", [Uint8Array.from(dstPix), srcPix], [{ kind: "ptr", bufIndex: 0 }, { kind: "ptr", bufIndex: 1 }, { kind: "int", value: 4 }, { kind: "int", value: m }], true).bufsAfter[0]!).toString("hex"),
    );
    const sepAll = Array.from({ length: 12 }, (_, m) =>
      Buffer.from(invokeRoutine(arch, "blend_separable_rgba8", [Uint8Array.from(dstPix), srcPix], [{ kind: "ptr", bufIndex: 0 }, { kind: "ptr", bufIndex: 1 }, { kind: "int", value: 4 }, { kind: "int", value: m }], true).bufsAfter[0]!).toString("hex"),
    );
    const hslAll = Array.from({ length: 4 }, (_, m) =>
      Buffer.from(invokeRoutine(arch, "blend_hsl_rgba8", [Uint8Array.from(dstPix), srcPix], [{ kind: "ptr", bufIndex: 0 }, { kind: "ptr", bufIndex: 1 }, { kind: "int", value: 4 }, { kind: "int", value: m }], true).bufsAfter[0]!).toString("hex"),
    );

    snapshots[arch] = JSON.stringify({
      capRes,
      joinRes,
      longCapV,
      longJoinV,
      covNz: Buffer.from(covNz).toString("hex"),
      covEo: Buffer.from(covEo).toString("hex"),
      boolOps,
      clipOps,
      linSpans,
      radT,
      radFar,
      conT,
      clipApplied,
      pdAll,
      sepAll,
      hslAll,
    });
  }

  for (let i = 1; i < arches.length; i++) {
    assert.equal(snapshots[arches[i]!]!, snapshots[arches[0]!]!, `3-arch parity mismatch between ${arches[0]} and ${arches[i]}`);
  }
});
