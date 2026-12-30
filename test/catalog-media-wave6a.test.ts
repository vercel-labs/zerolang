import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { DEFAULT_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { decodeWasmModule } from "../src/wasm/interp/decode.ts";
import { callExport, instantiateModule, readMemory } from "../src/wasm/interp/engine.ts";
import { VAL_I32, type WasmValue } from "../src/wasm/interp/types.ts";
import { ROOT } from "./harness.ts";

const WAVE6A_ROUTINES: readonly { area: "geom" | "env"; name: string }[] = [
  { area: "geom", name: "sdf_capsule" },
  { area: "geom", name: "sdf_torus" },
  { area: "geom", name: "sdf_smooth_ops" },
  { area: "geom", name: "orient2d_exact" },
  { area: "geom", name: "orient3d_exact" },
  { area: "geom", name: "tri_tri_intersect" },
  { area: "geom", name: "bezier_cubic_eval" },
  { area: "geom", name: "nurbs_curve_eval" },
  { area: "geom", name: "nurbs_surface_eval" },
  { area: "geom", name: "instance_trs_mat4_batch" },
  { area: "geom", name: "mesh_gen_box" },
  { area: "geom", name: "mesh_gen_grid" },
  { area: "geom", name: "mesh_extrude_face" },
  { area: "geom", name: "mesh_bevel_vertex" },
  { area: "geom", name: "mesh_inset_face" },
  { area: "geom", name: "halfedge_build_twins" },
  { area: "geom", name: "halfedge_edge_flip" },
  { area: "geom", name: "subdiv_loop_step" },
  { area: "geom", name: "subdiv_catmull_clark_step" },
  { area: "geom", name: "mesh_loft_rings" },
  { area: "geom", name: "mesh_lathe_profile" },
  { area: "geom", name: "remesh_edge_classify" },
  { area: "geom", name: "remesh_tangential_smooth" },
  { area: "geom", name: "qem_quadric_accum" },
  { area: "geom", name: "qem_edge_cost" },
  { area: "geom", name: "mc_edge_interp" },
  { area: "geom", name: "marching_cubes_cell" },
  { area: "geom", name: "uv_lscm_tri_jacobian" },
  { area: "geom", name: "uv_pack_skyline" },
  { area: "geom", name: "vcache_forsyth_score" },
  { area: "env", name: "terrain_fbm_heightfield" },
  { area: "env", name: "terrain_thermal_erosion" },
  { area: "env", name: "terrain_hydraulic_droplet" },
  { area: "env", name: "poisson_disk_scatter" },
  { area: "env", name: "lsystem_turtle_branch" },
  { area: "env", name: "rock_displace_mesh" },
];

const DEP_EDGES: readonly { child: string; dep: string }[] = [
  { child: "catalog/geom/tri_tri_intersect@0.0.0", dep: "catalog/geom/orient3d_exact@0.0.0" },
  { child: "catalog/geom/nurbs_surface_eval@0.0.0", dep: "catalog/geom/nurbs_curve_eval@0.0.0" },
  { child: "catalog/geom/mesh_lathe_profile@0.0.0", dep: "catalog/geom/mesh_loft_rings@0.0.0" },
  { child: "catalog/geom/qem_edge_cost@0.0.0", dep: "catalog/geom/qem_quadric_accum@0.0.0" },
  { child: "catalog/geom/marching_cubes_cell@0.0.0", dep: "catalog/geom/mc_edge_interp@0.0.0" },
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

function loadCode(relPath: string): Uint8Array {
  const parsed = parseHexInput(readFileSync(join(ROOT, relPath), "utf8"));
  assert.equal(parsed.ok, true, `parseHexInput failed for ${relPath}`);
  return Uint8Array.from(parsed.bytes);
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

function inPtr(off: number): string {
  return `input+0x${off.toString(16)}`;
}

function runNative(
  arch: "x86_64" | "arm64",
  relHex: string,
  buffers: readonly Uint8Array[],
  buildRegs: (offsets: readonly number[]) => Record<string, string>,
): { result: number; imageAfter: Uint8Array; offsets: number[] } {
  const { image, offsets } = packBuffers(buffers);
  const reply = runGuest({
    code: loadCode(relHex),
    stdin: image,
    limits: DEFAULT_LIMITS,
    maxInput: 1 << 20,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: arch === "arm64" ? "linux-aarch64" : "linux-x86_64",
    regs: buildRegs(offsets),
    rwInput: true,
    dumpInput: true,
  });
  assert.equal(reply.error, "", `${arch} ${relHex}: ${reply.error} ${reply.detail}`);
  assert.equal(reply.run.outcome, "returned", `${arch} ${relHex}: outcome=${reply.run.outcome} ${reply.detail}`);
  return { result: Number(BigInt(reply.run.result) & 0xffffffffn), imageAfter: reply.inputAfter ?? image, offsets };
}

function runWasm(
  relHex: string,
  exportName: string,
  buffers: readonly Uint8Array[],
  buildArgs: (offsets: readonly number[]) => number[],
): { result: number; memAfter: Uint8Array; offsets: number[] } {
  const dec = decodeWasmModule(loadCode(relHex));
  assert.equal(dec.ok, true, `wasm decode failed for ${relHex}`);
  const instRes = instantiateModule(dec.module);
  assert.equal(instRes.ok, true, `wasm instantiate failed for ${relHex}`);
  const inst = instRes.instance;
  const { image, offsets } = packBuffers(buffers);
  const mem = inst.memories[0]!;
  mem.bytes.set(image, 0);
  const args: WasmValue[] = buildArgs(offsets).map((v) => ({ tag: VAL_I32, a: v >>> 0, b: 0, c: 0, d: 0 }));
  const callRes = callExport(inst, exportName, args);
  assert.equal(
    callRes.status,
    "returned",
    `wasm call ${exportName} status=${callRes.status}`,
  );
  const retVal = callRes.values[0];
  assert.ok(retVal !== undefined && retVal.tag === VAL_I32);
  const snap = readMemory(inst, 0, 0, image.length);
  assert.ok(snap !== null);
  return { result: retVal.a >>> 0, memAfter: snap, offsets };
}

function f32Slice(buf: Uint8Array, offset: number, count: number): number[] {
  const dv = new DataView(buf.buffer, buf.byteOffset + offset, count * 4);
  const out: number[] = [];
  for (let i = 0; i < count; i++) out.push(dv.getFloat32(i * 4, true));
  return out;
}

function packF32(vals: readonly number[]): Uint8Array {
  const out = new Uint8Array(vals.length * 4);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < vals.length; i++) dv.setFloat32(i * 4, vals[i]!, true);
  return out;
}

function packU32(vals: readonly number[]): Uint8Array {
  const out = new Uint8Array(vals.length * 4);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < vals.length; i++) dv.setUint32(i * 4, vals[i]! >>> 0, true);
  return out;
}

function assertF32Close(label: string, a: readonly number[], b: readonly number[], tol: number): void {
  assert.equal(a.length, b.length, `${label}: length mismatch`);
  for (let i = 0; i < a.length; i++) {
    const diff = Math.abs(a[i]! - b[i]!);
    assert.ok(diff <= tol, `${label}[${i}]: ${a[i]} vs ${b[i]} (diff=${diff} > ${tol})`);
  }
}

test("wave 6a: all 36 v3 routines verify on x86_64, arm64, and wasm32", () => {
  const x64Probe = probeNativeX64Guest();
  for (const r of WAVE6A_ROUTINES) {
    const baseDir = join(ROOT, "catalog", r.area, `${r.name}@0.0.0`);
    const manifest = JSON.parse(readFileSync(join(baseDir, "manifest.json"), "utf8")) as {
      schema: string;
      arches: Record<string, { bundle_digest: string }>;
    };
    assert.equal(manifest.schema, "zerolang-manifest-v3", `${r.area}/${r.name}: expected v3 manifest`);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      assert.ok(manifest.arches[arch] !== undefined, `${r.area}/${r.name}: missing ${arch}`);
      const rep = verifyCatalogBundle(join(baseDir, arch));
      assert.equal(rep.ok, true, `${r.area}/${r.name}/${arch}: ${rep.code}: ${rep.message}`);
      if (arch !== "x86_64" || x64Probe.available) {
        assert.ok(rep.cases !== undefined && rep.cases.executed > 0, `${r.area}/${r.name}/${arch}: no cases executed`);
        assert.equal(rep.cases.failed, 0, `${r.area}/${r.name}/${arch}: cases failed`);
      }
    }
  }
});

test("wave 6a: all 5 dependency-closure edges match exact v3 bundle_digests", () => {
  for (const edge of DEP_EDGES) {
    const childM = JSON.parse(readFileSync(join(ROOT, edge.child, "manifest.json"), "utf8")) as {
      arches: Record<string, { deps?: { deps: { bundle_digest: string }[] } }>;
    };
    const depM = JSON.parse(readFileSync(join(ROOT, edge.dep, "manifest.json"), "utf8")) as {
      arches: Record<string, { bundle_digest: string }>;
    };
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const recorded = childM.arches[arch]?.deps?.deps[0]?.bundle_digest;
      const actual = depM.arches[arch]?.bundle_digest;
      assert.equal(recorded, actual, `${edge.child}/${arch} dep digest mismatch`);
    }
  }
});

test("wave 6a: 3-way cross-arch parity on fBm, rock noise, Poisson scatter, and hydraulic erosion", () => {
  const x64Ok = probeNativeX64Guest().available;

  // 1. env/terrain_fbm_heightfield (2x2, 2 octaves, seed=42)
  {
    const pBuf = new Uint8Array(24);
    const dv = new DataView(pBuf.buffer);
    dv.setFloat32(0, 0.25, true);
    dv.setFloat32(4, -0.5, true);
    dv.setFloat32(8, 0.75, true);
    dv.setFloat32(12, 1.5, true);
    dv.setUint32(16, 42, true);
    dv.setUint32(20, 3, true);
    const outZero = new Uint8Array(16);
    const arm = runNative("arm64", "catalog/env/terrain_fbm_heightfield@0.0.0/arm64/code.hex", [pBuf, outZero], (o) => ({
      x0: inPtr(o[0]!), x1: inPtr(o[1]!), x2: "0x2", x3: "0x2", x4: "0x4",
    }));
    const wasm = runWasm("catalog/env/terrain_fbm_heightfield@0.0.0/wasm32/code.hex", "terrain_fbm_heightfield", [pBuf, outZero], (o) => [
      o[0]!, o[1]!, 2, 2, 4,
    ]);
    assert.equal(arm.result, 0);
    assert.equal(wasm.result, 0);
    const aVals = f32Slice(arm.imageAfter, arm.offsets[1]!, 4);
    const wVals = f32Slice(wasm.memAfter, wasm.offsets[1]!, 4);
    assertF32Close("terrain_fbm arm64 vs wasm32", aVals, wVals, 1e-5);
    if (x64Ok) {
      const x64 = runNative("x86_64", "catalog/env/terrain_fbm_heightfield@0.0.0/x86_64/code.hex", [pBuf, outZero], (o) => ({
        rdi: inPtr(o[0]!), rsi: inPtr(o[1]!), rdx: "0x2", rcx: "0x2", r8: "0x4",
      }));
      assert.equal(x64.result, 0);
      assertF32Close("terrain_fbm x86_64 vs arm64", f32Slice(x64.imageAfter, x64.offsets[1]!, 4), aVals, 1e-5);
    }
  }

  // 2. env/rock_displace_mesh (3D ridged rock on 2 vertices, negative & positive coords)
  {
    const verts = packF32([1.0, -0.5, 0.25, -0.75, 0.5, -1.0]);
    const outZero = new Uint8Array(24);
    const pBuf = new Uint8Array(24);
    const dv = new DataView(pBuf.buffer);
    dv.setFloat32(0, 1.25, true);
    dv.setFloat32(4, 0.4, true);
    dv.setFloat32(8, 0.75, true);
    dv.setFloat32(12, 0.8, true);
    dv.setUint32(16, 7, true);
    dv.setUint32(20, 2, true);
    const arm = runNative("arm64", "catalog/env/rock_displace_mesh@0.0.0/arm64/code.hex", [verts, outZero, pBuf], (o) => ({
      x0: inPtr(o[0]!), x1: inPtr(o[1]!), x2: inPtr(o[2]!), x3: "0x2",
    }));
    const wasm = runWasm("catalog/env/rock_displace_mesh@0.0.0/wasm32/code.hex", "rock_displace_mesh", [verts, outZero, pBuf], (o) => [
      o[0]!, o[1]!, o[2]!, 2,
    ]);
    assert.equal(arm.result, 0);
    assert.equal(wasm.result, 0);
    const aVals = f32Slice(arm.imageAfter, arm.offsets[1]!, 6);
    const wVals = f32Slice(wasm.memAfter, wasm.offsets[1]!, 6);
    assertF32Close("rock_displace arm64 vs wasm32", aVals, wVals, 1e-5);
    if (x64Ok) {
      const x64 = runNative("x86_64", "catalog/env/rock_displace_mesh@0.0.0/x86_64/code.hex", [verts, outZero, pBuf], (o) => ({
        rdi: inPtr(o[0]!), rsi: inPtr(o[1]!), rdx: inPtr(o[2]!), rcx: "0x2",
      }));
      assert.equal(x64.result, 0);
      assertF32Close("rock_displace x86_64 vs arm64", f32Slice(x64.imageAfter, x64.offsets[1]!, 6), aVals, 1e-5);
    }
  }

  // 3. env/poisson_disk_scatter (4 points in 10x10 with r_min=2.0 -> parity + spacing invariant)
  {
    const pBuf = new Uint8Array(16);
    const dv = new DataView(pBuf.buffer);
    dv.setFloat32(0, 10.0, true);
    dv.setFloat32(4, 10.0, true);
    dv.setFloat32(8, 2.0, true);
    dv.setUint32(12, 42, true);
    const ptsZero = new Uint8Array(32);
    const arm = runNative("arm64", "catalog/env/poisson_disk_scatter@0.0.0/arm64/code.hex", [pBuf, ptsZero], (o) => ({
      x0: inPtr(o[0]!), x1: inPtr(o[1]!), x2: "0x4", x3: "0x40",
    }));
    const wasm = runWasm("catalog/env/poisson_disk_scatter@0.0.0/wasm32/code.hex", "poisson_disk_scatter", [pBuf, ptsZero], (o) => [
      o[0]!, o[1]!, 4, 64,
    ]);
    assert.equal(arm.result, 4);
    assert.equal(wasm.result, 4);
    const aPts = f32Slice(arm.imageAfter, arm.offsets[1]!, 8);
    const wPts = f32Slice(wasm.memAfter, wasm.offsets[1]!, 8);
    assertF32Close("poisson_disk arm64 vs wasm32", aPts, wPts, 1e-5);
    for (let i = 0; i < 4; i++) {
      for (let j = i + 1; j < 4; j++) {
        const dx = aPts[i * 2]! - aPts[j * 2]!;
        const dy = aPts[i * 2 + 1]! - aPts[j * 2 + 1]!;
        assert.ok(dx * dx + dy * dy >= 4.0 - 1e-4, `poisson spacing violated between ${i} and ${j}`);
      }
    }
    if (x64Ok) {
      const x64 = runNative("x86_64", "catalog/env/poisson_disk_scatter@0.0.0/x86_64/code.hex", [pBuf, ptsZero], (o) => ({
        rdi: inPtr(o[0]!), rsi: inPtr(o[1]!), rdx: "0x4", rcx: "0x40",
      }));
      assert.equal(x64.result, 4);
      assertF32Close("poisson_disk x86_64 vs arm64", f32Slice(x64.imageAfter, x64.offsets[1]!, 8), aPts, 1e-5);
    }
  }

  // 4. env/terrain_hydraulic_droplet (4x4 tilted slope, 2 steps)
  {
    const hBuf = packF32([4, 3, 2, 1, 4, 3, 2, 1, 4, 3, 2, 1, 4, 3, 2, 1]);
    const drop = packF32([0.5, 1.5, 0.0, 4.0, 0.5, 0.5, 0.1, 0.01]);
    const arm = runNative("arm64", "catalog/env/terrain_hydraulic_droplet@0.0.0/arm64/code.hex", [hBuf, drop], (o) => ({
      x0: inPtr(o[0]!), x1: inPtr(o[1]!), x2: "0x4", x3: "0x4", x4: "0x10", x5: "0x2",
    }));
    const wasm = runWasm("catalog/env/terrain_hydraulic_droplet@0.0.0/wasm32/code.hex", "terrain_hydraulic_droplet", [hBuf, drop], (o) => [
      o[0]!, o[1]!, 4, 4, 16, 2,
    ]);
    assert.equal(arm.result, 2);
    assert.equal(wasm.result, 2);
    const aH = f32Slice(arm.imageAfter, arm.offsets[0]!, 16);
    const wH = f32Slice(wasm.memAfter, wasm.offsets[0]!, 16);
    assertF32Close("hydraulic_droplet arm64 vs wasm32", aH, wH, 1e-5);
    assert.ok(aH[5]! < 3.0, "expected downhill erosion at cell (1, 1)");
    if (x64Ok) {
      const x64 = runNative("x86_64", "catalog/env/terrain_hydraulic_droplet@0.0.0/x86_64/code.hex", [hBuf, drop], (o) => ({
        rdi: inPtr(o[0]!), rsi: inPtr(o[1]!), rdx: "0x4", rcx: "0x4", r8: "0x10", r9: "0x2",
      }));
      assert.equal(x64.result, 2);
      assertF32Close("hydraulic_droplet x86_64 vs arm64", f32Slice(x64.imageAfter, x64.offsets[0]!, 16), aH, 1e-5);
    }
  }

  // 5. geom/instance_trs_mat4_batch multi-instance (2 instances) 3-way parity
  {
    const trs = packF32([
      1, 2, 3, 0, 0, 0, 1, 2, 3, 4,
      -5, 0, 7, 0, 0, 0, 1, 1, 1, 1,
    ]);
    const matsZero = new Uint8Array(128);
    const arm = runNative("arm64", "catalog/geom/instance_trs_mat4_batch@0.0.0/arm64/code.hex", [trs, matsZero], (o) => ({
      x0: inPtr(o[0]!), x1: inPtr(o[1]!), x2: "0x2",
    }));
    const wasm = runWasm("catalog/geom/instance_trs_mat4_batch@0.0.0/wasm32/code.hex", "instance_trs_mat4_batch", [trs, matsZero], (o) => [
      o[0]!, o[1]!, 2,
    ]);
    assert.equal(arm.result, 0);
    assert.equal(wasm.result, 0);
    const aM = f32Slice(arm.imageAfter, arm.offsets[1]!, 32);
    const wM = f32Slice(wasm.memAfter, wasm.offsets[1]!, 32);
    assertF32Close("instance_trs_mat4_batch 2-inst arm64 vs wasm32", aM, wM, 1e-5);
    assert.equal(aM[28], -5);
    assert.equal(aM[30], 7);
    if (x64Ok) {
      const x64 = runNative("x86_64", "catalog/geom/instance_trs_mat4_batch@0.0.0/x86_64/code.hex", [trs, matsZero], (o) => ({
        rdi: inPtr(o[0]!), rsi: inPtr(o[1]!), rdx: "0x2",
      }));
      assert.equal(x64.result, 0);
      assertF32Close("instance_trs_mat4_batch 2-inst x86_64 vs arm64", f32Slice(x64.imageAfter, x64.offsets[1]!, 32), aM, 1e-5);
    }
  }

  // 6. geom/uv_pack_skyline Tier 1 bit-exact integer parity
  {
    const rects = packU32([4, 3, 4, 2, 3, 4]);
    const posZero = new Uint8Array(24);
    const arm = runNative("arm64", "catalog/geom/uv_pack_skyline@0.0.0/arm64/code.hex", [rects, posZero], (o) => ({
      x0: inPtr(o[0]!), x1: inPtr(o[1]!), x2: "0x8", x3: "0x8", x4: "0x3",
    }));
    const wasm = runWasm("catalog/geom/uv_pack_skyline@0.0.0/wasm32/code.hex", "uv_pack_skyline", [rects, posZero], (o) => [
      o[0]!, o[1]!, 8, 8, 3,
    ]);
    assert.equal(arm.result, 0);
    assert.equal(wasm.result, 0);
    assert.deepEqual(
      arm.imageAfter.subarray(arm.offsets[1]!, arm.offsets[1]! + 24),
      wasm.memAfter.subarray(wasm.offsets[1]!, wasm.offsets[1]! + 24),
    );
    if (x64Ok) {
      const x64 = runNative("x86_64", "catalog/geom/uv_pack_skyline@0.0.0/x86_64/code.hex", [rects, posZero], (o) => ({
        rdi: inPtr(o[0]!), rsi: inPtr(o[1]!), rdx: "0x8", rcx: "0x8", r8: "0x3",
      }));
      assert.equal(x64.result, 0);
      assert.deepEqual(
        x64.imageAfter.subarray(x64.offsets[1]!, x64.offsets[1]! + 24),
        arm.imageAfter.subarray(arm.offsets[1]!, arm.offsets[1]! + 24),
      );
    }
  }

  // 7. geom/mc_edge_interp + geom/marching_cubes_cell: t=0.75 unclamped & icnt=1/2/3 outward winding
  {
    const cellT75 = packF32([-3, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1, 1]);
    const edgesZero = new Uint8Array(144);
    const armE = runNative("arm64", "catalog/geom/mc_edge_interp@0.0.0/arm64/code.hex", [cellT75, edgesZero], (o) => ({
      x0: inPtr(o[0]!), x1: inPtr(o[1]!),
    }));
    const wasmE = runWasm("catalog/geom/mc_edge_interp@0.0.0/wasm32/code.hex", "mc_edge_interp", [cellT75, edgesZero], (o) => [
      o[0]!, o[1]!,
    ]);
    assert.equal(armE.result, 1);
    assert.equal(wasmE.result, 1);
    const aE = f32Slice(armE.imageAfter, armE.offsets[1]!, 36);
    const wE = f32Slice(wasmE.memAfter, wasmE.offsets[1]!, 36);
    assertF32Close("mc_edge_interp t=0.75 arm64 vs wasm32", aE, wE, 1e-5);
    assert.ok(Math.abs(aE[0]! - 0.75) <= 1e-5, `expected edge 0 x=0.75, got ${aE[0]}`);
    assert.ok(Math.abs(aE[26]! - 0.75) <= 1e-5, `expected edge 8 z=0.75, got ${aE[26]}`);
    if (x64Ok) {
      const x64E = runNative("x86_64", "catalog/geom/mc_edge_interp@0.0.0/x86_64/code.hex", [cellT75, edgesZero], (o) => ({
        rdi: inPtr(o[0]!), rsi: inPtr(o[1]!),
      }));
      assert.equal(x64E.result, 1);
      assertF32Close("mc_edge_interp t=0.75 x86_64 vs arm64", f32Slice(x64E.imageAfter, x64E.offsets[1]!, 36), aE, 1e-5);
    }

    // marching_cubes_cell t=0.75 (unclamped on arm64)
    const trisZero = new Uint8Array(432);
    const armC75 = runNative("arm64", "catalog/geom/marching_cubes_cell@0.0.0/arm64/code.hex", [cellT75, trisZero], (o) => ({
      x0: inPtr(o[0]!), x1: inPtr(o[1]!),
    }));
    const wasmC75 = runWasm("catalog/geom/marching_cubes_cell@0.0.0/wasm32/code.hex", "marching_cubes_cell", [cellT75, trisZero], (o) => [
      o[0]!, o[1]!,
    ]);
    assert.equal(armC75.result, 6);
    assert.equal(wasmC75.result, 6);
    const aT75 = f32Slice(armC75.imageAfter, armC75.offsets[1]!, 54);
    const wT75 = f32Slice(wasmC75.memAfter, wasmC75.offsets[1]!, 54);
    assertF32Close("marching_cubes_cell t=0.75 arm64 vs wasm32", aT75, wT75, 1e-5);
    assert.ok(Math.abs(aT75[0]! - 0.75) <= 1e-5, `expected mc_cell t=0.75, got ${aT75[0]}`);
    if (x64Ok) {
      const x64C75 = runNative("x86_64", "catalog/geom/marching_cubes_cell@0.0.0/x86_64/code.hex", [cellT75, trisZero], (o) => ({
        rdi: inPtr(o[0]!), rsi: inPtr(o[1]!),
      }));
      assert.equal(x64C75.result, 6);
      assertF32Close("marching_cubes_cell t=0.75 x86_64 vs arm64", f32Slice(x64C75.imageAfter, x64C75.offsets[1]!, 54), aT75, 1e-5);
    }

    // marching_cubes_cell bottom_slab (exercises icnt=1, icnt=2, AND icnt=3): all 8 triangles must have +Z outward normal!
    const slab = packF32([-1, -1, -1, -1, 3, 3, 3, 3, 0, 0, 0, 2, 2, 4]);
    const armS = runNative("arm64", "catalog/geom/marching_cubes_cell@0.0.0/arm64/code.hex", [slab, trisZero], (o) => ({
      x0: inPtr(o[0]!), x1: inPtr(o[1]!),
    }));
    const wasmS = runWasm("catalog/geom/marching_cubes_cell@0.0.0/wasm32/code.hex", "marching_cubes_cell", [slab, trisZero], (o) => [
      o[0]!, o[1]!,
    ]);
    assert.equal(armS.result, 8);
    assert.equal(wasmS.result, 8);
    const aS = f32Slice(armS.imageAfter, armS.offsets[1]!, 72);
    const wS = f32Slice(wasmS.memAfter, wasmS.offsets[1]!, 72);
    assertF32Close("marching_cubes_cell slab arm64 vs wasm32", aS, wS, 1e-5);
    for (let t = 0; t < 8; t++) {
      const b = t * 9;
      assert.ok(Math.abs(aS[b + 2]! - 1.0) <= 1e-5 && Math.abs(aS[b + 5]! - 1.0) <= 1e-5 && Math.abs(aS[b + 8]! - 1.0) <= 1e-5);
      const e1x = aS[b + 3]! - aS[b]!;
      const e1y = aS[b + 4]! - aS[b + 1]!;
      const e2x = aS[b + 6]! - aS[b]!;
      const e2y = aS[b + 7]! - aS[b + 1]!;
      const nz = e1x * e2y - e1y * e2x;
      assert.ok(nz > 0, `slab tri ${t} has inward normal nz=${nz}`);
    }
    if (x64Ok) {
      const x64S = runNative("x86_64", "catalog/geom/marching_cubes_cell@0.0.0/x86_64/code.hex", [slab, trisZero], (o) => ({
        rdi: inPtr(o[0]!), rsi: inPtr(o[1]!),
      }));
      assert.equal(x64S.result, 8);
      assertF32Close("marching_cubes_cell slab x86_64 vs arm64", f32Slice(x64S.imageAfter, x64S.offsets[1]!, 72), aS, 1e-5);
    }
  }
});
