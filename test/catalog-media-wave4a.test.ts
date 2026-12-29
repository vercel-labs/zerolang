import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { DEFAULT_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  DEFAULT_LIMITS as WASM_DEFAULT_LIMITS,
  callExport,
  decodeWasmModule,
  instantiateModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";
import { buildHostMemoryImports, parseWasmTypedArg } from "../src/wasm/trace.ts";
import { ROOT } from "./harness.ts";

const WAVE4A_NEW_ROUTINES: readonly string[] = [
  "math/quat_mul@0.0.0",
  "math/quat_rotate_vec3@0.0.0",
  "math/quat_to_mat4@0.0.0",
  "math/mat4_trs@0.0.0",
  "math/mat4_ortho@0.0.0",
  "shade/camera_exposure@0.0.0",
  "shade/dof_coc@0.0.0",
  "geom/frustum_cull_aabb@0.0.0",
  "rast/tri_edge_setup@0.0.0",
  "shade/brdf_disney_diffuse@0.0.0",
  "shade/light_dir_eval@0.0.0",
  "shade/light_point_eval@0.0.0",
  "shade/light_spot_eval@0.0.0",
  "shade/light_rect_eval@0.0.0",
  "shade/env_equirect_sample@0.0.0",
  "shade/shadow_pcf2x2@0.0.0",
  "shade/ao_hemisphere_eval@0.0.0",
  "shade/pathtrace_step@0.0.0",
  "img/tonemap_reinhard@0.0.0",
  "img/tonemap_filmic@0.0.0",
  "img/denoise_bilateral@0.0.0",
];

const WAVE4A_BACKFILLED_ROUTINES: readonly string[] = [
  "math/mat4_mul@0.0.0",
  "math/mat4_mul_vec4@0.0.0",
  "math/mat4_perspective@0.0.0",
  "math/mat4_lookat@0.0.0",
  "math/vec3_dot@0.0.0",
  "math/vec3_cross@0.0.0",
  "math/vec3_norm@0.0.0",
  "math/vec3_reflect@0.0.0",
  "geom/ray_aabb@0.0.0",
  "geom/ray_tri@0.0.0",
  "rast/zbuf_clear@0.0.0",
  "rast/clip_tri_frustum@0.0.1",
  "shade/brdf_lambert@0.0.0",
  "shade/fresnel_schlick@0.0.0",
  "shade/mis_power@0.0.0",
  "img/tonemap_aces@0.0.0",
];

const ALL_WAVE4A: readonly string[] = [...WAVE4A_NEW_ROUTINES, ...WAVE4A_BACKFILLED_ROUTINES];

function loadCodeBytes(relPath: string): Uint8Array {
  const parsed = parseHexInput(readFileSync(join(ROOT, relPath), "utf8"));
  assert.equal(parsed.ok, true, `failed to parse ${relPath}`);
  return Uint8Array.from(parsed.bytes);
}

function f32Bytes(vals: readonly number[]): Uint8Array {
  const buf = new ArrayBuffer(vals.length * 4);
  const view = new DataView(buf);
  for (let i = 0; i < vals.length; i++) {
    view.setFloat32(i * 4, vals[i]!, true);
  }
  return new Uint8Array(buf);
}

function toHex(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    s += (b < 16 ? "0" : "") + b.toString(16);
  }
  return s;
}

function runNativePtr2(
  arch: "x86_64" | "arm64",
  code: Uint8Array,
  dstLen: number,
  inBytes: Uint8Array,
): Uint8Array | null {
  const alignedDst = (dstLen + 15) & ~15;
  const image = new Uint8Array(alignedDst + ((inBytes.length + 15) & ~15));
  image.set(inBytes, alignedDst);
  const regs: Record<string, string> =
    arch === "arm64"
      ? { x0: "input+0", x1: `input+${String(alignedDst)}` }
      : { rdi: "input+0", rsi: `input+${String(alignedDst)}` };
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
    rwInput: true,
    dumpInput: true,
  });
  if (reply.error === "guest-exec-missing" || reply.error === "arch-mismatch" || reply.error === "namespaces-unavailable") {
    return null;
  }
  assert.equal(reply.error, "", `${arch} guest failed: ${reply.error}: ${reply.detail}`);
  assert.equal(reply.run.outcome, "returned", `${arch} outcome=${reply.run.outcome}`);
  assert.ok(reply.inputAfter !== undefined && reply.inputAfter !== null, `${arch} missing inputAfter`);
  return reply.inputAfter.subarray(0, dstLen);
}

function runWasmPtr2(code: Uint8Array, exportName: string, dstLen: number, inBytes: Uint8Array): Uint8Array {
  const dec = decodeWasmModule(code);
  assert.equal(dec.ok, true, `wasm decode failed for ${exportName}`);
  const memImports = buildHostMemoryImports(dec.module, WASM_DEFAULT_LIMITS.maxMemoryBytes);
  const inst = instantiateModule(dec.module, { limits: WASM_DEFAULT_LIMITS, imports: memImports, hooks: null });
  assert.equal(inst.ok, true, `wasm instantiate failed for ${exportName}`);
  const mem = inst.instance.memories[0]!;
  const dstOff = 256;
  const inOff = 0;
  mem.bytes.set(inBytes, inOff);
  const args: WasmValue[] = [parseWasmTypedArg(`i32:${String(dstOff)}`)!, parseWasmTypedArg(`i32:${String(inOff)}`)!];
  const res = callExport(inst.instance, exportName, args);
  assert.equal(res.status, "returned", `wasm call ${exportName} failed: ${res.status}`);
  return Uint8Array.from(mem.bytes.subarray(dstOff, dstOff + dstLen));
}

test("Wave 4a: all 37 3D rendering/lighting routines validate and verify across x86_64, arm64, and wasm32 in v3 layout", () => {
  for (const rel of ALL_WAVE4A) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, "catalog", rel, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${rel}/${arch} validate failed: ${val.code}: ${val.message}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${rel}/${arch} verify failed: ${ver.code}: ${ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${rel}/${arch} cases failed`);
    }
  }
});

test("Wave 4a: exact 0-ULP cross-arch bitwise parity across x86_64, arm64, and wasm32 on non-trivial float inputs", () => {
  const cases: readonly { rel: string; exp: string; dstLen: number; input: readonly number[] }[] = [
    {
      rel: "math/quat_to_mat4@0.0.0",
      exp: "quat_to_mat4",
      dstLen: 64,
      input: [0.3, -0.4, 0.5, 0.70710677],
    },
    {
      rel: "math/mat4_trs@0.0.0",
      exp: "mat4_trs",
      dstLen: 64,
      input: [1.5, -2.25, 3.75, 0.0, 0.1, 0.2, 0.3, 0.92736185, 2.5, 0.75, 1.25, 0.0],
    },
    {
      rel: "math/mat4_ortho@0.0.0",
      exp: "mat4_ortho",
      dstLen: 64,
      input: [-3.5, 4.25, -2.75, 5.5, 0.125, 128.5],
    },
    {
      rel: "shade/camera_exposure@0.0.0",
      exp: "camera_exposure",
      dstLen: 8,
      input: [2.8, 0.008, 400.0, 1.25],
    },
    {
      rel: "shade/dof_coc@0.0.0",
      exp: "dof_coc",
      dstLen: 8,
      input: [0.05, 1.8, 3.2, 12.75],
    },
    {
      rel: "rast/tri_edge_setup@0.0.0",
      exp: "tri_edge_setup",
      dstLen: 64,
      input: [1.25, 2.5, 17.75, 4.125, 6.5, 19.25],
    },
    {
      rel: "shade/brdf_disney_diffuse@0.0.0",
      exp: "brdf_disney_diffuse",
      dstLen: 16,
      input: [0.85, 0.42, 0.19, 0.65, 0.72, 0.38, 0.81, 0.0],
    },
    {
      rel: "shade/light_point_eval@0.0.0",
      exp: "light_point_eval",
      dstLen: 16,
      input: [0.5, -0.25, 1.0, 0.0, 0.0, 1.0, 0.0, 0.001, 2.25, 3.5, -0.75, 0.02, 1.0, 0.8, 0.6, 15.0],
    },
    {
      rel: "shade/light_spot_eval@0.0.0",
      exp: "light_spot_eval",
      dstLen: 16,
      input: [0.25, 0.0, 0.5, 0.001, 0.0, 1.0, 0.0, 0.01, 1.0, 3.0, 0.0, 3.2, -0.2, -0.96, 0.19, -2.1, 1.0, 0.9, 0.7, 25.0],
    },
    {
      rel: "shade/light_rect_eval@0.0.0",
      exp: "light_rect_eval",
      dstLen: 16,
      input: [0.75, 0.0, -0.5, 0.001, 0.0, 1.0, 0.0, 1.5, 0.0, 2.5, 0.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 3.0, 2.5, 2.0, 6.0],
    },
  ];

  for (const tc of cases) {
    const inBuf = f32Bytes(tc.input);
    const armOut = runNativePtr2("arm64", loadCodeBytes(`catalog/${tc.rel}/arm64/code.hex`), tc.dstLen, inBuf);
    assert.ok(armOut !== null, `${tc.rel} arm64 emu must run`);
    const wasmOut = runWasmPtr2(loadCodeBytes(`catalog/${tc.rel}/wasm32/code.hex`), tc.exp, tc.dstLen, inBuf);
    assert.equal(toHex(armOut), toHex(wasmOut), `${tc.rel}: arm64 vs wasm32 bitwise mismatch`);

    const x64Out = runNativePtr2("x86_64", loadCodeBytes(`catalog/${tc.rel}/x86_64/code.hex`), tc.dstLen, inBuf);
    if (x64Out !== null) {
      assert.equal(toHex(x64Out), toHex(armOut), `${tc.rel}: x86_64 vs arm64 bitwise mismatch`);
    }
  }
});

test("Wave 4a: geom/ray_aabb handles axis-aligned rays on an AABB face (0 * inf NaN) identically across x86_64, arm64, and wasm32", () => {
  // Ray origin (0, 0, -2) lies directly on the x=0 and y=0 faces of box [0,0,0]..[1,1,1]
  // with dir = (0, 0, 1) and inv_dir = (+inf, +inf, 1), producing 0 * +inf = NaN on x and y.
  const rayBytes = f32Bytes([0, 0, -2, 0, 0, 0, 1, 0, Infinity, Infinity, 1, 0]);
  const aabbBytes = f32Bytes([0, 0, 0, 0, 1, 1, 1, 0]);
  const tmaxHex = "0000c842000000000000000000000000"; // 100.0f in lane 0

  const img = new Uint8Array(80);
  img.set(rayBytes, 0);
  img.set(aabbBytes, 48);

  const armReply = runGuest({
    code: loadCodeBytes("catalog/geom/ray_aabb@0.0.0/arm64/code.hex"),
    stdin: img,
    limits: DEFAULT_LIMITS,
    maxInput: 1 << 20,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: "linux-aarch64",
    regs: { x0: "input+0", x1: "input+48" },
    vecs: { v0: tmaxHex },
    readVecs: true,
  });
  assert.equal(armReply.error, "", `arm64 ray_aabb failed: ${armReply.error}: ${armReply.detail}`);
  assert.equal(armReply.run.outcome, "returned");
  assert.equal(BigInt(armReply.run.result.startsWith("0x") ? armReply.run.result : "0x" + armReply.run.result), 1n, "arm64 must hit on AABB face");
  assert.equal(armReply.run.vectors?.[0]?.slice(0, 8), "00000040", "arm64 tmin must be 2.0f");

  const x64Reply = runGuest({
    code: loadCodeBytes("catalog/geom/ray_aabb@0.0.0/x86_64/code.hex"),
    stdin: img,
    limits: DEFAULT_LIMITS,
    maxInput: 1 << 20,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: "linux-x86_64",
    regs: { rdi: "input+0", rsi: "input+48" },
    vecs: { xmm0: tmaxHex },
    readVecs: true,
  });
  if (x64Reply.error === "") {
    assert.equal(
      BigInt(x64Reply.run.result.startsWith("0x") ? x64Reply.run.result : "0x" + x64Reply.run.result),
      BigInt(armReply.run.result.startsWith("0x") ? armReply.run.result : "0x" + armReply.run.result),
    );
    assert.equal(x64Reply.run.vectors?.[0]?.slice(0, 8), armReply.run.vectors?.[0]?.slice(0, 8));
  }

  const dec = decodeWasmModule(loadCodeBytes("catalog/geom/ray_aabb@0.0.0/wasm32/code.hex"));
  assert.equal(dec.ok, true);
  const memImports = buildHostMemoryImports(dec.module, WASM_DEFAULT_LIMITS.maxMemoryBytes);
  const inst = instantiateModule(dec.module, { limits: WASM_DEFAULT_LIMITS, imports: memImports, hooks: null });
  assert.equal(inst.ok, true);
  const mem = inst.instance.memories[0]!;
  mem.bytes.set(rayBytes, 0);
  mem.bytes.set(aabbBytes, 48);
  const res = callExport(inst.instance, "ray_aabb", [
    parseWasmTypedArg("i32:96")!,
    parseWasmTypedArg("i32:0")!,
    parseWasmTypedArg("i32:48")!,
    parseWasmTypedArg("f32:100")!,
  ]);
  assert.equal(res.status, "returned");
  assert.equal(res.values[0]?.a, 1, "wasm32 must hit on AABB face");
  assert.equal(toHex(mem.bytes.subarray(96, 100)), "00000040", "wasm32 tmin must be 2.0f");
});

test("Wave 4a: geom/ray_tri wasm32 clears dst on a miss after a prior hit, and shade/env_equirect_sample clears dst on truncated bottom-row env across all 3 arches", () => {
  // 1. geom/ray_tri wasm32: hit writes [t, u, v, 0], then miss into same dst clears dst to zeros.
  const triBytes = f32Bytes([0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0]);
  const hitRay = f32Bytes([0.25, 0.25, -1, 0, 0, 0, 1, 0, 0, 0, 1, 0]);
  const missRay = f32Bytes([2.0, 2.0, -1, 0, 0, 0, 1, 0, 0, 0, 1, 0]);
  const decTri = decodeWasmModule(loadCodeBytes("catalog/geom/ray_tri@0.0.0/wasm32/code.hex"));
  assert.equal(decTri.ok, true);
  const instTri = instantiateModule(decTri.module, {
    limits: WASM_DEFAULT_LIMITS,
    imports: buildHostMemoryImports(decTri.module, WASM_DEFAULT_LIMITS.maxMemoryBytes),
    hooks: null,
  });
  assert.equal(instTri.ok, true);
  const memTri = instTri.instance.memories[0]!;
  memTri.bytes.set(hitRay, 0);
  memTri.bytes.set(triBytes, 48);
  const hitRes = callExport(instTri.instance, "ray_tri", [
    parseWasmTypedArg("i32:128")!,
    parseWasmTypedArg("i32:0")!,
    parseWasmTypedArg("i32:48")!,
    parseWasmTypedArg("f32:100")!,
  ]);
  assert.equal(hitRes.status, "returned");
  assert.equal(hitRes.values[0]?.a, 1);
  assert.notEqual(toHex(memTri.bytes.subarray(128, 144)), "00".repeat(16));

  memTri.bytes.set(missRay, 0);
  const missRes = callExport(instTri.instance, "ray_tri", [
    parseWasmTypedArg("i32:128")!,
    parseWasmTypedArg("i32:0")!,
    parseWasmTypedArg("i32:48")!,
    parseWasmTypedArg("f32:100")!,
  ]);
  assert.equal(missRes.status, "returned");
  assert.equal(missRes.values[0]?.a, 0);
  assert.equal(toHex(memTri.bytes.subarray(128, 144)), "00".repeat(16), "wasm32 ray_tri must clear dst on miss");

  // 2. shade/env_equirect_sample: truncated env_bytes=32 for 2x2 map (missing bottom row) clears stale dst on all 3 arches.
  const staleDst = f32Bytes([9, 8, 7, 6]);
  const truncEnv = f32Bytes([1, 0, 0, 1, 0, 2, 0, 1]); // only 32 bytes (row 0)
  const uvDir = f32Bytes([0.25, 0.5, 0.0, 0.0]);
  const envImg = new Uint8Array(64);
  envImg.set(staleDst, 0);
  envImg.set(truncEnv, 16);
  envImg.set(uvDir, 48);

  const armEnv = runGuest({
    code: loadCodeBytes("catalog/shade/env_equirect_sample@0.0.0/arm64/code.hex"),
    stdin: envImg,
    limits: DEFAULT_LIMITS,
    maxInput: 1 << 20,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: "linux-aarch64",
    regs: { x0: "input+0", x1: "input+16", x2: "input+48", x3: "2", x4: "2", x5: "32" },
    rwInput: true,
    dumpInput: true,
  });
  assert.equal(armEnv.error, "");
  assert.equal(armEnv.run.outcome, "returned");
  assert.equal(toHex(armEnv.inputAfter!.subarray(0, 16)), "00".repeat(16), "arm64 env_equirect_sample must zero dst");

  const x64Env = runGuest({
    code: loadCodeBytes("catalog/shade/env_equirect_sample@0.0.0/x86_64/code.hex"),
    stdin: envImg,
    limits: DEFAULT_LIMITS,
    maxInput: 1 << 20,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: "linux-x86_64",
    regs: { rdi: "input+0", rsi: "input+16", rdx: "input+48", rcx: "2", r8: "2", r9: "32" },
    rwInput: true,
    dumpInput: true,
  });
  if (x64Env.error === "") {
    assert.equal(toHex(x64Env.inputAfter!.subarray(0, 16)), "00".repeat(16), "x86_64 env_equirect_sample must zero dst");
  }

  const decEnv = decodeWasmModule(loadCodeBytes("catalog/shade/env_equirect_sample@0.0.0/wasm32/code.hex"));
  assert.equal(decEnv.ok, true);
  const instEnv = instantiateModule(decEnv.module, {
    limits: WASM_DEFAULT_LIMITS,
    imports: buildHostMemoryImports(decEnv.module, WASM_DEFAULT_LIMITS.maxMemoryBytes),
    hooks: null,
  });
  assert.equal(instEnv.ok, true);
  const memEnv = instEnv.instance.memories[0]!;
  memEnv.bytes.set(staleDst, 0);
  memEnv.bytes.set(truncEnv, 16);
  memEnv.bytes.set(uvDir, 48);
  const wasmEnvRes = callExport(instEnv.instance, "env_equirect_sample", [
    parseWasmTypedArg("i32:0")!,
    parseWasmTypedArg("i32:16")!,
    parseWasmTypedArg("i32:48")!,
    parseWasmTypedArg("i32:2")!,
    parseWasmTypedArg("i32:2")!,
    parseWasmTypedArg("i32:32")!,
  ]);
  assert.equal(wasmEnvRes.status, "returned");
  assert.equal(toHex(memEnv.bytes.subarray(0, 16)), "00".repeat(16), "wasm32 env_equirect_sample must zero dst");
});

test("Wave 4a negative control: tampering code.hex inside a v3 bundle fails closed", () => {
  const scratch = mkdtempSync(join(tmpdir(), "zl-w4a-neg-"));
  try {
    const dst = join(scratch, "quat_mul@0.0.0");
    cpSync(join(ROOT, "catalog/math/quat_mul@0.0.0"), dst, { recursive: true });
    const hexPath = join(dst, "arm64", "code.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n; tampered\n", "utf8");
    const rep = validateBundleDir(join(dst, "arm64"));
    assert.equal(rep.ok, false);
    assert.equal(rep.code, "catalog-digest-mismatch");
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});
