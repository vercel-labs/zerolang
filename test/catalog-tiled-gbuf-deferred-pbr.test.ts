import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";

import { type RoutineContract } from "../src/catalog/schema.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle, verifyContractBytes } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { qualifyCatalogBundle } from "../src/xplat/index.ts";
import { ROOT, readCatalogContract, readCatalogManifestEntry } from "./harness.ts";

interface RoutineExpectation {
  readonly rel: string;
  readonly nativeCases: number;
  readonly wasmCases: number;
}

const PIPELINE_BUNDLES: readonly RoutineExpectation[] = [
  { rel: "catalog/rast/gbuf_clear@0.0.0", nativeCases: 3, wasmCases: 3 },
  { rel: "catalog/rast/tri_tile_bin@0.0.0", nativeCases: 3, wasmCases: 3 },
  { rel: "catalog/rast/tile_gbuf_raster@0.0.0", nativeCases: 3, wasmCases: 4 },
  { rel: "catalog/shade/deferred_pbr_tile@0.0.0", nativeCases: 2, wasmCases: 3 },
];

type WasmFn = (...args: number[]) => number;

interface WasmMemoryLike {
  readonly buffer: ArrayBuffer;
}

interface WasmInstanceLike {
  readonly exports: Record<string, unknown>;
}

interface WasmApi {
  readonly Module: new (bytes: Uint8Array) => unknown;
  readonly Instance: new (mod: unknown) => WasmInstanceLike;
}

interface LoadedWasmRoutine {
  readonly memory: WasmMemoryLike;
  readonly fn: WasmFn;
}

function loadWasmRoutine(relDir: string, exportName: string): LoadedWasmRoutine {
  const hexPath = join(ROOT, relDir, "wasm32/code.hex");
  const parsed = parseHexInput(readFileSync(hexPath, "utf8"));
  assert.equal(parsed.ok, true, `parse ${hexPath}`);
  if (!parsed.ok) throw new Error("unreachable");
  const wasm = (globalThis as unknown as { WebAssembly: WasmApi }).WebAssembly;
  const mod = new wasm.Module(new Uint8Array(parsed.bytes));
  const inst = new wasm.Instance(mod);
  const mem = inst.exports["memory"] as WasmMemoryLike | undefined;
  const fn = inst.exports[exportName];
  assert.ok(mem !== undefined && mem.buffer instanceof ArrayBuffer, `${exportName} exports memory`);
  assert.equal(typeof fn, "function", `${exportName} exports function`);
  return { memory: mem, fn: fn as WasmFn };
}

interface Vec3 {
  readonly x: number;
  readonly y: number;
  readonly z: number;
}

interface SceneTri {
  readonly v0: readonly [number, number, number];
  readonly v1: readonly [number, number, number];
  readonly v2: readonly [number, number, number];
  readonly n0: Vec3;
  readonly n1: Vec3;
  readonly n2: Vec3;
  readonly albedo: readonly [number, number, number];
  readonly metallic: number;
  readonly roughness: number;
  readonly ao: number;
  readonly clearcoat: number;
}

interface SceneLight {
  readonly type: 0 | 1 | 2;
  readonly intensity: number;
  readonly visOrMinD2: number;
  readonly invRangeSq: number;
  readonly posOrDir: Vec3;
  readonly spotScale: number;
  readonly spotDir: Vec3;
  readonly spotOffset: number;
  readonly rgb: readonly [number, number, number];
}

interface SceneCamera {
  readonly camPos: Vec3;
  readonly zNear: number;
  readonly zFar: number;
  readonly ray0: Vec3;
  readonly rdx: Vec3;
  readonly rdy: Vec3;
  readonly ambRgb: readonly [number, number, number];
  readonly skyRgba: readonly [number, number, number, number];
}

function packMaterial(metallic: number, roughness: number, ao: number, clearcoat: number): number {
  return (
    ((metallic & 0xff) |
      ((roughness & 0xff) << 8) |
      ((ao & 0xff) << 16) |
      ((clearcoat & 0xff) << 24)) >>>
    0
  );
}

function packLightRecord(l: SceneLight): Uint8Array {
  const buf = new Uint8Array(64);
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, l.type, true);
  dv.setFloat32(4, l.intensity, true);
  dv.setFloat32(8, l.visOrMinD2, true);
  dv.setFloat32(12, l.invRangeSq, true);
  dv.setFloat32(16, l.posOrDir.x, true);
  dv.setFloat32(20, l.posOrDir.y, true);
  dv.setFloat32(24, l.posOrDir.z, true);
  dv.setFloat32(28, l.spotScale, true);
  dv.setFloat32(32, l.spotDir.x, true);
  dv.setFloat32(36, l.spotDir.y, true);
  dv.setFloat32(40, l.spotDir.z, true);
  dv.setFloat32(44, l.spotOffset, true);
  dv.setFloat32(48, l.rgb[0], true);
  dv.setFloat32(52, l.rgb[1], true);
  dv.setFloat32(56, l.rgb[2], true);
  return buf;
}

function packPassCfg(cam: SceneCamera, tx: number, ty: number, tw: number, th: number): Uint8Array {
  const buf = new Uint8Array(112);
  const dv = new DataView(buf.buffer);
  const floats: readonly number[] = [
    cam.camPos.x, cam.camPos.y, cam.camPos.z, cam.zNear,
    cam.ray0.x, cam.ray0.y, cam.ray0.z, cam.zFar,
    cam.rdx.x, cam.rdx.y, cam.rdx.z, 0,
    cam.rdy.x, cam.rdy.y, cam.rdy.z, 0,
    cam.ambRgb[0], cam.ambRgb[1], cam.ambRgb[2], 0,
    cam.skyRgba[0], cam.skyRgba[1], cam.skyRgba[2], cam.skyRgba[3],
  ];
  for (let i = 0; i < floats.length; i++) dv.setFloat32(i * 4, floats[i]!, true);
  dv.setUint32(96, tx, true);
  dv.setUint32(100, ty, true);
  dv.setUint32(104, tw, true);
  dv.setUint32(108, th, true);
  return buf;
}

/**
 * Completely independent double-precision reference 3D deferred renderer
 * (no shared code with the catalog kernels) for ground-truth image comparison.
 */
function renderReferenceDeferred3D(
  width: number,
  height: number,
  tris: readonly SceneTri[],
  lights: readonly SceneLight[],
  cam: SceneCamera,
): Float32Array {
  const depthBuf = new Float64Array(width * height).fill(1.0);
  const nBuf = new Float64Array(width * height * 3);
  const albBuf = new Float64Array(width * height * 3);
  const matBuf = new Uint32Array(width * height);

  // Stage 1: full-screen reference G-buffer rasterization
  for (const tri of tris) {
    const [x0, y0, z0] = tri.v0;
    const [x1, y1, z1] = tri.v1;
    const [x2, y2, z2] = tri.v2;
    const area2 = (x1 - x0) * (y2 - y0) - (y1 - y0) * (x2 - x0);
    if (!(area2 > 0)) continue;
    const invA = 1 / area2;
    // Watertight top-left fill rule (matching Direct3D / Vulkan / rast/tri_raster_z)
    const tl0 = y1 > y2 || (y1 === y2 && x2 > x1);
    const tl1 = y2 > y0 || (y2 === y0 && x0 > x2);
    const tl2 = y0 > y1 || (y0 === y1 && x1 > x0);
    for (let py = 0; py < height; py++) {
      const cy = py + 0.5;
      for (let px = 0; px < width; px++) {
        const cx = px + 0.5;
        const e0 = (x2 - x1) * (cy - y1) - (y2 - y1) * (cx - x1);
        const e1 = (x0 - x2) * (cy - y2) - (y0 - y2) * (cx - x2);
        const e2 = (x1 - x0) * (cy - y0) - (y1 - y0) * (cx - x0);
        if (e0 < 0 || (e0 === 0 && !tl0)) continue;
        if (e1 < 0 || (e1 === 0 && !tl1)) continue;
        if (e2 < 0 || (e2 === 0 && !tl2)) continue;
        const w0 = e0 * invA;
        const w1 = e1 * invA;
        const w2 = e2 * invA;
        const z = w0 * z0 + w1 * z1 + w2 * z2;
        const idx = py * width + px;
        if (!(z < depthBuf[idx]!)) continue;
        depthBuf[idx] = z;
        let nx = w0 * tri.n0.x + w1 * tri.n1.x + w2 * tri.n2.x;
        let ny = w0 * tri.n0.y + w1 * tri.n1.y + w2 * tri.n2.y;
        let nz = w0 * tri.n0.z + w1 * tri.n1.z + w2 * tri.n2.z;
        const n2 = nx * nx + ny * ny + nz * nz;
        if (n2 > 1e-12) {
          const invN = 1 / Math.sqrt(n2);
          nx *= invN;
          ny *= invN;
          nz *= invN;
        }
        nBuf[idx * 3] = nx;
        nBuf[idx * 3 + 1] = ny;
        nBuf[idx * 3 + 2] = nz;
        albBuf[idx * 3] = tri.albedo[0];
        albBuf[idx * 3 + 1] = tri.albedo[1];
        albBuf[idx * 3 + 2] = tri.albedo[2];
        matBuf[idx] = packMaterial(tri.metallic, tri.roughness, tri.ao, tri.clearcoat);
      }
    }
  }

  // Stage 2: reference deferred PBR lighting pass (GGX + Schlick + clearcoat)
  const out = new Float32Array(width * height * 4);
  const INV_PI = 1 / Math.PI;
  for (let py = 0; py < height; py++) {
    const gy = py + 0.5;
    for (let px = 0; px < width; px++) {
      const gx = px + 0.5;
      const idx = py * width + px;
      const depth = depthBuf[idx]!;
      if (!(depth < 1.0)) {
        out[idx * 4] = cam.skyRgba[0];
        out[idx * 4 + 1] = cam.skyRgba[1];
        out[idx * 4 + 2] = cam.skyRgba[2];
        out[idx * 4 + 3] = cam.skyRgba[3];
        continue;
      }
      const t = cam.zNear + depth * (cam.zFar - cam.zNear);
      const rx = cam.ray0.x + gx * cam.rdx.x + gy * cam.rdy.x;
      const ry = cam.ray0.y + gx * cam.rdx.y + gy * cam.rdy.y;
      const rz = cam.ray0.z + gx * cam.rdx.z + gy * cam.rdy.z;
      const pxW = cam.camPos.x + t * rx;
      const pyW = cam.camPos.y + t * ry;
      const pzW = cam.camPos.z + t * rz;

      let vx = cam.camPos.x - pxW;
      let vy = cam.camPos.y - pyW;
      let vz = cam.camPos.z - pzW;
      const vl2 = vx * vx + vy * vy + vz * vz;
      if (vl2 > 1e-12) {
        const iv = 1 / Math.sqrt(vl2);
        vx *= iv;
        vy *= iv;
        vz *= iv;
      } else {
        vx = 0;
        vy = 0;
        vz = 1;
      }

      const nx = nBuf[idx * 3]!;
      const ny = nBuf[idx * 3 + 1]!;
      const nz = nBuf[idx * 3 + 2]!;
      const alb = [albBuf[idx * 3]!, albBuf[idx * 3 + 1]!, albBuf[idx * 3 + 2]!];
      const mat = matBuf[idx]!;
      const met = (mat & 0xff) / 255;
      const rough = ((mat >>> 8) & 0xff) / 255;
      const ao = ((mat >>> 16) & 0xff) / 255;
      const cc = ((mat >>> 24) & 0xff) / 255;

      const F0 = [
        0.04 * (1 - met) + alb[0]! * met,
        0.04 * (1 - met) + alb[1]! * met,
        0.04 * (1 - met) + alb[2]! * met,
      ];
      const diffAlb = [alb[0]! * (1 - met), alb[1]! * (1 - met), alb[2]! * (1 - met)];
      const alpha = Math.max(rough * rough, 0.001);
      const a2 = alpha * alpha;
      const Lo = [
        cam.ambRgb[0] * alb[0]! * ao,
        cam.ambRgb[1] * alb[1]! * ao,
        cam.ambRgb[2] * alb[2]! * ao,
      ];

      const NdotV = nx * vx + ny * vy + nz * vz;
      if (NdotV > 1e-6) {
        const fv = Math.pow(1 - NdotV, 5);
        const lamV = Math.sqrt(a2 + (1 - a2) * NdotV * NdotV);
        const lamVcc = Math.sqrt(0.01 + 0.99 * NdotV * NdotV);
        for (const l of lights) {
          let lx = 0;
          let ly = 0;
          let lz = 0;
          let lscale = 0;
          if (l.type === 0) {
            lx = l.posOrDir.x;
            ly = l.posOrDir.y;
            lz = l.posOrDir.z;
            lscale = l.visOrMinD2 * l.intensity;
          } else {
            const dx = l.posOrDir.x - pxW;
            const dy = l.posOrDir.y - pyW;
            const dz = l.posOrDir.z - pzW;
            const d2 = dx * dx + dy * dy + dz * dz;
            const d2c = Math.max(d2, l.visOrMinD2);
            const invD = 1 / Math.sqrt(d2c);
            lx = dx * invD;
            ly = dy * invD;
            lz = dz * invD;
            const r2 = d2 * l.invRangeSq;
            const win = Math.max(1 - r2 * r2, 0);
            let atten = (win * win) / d2c;
            if (l.type === 2) {
              const cosA = -(l.spotDir.x * lx + l.spotDir.y * ly + l.spotDir.z * lz);
              const st = Math.min(1, Math.max(0, cosA * l.spotScale + l.spotOffset));
              atten *= st * st;
            }
            lscale = atten * l.intensity;
          }
          if (!(lscale > 0)) continue;
          const NdotL = nx * lx + ny * ly + nz * lz;
          if (!(NdotL > 1e-6)) continue;
          let hx = vx + lx;
          let hy = vy + ly;
          let hz = vz + lz;
          const hl2 = hx * hx + hy * hy + hz * hz;
          if (!(hl2 > 1e-12)) continue;
          const ih = 1 / Math.sqrt(hl2);
          hx *= ih;
          hy *= ih;
          hz *= ih;
          const NdotH = Math.max(nx * hx + ny * hy + nz * hz, 0);
          const VdotH = Math.max(vx * hx + vy * hy + vz * hz, 0);
          const dh = (a2 - 1) * NdotH * NdotH + 1;
          const D = (INV_PI * a2) / (dh * dh);
          const lamL = Math.sqrt(a2 + (1 - a2) * NdotL * NdotL);
          const Vis = 0.5 / Math.max(NdotL * lamV + NdotV * lamL, 1e-6);
          const DV = D * Vis;
          const fh = Math.pow(1 - VdotH, 5);
          const fl = Math.pow(1 - NdotL, 5);
          const dhcc = -0.99 * NdotH * NdotH + 1;
          const Dcc = (INV_PI * 0.01) / (dhcc * dhcc);
          const lamLcc = Math.sqrt(0.01 + 0.99 * NdotL * NdotL);
          const Viscc = 0.5 / Math.max(NdotL * lamVcc + NdotV * lamLcc, 1e-6);
          const ccSpec = Dcc * Viscc * (0.04 + 0.96 * fh) * cc;
          const ccAtten = 1 - (0.04 + 0.96 * Math.max(fv, fl)) * cc;
          const diffS = (1 - fv) * (1 - fl) * INV_PI;
          for (let c = 0; c < 3; c++) {
            const omF0 = 1 - F0[c]!;
            const F = F0[c]! + omF0 * fh;
            const brdf = (DV * F + omF0 * omF0 * diffAlb[c]! * diffS) * ccAtten + ccSpec;
            Lo[c] = Lo[c]! + brdf * NdotL * lscale * l.rgb[c]!;
          }
        }
      }
      out[idx * 4] = Lo[0]!;
      out[idx * 4 + 1] = Lo[1]!;
      out[idx * 4 + 2] = Lo[2]!;
      out[idx * 4 + 3] = 1.0;
    }
  }
  return out;
}

describe("Tiled G-buffer rasterizer and deferred PBR lighting pipeline (4 routines × 3 arches)", () => {
  it("validates, verifies, executes live cases, resolves deps closure, and qualifies xplat across all 4 bundles", () => {
    const catalogRoot = join(ROOT, "catalog");
    for (const item of PIPELINE_BUNDLES) {
      const rootDir = join(ROOT, item.rel);
      const valRoot = validateBundleDir(rootDir);
      assert.equal(valRoot.ok, true, `${item.rel} root validate: ${valRoot.errors.join("; ")}`);

      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const archDir = join(rootDir, arch);
        const valArch = validateBundleDir(archDir);
        assert.equal(valArch.ok, true, `${item.rel}/${arch} validate: ${valArch.errors.join("; ")}`);
        const verArch = verifyCatalogBundle(archDir, true);
        assert.equal(
          verArch.ok,
          true,
          `${item.rel}/${arch} verify: ${verArch.code}: ${verArch.message} at ${String(verArch.offset)}`,
        );
        assert.equal(verArch.cases?.failed ?? 0, 0, `${item.rel}/${arch} cases: ${JSON.stringify(verArch.cases)}`);
        if (arch === "arm64") {
          assert.equal(verArch.cases?.executed ?? 0, item.nativeCases, `${item.rel}/arm64 live cases`);
        } else if (arch === "wasm32") {
          assert.equal(verArch.cases?.executed ?? 0, item.wasmCases, `${item.rel}/wasm32 live cases`);
        }
        // Verify every pinned dep digest in manifest-v3 matches the live catalog entry
        const entry = readCatalogManifestEntry(archDir) as {
          deps?: { deps?: readonly { id: string; version: string; bundle_digest: string }[] };
        };
        for (const dep of entry.deps?.deps ?? []) {
          const [rawArea, depName] = dep.id.split("/");
          assert.ok(rawArea && depName, `dep id format: ${dep.id}`);
          const baseArea = rawArea.replace(/-(arm64|wasm)$/, "");
          const depArchDir = join(catalogRoot, `${baseArea}/${depName}@${dep.version}`, arch);
          const depEntry = readCatalogManifestEntry(depArchDir) as { id: string; bundle_digest: string };
          assert.equal(depEntry.id, dep.id, `${item.rel}/${arch} dep id`);
          assert.equal(depEntry.bundle_digest, dep.bundle_digest, `${item.rel}/${arch} dep digest for ${dep.id}`);
        }
      }

      const qualX64 = qualifyCatalogBundle(join(rootDir, "x86_64"), catalogRoot);
      assert.equal(qualX64.status, "qualified", `${item.rel}/x86_64 xplat: ${qualX64.reason_code}: ${qualX64.reason_message}`);
      assert.deepEqual(qualX64.portable_targets, ["linux-x86_64", "win32-x86_64"]);

      const qualArm = qualifyCatalogBundle(join(rootDir, "arm64"), catalogRoot);
      assert.equal(qualArm.status, "qualified", `${item.rel}/arm64 xplat: ${qualArm.reason_code}: ${qualArm.reason_message}`);
      assert.deepEqual(qualArm.portable_targets, ["linux-aarch64", "darwin-aarch64", "win32-aarch64"]);
    }
  });

  it("renders a multi-tile 32×32 3D scene end-to-end and matches an independent reference deferred PBR renderer", () => {
    const edgeSetup = loadWasmRoutine("catalog/rast/tri_edge_setup@0.0.0", "tri_edge_setup");
    const tileBin = loadWasmRoutine("catalog/rast/tri_tile_bin@0.0.0", "tri_tile_bin");
    const gbufClear = loadWasmRoutine("catalog/rast/gbuf_clear@0.0.0", "gbuf_clear");
    const tileRaster = loadWasmRoutine("catalog/rast/tile_gbuf_raster@0.0.0", "tile_gbuf_raster");
    const deferredPbr = loadWasmRoutine("catalog/shade/deferred_pbr_tile@0.0.0", "deferred_pbr_tile");

    // 32×32 viewport tiled into 2×2 tiles of 16×16 pixels (256 px/tile = 8 KiB G-buffer)
    const W = 32;
    const H = 32;
    const TILE = 16;
    const TILES_X = W / TILE;
    const TILES_Y = H / TILE;

    const tris: readonly SceneTri[] = [
      // 0: large tilted dielectric backdrop spanning all 4 tiles (farther depth ~0.65)
      {
        v0: [2, 2, 0.70],
        v1: [30, 4, 0.65],
        v2: [14, 30, 0.60],
        n0: { x: -0.1, y: 0.1, z: 0.99 },
        n1: { x: 0.1, y: 0.0, z: 0.995 },
        n2: { x: 0.0, y: -0.1, z: 0.995 },
        albedo: [0.75, 0.25, 0.20],
        metallic: 0,
        roughness: 140,
        ao: 240,
        clearcoat: 0,
      },
      // 1: closer metallic facet crossing the tile boundary between (0,0), (1,0), (0,1), (1,1)
      {
        v0: [10, 8, 0.35],
        v1: [24, 12, 0.30],
        v2: [15, 24, 0.32],
        n0: { x: -0.2, y: 0.2, z: 0.96 },
        n1: { x: 0.25, y: 0.1, z: 0.96 },
        n2: { x: 0.0, y: -0.2, z: 0.98 },
        albedo: [0.95, 0.78, 0.30],
        metallic: 255,
        roughness: 64,
        ao: 255,
        clearcoat: 0,
      },
      // 2: clearcoated blue surface in bottom-right tile (1,1)
      {
        v0: [18, 18, 0.45],
        v1: [31, 20, 0.42],
        v2: [22, 31, 0.48],
        n0: { x: 0.0, y: 0.0, z: 1.0 },
        n1: { x: 0.15, y: 0.0, z: 0.988 },
        n2: { x: 0.0, y: -0.15, z: 0.988 },
        albedo: [0.10, 0.30, 0.85],
        metallic: 0,
        roughness: 128,
        ao: 220,
        clearcoat: 255,
      },
      // 3: backfacing (CW) triangle — must be culled by tri_edge_setup & tri_tile_bin
      {
        v0: [4, 4, 0.10],
        v1: [4, 14, 0.10],
        v2: [14, 4, 0.10],
        n0: { x: 0, y: 0, z: 1 },
        n1: { x: 0, y: 0, z: 1 },
        n2: { x: 0, y: 0, z: 1 },
        albedo: [1, 0, 1],
        metallic: 0,
        roughness: 128,
        ao: 255,
        clearcoat: 0,
      },
      // 4: tile-boundary regression triangle with min_x=15.2, min_y=15.2 covering last pixel (15,15) of tile (0,0)
      {
        v0: [15.2, 15.2, 0.20],
        v1: [18.0, 15.2, 0.20],
        v2: [15.2, 18.0, 0.20],
        n0: { x: 0, y: 0, z: 1 },
        n1: { x: 0, y: 0, z: 1 },
        n2: { x: 0, y: 0, z: 1 },
        albedo: [0.20, 0.85, 0.35],
        metallic: 0,
        roughness: 100,
        ao: 255,
        clearcoat: 0,
      },
    ];

    const lights: readonly SceneLight[] = [
      // Directional sun
      {
        type: 0,
        intensity: 1.8,
        visOrMinD2: 1.0,
        invRangeSq: 0,
        posOrDir: { x: 0.36, y: 0.48, z: 0.80 },
        spotScale: 0,
        spotDir: { x: 0, y: 0, z: -1 },
        spotOffset: 0,
        rgb: [1.0, 0.95, 0.85],
      },
      // Windowed point light
      {
        type: 1,
        intensity: 6.0,
        visOrMinD2: 0.0625,
        invRangeSq: 0.04,
        posOrDir: { x: -1.0, y: 1.2, z: 3.5 },
        spotScale: 0,
        spotDir: { x: 0, y: 0, z: 0 },
        spotOffset: 0,
        rgb: [0.4, 0.8, 1.0],
      },
      // Spot light aimed toward the center
      {
        type: 2,
        intensity: 5.0,
        visOrMinD2: 0.0625,
        invRangeSq: 0.02,
        posOrDir: { x: 1.0, y: -0.5, z: 4.0 },
        spotScale: 4.0,
        spotDir: { x: -0.2, y: 0.1, z: -0.9746794 },
        spotOffset: -2.8,
        rgb: [1.0, 0.6, 0.4],
      },
    ];

    const cam: SceneCamera = {
      camPos: { x: 0, y: 0, z: 4.0 },
      zNear: 0.5,
      zFar: 4.5,
      ray0: { x: -0.8, y: 0.8, z: -1.0 },
      rdx: { x: 0.05, y: 0.0, z: 0.0 },
      rdy: { x: 0.0, y: -0.05, z: 0.0 },
      ambRgb: [0.08, 0.09, 0.12],
      skyRgba: [0.15, 0.30, 0.65, 1.0],
    };

    // 1. Run catalog `rast/tri_edge_setup@0.0.0` to build 64B edge records & 128B gbuf_tri_v1 records
    const edgeRecords = new Uint8Array(tris.length * 64);
    const gbufTris = new Uint8Array(tris.length * 128);
    for (let i = 0; i < tris.length; i++) {
      const t = tris[i]!;
      const dv = new DataView(edgeSetup.memory.buffer);
      const inOff = 256;
      const outOff = 512;
      dv.setFloat32(inOff + 0, t.v0[0], true);
      dv.setFloat32(inOff + 4, t.v0[1], true);
      dv.setFloat32(inOff + 8, t.v1[0], true);
      dv.setFloat32(inOff + 12, t.v1[1], true);
      dv.setFloat32(inOff + 16, t.v2[0], true);
      dv.setFloat32(inOff + 20, t.v2[1], true);
      const setupRc = edgeSetup.fn(outOff, inOff);
      assert.equal(setupRc, i === 3 ? 0 : 1, `tri ${String(i)} edge setup status`);
      const rec = new Uint8Array(edgeSetup.memory.buffer, outOff, 64);
      edgeRecords.set(rec, i * 64);

      const gdv = new DataView(gbufTris.buffer, i * 128, 128);
      // gbuf_tri_v1: v0 (+0..39), v1 (+40..79), v2 (+80..119), [material_u32, pad] (+120..127)
      const verts: readonly (readonly [readonly [number, number, number], Vec3])[] = [
        [t.v0, t.n0],
        [t.v1, t.n1],
        [t.v2, t.n2],
      ];
      for (let vi = 0; vi < 3; vi++) {
        const base = vi * 40;
        const [vp, vn] = verts[vi]!;
        gdv.setFloat32(base + 0, vp[0], true);
        gdv.setFloat32(base + 4, vp[1], true);
        gdv.setFloat32(base + 8, vp[2], true);
        gdv.setFloat32(base + 12, 1.0, true); // inv_w = 1.0
        gdv.setFloat32(base + 16, vn.x, true);
        gdv.setFloat32(base + 20, vn.y, true);
        gdv.setFloat32(base + 24, vn.z, true);
        gdv.setFloat32(base + 28, t.albedo[0], true);
        gdv.setFloat32(base + 32, t.albedo[1], true);
        gdv.setFloat32(base + 36, t.albedo[2], true);
      }
      gdv.setUint32(120, packMaterial(t.metallic, t.roughness, t.ao, t.clearcoat), true);
      gdv.setUint32(124, 0, true);
    }

    // 2. Run `rast/tri_tile_bin@0.0.0`
    const binsOff = 1024;
    const edgesOff = 4096;
    new Uint8Array(tileBin.memory.buffer, edgesOff, edgeRecords.length).set(edgeRecords);
    const totalRefs = tileBin.fn(binsOff, edgesOff, tris.length, TILES_X, TILES_Y, TILE);
    assert.ok(totalRefs >= 5, `expected triangles binned across multiple tiles, got ${String(totalRefs)}`);
    const binsSnapshot = new Uint8Array(TILES_X * TILES_Y * 128);
    binsSnapshot.set(new Uint8Array(tileBin.memory.buffer, binsOff, binsSnapshot.length));
    // Verify tile (0,0) contains tris 0, 1, and boundary tri 4 (not culled tri 3 or bottom-right-only tri 2)
    const tile00Count = new DataView(binsSnapshot.buffer).getUint32(0, true);
    assert.equal(tile00Count, 3, "tile (0,0) should contain tris 0, 1, and boundary tri 4");

    // 3. Per-tile G-buffer clear -> raster -> deferred PBR shade, stitch into 32×32 image
    const stitched = new Float32Array(W * H * 4);
    const packedLights = new Uint8Array(lights.length * 64);
    for (let i = 0; i < lights.length; i++) packedLights.set(packLightRecord(lights[i]!), i * 64);

    let totalRasterWrites = 0;
    let totalShadedPixels = 0;
    for (let ty = 0; ty < TILES_Y; ty++) {
      for (let tx = 0; tx < TILES_X; tx++) {
        const tilePixels = TILE * TILE;
        const tileIdx = ty * TILES_X + tx;
        const binBytes = binsSnapshot.subarray(tileIdx * 128, (tileIdx + 1) * 128);

        // 3a. Clear G-buffer
        const gbufOff = 1024;
        const cleared = gbufClear.fn(gbufOff, tilePixels);
        assert.equal(cleared, tilePixels);
        const tileGbuf = new Uint8Array(tilePixels * 32);
        tileGbuf.set(new Uint8Array(gbufClear.memory.buffer, gbufOff, tileGbuf.length));

        // 3b. Rasterize binned triangles into tile G-buffer
        const rGbufOff = 1024;
        const rBinOff = 16384;
        const rTrisOff = 16640;
        const rCfgOff = 24576;
        new Uint8Array(tileRaster.memory.buffer, rGbufOff, tileGbuf.length).set(tileGbuf);
        new Uint8Array(tileRaster.memory.buffer, rBinOff, 128).set(binBytes);
        new Uint8Array(tileRaster.memory.buffer, rTrisOff, gbufTris.length).set(gbufTris);
        const rCfgDv = new DataView(tileRaster.memory.buffer, rCfgOff, 16);
        rCfgDv.setUint32(0, tx * TILE, true);
        rCfgDv.setUint32(4, ty * TILE, true);
        rCfgDv.setUint32(8, TILE, true);
        rCfgDv.setUint32(12, TILE, true);
        const writes = tileRaster.fn(rGbufOff, rBinOff, rTrisOff, rCfgOff, tilePixels, tris.length);
        assert.ok(writes >= 0);
        totalRasterWrites += writes;
        tileGbuf.set(new Uint8Array(tileRaster.memory.buffer, rGbufOff, tileGbuf.length));

        // 3c. Deferred PBR lighting pass
        const pOutOff = 256;
        const pGbufOff = 8192;
        const pLightsOff = 24576;
        const pCfgOff = 32768;
        new Uint8Array(deferredPbr.memory.buffer, pGbufOff, tileGbuf.length).set(tileGbuf);
        new Uint8Array(deferredPbr.memory.buffer, pLightsOff, packedLights.length).set(packedLights);
        const passCfg = packPassCfg(cam, tx * TILE, ty * TILE, TILE, TILE);
        new Uint8Array(deferredPbr.memory.buffer, pCfgOff, passCfg.length).set(passCfg);
        const shaded = deferredPbr.fn(pOutOff, pGbufOff, pLightsOff, pCfgOff, tilePixels, lights.length);
        assert.ok(shaded >= 0 && shaded <= tilePixels);
        totalShadedPixels += shaded;

        const tileOut = new Float32Array(deferredPbr.memory.buffer, pOutOff, tilePixels * 4);
        for (let ly = 0; ly < TILE; ly++) {
          for (let lx = 0; lx < TILE; lx++) {
            const srcBase = (ly * TILE + lx) * 4;
            const dstBase = ((ty * TILE + ly) * W + (tx * TILE + lx)) * 4;
            for (let c = 0; c < 4; c++) stitched[dstBase + c] = tileOut[srcBase + c]!;
          }
        }
      }
    }

    assert.ok(totalRasterWrites > 250, `expected >250 rasterized G-buffer writes, got ${String(totalRasterWrites)}`);
    assert.ok(totalShadedPixels > 250 && totalShadedPixels < W * H, `expected mixed sky and shaded pixels, got ${String(totalShadedPixels)}`);

    // 4. Compare all 1,024 RGBA32F pixels (4,096 floats) against the independent f64 reference renderer
    const ref = renderReferenceDeferred3D(W, H, tris, lights, cam);
    let maxAbsErr = 0;
    let maxRelErr = 0;
    for (let i = 0; i < ref.length; i++) {
      const err = Math.abs(stitched[i]! - ref[i]!);
      const rel = err / Math.max(1.0, Math.abs(ref[i]!));
      if (err > maxAbsErr) maxAbsErr = err;
      if (rel > maxRelErr) maxRelErr = rel;
    }
    assert.ok(maxAbsErr < 2e-3, `max abs RGBA32F error vs independent f64 reference was ${String(maxAbsErr)}`);
    assert.ok(maxRelErr < 5e-4, `max rel RGBA32F error vs independent f64 reference was ${String(maxRelErr)}`);
  });

  it("cross-checks shade/deferred_pbr_tile against live catalog shade/brdf_ggx_eval and shade/light_*_eval", () => {
    const deferredPbr = loadWasmRoutine("catalog/shade/deferred_pbr_tile@0.0.0", "deferred_pbr_tile");
    const brdfEval = loadWasmRoutine("catalog/shade/brdf_ggx_eval@0.0.0", "brdf_ggx_eval");
    const dirEval = loadWasmRoutine("catalog/shade/light_dir_eval@0.0.0", "light_dir_eval");
    const ptEval = loadWasmRoutine("catalog/shade/light_point_eval@0.0.0", "light_point_eval");
    const spotEval = loadWasmRoutine("catalog/shade/light_spot_eval@0.0.0", "light_spot_eval");

    // Single pixel at P = (0, 0, 2), V = (0, 0, 1), N = (0, 0, 1), ambient = 0
    const cam: SceneCamera = {
      camPos: { x: 0, y: 0, z: 4 },
      zNear: 0,
      zFar: 4,
      ray0: { x: 0, y: 0, z: -1 },
      rdx: { x: 0, y: 0, z: 0 },
      rdy: { x: 0, y: 0, z: 0 },
      ambRgb: [0, 0, 0],
      skyRgba: [0, 0, 0, 1],
    };
    const alb: readonly [number, number, number] = [0.7, 0.4, 0.25];
    const metU8 = 51; // 0.2
    const roughU8 = 102; // 0.4
    const ccU8 = 128; // ~0.50196
    const met = metU8 / 255;
    const rough = roughU8 / 255;
    const cc = ccU8 / 255;

    const lights: readonly SceneLight[] = [
      {
        type: 0, intensity: 1.5, visOrMinD2: 1.0, invRangeSq: 0,
        posOrDir: { x: 0.6, y: 0.0, z: 0.8 }, spotScale: 0, spotDir: { x: 0, y: 0, z: -1 }, spotOffset: 0,
        rgb: [1.0, 0.9, 0.8],
      },
      {
        type: 1, intensity: 4.0, visOrMinD2: 0.0625, invRangeSq: 0.0625,
        posOrDir: { x: 0.0, y: 1.0, z: 4.0 }, spotScale: 0, spotDir: { x: 0, y: 0, z: 0 }, spotOffset: 0,
        rgb: [0.5, 0.8, 1.0],
      },
      {
        type: 2, intensity: 5.0, visOrMinD2: 0.0625, invRangeSq: 0.04,
        posOrDir: { x: 0.0, y: 0.0, z: 4.0 }, spotScale: 2.5, spotDir: { x: 0, y: 0, z: -1 }, spotOffset: -1.5,
        rgb: [0.9, 0.5, 0.7],
      },
    ];

    // Evaluate via our deferred_pbr_tile
    const gdv = new DataView(deferredPbr.memory.buffer, 1024, 32);
    gdv.setFloat32(0, 0.5, true);
    gdv.setFloat32(4, 0, true);
    gdv.setFloat32(8, 0, true);
    gdv.setFloat32(12, 1, true);
    gdv.setFloat32(16, alb[0], true);
    gdv.setFloat32(20, alb[1], true);
    gdv.setFloat32(24, alb[2], true);
    gdv.setUint32(28, packMaterial(metU8, roughU8, 255, ccU8), true);
    for (let i = 0; i < lights.length; i++) {
      new Uint8Array(deferredPbr.memory.buffer, 2048 + i * 64, 64).set(packLightRecord(lights[i]!));
    }
    new Uint8Array(deferredPbr.memory.buffer, 4096, 112).set(packPassCfg(cam, 0, 0, 1, 1));
    assert.equal(deferredPbr.fn(256, 1024, 2048, 4096, 1, lights.length), 1);
    const outDef = new Float32Array(deferredPbr.memory.buffer, 256, 4);

    // Evaluate the exact same 3 lights by calling live catalog `light_*_eval` + `brdf_ggx_eval`
    const composed = [0, 0, 0];
    const diffAlb = [alb[0] * (1 - met), alb[1] * (1 - met), alb[2] * (1 - met)];
    const F0 = [
      0.04 * (1 - met) + alb[0] * met,
      0.04 * (1 - met) + alb[1] * met,
      0.04 * (1 - met) + alb[2] * met,
    ];
    for (const l of lights) {
      let lx = 0;
      let ly = 0;
      let lz = 0;
      let er = 0;
      let eg = 0;
      let eb = 0;
      if (l.type === 0) {
        const dv = new DataView(dirEval.memory.buffer);
        // [N.xyz, pad, L.xyz, vis, color.rgb, intensity]
        dv.setFloat32(0, 0, true); dv.setFloat32(4, 0, true); dv.setFloat32(8, 1, true); dv.setFloat32(12, 0, true);
        dv.setFloat32(16, l.posOrDir.x, true); dv.setFloat32(20, l.posOrDir.y, true); dv.setFloat32(24, l.posOrDir.z, true);
        dv.setFloat32(28, l.visOrMinD2, true);
        dv.setFloat32(32, l.rgb[0], true); dv.setFloat32(36, l.rgb[1], true); dv.setFloat32(40, l.rgb[2], true);
        dv.setFloat32(44, l.intensity, true);
        dirEval.fn(64, 0);
        er = dv.getFloat32(64, true); eg = dv.getFloat32(68, true); eb = dv.getFloat32(72, true);
        lx = l.posOrDir.x; ly = l.posOrDir.y; lz = l.posOrDir.z;
      } else if (l.type === 1) {
        const dv = new DataView(ptEval.memory.buffer);
        // [P.xyz, pad, N.xyz, min_d2, Lp.xyz, inv_range_sq, color.rgb, intensity]
        dv.setFloat32(0, 0, true); dv.setFloat32(4, 0, true); dv.setFloat32(8, 2, true); dv.setFloat32(12, 0, true);
        dv.setFloat32(16, 0, true); dv.setFloat32(20, 0, true); dv.setFloat32(24, 1, true); dv.setFloat32(28, l.visOrMinD2, true);
        dv.setFloat32(32, l.posOrDir.x, true); dv.setFloat32(36, l.posOrDir.y, true); dv.setFloat32(40, l.posOrDir.z, true);
        dv.setFloat32(44, l.invRangeSq, true);
        dv.setFloat32(48, l.rgb[0], true); dv.setFloat32(52, l.rgb[1], true); dv.setFloat32(56, l.rgb[2], true);
        dv.setFloat32(60, l.intensity, true);
        ptEval.fn(64, 0);
        er = dv.getFloat32(64, true); eg = dv.getFloat32(68, true); eb = dv.getFloat32(72, true);
        const dx = l.posOrDir.x; const dy = l.posOrDir.y; const dz = l.posOrDir.z - 2;
        const invD = 1 / Math.sqrt(Math.max(dx * dx + dy * dy + dz * dz, l.visOrMinD2));
        lx = dx * invD; ly = dy * invD; lz = dz * invD;
      } else {
        const dv = new DataView(spotEval.memory.buffer);
        // [P.xyz, min_d2, N.xyz, inv_range_sq, Lp.xyz, spot_scale, D.xyz, spot_offset, color.rgb, intensity]
        dv.setFloat32(0, 0, true); dv.setFloat32(4, 0, true); dv.setFloat32(8, 2, true); dv.setFloat32(12, l.visOrMinD2, true);
        dv.setFloat32(16, 0, true); dv.setFloat32(20, 0, true); dv.setFloat32(24, 1, true); dv.setFloat32(28, l.invRangeSq, true);
        dv.setFloat32(32, l.posOrDir.x, true); dv.setFloat32(36, l.posOrDir.y, true); dv.setFloat32(40, l.posOrDir.z, true);
        dv.setFloat32(44, l.spotScale, true);
        dv.setFloat32(48, l.spotDir.x, true); dv.setFloat32(52, l.spotDir.y, true); dv.setFloat32(56, l.spotDir.z, true);
        dv.setFloat32(60, l.spotOffset, true);
        dv.setFloat32(64, l.rgb[0], true); dv.setFloat32(68, l.rgb[1], true); dv.setFloat32(72, l.rgb[2], true);
        dv.setFloat32(76, l.intensity, true);
        spotEval.fn(96, 0);
        er = dv.getFloat32(96, true); eg = dv.getFloat32(100, true); eb = dv.getFloat32(104, true);
        const dx = l.posOrDir.x; const dy = l.posOrDir.y; const dz = l.posOrDir.z - 2;
        const invD = 1 / Math.sqrt(Math.max(dx * dx + dy * dy + dz * dz, l.visOrMinD2));
        lx = dx * invD; ly = dy * invD; lz = dz * invD;
      }

      const bdv = new DataView(brdfEval.memory.buffer);
      // mat (48B at 0): [diff_albedo.rgb, 0, F0.rgb, 0, alpha_x, alpha_y, clearcoat, cc_alpha]
      const alpha = Math.max(rough * rough, 0.001);
      bdv.setFloat32(0, diffAlb[0]!, true); bdv.setFloat32(4, diffAlb[1]!, true); bdv.setFloat32(8, diffAlb[2]!, true); bdv.setFloat32(12, 0, true);
      bdv.setFloat32(16, F0[0]!, true); bdv.setFloat32(20, F0[1]!, true); bdv.setFloat32(24, F0[2]!, true); bdv.setFloat32(28, 0, true);
      bdv.setFloat32(32, alpha, true); bdv.setFloat32(36, alpha, true); bdv.setFloat32(40, cc, true); bdv.setFloat32(44, 0.1, true);
      // V at 48, L at 64, N at 80, T at 96; out at 112
      bdv.setFloat32(48, 0, true); bdv.setFloat32(52, 0, true); bdv.setFloat32(56, 1, true); bdv.setFloat32(60, 0, true);
      bdv.setFloat32(64, lx, true); bdv.setFloat32(68, ly, true); bdv.setFloat32(72, lz, true); bdv.setFloat32(76, 0, true);
      bdv.setFloat32(80, 0, true); bdv.setFloat32(84, 0, true); bdv.setFloat32(88, 1, true); bdv.setFloat32(92, 0, true);
      bdv.setFloat32(96, 1, true); bdv.setFloat32(100, 0, true); bdv.setFloat32(104, 0, true); bdv.setFloat32(108, 0, true);
      brdfEval.fn(112, 0, 48, 64, 80, 96);
      const brdfR = bdv.getFloat32(112, true);
      const brdfG = bdv.getFloat32(116, true);
      const brdfB = bdv.getFloat32(120, true);
      // Both `brdf_ggx_eval` (`f * NdotL`) and `light_*_eval` (`rgb * intensity * atten * NdotL`)
      // include one factor of `NdotL`, so divide out one `NdotL` when composing them.
      const invNdotL = 1 / lz;
      composed[0] = composed[0]! + brdfR * er * invNdotL;
      composed[1] = composed[1]! + brdfG * eg * invNdotL;
      composed[2] = composed[2]! + brdfB * eb * invNdotL;
    }

    for (let c = 0; c < 3; c++) {
      assert.ok(
        Math.abs(outDef[c]! - composed[c]!) < 1e-5,
        `channel ${String(c)}: deferred_pbr_tile=${String(outDef[c])} vs composed catalog shade/*=${String(composed[c])}`,
      );
    }
    assert.equal(outDef[3], 1.0);
  });

  it("saturates tile bin overflow cleanly at 60 triangles without writing past the 128-byte bin", () => {
    const edgeSetup = loadWasmRoutine("catalog/rast/tri_edge_setup@0.0.0", "tri_edge_setup");
    const tileBin = loadWasmRoutine("catalog/rast/tri_tile_bin@0.0.0", "tri_tile_bin");
    const dv = new DataView(edgeSetup.memory.buffer);
    dv.setFloat32(256, 1, true); dv.setFloat32(260, 1, true); dv.setFloat32(264, 0.5, true);
    dv.setFloat32(268, 12, true); dv.setFloat32(272, 1, true); dv.setFloat32(276, 0.5, true);
    dv.setFloat32(280, 1, true); dv.setFloat32(284, 12, true); dv.setFloat32(288, 0.5, true);
    assert.equal(edgeSetup.fn(512, 256), 1);
    const singleEdge = new Uint8Array(edgeSetup.memory.buffer, 512, 64);

    const nTris = 64;
    const binsOff = 1024;
    const edgesOff = 4096;
    const sentinelOff = binsOff + 128;
    new DataView(tileBin.memory.buffer).setUint32(sentinelOff, 0xdeadbeef, true);
    for (let i = 0; i < nTris; i++) {
      new Uint8Array(tileBin.memory.buffer, edgesOff + i * 64, 64).set(singleEdge);
    }
    const refs = tileBin.fn(binsOff, edgesOff, nTris, 1, 1, 16);
    assert.equal(refs, 60);
    const bdv = new DataView(tileBin.memory.buffer, binsOff, 128);
    assert.equal(bdv.getUint32(0, true), 60);
    assert.equal(bdv.getUint32(4, true), 4);
    assert.equal(bdv.getUint16(8, true), 0);
    assert.equal(bdv.getUint16(8 + 59 * 2, true), 59);
    assert.equal(new DataView(tileBin.memory.buffer).getUint32(sentinelOff, true), 0xdeadbeef);
  });

  it("negative: fails closed on shrunk contract spans, tampered code bytes, and out-of-range wasm arguments", () => {
    {
      const dir = join(ROOT, "catalog/rast/gbuf_clear@0.0.0/x86_64");
      const hex = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
      assert.equal(hex.ok, true);
      if (!hex.ok) return;
      const shrunk = readCatalogContract<RoutineContract>(dir);
      (shrunk.abi.params[0] as unknown as { span_bytes: unknown }).span_bytes = { op: "const", value: 16 };
      const res = verifyContractBytes(shrunk, hex.bytes);
      assert.equal(res.ok, false);
      assert.equal(res.code, "illegal-memory-access");
    }
    {
      const dir = join(ROOT, "catalog/shade/deferred_pbr_tile@0.0.0/arm64");
      const hex = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
      assert.equal(hex.ok, true);
      if (!hex.ok) return;
      const shrunk = readCatalogContract<RoutineContract>(dir);
      (shrunk.abi.params[3] as unknown as { span_bytes: unknown }).span_bytes = { op: "const", value: 64 };
      const res = verifyContractBytes(shrunk, hex.bytes);
      assert.equal(res.ok, false);
      assert.equal(res.code, "illegal-memory-access");
    }
    {
      const dir = join(ROOT, "catalog/rast/tile_gbuf_raster@0.0.0/x86_64");
      const hex = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
      assert.equal(hex.ok, true);
      if (!hex.ok) return;
      const contract = readCatalogContract<RoutineContract>(dir);
      const bad = [...hex.bytes];
      bad[0] = (bad[0] ?? 0) ^ 0xff;
      assert.equal(verifyContractBytes(contract, bad).ok, false);
    }
    {
      const clear = loadWasmRoutine("catalog/rast/gbuf_clear@0.0.0", "gbuf_clear");
      assert.equal(clear.fn(256, 2049), -1);
      assert.equal(clear.fn(65536, 1), -1);
      const binner = loadWasmRoutine("catalog/rast/tri_tile_bin@0.0.0", "tri_tile_bin");
      assert.equal(binner.fn(256, 4096, 257, 1, 1, 16), -1);
      assert.equal(binner.fn(256, 4096, 1, 0, 1, 16), -1);
      const raster = loadWasmRoutine("catalog/rast/tile_gbuf_raster@0.0.0", "tile_gbuf_raster");
      assert.equal(raster.fn(256, 4096, 8192, 16384, 1025, 1), -1);
      const pbr = loadWasmRoutine("catalog/shade/deferred_pbr_tile@0.0.0", "deferred_pbr_tile");
      assert.equal(pbr.fn(256, 1024, 2048, 4096, 1025, 1), -1);
      assert.equal(pbr.fn(256, 1024, 2048, 4096, 4, 33), -1);
    }
  });
});
