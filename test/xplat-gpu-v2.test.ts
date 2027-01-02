import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import {
  GPU_BACKEND_KIND,
  GPU_BUF_USAGE,
  GPU_BUILTIN_PIPE,
  GPU_CMD,
  GPU_CMD_STREAM_MAGIC,
  GPU_CMD_STREAM_V2_MAGIC,
  GPU_CMD_V2,
  GPU_INDEX_FMT,
  GPU_LIMITS,
  GPU_LIMITS_V2,
  GPU_PIPE_KIND,
  GPU_SAMPLER_FLAGS,
  GPU_TEX_FMT,
  GPU_V1_SEMANTICS_REV,
  GPU_V2_SEMANTICS_REV,
  GpuCommandStreamBuilder,
  GpuNullBackend,
  computeGpuV1ExtensionDigest,
  computeGpuV2PixelBudget,
  computeGpuV2StreamDigest,
  replayHeadlessAppV2,
  runHeadlessAppV2,
  slotOffset,
  validateGpuCommandStream,
  type GpuShadowResource,
} from "../src/xplat/index.ts";

const ROOT = resolve(import.meta.dirname, "..");

function runCli(args: readonly string[]): { readonly status: number; readonly stdout: string; readonly stderr: string } {
  const zeroBin = process.env["ZERO_BIN"];
  const res =
    zeroBin !== undefined && zeroBin.length > 0
      ? spawnSync(resolve(ROOT, zeroBin), args, { cwd: ROOT, encoding: "utf8" })
      : spawnSync(process.execPath, [join(ROOT, "src", "cli.ts"), ...args], { cwd: ROOT, encoding: "utf8" });
  return { status: res.status ?? -1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

function u16Bytes(vals: readonly number[]): Uint8Array {
  const out = new Uint8Array(vals.length * 2);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < vals.length; i++) dv.setUint16(i * 2, vals[i]! & 0xffff, true);
  return out;
}

function u32Bytes(vals: readonly number[]): Uint8Array {
  const out = new Uint8Array(vals.length * 4);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < vals.length; i++) dv.setUint32(i * 4, vals[i]! >>> 0, true);
  return out;
}

function arm64Le(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i]! >>> 0;
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

function arm64Bl(fromOff: number, targetOff: number): number {
  const imm26 = ((targetOff - fromOff) >> 2) & 0x03ffffff;
  return (0x94000000 | imm26) >>> 0;
}

test("ZLGPU2 is strictly additive: ZLGPU1 constants/digests stay unchanged and ZLGPU1 rejects all v2 opcodes", () => {
  assert.equal(GPU_CMD_STREAM_MAGIC, "ZLGPU1\0\0");
  assert.equal(GPU_CMD_STREAM_V2_MAGIC, "ZLGPU2\0\0");
  assert.equal(Object.keys(GPU_CMD).length, 11);
  assert.equal(GPU_LIMITS.MAX_PIXEL_WORK_PER_SUBMIT, 16 * 1024 * 1024);
  assert.equal(GPU_CMD_V2.BIND_INDEX_BUFFER, 12);
  assert.equal(GPU_CMD_V2.DRAW_INDEXED, 13);
  assert.equal(GPU_CMD_V2.BIND_UNIFORM_BUFFER, 14);
  assert.equal(GPU_CMD_V2.UPLOAD_TEXTURE_2D, 15);
  assert.equal(GPU_CMD_V2.BIND_TEXTURE_2D, 16);
  assert.match(computeGpuV1ExtensionDigest(), /^sha256:[0-9a-f]{64}$/);
  assert.match(GPU_V1_SEMANTICS_REV, /^sha256:[0-9a-f]{64}$/);
  assert.match(computeGpuV2StreamDigest(), /^sha256:[0-9a-f]{64}$/);
  assert.match(GPU_V2_SEMANTICS_REV, /^sha256:[0-9a-f]{64}$/);
  assert.notEqual(computeGpuV2StreamDigest(), computeGpuV1ExtensionDigest());

  // Every ZLGPU2 opcode emitted inside a ZLGPU1 stream MUST fail closed with gpu-cmd-unknown-opcode!
  const gpu = new GpuNullBackend(16, 16);
  const setup = new GpuCommandStreamBuilder(1)
    .createBuffer(1, 64, GPU_BUF_USAGE.INDEX | GPU_BUF_USAGE.UNIFORM)
    .createTexture2D(2, 4, 4, GPU_TEX_FMT.RGBA8_UNORM)
    .build();
  assert.equal(gpu.submit(setup).ok, true);

  const v1RejectsV2: readonly { readonly name: string; readonly stream: Uint8Array }[] = [
    {
      name: "ZLGPU1 rejects BIND_INDEX_BUFFER",
      stream: new GpuCommandStreamBuilder(1).beginPass(0, 0).bindIndexBuffer(1, 0, GPU_INDEX_FMT.U16).endPass().build(),
    },
    {
      name: "ZLGPU1 rejects DRAW_INDEXED",
      stream: new GpuCommandStreamBuilder(1)
        .beginPass(0, 0)
        .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
        .drawIndexed(3, 1, 0, 0, 0)
        .endPass()
        .build(),
    },
    {
      name: "ZLGPU1 rejects BIND_UNIFORM_BUFFER",
      stream: new GpuCommandStreamBuilder(1).beginPass(0, 0).bindUniformBuffer(0, 1, 0, 16).endPass().build(),
    },
    {
      name: "ZLGPU1 rejects UPLOAD_TEXTURE_2D",
      stream: new GpuCommandStreamBuilder(1).uploadTexture2D(2, 0, 0, 1, 1, new Uint8Array([1, 2, 3, 4])).build(),
    },
    {
      name: "ZLGPU1 rejects BIND_TEXTURE_2D",
      stream: new GpuCommandStreamBuilder(1).beginPass(0, 0).bindTexture2D(0, 2, 0).endPass().build(),
    },
  ];
  for (const c of v1RejectsV2) {
    const r = gpu.submit(c.stream);
    assert.equal(r.ok, false, c.name);
    if (!r.ok) assert.equal(r.code, "gpu-cmd-unknown-opcode", c.name);
  }

  // Explicit allowV2: false rejects ZLGPU2 streams fail-closed.
  const v2Empty = GpuCommandStreamBuilder.v2().presentSwapchain(0).build();
  const rDisallowed = validateGpuCommandStream(v2Empty, new Map(), 0, { allowV2: false });
  assert.equal(rDisallowed.ok, false);
  if (!rDisallowed.ok) assert.equal(rDisallowed.code, "gpu-stream-version-unsupported");
});

test("ZLGPU2 positive corpus: indexed U16/U32 draws, UBO slices, full/sub-rect texture upload, texture bind, and RTT sampling", () => {
  const texPixels = new Uint8Array(4 * 4 * 4);
  for (let i = 0; i < texPixels.length; i++) texPixels[i] = (i * 13 + 7) & 0xff;
  const subPatch = new Uint8Array([
    0xaa, 0xbb, 0xcc, 0xff, 0x11, 0x22, 0x33, 0xff,
    0x44, 0x55, 0x66, 0xff, 0x77, 0x88, 0x99, 0xff,
  ]);
  const uboDataA = u32Bytes([0x11223344, 0, 0, 0, 0x55667788, 0, 0, 0]);
  const uboDataB = u32Bytes([0x99aabbcc, 0, 0, 0, 0x55667788, 0, 0, 0]);

  const buildScene = (uboData: Uint8Array, patchPixels: Uint8Array, idxVals: readonly number[]): Uint8Array =>
    GpuCommandStreamBuilder.v2()
      .createBuffer(1, 128, GPU_BUF_USAGE.VERTEX) // 8 vertices at stride 16
      .createBuffer(2, 16, GPU_BUF_USAGE.INDEX) // U16 indices
      .uploadBuffer(2, 0, u16Bytes(idxVals))
      .createBuffer(3, 16, GPU_BUF_USAGE.INDEX) // U32 indices
      .uploadBuffer(3, 0, u32Bytes([0, 1, 2, 3]))
      .createBuffer(4, 64, GPU_BUF_USAGE.UNIFORM)
      .uploadBuffer(4, 0, uboData)
      .createTexture2D(5, 4, 4, GPU_TEX_FMT.RGBA8_UNORM)
      .uploadTexture2D(5, 0, 0, 4, 4, texPixels)
      .uploadTexture2D(5, 1, 1, 2, 2, patchPixels)
      .createTexture2D(6, 8, 8, GPU_TEX_FMT.BGRA8_UNORM_SRGB) // offscreen RTT
      // Pass 1: indexed U16 + UBO slot 0 + sampled texture 5 -> offscreen RTT 6
      .beginPass(6, 0xff102030)
      .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
      .bindVertexBuffer(0, 1, 0, 16)
      .bindIndexBuffer(2, 0, GPU_INDEX_FMT.U16)
      .bindUniformBuffer(0, 4, 0, 16)
      .bindTexture2D(0, 5, GPU_SAMPLER_FLAGS.FILTER_LINEAR | GPU_SAMPLER_FLAGS.ADDRESS_REPEAT)
      .drawIndexed(3, 1, 1, 2, 0) // reads indices [1..3], baseVertex=2, max vertex < 8
      .endPass()
      // Pass 2: sample RTT 6 from Pass 1 + U32 index buffer + UBO slice at offset 16 -> swapchain 0
      .beginPass(0, 0xff000000)
      .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.OCEAN_WAVE_3D)
      .bindVertexBuffer(0, 1, 0, 16)
      .bindIndexBuffer(3, 0, GPU_INDEX_FMT.U32)
      .bindUniformBuffer(1, 4, 16, 16)
      .bindTexture2D(0, 6, GPU_SAMPLER_FLAGS.FILTER_NEAREST)
      .drawIndexed(3, 2, 0, 1, 1)
      .endPass()
      .presentSwapchain(0)
      .build();

  const sA = buildScene(uboDataA, subPatch, [0, 1, 2, 3, 4, 5]);
  const g1 = new GpuNullBackend(16, 16);
  const g2 = new GpuNullBackend(16, 16);
  const r1 = g1.submit(sA);
  const r2 = g2.submit(sA);
  assert.equal(r1.ok, true, r1.ok ? "" : r1.message);
  assert.equal(r2.ok, true, r2.ok ? "" : r2.message);
  if (!r1.ok || !r2.ok) return;

  assert.equal(r1.summary.streamVersion, 2);
  assert.equal(r1.summary.drawCount, 2);
  assert.equal(r1.summary.indexedDrawCount, 2);
  assert.equal(r1.summary.passCount, 2);
  assert.equal(r1.summary.presentCount, 1);
  assert.equal(r1.swapchainSha256, r2.swapchainSha256, "ZLGPU2 rendering must be deterministic");

  // Sub-rect texture upload must have written exact bytes at (1,1)..(2,2) while leaving (0,0) intact.
  const tex5 = g1.readbackResource(5);
  assert.ok(tex5 !== null);
  assert.deepEqual(Array.from(tex5.subarray(0, 4)), Array.from(texPixels.subarray(0, 4)));
  const row1Col1 = (1 * 4 + 1) * 4;
  assert.deepEqual(Array.from(tex5.subarray(row1Col1, row1Col1 + 8)), Array.from(subPatch.subarray(0, 8)));
  const row2Col1 = (2 * 4 + 1) * 4;
  assert.deepEqual(Array.from(tex5.subarray(row2Col1, row2Col1 + 8)), Array.from(subPatch.subarray(8, 16)));

  // Sensitivity checks: mutating UBO data, texture sub-rect texels, or index values changes rendered output.
  const gUbo = new GpuNullBackend(16, 16);
  const rUbo = gUbo.submit(buildScene(uboDataB, subPatch, [0, 1, 2, 3, 4, 5]));
  assert.equal(rUbo.ok, true);
  if (rUbo.ok) assert.notEqual(rUbo.swapchainSha256, r1.swapchainSha256, "UBO change must affect rendered output");

  const altPatch = subPatch.slice();
  altPatch[0] = (altPatch[0]! ^ 0xff) & 0xff;
  const gTex = new GpuNullBackend(16, 16);
  const rTex = gTex.submit(buildScene(uboDataA, altPatch, [0, 1, 2, 3, 4, 5]));
  assert.equal(rTex.ok, true);
  if (rTex.ok) assert.notEqual(rTex.swapchainSha256, r1.swapchainSha256, "texture texel change must affect rendered output");

  const gIdx = new GpuNullBackend(16, 16);
  const rIdx = gIdx.submit(buildScene(uboDataA, subPatch, [0, 4, 2, 3, 4, 5]));
  assert.equal(rIdx.ok, true);
  if (rIdx.ok) assert.notEqual(rIdx.swapchainSha256, r1.swapchainSha256, "index buffer change must affect rendered output");
});

test("ZLGPU2 backend-scaled pixel budget supports multi-pass 4K framebuffers while enforcing strict per-backend ceilings", () => {
  const W4K = 3840;
  const H4K = 2160;
  const PX4K = W4K * H4K; // 8,294,400

  assert.equal(computeGpuV2PixelBudget(GPU_BACKEND_KIND.NULL, 64, 64), GPU_LIMITS_V2.NULL_BASE_PIXEL_WORK_PER_SUBMIT);
  assert.equal(computeGpuV2PixelBudget(GPU_BACKEND_KIND.NULL, W4K, H4K), PX4K * GPU_LIMITS_V2.NULL_PIXEL_WORK_TARGET_SCALE);
  assert.equal(computeGpuV2PixelBudget(GPU_BACKEND_KIND.NULL, 4096, 4096), GPU_LIMITS_V2.NULL_MAX_PIXEL_WORK_PER_SUBMIT);
  assert.equal(computeGpuV2PixelBudget(GPU_BACKEND_KIND.HARDWARE, 1920, 1080), GPU_LIMITS_V2.HARDWARE_BASE_PIXEL_WORK_PER_SUBMIT);
  assert.equal(computeGpuV2PixelBudget(GPU_BACKEND_KIND.HARDWARE, W4K, H4K), PX4K * GPU_LIMITS_V2.HARDWARE_PIXEL_WORK_TARGET_SCALE);
  assert.equal(computeGpuV2PixelBudget(GPU_BACKEND_KIND.HARDWARE, 4096, 4096), GPU_LIMITS_V2.HARDWARE_MAX_PIXEL_WORK_PER_SUBMIT);

  const build4KPasses = (version: 1 | 2, clearCount: number): Uint8Array => {
    const b = new GpuCommandStreamBuilder(version);
    for (let i = 0; i < clearCount; i++) {
      b.beginPass(0, 0xff102030 + i).endPass();
    }
    return b.presentSwapchain(0).build();
  };

  // 1. ZLGPU1 stays capped at 16M pixels: 3 clears at 4K (24.88M px) MUST fail closed!
  const v1ThreeClears = validateGpuCommandStream(build4KPasses(1, 3), new Map(), 0, {
    swapchainWidth: W4K,
    swapchainHeight: H4K,
  });
  assert.equal(v1ThreeClears.ok, false);
  if (!v1ThreeClears.ok) assert.equal(v1ThreeClears.code, "gpu-work-budget-exceeded");

  // 2. ZLGPU2 on null backend: 8 full-4K ops (66,355,200 px) PASS; 9 ops (74,649,600 px) FAIL CLOSED!
  const v2Null8 = validateGpuCommandStream(build4KPasses(2, 8), new Map(), 0, {
    backendKind: GPU_BACKEND_KIND.NULL,
    swapchainWidth: W4K,
    swapchainHeight: H4K,
  });
  assert.equal(v2Null8.ok, true, v2Null8.ok ? "" : v2Null8.message);
  if (v2Null8.ok) {
    assert.equal(v2Null8.summary.pixelWork, 8 * PX4K);
    assert.equal(v2Null8.summary.pixelWorkBudget, 8 * PX4K);
  }
  const v2Null9 = validateGpuCommandStream(build4KPasses(2, 9), new Map(), 0, {
    backendKind: GPU_BACKEND_KIND.NULL,
    swapchainWidth: W4K,
    swapchainHeight: H4K,
  });
  assert.equal(v2Null9.ok, false);
  if (!v2Null9.ok) assert.equal(v2Null9.code, "gpu-work-budget-exceeded");

  // 3. ZLGPU2 on hardware backend: 64 full-4K ops (530.8M px <= 512 Mi) PASS; 65 ops (539.1M px) FAIL CLOSED!
  const v2Hw64 = validateGpuCommandStream(build4KPasses(2, 64), new Map(), 0, {
    backendKind: GPU_BACKEND_KIND.HARDWARE,
    swapchainWidth: W4K,
    swapchainHeight: H4K,
  });
  assert.equal(v2Hw64.ok, true, v2Hw64.ok ? "" : v2Hw64.message);
  if (v2Hw64.ok) {
    assert.equal(v2Hw64.summary.pixelWorkBudget, PX4K * GPU_LIMITS_V2.HARDWARE_PIXEL_WORK_TARGET_SCALE);
  }
  const v2Hw65 = validateGpuCommandStream(build4KPasses(2, 65), new Map(), 0, {
    backendKind: GPU_BACKEND_KIND.HARDWARE,
    swapchainWidth: W4K,
    swapchainHeight: H4K,
  });
  assert.equal(v2Hw65.ok, false);
  if (!v2Hw65.ok) assert.equal(v2Hw65.code, "gpu-work-budget-exceeded");

  // 4. Small target on null backend STILL keeps tight 16M cap (1 clear + 80 draws at 512x512 = 21.2M fails!).
  const smallSpam = GpuCommandStreamBuilder.v2()
    .createTexture2D(1, 512, 512, GPU_TEX_FMT.BGRA8_UNORM_SRGB)
    .beginPass(1, 0xff000000)
    .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.OCEAN_WAVE_3D);
  for (let i = 0; i < 80; i++) smallSpam.draw(3, 1, 0);
  const rSmallSpam = new GpuNullBackend(32, 32).submit(smallSpam.endPass().build());
  assert.equal(rSmallSpam.ok, false);
  if (!rSmallSpam.ok) assert.equal(rSmallSpam.code, "gpu-work-budget-exceeded");

  // 5. Invalid maxPixelWork options fail closed with gpu-work-budget-invalid.
  const tinyV2 = GpuCommandStreamBuilder.v2().presentSwapchain(0).build();
  for (const bad of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, GPU_LIMITS_V2.NULL_MAX_PIXEL_WORK_PER_SUBMIT + 1]) {
    const rBad = validateGpuCommandStream(tinyV2, new Map(), 0, {
      backendKind: GPU_BACKEND_KIND.NULL,
      maxPixelWork: bad,
    });
    assert.equal(rBad.ok, false, `maxPixelWork=${String(bad)} must fail closed`);
    if (!rBad.ok) assert.equal(rBad.code, "gpu-work-budget-invalid");
  }

  // 6. Live 4K GpuNullBackend submission: 3 clears (> 16M ZLGPU1 limit) executes cleanly and renders non-blank pixels!
  const gpu4k = new GpuNullBackend(W4K, H4K);
  const r4k = gpu4k.submit(build4KPasses(2, 3));
  assert.equal(r4k.ok, true, r4k.ok ? "" : r4k.message);
  if (r4k.ok) {
    assert.equal(r4k.summary.pixelWork, 3 * PX4K);
    const samplePx = gpu4k.readbackRange(0, 4, 0);
    assert.ok(samplePx !== null);
    assert.deepEqual(Array.from(samplePx), [0x32, 0x20, 0x10, 0xff]);
  }
});

test("ZLGPU2 adversarial negative corpus: 30 malformed streams fail closed atomically with ZERO side effects", () => {
  const gpu = new GpuNullBackend(16, 16, { maxMemBytes: 1024 * 1024 });
  const seed = gpu.submit(
    GpuCommandStreamBuilder.v2()
      .createBuffer(1, 64, GPU_BUF_USAGE.VERTEX) // 4 vertices at stride 16
      .createBuffer(2, 16, GPU_BUF_USAGE.INDEX) // 8 U16 or 4 U32 indices
      .uploadBuffer(2, 0, u16Bytes([0, 1, 2, 3, 0, 1, 2, 3]))
      .createBuffer(3, 64, GPU_BUF_USAGE.UNIFORM)
      .createTexture2D(4, 4, 4, GPU_TEX_FMT.RGBA8_UNORM)
      .createBuffer(5, 16, GPU_BUF_USAGE.INDEX)
      .uploadBuffer(5, 0, u32Bytes([0, 1, 2, 9])) // index 9 exceeds 4-vertex VB 1!
      .build(),
  );
  assert.equal(seed.ok, true, seed.ok ? "" : seed.message);
  const baseCount = gpu.getLiveResourceCount();
  const baseMem = gpu.getLiveMemBytes();

  const cases: readonly { readonly name: string; readonly stream: Uint8Array; readonly code: string }[] = [
    // BIND_INDEX_BUFFER negatives
    {
      name: "BIND_INDEX_BUFFER outside pass",
      stream: GpuCommandStreamBuilder.v2().bindIndexBuffer(2, 0, GPU_INDEX_FMT.U16).build(),
      code: "gpu-cmd-outside-pass",
    },
    {
      name: "BIND_INDEX_BUFFER invalid format 0",
      stream: GpuCommandStreamBuilder.v2().beginPass(0, 0).bindIndexBuffer(2, 0, 0).endPass().build(),
      code: "gpu-index-binding-invalid",
    },
    {
      name: "BIND_INDEX_BUFFER invalid format 3",
      stream: GpuCommandStreamBuilder.v2().beginPass(0, 0).bindIndexBuffer(2, 0, 3).endPass().build(),
      code: "gpu-index-binding-invalid",
    },
    {
      name: "BIND_INDEX_BUFFER unaligned U16 offset",
      stream: GpuCommandStreamBuilder.v2().beginPass(0, 0).bindIndexBuffer(2, 1, GPU_INDEX_FMT.U16).endPass().build(),
      code: "gpu-index-binding-invalid",
    },
    {
      name: "BIND_INDEX_BUFFER unaligned U32 offset",
      stream: GpuCommandStreamBuilder.v2().beginPass(0, 0).bindIndexBuffer(2, 2, GPU_INDEX_FMT.U32).endPass().build(),
      code: "gpu-index-binding-invalid",
    },
    {
      name: "BIND_INDEX_BUFFER non-INDEX buffer (VERTEX only)",
      stream: GpuCommandStreamBuilder.v2().beginPass(0, 0).bindIndexBuffer(1, 0, GPU_INDEX_FMT.U16).endPass().build(),
      code: "gpu-index-binding-invalid",
    },
    {
      name: "BIND_INDEX_BUFFER unknown buffer",
      stream: GpuCommandStreamBuilder.v2().beginPass(0, 0).bindIndexBuffer(999, 0, GPU_INDEX_FMT.U16).endPass().build(),
      code: "gpu-index-binding-invalid",
    },
    {
      name: "BIND_INDEX_BUFFER offset >= byteSize",
      stream: GpuCommandStreamBuilder.v2().beginPass(0, 0).bindIndexBuffer(2, 16, GPU_INDEX_FMT.U16).endPass().build(),
      code: "gpu-index-binding-invalid",
    },
    // DRAW_INDEXED negatives
    {
      name: "DRAW_INDEXED outside pass",
      stream: GpuCommandStreamBuilder.v2().drawIndexed(3, 1, 0, 0, 0).build(),
      code: "gpu-cmd-outside-pass",
    },
    {
      name: "DRAW_INDEXED without pipeline",
      stream: GpuCommandStreamBuilder.v2().beginPass(0, 0).bindIndexBuffer(2, 0, GPU_INDEX_FMT.U16).drawIndexed(3, 1, 0, 0, 0).endPass().build(),
      code: "gpu-no-pipeline-bound",
    },
    {
      name: "DRAW_INDEXED without bound index buffer",
      stream: GpuCommandStreamBuilder.v2()
        .beginPass(0, 0)
        .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
        .drawIndexed(3, 1, 0, 0, 0)
        .endPass()
        .build(),
      code: "gpu-no-index-buffer-bound",
    },
    {
      name: "DRAW_INDEXED zero index count",
      stream: GpuCommandStreamBuilder.v2()
        .beginPass(0, 0)
        .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
        .bindIndexBuffer(2, 0, GPU_INDEX_FMT.U16)
        .drawIndexed(0, 1, 0, 0, 0)
        .endPass()
        .build(),
      code: "gpu-draw-quota-exceeded",
    },
    {
      name: "DRAW_INDEXED index range exceeds index buffer",
      stream: GpuCommandStreamBuilder.v2()
        .beginPass(0, 0)
        .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
        .bindIndexBuffer(2, 0, GPU_INDEX_FMT.U16)
        .drawIndexed(9, 1, 0, 0, 0) // 9 * 2 = 18 > 16 B
        .endPass()
        .build(),
      code: "gpu-index-oob",
    },
    {
      name: "DRAW_INDEXED U32 index value exceeds bound vertex buffer capacity",
      stream: GpuCommandStreamBuilder.v2()
        .beginPass(0, 0)
        .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
        .bindVertexBuffer(0, 1, 0, 16) // 4 verts (0..3)
        .bindIndexBuffer(5, 0, GPU_INDEX_FMT.U32) // contains index 9 at slot 3
        .drawIndexed(4, 1, 0, 0, 0)
        .endPass()
        .build(),
      code: "gpu-vertex-oob",
    },
    {
      name: "DRAW_INDEXED baseVertex + U16 index exceeds bound vertex buffer capacity",
      stream: GpuCommandStreamBuilder.v2()
        .beginPass(0, 0)
        .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
        .bindVertexBuffer(0, 1, 0, 16) // 4 verts
        .bindIndexBuffer(2, 0, GPU_INDEX_FMT.U16) // has index 3
        .drawIndexed(4, 1, 0, 1, 0) // baseVertex 1 + index 3 = 4 >= 4
        .endPass()
        .build(),
      code: "gpu-vertex-oob",
    },
    {
      name: "DRAW_INDEXED mid-stream UPLOAD_BUFFER overlay introduces OOB index -> atomic rollback",
      stream: GpuCommandStreamBuilder.v2()
        .createBuffer(70, 64, GPU_BUF_USAGE.VERTEX)
        .uploadBuffer(2, 4, u16Bytes([42])) // overwrite existing valid IB 2 with OOB index 42
        .beginPass(0, 0)
        .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
        .bindVertexBuffer(0, 1, 0, 16)
        .bindIndexBuffer(2, 0, GPU_INDEX_FMT.U16)
        .drawIndexed(3, 1, 0, 0, 0)
        .endPass()
        .build(),
      code: "gpu-vertex-oob",
    },
    {
      name: "DRAW_INDEXED per-submit total index quota exceeded",
      stream: (() => {
        const b = GpuCommandStreamBuilder.v2()
          .createBuffer(71, 200000, GPU_BUF_USAGE.INDEX) // 100k U16 indices (all zero)
          .beginPass(0, 0)
          .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
          .bindIndexBuffer(71, 0, GPU_INDEX_FMT.U16);
        for (let i = 0; i < 41; i++) b.drawIndexed(100000, 1, 0, 0, 0); // 4.1M > 4M cap
        return b.endPass().build();
      })(),
      code: "gpu-draw-quota-exceeded",
    },
    // BIND_UNIFORM_BUFFER negatives
    {
      name: "BIND_UNIFORM_BUFFER outside pass",
      stream: GpuCommandStreamBuilder.v2().bindUniformBuffer(0, 3, 0, 16).build(),
      code: "gpu-cmd-outside-pass",
    },
    {
      name: "BIND_UNIFORM_BUFFER slot >= 8",
      stream: GpuCommandStreamBuilder.v2().beginPass(0, 0).bindUniformBuffer(8, 3, 0, 16).endPass().build(),
      code: "gpu-uniform-binding-invalid",
    },
    {
      name: "BIND_UNIFORM_BUFFER byteSize == 0",
      stream: GpuCommandStreamBuilder.v2().beginPass(0, 0).bindUniformBuffer(0, 3, 0, 0).endPass().build(),
      code: "gpu-uniform-binding-invalid",
    },
    {
      name: "BIND_UNIFORM_BUFFER byteSize > 64 KiB",
      stream: GpuCommandStreamBuilder.v2()
        .createBuffer(72, 128 * 1024, GPU_BUF_USAGE.UNIFORM)
        .beginPass(0, 0)
        .bindUniformBuffer(0, 72, 0, 64 * 1024 + 16)
        .endPass()
        .build(),
      code: "gpu-uniform-binding-invalid",
    },
    {
      name: "BIND_UNIFORM_BUFFER unaligned offset",
      stream: GpuCommandStreamBuilder.v2().beginPass(0, 0).bindUniformBuffer(0, 3, 4, 16).endPass().build(),
      code: "gpu-uniform-binding-invalid",
    },
    {
      name: "BIND_UNIFORM_BUFFER non-UNIFORM buffer",
      stream: GpuCommandStreamBuilder.v2().beginPass(0, 0).bindUniformBuffer(0, 1, 0, 16).endPass().build(),
      code: "gpu-uniform-binding-invalid",
    },
    {
      name: "BIND_UNIFORM_BUFFER offset + byteSize OOB (and u32 wraparound)",
      stream: GpuCommandStreamBuilder.v2().beginPass(0, 0).bindUniformBuffer(0, 3, 0xfffffff0, 32).endPass().build(),
      code: "gpu-uniform-binding-invalid",
    },
    // UPLOAD_TEXTURE_2D negatives
    {
      name: "UPLOAD_TEXTURE_2D inside pass",
      stream: GpuCommandStreamBuilder.v2().beginPass(0, 0).uploadTexture2D(4, 0, 0, 1, 1, new Uint8Array(4)).endPass().build(),
      code: "gpu-cmd-in-pass",
    },
    {
      name: "UPLOAD_TEXTURE_2D targeting buffer instead of texture",
      stream: GpuCommandStreamBuilder.v2().uploadTexture2D(1, 0, 0, 1, 1, new Uint8Array(4)).build(),
      code: "gpu-resource-unknown",
    },
    {
      name: "UPLOAD_TEXTURE_2D zero dimension",
      stream: GpuCommandStreamBuilder.v2().uploadTexture2D(4, 0, 0, 0, 1, new Uint8Array(0)).build(),
      code: "gpu-texture-oob",
    },
    {
      name: "UPLOAD_TEXTURE_2D sub-rect exceeds texture width",
      stream: GpuCommandStreamBuilder.v2().uploadTexture2D(4, 3, 0, 2, 1, new Uint8Array(8)).build(),
      code: "gpu-texture-oob",
    },
    {
      name: "UPLOAD_TEXTURE_2D u32 dstX wraparound",
      stream: GpuCommandStreamBuilder.v2().uploadTexture2D(4, 0xffffffff, 0, 1, 1, new Uint8Array(4)).build(),
      code: "gpu-texture-oob",
    },
    {
      name: "UPLOAD_TEXTURE_2D byteLen disagrees with w*h*4",
      stream: GpuCommandStreamBuilder.v2().uploadTexture2D(4, 0, 0, 2, 2, new Uint8Array(8)).build(),
      code: "gpu-cmd-length-invalid",
    },
    // BIND_TEXTURE_2D negatives
    {
      name: "BIND_TEXTURE_2D outside pass",
      stream: GpuCommandStreamBuilder.v2().bindTexture2D(0, 4, 0).build(),
      code: "gpu-cmd-outside-pass",
    },
    {
      name: "BIND_TEXTURE_2D slot >= 8",
      stream: GpuCommandStreamBuilder.v2().beginPass(0, 0).bindTexture2D(8, 4, 0).endPass().build(),
      code: "gpu-texture-binding-invalid",
    },
    {
      name: "BIND_TEXTURE_2D reserved sampler flag bit",
      stream: GpuCommandStreamBuilder.v2().beginPass(0, 0).bindTexture2D(0, 4, 0x4).endPass().build(),
      code: "gpu-texture-binding-invalid",
    },
    {
      name: "BIND_TEXTURE_2D targeting buffer instead of texture",
      stream: GpuCommandStreamBuilder.v2().beginPass(0, 0).bindTexture2D(0, 1, 0).endPass().build(),
      code: "gpu-texture-binding-invalid",
    },
    {
      name: "BIND_TEXTURE_2D active render-target feedback hazard",
      stream: GpuCommandStreamBuilder.v2().beginPass(4, 0).bindTexture2D(0, 4, 0).endPass().build(),
      code: "gpu-texture-target-hazard",
    },
  ];

  for (const c of cases) {
    const res = gpu.submit(c.stream);
    assert.equal(res.ok, false, `case '${c.name}' must fail closed`);
    if (!res.ok) {
      assert.equal(res.code, c.code, `case '${c.name}' expected ${c.code}, got ${res.code} (${res.message})`);
    }
    // Atomicity proof: zero resource/memory mutations on any failure!
    assert.equal(gpu.getLiveResourceCount(), baseCount, `case '${c.name}' mutated live resource count`);
    assert.equal(gpu.getLiveMemBytes(), baseMem, `case '${c.name}' mutated live memory`);
  }
});

test("ZLGPU2 Headless Replay v2 + Linux native ELF64 + C11 zl-gpu-v1.h achieve bit-for-bit parity", () => {
  const tex2x2 = new Uint8Array([
    0x10, 0x20, 0x30, 0xff, 0x40, 0x50, 0x60, 0xff,
    0x70, 0x80, 0x90, 0xff, 0xa0, 0xb0, 0xc0, 0xff,
  ]);
  const v2Stream = GpuCommandStreamBuilder.v2()
    .createBuffer(1, 64, GPU_BUF_USAGE.VERTEX)
    .createBuffer(2, 12, GPU_BUF_USAGE.INDEX)
    .uploadBuffer(2, 0, u16Bytes([0, 1, 2, 2, 3, 0]))
    .createBuffer(3, 32, GPU_BUF_USAGE.UNIFORM)
    .uploadBuffer(3, 0, u32Bytes([0xdeadbeef, 0x01020304, 0, 0]))
    .createTexture2D(4, 2, 2, GPU_TEX_FMT.RGBA8_UNORM)
    .uploadTexture2D(4, 0, 0, 2, 2, tex2x2)
    .beginPass(0, 0xff112233)
    .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
    .bindVertexBuffer(0, 1, 0, 16)
    .bindIndexBuffer(2, 0, GPU_INDEX_FMT.U16)
    .bindUniformBuffer(0, 3, 0, 16)
    .bindTexture2D(0, 4, GPU_SAMPLER_FLAGS.FILTER_LINEAR)
    .drawIndexed(6, 1, 0, 0, 0)
    .endPass()
    .presentSwapchain(0)
    .build();

  // Reference TS GpuNullBackend pixels (64x64 swapchain, first 16 bytes)
  const refGpu = new GpuNullBackend(64, 64);
  const refRes = refGpu.submit(v2Stream);
  assert.equal(refRes.ok, true, refRes.ok ? "" : refRes.message);
  if (!refRes.ok) return;
  const refFirst16 = refGpu.readbackRange(0, 16, 0);
  assert.ok(refFirst16 !== null);
  const refPxHex = Buffer.from(refFirst16).toString("hex");

  // 1. Headless Replay v2 (AArch64 guest) + deterministic replay round-trip
  const streamLen = v2Stream.length;
  const words: number[] = [
    0xf9401413, // 00: ldr x19, [x0, #40]
    0xd2800001, // 04: mov x1, #0
    0xf8217a7f, // 08: str xzr, [x19, x1, lsl #3]
    0x91000421, // 0c: add x1, x1, #1
    0xf100803f, // 10: cmp x1, #32
    0x54ffffa3, // 14: b.lo 0x08
    0x52800801, // 18: mov w1, #64
    0xb9000261, // 1c: str w1, [x19, #0]
    0xb9000661, // 20: str w1, [x19, #4]
    0xaa1303e0, // 24: mov x0, x19
    0x9100c261, // 28: add x1, x19, #0x30
    0xd2800002, // 2c: mov x2, #0
    arm64Bl(0x30, slotOffset(33)), // 30: host_win_create
    0xaa0003f4, // 34: mov x20, x0
    0xaa1403e0, // 38: mov x0, x20
    0x91010261, // 3c: add x1, x19, #0x40
    arm64Bl(0x40, slotOffset(47)), // 40: host_gpu_init
    0xaa0003f5, // 44: mov x21, x0
    0xaa1503e0, // 48: mov x0, x21
    0x90008001, // 4c: adrp x1, +0x1000000
    (0xd2800002 | ((streamLen & 0xffff) << 5)) >>> 0, // 50: movz x2, #streamLen
    0x91020263, // 54: add x3, x19, #0x80
    arm64Bl(0x58, slotOffset(48)), // 58: host_gpu_submit
    0xb9010260, // 5c: str w0, [x19, #0x100]
    0xaa1503e0, // 60: mov x0, x21
    0xd2800001, // 64: mov x1, #0
    0x91041262, // 68: add x2, x19, #0x104
    0xd2800203, // 6c: mov x3, #16
    arm64Bl(0x70, slotOffset(49)), // 70: host_gpu_readback
    0xb9011660, // 74: str w0, [x19, #0x114]
    0xaa1503e0, // 78: mov x0, x21
    arm64Bl(0x7c, slotOffset(50)), // 7c: host_gpu_destroy
    0xaa1403e0, // 80: mov x0, x20
    arm64Bl(0x84, slotOffset(34)), // 84: host_win_destroy
    0xd2800020, // 88: mov x0, #1
    0x91020261, // 8c: add x1, x19, #0x80
    0xd2800402, // 90: mov x2, #32
    arm64Bl(0x94, slotOffset(2)), // 94: host_write(32 B result)
    0xd2800020, // 98: mov x0, #1
    0x91040261, // 9c: add x1, x19, #0x100
    0xd2800302, // a0: mov x2, #24
    arm64Bl(0xa4, slotOffset(2)), // a4: host_write(24 B rc + 16 px + readback_rc)
    0xd2800000, // a8: mov x0, #0
    arm64Bl(0xac, slotOffset(0)), // ac: host_exit(0)
  ];
  const gpuSlotNames = [
    "host_exit",
    "host_write",
    "host_win_create",
    "host_win_destroy",
    "host_gpu_init",
    "host_gpu_submit",
    "host_gpu_readback",
    "host_gpu_destroy",
  ];
  const hRun = runHeadlessAppV2({
    coreBytes: arm64Le(words),
    rodataBytes: Array.from(v2Stream),
    allowedHostSlots: gpuSlotNames,
    enableGpuV1: true,
  });
  assert.equal(hRun.ok, true, hRun.ok ? "" : hRun.message);
  if (!hRun.ok) return;
  assert.equal(hRun.outcome, "exited", hRun.detail);
  assert.equal(hRun.gpuSubmits, 1);
  assert.equal(hRun.gpuFramesRendered, 1);
  const headlessOutHex = Buffer.from(hRun.stdout).toString("hex");
  assert.equal(Buffer.from(hRun.stdout.subarray(36, 52)).toString("hex"), refPxHex);

  const hRep = replayHeadlessAppV2(
    {
      coreBytes: arm64Le(words),
      rodataBytes: Array.from(v2Stream),
      allowedHostSlots: gpuSlotNames,
      enableGpuV1: true,
    },
    hRun.transcript,
  );
  assert.equal(hRep.ok, true, hRep.ok ? "" : hRep.message);
  if (hRep.ok) {
    assert.equal(hRep.outcome, "exited", hRep.detail);
    assert.equal(hRep.transcript.transcript_sha256, hRun.transcript.transcript_sha256);
  }

  // 2. On Linux x86-64 with clang, verify bit-for-bit native template + C11 zl-gpu-v1.h parity!
  if (process.platform !== "linux" || process.arch !== "x64") return;
  const cc = spawnSync("clang", ["--version"], { encoding: "utf8" });
  if (cc.status !== 0) return;

  const tmp = mkdtempSync(join(tmpdir(), "zl-gpu-v2-native-"));
  try {
    const tplPath = join(tmp, "app-template-linux");
    const cTpl = spawnSync(
      "clang",
      ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o", tplPath, join(ROOT, "native/app-template-linux.c")],
      { encoding: "utf8" },
    );
    assert.equal(cTpl.status, 0, `linux template compile failed: ${cTpl.stderr}`);

    const roPath = join(tmp, "scene-v2.ro");
    writeFileSync(roPath, v2Stream);

    const x64Call = (from: number, target: number): number[] => {
      const rel = (target - (from + 5)) | 0;
      return [0xe8, rel & 0xff, (rel >>> 8) & 0xff, (rel >>> 16) & 0xff, (rel >>> 24) & 0xff];
    };
    const x: number[] = [];
    const push = (...bs: number[]): void => {
      for (const b of bs) x.push(b);
    };
    push(0x4c, 0x8b, 0x67, 0x28);
    push(0x31, 0xc9);
    const zloop = x.length;
    push(0x49, 0xc7, 0x04, 0xcc, 0x00, 0x00, 0x00, 0x00);
    push(0x48, 0x83, 0xc1, 0x01, 0x48, 0x83, 0xf9, 0x20, 0x72, (zloop - (x.length + 2)) & 0xff);
    push(0x41, 0xc7, 0x04, 0x24, 0x40, 0x00, 0x00, 0x00);
    push(0x41, 0xc7, 0x44, 0x24, 0x04, 0x40, 0x00, 0x00, 0x00);
    push(0x4c, 0x89, 0xe7, 0x49, 0x8d, 0x74, 0x24, 0x30, 0x31, 0xd2);
    push(...x64Call(x.length, slotOffset(33)));
    push(0x49, 0x89, 0xc5);
    push(0x4c, 0x89, 0xef, 0x49, 0x8d, 0x74, 0x24, 0x40);
    push(...x64Call(x.length, slotOffset(47)));
    push(0x49, 0x89, 0xc6);
    push(0x4c, 0x89, 0xf7);
    const leaDisp = (0x1000000 - (x.length + 7)) | 0;
    push(0x48, 0x8d, 0x35, leaDisp & 0xff, (leaDisp >>> 8) & 0xff, (leaDisp >>> 16) & 0xff, (leaDisp >>> 24) & 0xff);
    push(0xba, v2Stream.length & 0xff, (v2Stream.length >>> 8) & 0xff, 0, 0);
    push(0x49, 0x8d, 0x8c, 0x24, 0x80, 0x00, 0x00, 0x00);
    push(...x64Call(x.length, slotOffset(48)));
    push(0x41, 0x89, 0x84, 0x24, 0x00, 0x01, 0x00, 0x00);
    push(0x4c, 0x89, 0xf7, 0x31, 0xf6, 0x49, 0x8d, 0x94, 0x24, 0x04, 0x01, 0x00, 0x00, 0xb9, 16, 0, 0, 0);
    push(...x64Call(x.length, slotOffset(49)));
    push(0x41, 0x89, 0x84, 0x24, 0x14, 0x01, 0x00, 0x00);
    push(0x4c, 0x89, 0xf7, ...x64Call(x.length + 3, slotOffset(50)));
    push(0x4c, 0x89, 0xef, ...x64Call(x.length + 3, slotOffset(34)));
    push(0xbf, 1, 0, 0, 0, 0x49, 0x8d, 0xb4, 0x24, 0x80, 0x00, 0x00, 0x00, 0xba, 32, 0, 0, 0);
    push(...x64Call(x.length, slotOffset(2)));
    push(0xbf, 1, 0, 0, 0, 0x49, 0x8d, 0xb4, 0x24, 0x00, 0x01, 0x00, 0x00, 0xba, 24, 0, 0, 0);
    push(...x64Call(x.length, slotOffset(2)));
    push(0x31, 0xff, ...x64Call(x.length + 2, slotOffset(0)));

    const hexPath = join(tmp, "scene-v2-x64.hex");
    const imgPath = join(tmp, "scene-v2-linux");
    writeFileSync(hexPath, x.map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n");
    const slotsArg = gpuSlotNames.join(",");

    const packRun = runCli([
      "xplat-app-pack",
      "--target",
      "linux-x86_64",
      "--file",
      hexPath,
      "--rodata",
      roPath,
      "--template",
      tplPath,
      "--slots",
      slotsArg,
      "--gpu",
      "--strict-reads",
      "--verify-image",
      "--out",
      imgPath,
      "--compact",
    ]);
    assert.equal(packRun.status, 0, `native ZLGPU2 pack failed: ${packRun.stdout} ${packRun.stderr}`);

    const natRun = runCli([
      "xplat-app-run",
      "--target",
      "linux-x86_64",
      "--mode",
      "native",
      "--file",
      hexPath,
      "--rodata",
      roPath,
      "--template",
      tplPath,
      "--image",
      imgPath,
      "--slots",
      slotsArg,
      "--gpu",
      "--strict-reads",
      "--compact",
    ]);
    assert.equal(natRun.status, 0, `native ZLGPU2 run failed: ${natRun.stdout} ${natRun.stderr}`);
    const natJson = JSON.parse(natRun.stdout.trim()) as { ok: boolean; exit: number; stdout_hex: string };
    assert.equal(natJson.ok, true);
    assert.equal(natJson.exit, 0);
    assert.equal(natJson.stdout_hex, headlessOutHex, "native Linux C11 ZLGPU2 output must match Headless Replay v2 bit-for-bit!");

    // 3. Direct C11 harness against native/zl-gpu-v1.h verifying ZLGPU2 4K budget, overlays, and negative controls.
    const badV1Op = new GpuCommandStreamBuilder(1)
      .createBuffer(10, 16, GPU_BUF_USAGE.INDEX)
      .beginPass(0, 0)
      .bindIndexBuffer(10, 0, GPU_INDEX_FMT.U16)
      .endPass()
      .build();
    const badOobVertIdx = GpuCommandStreamBuilder.v2()
      .createBuffer(20, 32, GPU_BUF_USAGE.VERTEX) // 2 verts at stride 16
      .createBuffer(21, 8, GPU_BUF_USAGE.INDEX)
      .uploadBuffer(21, 0, u16Bytes([0, 1, 5, 0])) // index 5 OOB!
      .beginPass(0, 0)
      .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
      .bindVertexBuffer(0, 20, 0, 16)
      .bindIndexBuffer(21, 0, GPU_INDEX_FMT.U16)
      .drawIndexed(3, 1, 0, 0, 0)
      .endPass()
      .build();
    const badHazard = GpuCommandStreamBuilder.v2()
      .createTexture2D(30, 4, 4, GPU_TEX_FMT.RGBA8_UNORM)
      .beginPass(30, 0)
      .bindTexture2D(0, 30, 0)
      .endPass()
      .build();
    const v1FourK3 = new GpuCommandStreamBuilder(1)
      .beginPass(0, 0xff010203).endPass()
      .beginPass(0, 0xff040506).endPass()
      .beginPass(0, 0xff070809).endPass()
      .build();
    const v2FourK3 = GpuCommandStreamBuilder.v2()
      .beginPass(0, 0xff010203).endPass()
      .beginPass(0, 0xff040506).endPass()
      .beginPass(0, 0xff070809).endPass()
      .build();
    const v2FourK9B = GpuCommandStreamBuilder.v2();
    for (let i = 0; i < 9; i++) v2FourK9B.beginPass(0, 0xff000000 + i).endPass();
    const v2FourK9 = v2FourK9B.build();

    const harnessC = join(tmp, "gpu-v2-unit.c");
    const harnessBin = join(tmp, "gpu-v2-unit");
    writeFileSync(
      harnessC,
      [
        "#include <assert.h>",
        "#include <stdint.h>",
        `#include "${join(ROOT, "native/zl-gpu-v1.h")}"`,
        "int main(void) {",
        "  ZLGpuContext ctx;",
        "  ZLGpuSubmitResult res;",
        "  assert(zl_gpu_init(&ctx, 64, 64, 1024 * 1024, 0) == ZL_GPU_ERR_OK);",
        `  static const uint8_t bad_v1[] = { ${Array.from(badV1Op).join(",")} };`,
        `  static const uint8_t bad_oob[] = { ${Array.from(badOobVertIdx).join(",")} };`,
        `  static const uint8_t bad_haz[] = { ${Array.from(badHazard).join(",")} };`,
        "  assert(zl_gpu_submit(&ctx, bad_v1, sizeof(bad_v1), &res) == ZL_GPU_ERR_EINVAL);",
        "  assert(ctx.res_count == 0 && ctx.live_mem_bytes == 0);",
        "  assert(zl_gpu_submit(&ctx, bad_oob, sizeof(bad_oob), &res) == ZL_GPU_ERR_EINVAL);",
        "  assert(ctx.res_count == 0 && ctx.live_mem_bytes == 0);",
        "  assert(zl_gpu_submit(&ctx, bad_haz, sizeof(bad_haz), &res) == ZL_GPU_ERR_EINVAL);",
        "  assert(ctx.res_count == 0 && ctx.live_mem_bytes == 0);",
        "  zl_gpu_destroy(&ctx);",
        "  /* 4K (3840x2160) backend-scaled budget in C11: ZLGPU1 refuses 3 clears, ZLGPU2 null accepts 3 and refuses 9, hardware accepts 9! */",
        "  assert(zl_gpu_init(&ctx, 3840, 2160, 1024 * 1024, 0) == ZL_GPU_ERR_OK);",
        `  static const uint8_t v1_4k_3[] = { ${Array.from(v1FourK3).join(",")} };`,
        `  static const uint8_t v2_4k_3[] = { ${Array.from(v2FourK3).join(",")} };`,
        `  static const uint8_t v2_4k_9[] = { ${Array.from(v2FourK9).join(",")} };`,
        "  assert(zl_gpu_submit(&ctx, v1_4k_3, sizeof(v1_4k_3), &res) == ZL_GPU_ERR_EINVAL);",
        "  assert(zl_gpu_submit(&ctx, v2_4k_3, sizeof(v2_4k_3), &res) == ZL_GPU_ERR_OK);",
        "  uint8_t px4k[4] = {0};",
        "  assert(zl_gpu_readback_range(&ctx, 0, px4k, 4) == 4);",
        "  assert(px4k[0] == 0x09 && px4k[1] == 0x08 && px4k[2] == 0x07 && px4k[3] == 0xff);",
        "  assert(zl_gpu_submit(&ctx, v2_4k_9, sizeof(v2_4k_9), &res) == ZL_GPU_ERR_EINVAL);",
        "  ctx.backend_kind = ZL_GPU_BACKEND_HARDWARE;",
        "  assert(zl_gpu_submit(&ctx, v2_4k_9, sizeof(v2_4k_9), &res) == ZL_GPU_ERR_OK);",
        "  zl_gpu_destroy(&ctx);",
        "  return 0;",
        "}",
      ].join("\n"),
    );
    const cUnit = spawnSync("clang", ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o", harnessBin, harnessC], {
      encoding: "utf8",
    });
    assert.equal(cUnit.status, 0, `C11 ZLGPU2 unit compile failed: ${cUnit.stderr}`);
    const rUnit = spawnSync(harnessBin, [], { encoding: "utf8" });
    assert.equal(rUnit.status, 0, `C11 ZLGPU2 unit failed: ${rUnit.stderr}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("validateGpuCommandStream fails closed when an existing index buffer omits or truncates backing data", () => {
  const existingNoData = new Map<number, GpuShadowResource>([
    [1, { kind: "buffer", byteSize: 64, usage: GPU_BUF_USAGE.VERTEX, width: 0, height: 0, fmt: 0 }], // 4 vertices at stride 16
    [2, { kind: "buffer", byteSize: 16, usage: GPU_BUF_USAGE.INDEX, width: 0, height: 0, fmt: 0 }], // data omitted!
  ]);

  // 1. Negative: drawing from data-less existing index buffer without upload MUST fail closed!
  const noUpload = GpuCommandStreamBuilder.v2()
    .beginPass(0, 0)
    .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
    .bindVertexBuffer(0, 1, 0, 16)
    .bindIndexBuffer(2, 0, GPU_INDEX_FMT.U16)
    .drawIndexed(3, 1, 0, 0, 0)
    .endPass()
    .build();
  const rNoUpload = validateGpuCommandStream(noUpload, existingNoData, 80, { swapchainWidth: 16, swapchainHeight: 16 });
  assert.equal(rNoUpload.ok, false);
  if (!rNoUpload.ok) assert.equal(rNoUpload.code, "gpu-index-data-unavailable");

  // 2. Negative: uploading an out-of-bounds index into data-less existing index buffer MUST fail closed with gpu-vertex-oob!
  const oobUpload = GpuCommandStreamBuilder.v2()
    .uploadBuffer(2, 0, u16Bytes([0, 1, 9])) // index 9 >= 4 vertices
    .beginPass(0, 0)
    .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
    .bindVertexBuffer(0, 1, 0, 16)
    .bindIndexBuffer(2, 0, GPU_INDEX_FMT.U16)
    .drawIndexed(3, 1, 0, 0, 0)
    .endPass()
    .build();
  const rOobUpload = validateGpuCommandStream(oobUpload, existingNoData, 80, { swapchainWidth: 16, swapchainHeight: 16 });
  assert.equal(rOobUpload.ok, false);
  if (!rOobUpload.ok) assert.equal(rOobUpload.code, "gpu-vertex-oob");

  // 3. Negative: partial upload with an OOB index in covered prefix MUST fail closed with gpu-vertex-oob!
  const partialOob = GpuCommandStreamBuilder.v2()
    .uploadBuffer(2, 0, u16Bytes([7])) // byte [0..2) covered & OOB; [2..6) unknown
    .beginPass(0, 0)
    .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
    .bindVertexBuffer(0, 1, 0, 16)
    .bindIndexBuffer(2, 0, GPU_INDEX_FMT.U16)
    .drawIndexed(3, 1, 0, 0, 0)
    .endPass()
    .build();
  const rPartialOob = validateGpuCommandStream(partialOob, existingNoData, 80, { swapchainWidth: 16, swapchainHeight: 16 });
  assert.equal(rPartialOob.ok, false);
  if (!rPartialOob.ok) assert.equal(rPartialOob.code, "gpu-vertex-oob");

  // 4. Negative: partial valid upload leaving uncovered bytes in drawn slice MUST fail closed!
  const partialValid = GpuCommandStreamBuilder.v2()
    .uploadBuffer(2, 0, u16Bytes([0, 1])) // only covers [0..4), leaves [4..6) unknown
    .beginPass(0, 0)
    .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
    .bindVertexBuffer(0, 1, 0, 16)
    .bindIndexBuffer(2, 0, GPU_INDEX_FMT.U16)
    .drawIndexed(3, 1, 0, 0, 0)
    .endPass()
    .build();
  const rPartialValid = validateGpuCommandStream(partialValid, existingNoData, 80, { swapchainWidth: 16, swapchainHeight: 16 });
  assert.equal(rPartialValid.ok, false);
  if (!rPartialValid.ok) assert.equal(rPartialValid.code, "gpu-index-data-unavailable");

  // 5. Negative: truncated backing data (< drawn slice end) without upload MUST fail closed!
  const existingTruncated = new Map<number, GpuShadowResource>([
    [1, { kind: "buffer", byteSize: 64, usage: GPU_BUF_USAGE.VERTEX, width: 0, height: 0, fmt: 0 }],
    [2, { kind: "buffer", byteSize: 16, usage: GPU_BUF_USAGE.INDEX, width: 0, height: 0, fmt: 0, data: u16Bytes([0, 1]) }],
  ]);
  const rTrunc = validateGpuCommandStream(noUpload, existingTruncated, 80, { swapchainWidth: 16, swapchainHeight: 16 });
  assert.equal(rTrunc.ok, false);
  if (!rTrunc.ok) assert.equal(rTrunc.code, "gpu-index-data-unavailable");

  // 6. Positive: full in-stream upload covering the entire drawn slice with in-bounds indices succeeds!
  const fullValid = GpuCommandStreamBuilder.v2()
    .uploadBuffer(2, 0, u16Bytes([0, 1, 3]))
    .beginPass(0, 0)
    .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
    .bindVertexBuffer(0, 1, 0, 16)
    .bindIndexBuffer(2, 0, GPU_INDEX_FMT.U16)
    .drawIndexed(3, 1, 0, 0, 0)
    .endPass()
    .build();
  const rFullValid = validateGpuCommandStream(fullValid, existingNoData, 80, { swapchainWidth: 16, swapchainHeight: 16 });
  assert.equal(rFullValid.ok, true, rFullValid.ok ? "" : rFullValid.message);
});

test("Headless Replay v2 meters ZLGPU2 DRAW_INDEXED scans against maxPayloadBytes and invalidates index range cache on mutation", () => {
  // 1. Direct cache invalidation and maxIndexScanCount validation on GpuNullBackend / validateGpuCommandStream:
  const gpu = new GpuNullBackend(16, 16);
  const setupValid = GpuCommandStreamBuilder.v2()
    .createBuffer(1, 64, GPU_BUF_USAGE.VERTEX) // 4 vertices at stride 16
    .createBuffer(2, 16, GPU_BUF_USAGE.INDEX)
    .uploadBuffer(2, 0, u16Bytes([0, 1, 2, 3]))
    .beginPass(0, 0)
    .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
    .bindVertexBuffer(0, 1, 0, 16)
    .bindIndexBuffer(2, 0, GPU_INDEX_FMT.U16)
    .drawIndexed(4, 1, 0, 0, 0)
    .endPass()
    .build();
  const rInit = gpu.submit(setupValid);
  assert.equal(rInit.ok, true, rInit.ok ? "" : rInit.message);
  if (rInit.ok) assert.equal(rInit.summary.indexedVerticesScanned, 4);

  // Repeat draw populates and hits the per-buffer range max-index cache.
  const drawOnly = GpuCommandStreamBuilder.v2()
    .beginPass(0, 0)
    .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
    .bindVertexBuffer(0, 1, 0, 16)
    .bindIndexBuffer(2, 0, GPU_INDEX_FMT.U16)
    .drawIndexed(4, 1, 0, 0, 0)
    .endPass()
    .build();
  assert.equal(gpu.submit(drawOnly).ok, true);
  assert.equal(gpu.submit(drawOnly).ok, true);

  // Uploading an out-of-bounds index MUST invalidate the cache and fail closed on the next draw!
  const uploadOob = GpuCommandStreamBuilder.v2().uploadBuffer(2, 4, u16Bytes([99])).build();
  assert.equal(gpu.submit(uploadOob).ok, true);
  const rAfterUpload = gpu.submit(drawOnly);
  assert.equal(rAfterUpload.ok, false, "cache must be invalidated after UPLOAD_BUFFER");
  if (!rAfterUpload.ok) assert.equal(rAfterUpload.code, "gpu-vertex-oob");

  // Invalid maxIndexScanCount fails closed with gpu-index-budget-invalid.
  for (const bad of [-1, 1.5, Number.NaN]) {
    const rBad = validateGpuCommandStream(drawOnly, new Map(), 0, { maxIndexScanCount: bad });
    assert.equal(rBad.ok, false);
    if (!rBad.ok) assert.equal(rBad.code, "gpu-index-budget-invalid");
  }

  // 2. End-to-end Headless Replay v2: ARM64 guest submits setup stream (rodata+0) then loops `iters` times
  //    submitting a tiny indexed-draw stream (rodata+setupOff2) against a 1x1 window (tiny pixelWork!).
  const buildIndexedLoopCore = (setupLen: number, drawOff: number, drawLen: number, iters: number): number[] => {
    const words: number[] = [
      0xf9401413, // 00: ldr x19, [x0, #40] (scratch)
      0xa9007e7f, // 04: stp xzr, xzr, [x19, #0]
      0xa9017e7f, // 08: stp xzr, xzr, [x19, #16]
      0xa9027e7f, // 0c: stp xzr, xzr, [x19, #32]
      0xa9047e7f, // 10: stp xzr, xzr, [x19, #64]
      0xa9057e7f, // 14: stp xzr, xzr, [x19, #80]
      0x52800021, // 18: mov w1, #1 (width = 1 -> tiny pixelWork)
      0xb9000261, // 1c: str w1, [x19, #0]
      0xb9000661, // 20: str w1, [x19, #4] (height = 1)
      0xaa1303e0, // 24: mov x0, x19
      0x9100c261, // 28: add x1, x19, #0x30
      0xd2800002, // 2c: mov x2, #0
      arm64Bl(0x30, slotOffset(33)), // 30: host_win_create -> x20
      0xaa0003f4, // 34: mov x20, x0
      0xaa1403e0, // 38: mov x0, x20
      0x91010261, // 3c: add x1, x19, #0x40
      arm64Bl(0x40, slotOffset(47)), // 40: host_gpu_init -> x21
      0xaa0003f5, // 44: mov x21, x0
      // Submit setup stream at rodata + 0
      0xaa1503e0, // 48: mov x0, x21
      0x90008001, // 4c: adrp x1, +0x1000000 (rodata)
      (0xd2800002 | ((setupLen & 0xffff) << 5)) >>> 0, // 50: movz x2, #setupLen
      0x91020263, // 54: add x3, x19, #0x80
      arm64Bl(0x58, slotOffset(48)), // 58: host_gpu_submit(setup)
      (0xd2800016 | ((iters & 0xffff) << 5)) >>> 0, // 5c: mov x22, #iters
      // loop_top (0x60): submit tiny indexed-draw stream at rodata + drawOff
      0xaa1503e0, // 60: mov x0, x21
      0x90008001, // 64: adrp x1, +0x1000000
      (0x91000021 | ((drawOff & 0xfff) << 10)) >>> 0, // 68: add x1, x1, #drawOff
      (0xd2800002 | ((drawLen & 0xffff) << 5)) >>> 0, // 6c: movz x2, #drawLen
      0x91020263, // 70: add x3, x19, #0x80
      arm64Bl(0x74, slotOffset(48)), // 74: host_gpu_submit(drawStream)
      0xd10006d6, // 78: sub x22, x22, #1
      (0xb5000000 | (((-7) & 0x7ffff) << 5) | 22) >>> 0, // 7c: cbnz x22, 0x60 (-7 insns)
      0xaa1503e0, // 80: mov x0, x21
      arm64Bl(0x84, slotOffset(50)), // 84: host_gpu_destroy
      0xaa1403e0, // 88: mov x0, x20
      arm64Bl(0x8c, slotOffset(34)), // 8c: host_win_destroy
      0xd2800000, // 90: mov x0, #0
      arm64Bl(0x94, slotOffset(0)), // 94: host_exit(0)
    ];
    return arm64Le(words);
  };

  const slots = [
    "host_exit",
    "host_win_create",
    "host_win_destroy",
    "host_gpu_init",
    "host_gpu_submit",
    "host_gpu_destroy",
  ];
  const setupStream = GpuCommandStreamBuilder.v2()
    .createBuffer(1, 64, GPU_BUF_USAGE.VERTEX)
    .createBuffer(2, 256 * 1024, GPU_BUF_USAGE.INDEX) // 131,072 U16 zeroed indices
    .build();
  const drawOff = (setupStream.length + 15) & ~15;

  const packRodata = (drawStream: Uint8Array): number[] => {
    const out = new Uint8Array(drawOff + drawStream.length);
    out.set(setupStream, 0);
    out.set(drawStream, drawOff);
    return Array.from(out);
  };

  // 2a. Negative: 20 tiny (~116 B) streams each scanning 65,536 indices (262 KiB/submit = 5.2 MiB total)
  //     on a 1x1 framebuffer (only 8 B pixel work/submit!) MUST fail closed on 1 MiB maxPayloadBytes!
  const spamDraw = GpuCommandStreamBuilder.v2()
    .beginPass(0, 0)
    .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
    .bindVertexBuffer(0, 1, 0, 16)
    .bindIndexBuffer(2, 0, GPU_INDEX_FMT.U16)
    .drawIndexed(65536, 1, 0, 0, 0)
    .endPass()
    .build();
  assert.ok(spamDraw.length < 160, "spam stream must be tiny");
  const rSpam = runHeadlessAppV2({
    coreBytes: buildIndexedLoopCore(setupStream.length, drawOff, spamDraw.length, 20),
    rodataBytes: packRodata(spamDraw),
    allowedHostSlots: slots,
    enableGpuV1: true,
    maxPayloadBytes: 1024 * 1024,
  });
  assert.equal(rSpam.ok, true, rSpam.ok ? "" : rSpam.message);
  if (rSpam.ok) {
    assert.equal(rSpam.outcome, "transcript-cap-exceeded", `expected indexed-scan spam to hit maxPayloadBytes, got ${rSpam.outcome} (submits=${String(rSpam.gpuSubmits)})`);
    assert.ok(rSpam.gpuSubmits <= 4, `expected <= 4 submits under 1 MiB cap, got ${String(rSpam.gpuSubmits)}`);
    assert.match(rSpam.detail, /maxPayloadBytes/);
  }

  // 2b. Negative: failing streams (valid DRAW_INDEXED(65536) followed by unclosed pass -> validation error)
  //     MUST ALSO charge their scanned indices to maxPayloadBytes and fail closed!
  const failingSpamDraw = GpuCommandStreamBuilder.v2()
    .beginPass(0, 0)
    .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
    .bindVertexBuffer(0, 1, 0, 16)
    .bindIndexBuffer(2, 0, GPU_INDEX_FMT.U16)
    .drawIndexed(65536, 1, 0, 0, 0)
    .build(); // intentionally unclosed pass -> fails validation AFTER scanning 65,536 indices
  const rFailSpam = runHeadlessAppV2({
    coreBytes: buildIndexedLoopCore(setupStream.length, drawOff, failingSpamDraw.length, 20),
    rodataBytes: packRodata(failingSpamDraw),
    allowedHostSlots: slots,
    enableGpuV1: true,
    maxPayloadBytes: 1024 * 1024,
  });
  assert.equal(rFailSpam.ok, true, rFailSpam.ok ? "" : rFailSpam.message);
  if (rFailSpam.ok) {
    assert.equal(rFailSpam.outcome, "transcript-cap-exceeded", `expected failing indexed-scan spam to hit maxPayloadBytes, got ${rFailSpam.outcome}`);
    assert.equal(rFailSpam.gpuSubmits, 1, "only setup submit should succeed");
    assert.match(rFailSpam.detail, /maxPayloadBytes/);
  }

  // 2c. Positive: bounded indexed draws inside maxPayloadBytes exit cleanly and replay bit-for-bit!
  const smallDraw = GpuCommandStreamBuilder.v2()
    .beginPass(0, 0)
    .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
    .bindVertexBuffer(0, 1, 0, 16)
    .bindIndexBuffer(2, 0, GPU_INDEX_FMT.U16)
    .drawIndexed(1024, 1, 0, 0, 0)
    .endPass()
    .build();
  const smallOpts = {
    coreBytes: buildIndexedLoopCore(setupStream.length, drawOff, smallDraw.length, 3),
    rodataBytes: packRodata(smallDraw),
    allowedHostSlots: slots,
    enableGpuV1: true,
    maxPayloadBytes: 256 * 1024,
  };
  const rSmall = runHeadlessAppV2(smallOpts);
  assert.equal(rSmall.ok, true, rSmall.ok ? "" : rSmall.message);
  if (rSmall.ok) {
    assert.equal(rSmall.outcome, "exited", rSmall.detail);
    assert.equal(rSmall.exitCode, 0);
    assert.equal(rSmall.gpuSubmits, 4);
    const rep = replayHeadlessAppV2(smallOpts, rSmall.transcript);
    assert.equal(rep.ok, true, rep.ok ? "" : rep.message);
    if (rep.ok) {
      assert.equal(rep.outcome, "exited", rep.detail);
      assert.equal(rep.gpuSubmits, 4);
    }
  }
});

test("ZLGPU2 sparse index shadow validates thousands of overlapping uploads + hundreds of indexed draws in linear time without overlay replay", () => {
  // 1. Positive: 3,000 overlapping UPLOAD_BUFFER commands across multiple 1024-byte pages (including
  //    last-write-wins overwriting an earlier OOB index back to valid!) + 200 DRAW_INDEXED calls of
  //    8,192 U16 indices each (1.6M indices total). Under overlay replay this would do ~3,000 * 800 =
  //    2.4M+ overlay replays; with the sparse page shadow it stays strictly O(uploadBytes + indexCount).
  const gpu = new GpuNullBackend(8, 8);
  const bValid = GpuCommandStreamBuilder.v2()
    .createBuffer(1, 64, GPU_BUF_USAGE.VERTEX) // 4 vertices at stride 16
    .createBuffer(2, 32768, GPU_BUF_USAGE.INDEX) // 16,384 U16 indices (32 pages of 1024 B)
    .uploadBuffer(2, 1022, u16Bytes([999])); // early OOB index at end of page 0
  const validPatch = u16Bytes([0, 1, 2, 3]);
  for (let i = 0; i < 3000; i++) {
    // Overlapping writes straddling page boundaries (0, 1020, 2044, ...)
    const off = ((i * 1020) % 16000) & ~1;
    bValid.uploadBuffer(2, off, validPatch);
  }
  // Overwrite the early OOB index at offset 1022 back to valid index 2 via two 1-byte unaligned uploads!
  bValid.uploadBuffer(2, 1022, new Uint8Array([0x02]));
  bValid.uploadBuffer(2, 1023, new Uint8Array([0x00]));
  bValid
    .beginPass(0, 0)
    .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
    .bindVertexBuffer(0, 1, 0, 16)
    .bindIndexBuffer(2, 0, GPU_INDEX_FMT.U16);
  for (let d = 0; d < 200; d++) {
    bValid.drawIndexed(8192, 1, 0, 0, 0);
  }
  const validStream = bValid.endPass().build();
  const rValid = gpu.submit(validStream);
  assert.equal(rValid.ok, true, rValid.ok ? "" : rValid.message);
  if (rValid.ok) {
    assert.equal(rValid.summary.indexedDrawCount, 200);
    assert.equal(rValid.summary.indexedVerticesScanned, 200 * 8192);
  }

  // 2. Negative: same 3,000 overlapping uploads, but a single 1-byte unaligned high-byte write sets
  //    index at byte offset 1022 to 0x0102 (258 >= 4 verts) -> MUST fail closed with gpu-vertex-oob!
  const gpuNeg = new GpuNullBackend(8, 8);
  const bOob = GpuCommandStreamBuilder.v2()
    .createBuffer(1, 64, GPU_BUF_USAGE.VERTEX)
    .createBuffer(2, 32768, GPU_BUF_USAGE.INDEX);
  for (let i = 0; i < 3000; i++) {
    const off = ((i * 1020) % 16000) & ~1;
    bOob.uploadBuffer(2, off, validPatch);
  }
  bOob.uploadBuffer(2, 1023, new Uint8Array([0x01])); // high byte of U16 at 1022 -> >= 256 -> OOB!
  bOob
    .beginPass(0, 0)
    .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
    .bindVertexBuffer(0, 1, 0, 16)
    .bindIndexBuffer(2, 0, GPU_INDEX_FMT.U16)
    .drawIndexed(8192, 1, 0, 0, 0)
    .endPass();
  const oobStream = bOob.build();
  const rOob = gpuNeg.submit(oobStream);
  assert.equal(rOob.ok, false);
  if (!rOob.ok) assert.equal(rOob.code, "gpu-vertex-oob");
  assert.equal(gpuNeg.getLiveResourceCount(), 0, "atomic rollback must leave zero resources");

  // 3. Negative: data-less existing index buffer with 1-byte unaligned upload covering only half of a U16
  //    MUST fail closed with gpu-index-data-unavailable!
  const existingNoData = new Map<number, GpuShadowResource>([
    [1, { kind: "buffer", byteSize: 64, usage: GPU_BUF_USAGE.VERTEX, width: 0, height: 0, fmt: 0 }],
    [2, { kind: "buffer", byteSize: 16, usage: GPU_BUF_USAGE.INDEX, width: 0, height: 0, fmt: 0 }],
  ]);
  const halfByteStream = GpuCommandStreamBuilder.v2()
    .uploadBuffer(2, 0, new Uint8Array([0x01])) // only low byte of index 0 known; high byte unknown!
    .beginPass(0, 0)
    .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
    .bindVertexBuffer(0, 1, 0, 16)
    .bindIndexBuffer(2, 0, GPU_INDEX_FMT.U16)
    .drawIndexed(1, 1, 0, 0, 0)
    .endPass()
    .build();
  const rHalf = validateGpuCommandStream(halfByteStream, existingNoData, 80, { swapchainWidth: 8, swapchainHeight: 8 });
  assert.equal(rHalf.ok, false);
  if (!rHalf.ok) assert.equal(rHalf.code, "gpu-index-data-unavailable");

  // 4. Positive + negative C11 parity on Linux x86-64: run the same 3,000-overlapping-upload streams through native/zl-gpu-v1.h!
  if (process.platform !== "linux" || process.arch !== "x64") return;
  const cc = spawnSync("clang", ["--version"], { encoding: "utf8" });
  if (cc.status !== 0) return;
  const tmp = mkdtempSync(join(tmpdir(), "zl-gpu-v2-shadow-c-"));
  try {
    const validPath = join(tmp, "valid.bin");
    const oobPath = join(tmp, "oob.bin");
    writeFileSync(validPath, validStream);
    writeFileSync(oobPath, oobStream);
    const harnessC = join(tmp, "shadow-unit.c");
    const harnessBin = join(tmp, "shadow-unit");
    writeFileSync(
      harnessC,
      [
        "#include <assert.h>",
        "#include <stdio.h>",
        "#include <stdlib.h>",
        `#include "${join(ROOT, "native/zl-gpu-v1.h")}"`,
        "static uint8_t *read_all(const char *p, size_t *out_n) {",
        "  FILE *f = fopen(p, \"rb\"); assert(f != NULL);",
        "  assert(fseek(f, 0, SEEK_END) == 0); long n = ftell(f); assert(n > 0);",
        "  rewind(f); uint8_t *b = (uint8_t *)malloc((size_t)n); assert(b != NULL);",
        "  assert(fread(b, 1, (size_t)n, f) == (size_t)n); fclose(f); *out_n = (size_t)n; return b;",
        "}",
        "int main(int argc, char **argv) {",
        "  assert(argc == 3);",
        "  size_t vn = 0, on = 0;",
        "  uint8_t *vb = read_all(argv[1], &vn);",
        "  uint8_t *ob = read_all(argv[2], &on);",
        "  ZLGpuContext ctx; ZLGpuSubmitResult res;",
        "  assert(zl_gpu_init(&ctx, 8, 8, 1024 * 1024, 0) == ZL_GPU_ERR_OK);",
        "  assert(zl_gpu_submit(&ctx, ob, on, &res) == ZL_GPU_ERR_EINVAL);",
        "  assert(ctx.res_count == 0 && ctx.live_mem_bytes == 0);",
        "  assert(zl_gpu_submit(&ctx, vb, vn, &res) == ZL_GPU_ERR_OK);",
        "  assert(res.draw_count == 200);",
        "  uint8_t px[4] = {0}; assert(zl_gpu_readback_range(&ctx, 0, px, 4) == 4);",
        "  zl_gpu_destroy(&ctx); free(vb); free(ob); return 0;",
        "}",
      ].join("\n"),
    );
    const cRes = spawnSync("clang", ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o", harnessBin, harnessC], { encoding: "utf8" });
    assert.equal(cRes.status, 0, `C11 sparse shadow compile failed: ${cRes.stderr}`);
    const runRes = spawnSync(harnessBin, [validPath, oobPath], { encoding: "utf8" });
    assert.equal(runRes.status, 0, `C11 sparse shadow test failed: ${runRes.stderr}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
