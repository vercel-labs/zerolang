import { test } from "node:test";
import assert from "node:assert/strict";

import {
  GPU_BUF_USAGE,
  GPU_BUILTIN_PIPE,
  GPU_CMD,
  GPU_PIPE_KIND,
  GPU_TEX_FMT,
  GPU_V1_PROFILE_ID,
  GPU_V1_REQUIRES,
  GPU_V1_SEMANTICS_REV,
  GPU_V1_SLOT_COUNT,
  GPU_V1_SLOT_START,
  GpuCommandStreamBuilder,
  GpuNullBackend,
  HOST_GPU_V1_SLOTS,
  computeGpuV1ExtensionDigest,
  validateGpuCommandStream,
} from "../src/xplat/index.ts";

test("host-abi-gpu-v1 profile locks exactly 4 slots (47..50), <=4 register args each, and stable digest", () => {
  assert.equal(GPU_V1_PROFILE_ID, "host-abi-gpu-v1-draft");
  assert.deepEqual(GPU_V1_REQUIRES, ["host-abi-app-v1-draft"]);
  assert.equal(GPU_V1_SLOT_COUNT, 4);
  assert.equal(HOST_GPU_V1_SLOTS.length, 4);
  for (let i = 0; i < HOST_GPU_V1_SLOTS.length; i++) {
    const s = HOST_GPU_V1_SLOTS[i]!;
    assert.equal(s.index, GPU_V1_SLOT_START + i);
    assert.ok(s.args.length <= 4, `slot ${s.name} must have <= 4 register args`);
  }
  assert.match(computeGpuV1ExtensionDigest(), /^sha256:[0-9a-f]{64}$/);
  assert.match(GPU_V1_SEMANTICS_REV, /^sha256:[0-9a-f]{64}$/);
  assert.equal(computeGpuV1ExtensionDigest(), computeGpuV1ExtensionDigest());
});

test("valid-corpus acceptance: null backend renders non-blank animated built-in 3D/2D frames, supports readback, custom shader opt-in, and device-loss recovery", () => {
  const gpu = new GpuNullBackend(32, 32);

  // Frame 0: create vertex+readback buffer (640 B >= 36 * 16 B stride), upload bytes, create offscreen textures, draw OCEAN_WAVE_3D to swapchain, present!
  const verts = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
  const s0 = new GpuCommandStreamBuilder()
    .createBuffer(1, 640, GPU_BUF_USAGE.VERTEX | GPU_BUF_USAGE.READBACK)
    .uploadBuffer(1, 0, verts)
    .createTexture2D(2, 16, 16, GPU_TEX_FMT.BGRA8_UNORM_SRGB)
    .beginPass(0, 0xff102030)
    .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.OCEAN_WAVE_3D)
    .bindVertexBuffer(0, 1, 0, 16)
    .draw(36, 1, 0)
    .endPass()
    .presentSwapchain(0)
    .build();
  const r0 = gpu.submit(s0);
  assert.equal(r0.ok, true, r0.ok ? "" : r0.message);
  if (!r0.ok) return;
  assert.equal(r0.framesPresented, 1);
  assert.equal(r0.totalShaderBytes, 0);
  assert.equal(r0.liveMemBytes, 640 + 16 * 16 * 4);

  // Non-blank check + synchronous readback byte-for-byte identity!
  const px0 = gpu.getSwapchainPixels();
  let nonZero = 0;
  for (let i = 0; i < px0.length; i++) if (px0[i] !== 0) nonZero += 1;
  assert.ok(nonZero > 100, "rendered swapchain frame must be non-blank");
  const rb = gpu.readbackResource(1);
  assert.ok(rb !== null);
  assert.deepEqual(Array.from(rb.subarray(0, 16)), Array.from(verts));
  // Remainder of buffer MUST be zero-initialized!
  assert.deepEqual(Array.from(rb.subarray(16, 32)), new Array(16).fill(0));

  // Frame 1: animated frame produces a distinct deterministic swapchain digest!
  const s1 = new GpuCommandStreamBuilder()
    .beginPass(0, 0xff000000)
    .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.MESH_LIT_3D)
    .draw(36, 1, 0)
    .endPass()
    .presentSwapchain(0)
    .destroyResource(2)
    .build();
  const r1 = gpu.submit(s1);
  assert.equal(r1.ok, true, r1.ok ? "" : r1.message);
  if (!r1.ok) return;
  assert.equal(r1.framesPresented, 2);
  assert.notEqual(r1.swapchainSha256, r0.swapchainSha256, "animated frames must advance");
  assert.equal(r1.liveMemBytes, 640, "destroyed texture memory released");

  // `r5064512876`: RGBA8_UNORM vs BGRA8_UNORM_SRGB preserve exact R/G/B/A channel order on clear and draw!
  const sFmt = new GpuCommandStreamBuilder()
    .createTexture2D(3, 2, 2, GPU_TEX_FMT.RGBA8_UNORM)
    .createTexture2D(4, 2, 2, GPU_TEX_FMT.BGRA8_UNORM_SRGB)
    .beginPass(3, 0xff112233) // A=0xff, R=0x11, G=0x22, B=0x33
    .endPass()
    .beginPass(4, 0xff112233)
    .endPass()
    .build();
  const rFmt = gpu.submit(sFmt);
  assert.equal(rFmt.ok, true, rFmt.ok ? "" : rFmt.message);
  const rgbaPx = gpu.readbackResource(3);
  const bgraPx = gpu.readbackResource(4);
  assert.ok(rgbaPx !== null && bgraPx !== null);
  assert.deepEqual(Array.from(rgbaPx.subarray(0, 4)), [0x11, 0x22, 0x33, 0xff], "RGBA8_UNORM must store R,G,B,A");
  assert.deepEqual(Array.from(bgraPx.subarray(0, 4)), [0x33, 0x22, 0x11, 0xff], "BGRA8_UNORM_SRGB must store B,G,R,A");

  // Device-loss recovery: returns gpu-device-lost until resetAfterDeviceLoss(), then cleanly renders again!
  gpu.triggerDeviceLoss();
  const rLost = gpu.submit(new GpuCommandStreamBuilder().presentSwapchain(0).build());
  assert.equal(rLost.ok, false);
  if (!rLost.ok) assert.equal(rLost.code, "gpu-device-lost");
  gpu.resetAfterDeviceLoss();
  assert.equal(gpu.getLiveResourceCount(), 0);
  const rRec = gpu.submit(
    new GpuCommandStreamBuilder()
      .beginPass(0, 0xff000000)
      .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.SOLID_QUAD_2D)
      .draw(6, 1, 0)
      .endPass()
      .presentSwapchain(0)
      .build(),
  );
  assert.equal(rRec.ok, true);

  // Explicit opt-in custom shader (`allowUnverifiedShaders: true`) tracks 4th-class `shaderBytes`!
  const shaderSrc = new TextEncoder().encode("vertex void vs_main() {} fragment float4 fs_main() { return float4(1); }");
  const gpuShader = new GpuNullBackend(16, 16, { allowUnverifiedShaders: true });
  const sCustom = new GpuCommandStreamBuilder()
    .createShaderPipeline(10, 0x3, shaderSrc)
    .beginPass(0, 0xff000000)
    .bindPipeline(GPU_PIPE_KIND.CUSTOM_UNVERIFIED, 10)
    .draw(3, 1, 0)
    .endPass()
    .presentSwapchain(0)
    .build();
  const rCust = gpuShader.submit(sCustom);
  assert.equal(rCust.ok, true, rCust.ok ? "" : rCust.message);
  if (rCust.ok) {
    assert.equal(rCust.totalShaderBytes, shaderSrc.length);
  }
});

test("invalid-corpus rejection: 15 adversarial streams fail closed atomically with ZERO side effects", () => {
  const gpu = new GpuNullBackend(16, 16, { maxMemBytes: 1024 });
  const seed = gpu.submit(new GpuCommandStreamBuilder().createBuffer(1, 64, GPU_BUF_USAGE.VERTEX).build());
  assert.equal(seed.ok, true);
  assert.equal(gpu.getLiveResourceCount(), 1);
  assert.equal(gpu.getLiveMemBytes(), 64);

  const cases: readonly { readonly name: string; readonly stream: Uint8Array; readonly code: string }[] = [
    { name: "truncated header", stream: new Uint8Array(8), code: "gpu-stream-size-invalid" },
    { name: "bad magic", stream: new Uint8Array(16), code: "gpu-stream-bad-magic" },
    {
      name: "unknown opcode",
      stream: (() => {
        const b = new GpuCommandStreamBuilder().presentSwapchain(0).build();
        new DataView(b.buffer).setUint32(16, 999, true);
        return b;
      })(),
      code: "gpu-cmd-unknown-opcode",
    },
    {
      name: "duplicate resource id",
      stream: new GpuCommandStreamBuilder().createBuffer(1, 32, GPU_BUF_USAGE.VERTEX).build(),
      code: "gpu-resource-id-invalid",
    },
    {
      name: "destroy unknown resource",
      stream: new GpuCommandStreamBuilder().destroyResource(99).build(),
      code: "gpu-resource-unknown",
    },
    {
      name: "double destroy in one stream",
      stream: new GpuCommandStreamBuilder().createBuffer(2, 16, GPU_BUF_USAGE.VERTEX).destroyResource(2).destroyResource(2).build(),
      code: "gpu-resource-unknown",
    },
    {
      name: "upload buffer out of bounds",
      stream: new GpuCommandStreamBuilder().uploadBuffer(1, 60, new Uint8Array(8)).build(),
      code: "gpu-buffer-oob",
    },
    {
      name: "memory quota overflow",
      stream: new GpuCommandStreamBuilder().createBuffer(2, 2048, GPU_BUF_USAGE.VERTEX).build(),
      code: "gpu-mem-quota-exceeded",
    },
    {
      name: "nested render pass",
      stream: new GpuCommandStreamBuilder().beginPass(0, 0).beginPass(0, 0).endPass().endPass().build(),
      code: "gpu-pass-nested",
    },
    {
      name: "unclosed render pass",
      stream: new GpuCommandStreamBuilder().beginPass(0, 0).build(),
      code: "gpu-pass-unclosed",
    },
    {
      name: "draw outside pass",
      stream: new GpuCommandStreamBuilder().draw(3, 1, 0).build(),
      code: "gpu-cmd-outside-pass",
    },
    {
      name: "draw without pipeline",
      stream: new GpuCommandStreamBuilder().beginPass(0, 0).draw(3, 1, 0).endPass().build(),
      code: "gpu-no-pipeline-bound",
    },
    {
      name: "invalid pipeline kind",
      stream: new GpuCommandStreamBuilder().beginPass(0, 0).bindPipeline(99, 1).endPass().build(),
      code: "gpu-pipe-kind-invalid",
    },
    {
      name: "custom shader refused without opt-in",
      stream: new GpuCommandStreamBuilder().createShaderPipeline(5, 3, new TextEncoder().encode("shader")).build(),
      code: "gpu-shader-unverified-disallowed",
    },
    {
      name: "atomic rollback on mid-stream error (create buffer 77 then OOB upload)",
      stream: new GpuCommandStreamBuilder()
        .createBuffer(77, 32, GPU_BUF_USAGE.VERTEX)
        .uploadBuffer(77, 28, new Uint8Array(8))
        .build(),
      code: "gpu-buffer-oob",
    },
    {
      name: "DRAW exceeds bound vertex buffer range (`r5064512874`)",
      stream: new GpuCommandStreamBuilder()
        .beginPass(0, 0)
        .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.SOLID_QUAD_2D)
        .bindVertexBuffer(0, 1, 0, 16)
        .draw(5, 1, 0) // 5 * 16 = 80 > 64 B buffer
        .endPass()
        .build(),
      code: "gpu-vertex-oob",
    },
    {
      name: "UPLOAD_BUFFER 32-bit padding wrap (0xffffffff)",
      stream: (() => {
        const b = new GpuCommandStreamBuilder().uploadBuffer(1, 0, new Uint8Array(0)).build();
        new DataView(b.buffer).setUint32(16 + 16, 0xffffffff, true);
        return b;
      })(),
      code: "gpu-cmd-length-invalid",
    },
    {
      name: "BEGIN_PASS targeting DEPTH32_FLOAT refused as color attachment",
      stream: new GpuCommandStreamBuilder()
        .createTexture2D(88, 4, 4, GPU_TEX_FMT.DEPTH32_FLOAT)
        .beginPass(88, 0)
        .endPass()
        .build(),
      code: "gpu-texture-fmt-invalid",
    },
  ];

  for (let i = 0; i < cases.length; i++) {
    const c = cases[i]!;
    const res = gpu.submit(c.stream);
    assert.equal(res.ok, false, `case '${c.name}' must fail closed`);
    if (!res.ok) {
      assert.equal(res.code, c.code, `case '${c.name}' expected ${c.code}, got ${res.code} (${res.message})`);
    }
    // ATOMICITY PROOF: zero side effects after EVERY rejected stream!
    assert.equal(gpu.getLiveResourceCount(), 1, `case '${c.name}' mutated resource count`);
    assert.equal(gpu.getLiveMemBytes(), 64, `case '${c.name}' mutated live memory`);
  }

  // Direct pure validator check on unknown command opcode inside valid framing:
  const emptyMap = new Map();
  const v = validateGpuCommandStream(new GpuCommandStreamBuilder().presentSwapchain(0).build(), emptyMap, 0);
  assert.equal(v.ok, true);
  if (v.ok) {
    assert.equal(v.summary.commandCount, 1);
    assert.equal(v.summary.presentCount, 1);
  }
  assert.equal(GPU_CMD.DRAW, 9);
});

test("a stream of large draws is refused at a pixel-work budget instead of running the loops", () => {
  // 512x512 = 262,144 pixels per draw; 80 draws is 21 million pixel writes for one submit.
  const gpu = new GpuNullBackend(32, 32);
  const heavy = new GpuCommandStreamBuilder()
    .createTexture2D(1, 512, 512, GPU_TEX_FMT.BGRA8_UNORM_SRGB)
    .beginPass(1, 0xff000000)
    .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.OCEAN_WAVE_3D);
  for (let i = 0; i < 80; i++) heavy.draw(3, 1, 0);
  const rHeavy = gpu.submit(heavy.endPass().presentSwapchain(0).build());
  assert.equal(rHeavy.ok, false, "80 full-target draws must not be run as 21 million pixel writes");
  if (!rHeavy.ok) assert.equal(rHeavy.code, "gpu-work-budget-exceeded");
  // Refused before anything was committed: the refused stream's own texture never existed, so the
  // same id can be created again and the earlier commands left no trace.
  const retry = gpu.submit(new GpuCommandStreamBuilder().createTexture2D(1, 16, 16, GPU_TEX_FMT.BGRA8_UNORM_SRGB).build());
  assert.equal(retry.ok, true, retry.ok ? "" : `refused stream left side effects: ${retry.message}`);

  // Positive control: the same commands on a small target stay inside the budget.
  const small = new GpuCommandStreamBuilder()
    .createTexture2D(1, 32, 32, GPU_TEX_FMT.BGRA8_UNORM_SRGB)
    .beginPass(1, 0xff000000)
    .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.OCEAN_WAVE_3D)
    .draw(3, 1, 0)
    .draw(3, 1, 0)
    .endPass()
    .presentSwapchain(0)
    .build();
  const rSmall = new GpuNullBackend(32, 32).submit(small);
  assert.equal(rSmall.ok, true, rSmall.ok ? "" : rSmall.message);
});
