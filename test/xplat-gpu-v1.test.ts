import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import {
  APP_V1_PROFILE_ID,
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
  computeTranscriptV2Digest,
  packAppPayloadV1,
  patchPinnedAppImage,
  replayHeadlessAppV2,
  resolveHostSlotsWithProfiles,
  runHeadlessAppV2,
  slotOffset,
  validateGpuCommandStream,
  verifyAppPayloadV1ForIsa,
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

test("host-abi-gpu-v1 (slots 47..50) wires end-to-end through profile resolution, app-payload, Headless Replay v2, and xplat-app-pack/xplat-app-run --gpu", () => {
  // 1. Profile resolution: gpu-v1 requires app-v1, unlocks 47..50, keeps 51+ forbidden!
  const missingPrereq = resolveHostSlotsWithProfiles(["host_exit", "host_gpu_init"], [GPU_V1_PROFILE_ID]);
  assert.equal(missingPrereq.ok, false);
  if (!missingPrereq.ok) assert.equal(missingPrereq.code, "host-slot-profile-required");

  const withoutGpu = resolveHostSlotsWithProfiles(["host_exit", "host_gpu_init"], [APP_V1_PROFILE_ID]);
  assert.equal(withoutGpu.ok, false);
  if (!withoutGpu.ok) assert.equal(withoutGpu.code, "host-slot-profile-required");

  const withGpu = resolveHostSlotsWithProfiles(
    ["host_exit", "host_write", "host_win_create", "host_win_destroy", "host_gpu_init", "host_gpu_submit", "host_gpu_readback", "host_gpu_destroy"],
    [APP_V1_PROFILE_ID, GPU_V1_PROFILE_ID],
  );
  assert.equal(withGpu.ok, true, withGpu.ok ? "" : withGpu.message);

  // 2. Build a valid ZLGPU1 built-in OCEAN_WAVE_3D stream to embed in rodata (`core + 0x40000`).
  const oceanStream = new GpuCommandStreamBuilder()
    .beginPass(0, 0xff101820)
    .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.OCEAN_WAVE_3D)
    .draw(3, 1, 0)
    .endPass()
    .presentSwapchain(0)
    .build();

  // Hand-authored AArch64 guest core exercising slots 33, 47, 48, 49, 50, 34, 2, 0 under --strict-reads!
  //   x19 = scratch base ([x0, #40]); zeroes [x19, #0..#255] so strictReadSafety proves every struct byte initialized.
  //   rodata (core + 0x40000) holds `oceanStream` (`streamLen` bytes).
  const streamLen = oceanStream.length;
  assert.ok(streamLen > 0 && streamLen < 4096);
  const words: number[] = [
    0xf9401413, // 00: ldr x19, [x0, #40] (scratch)
    0xd2800001, // 04: mov x1, #0
    // 08: zero_loop (32 qwords = 256 bytes at [x19+0..+255])
    0xf8217a7f, // 08: str xzr, [x19, x1, lsl #3]
    0x91000421, // 0c: add x1, x1, #1
    0xf100803f, // 10: cmp x1, #32
    0x54ffffa3, // 14: b.lo 0x08 (-3 insns)
    // 18: ZLWinDesc at [x19+0]: w=64, h=64, flags=0
    0x52800801, // 18: mov w1, #64
    0xb9000261, // 1c: str w1, [x19, #0]
    0xb9000661, // 20: str w1, [x19, #4]
    // 24: host_win_create(x19, x19+0x30, 0) -> x20
    0xaa1303e0, // 24: mov x0, x19
    0x9100c261, // 28: add x1, x19, #0x30
    0xd2800002, // 2c: mov x2, #0
    arm64Bl(0x30, slotOffset(33)), // 30: bl host_win_create
    0xaa0003f4, // 34: mov x20, x0 (win_h)
    // 38: host_gpu_init(x20, x19+0x40) -> x21
    0xaa1403e0, // 38: mov x0, x20
    0x91010261, // 3c: add x1, x19, #0x40 (zeroed 32 B GpuInitDesc)
    arm64Bl(0x40, slotOffset(47)), // 40: bl host_gpu_init
    0xaa0003f5, // 44: mov x21, x0 (gpu_h)
    // 48: host_gpu_submit(x21, rodata+0, streamLen, x19+0x80)
    0xaa1503e0, // 48: mov x0, x21
    0x90008001, // 4c: adrp x1, +0x1000000 (rodata base; 4096 pages -> immhi=0x400 -> 0x90008001)
    (0xd2800002 | ((streamLen & 0xffff) << 5)) >>> 0, // 50: movz x2, #streamLen
    0x91020263, // 54: add x3, x19, #0x80 (32 B GpuSubmitResult out)
    arm64Bl(0x58, slotOffset(48)), // 58: bl host_gpu_submit
    0xb9010260, // 5c: str w0, [x19, #0x100] (submit_rc)
    // 60: host_gpu_readback(x21, 0 /* swapchain */, x19+0x104, 16)
    0xaa1503e0, // 60: mov x0, x21
    0xd2800001, // 64: mov x1, #0
    0x91041262, // 68: add x2, x19, #0x104
    0xd2800203, // 6c: mov x3, #16
    arm64Bl(0x70, slotOffset(49)), // 70: bl host_gpu_readback
    0xb9011660, // 74: str w0, [x19, #0x114] (readback_rc)
    // 78: host_gpu_destroy(x21)
    0xaa1503e0, // 78: mov x0, x21
    arm64Bl(0x7c, slotOffset(50)), // 7c: bl host_gpu_destroy
    // 80: host_win_destroy(x20)
    0xaa1403e0, // 80: mov x0, x20
    arm64Bl(0x84, slotOffset(34)), // 84: bl host_win_destroy
    // 88: host_write(1, x19+0x80, 32) -> write GpuSubmitResult
    0xd2800020, // 88: mov x0, #1
    0x91020261, // 8c: add x1, x19, #0x80
    0xd2800402, // 90: mov x2, #32
    arm64Bl(0x94, slotOffset(2)), // 94: bl host_write
    // 98: host_write(1, x19+0x100, 24) -> write submit_rc(4) + 16 swapchain px + readback_rc(4)
    0xd2800020, // 98: mov x0, #1
    0x91040261, // 9c: add x1, x19, #0x100
    0xd2800302, // a0: mov x2, #24
    arm64Bl(0xa4, slotOffset(2)), // a4: bl host_write
    // a8: host_exit(0)
    0xd2800000, // a8: mov x0, #0
    arm64Bl(0xac, slotOffset(0)), // ac: bl host_exit
  ];
  const gpuCoreBytes = arm64Le(words);
  const gpuSlotIndices = [0, 2, 33, 34, 47, 48, 49, 50];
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

  // Negative: packing slots 47..50 WITHOUT enableGpuV1 MUST fail closed!
  const badNoGpu = packAppPayloadV1({
    isa: "aarch64",
    coreBytes: gpuCoreBytes,
    rodataBytes: Array.from(oceanStream),
    allowedSlotIndices: gpuSlotIndices,
    strictReadSafety: true,
  });
  assert.equal(badNoGpu.ok, false);
  if (!badNoGpu.ok) assert.equal(badNoGpu.code, "app-payload-reserved-slot");

  // Negative: slot 52 is ALWAYS forbidden even WITH enableGpuV1 (slot 51 is host_mmap_ro)!
  const badSlot52 = packAppPayloadV1({
    isa: "aarch64",
    coreBytes: gpuCoreBytes,
    rodataBytes: Array.from(oceanStream),
    allowedSlotIndices: [...gpuSlotIndices, 52],
    enableGpuV1: true,
    strictReadSafety: true,
  });
  assert.equal(badSlot52.ok, false);
  if (!badSlot52.ok) assert.equal(badSlot52.code, "app-payload-reserved-slot");

  // Positive: packAppPayloadV1 + verifyAppPayloadV1ForIsa with enableGpuV1 + strictReadSafety!
  const packed = packAppPayloadV1({
    isa: "aarch64",
    coreBytes: gpuCoreBytes,
    rodataBytes: Array.from(oceanStream),
    allowedSlotIndices: gpuSlotIndices,
    enableGpuV1: true,
    strictReadSafety: true,
  });
  assert.equal(packed.ok, true, packed.ok ? "" : packed.message);
  if (!packed.ok) return;
  assert.equal(packed.gpuV1, true);
  assert.equal(packed.gpuShaderUnverified, false);
  const ver = verifyAppPayloadV1ForIsa(packed.payload, "aarch64", { strictReadSafety: true });
  assert.equal(ver.ok, true, ver.ok ? "" : ver.message);

  // Positive: Direct Headless Replay v2 execution renders non-blank OCEAN_WAVE_3D frame & readback!
  const hRun = runHeadlessAppV2({
    coreBytes: gpuCoreBytes,
    rodataBytes: Array.from(oceanStream),
    allowedHostSlots: gpuSlotNames,
    enableGpuV1: true,
  });
  assert.equal(hRun.ok, true, hRun.ok ? "" : hRun.message);
  if (!hRun.ok) return;
  assert.equal(hRun.outcome, "exited");
  assert.equal(hRun.exitCode, 0);
  assert.equal(hRun.gpuSubmits, 1);
  assert.equal(hRun.gpuFramesRendered, 1);
  assert.equal(hRun.gpuShaderBytes, 0);
  assert.equal(hRun.stdout.length, 56);
  const outDv = new DataView(hRun.stdout.buffer, hRun.stdout.byteOffset, 56);
  assert.equal(outDv.getUint32(0, true), 5, "commandCount = 5");
  assert.equal(outDv.getUint32(4, true), 1, "drawCount = 1");
  assert.equal(outDv.getUint32(12, true), 1, "presentCount = 1");
  assert.equal(outDv.getUint32(16, true), 1, "framesPresented = 1");
  assert.equal(outDv.getInt32(32, true), 0, "submit_rc = 0");
  assert.equal(outDv.getInt32(52, true), 16, "readback_rc = 16");
  // Swapchain pixels [36..52) MUST be non-blank!
  let nonZeroPx = 0;
  for (let i = 36; i < 52; i++) if (hRun.stdout[i] !== 0) nonZeroPx += 1;
  assert.ok(nonZeroPx > 0, "OCEAN_WAVE_3D swapchain readback must be non-blank");

  // Replay round-trip: replayHeadlessAppV2 MUST replay the gpu-v1 transcript bit-for-bit,
  // including matching rendered-frame presentedDigests (`discussion_r5076974080`)!
  const hReplay = replayHeadlessAppV2(
    {
      coreBytes: gpuCoreBytes,
      rodataBytes: Array.from(oceanStream),
      allowedHostSlots: gpuSlotNames,
      enableGpuV1: true,
    },
    hRun.transcript,
  );
  assert.equal(hReplay.ok, true, hReplay.ok ? "" : hReplay.message);
  if (hReplay.ok) {
    assert.equal(hReplay.outcome, "exited", `gpu-v1 replay failed: ${hReplay.detail}`);
    assert.equal(hReplay.exitCode, 0);
    assert.equal(hReplay.gpuSubmits, 1);
    assert.equal(hReplay.gpuFramesRendered, 1);
    assert.deepEqual(hReplay.presentedDigests, hRun.presentedDigests, "replayed GPU presentedDigests must match rendered swapchain digest");
    assert.equal(hReplay.transcript.transcript_sha256, hRun.transcript.transcript_sha256);
  }

  // Native template patchers now accept verified GPU_V1 payloads (all 3 OS templates implement slots 47..50),
  // while still rejecting non-template images fail-closed!
  const dummyTpl = new Uint8Array(256);
  const badMachO = patchPinnedAppImage("macho64", dummyTpl, packed.payload);
  assert.equal(badMachO.ok, false);
  if (!badMachO.ok) assert.notEqual(badMachO.code, "app-image-gpu-v1-unsupported");

  // Regression (`discussion_r5076974067`): GPU readbacks > 1 MiB (e.g. 1.5 MiB = 0x180000 B)
  // MUST succeed identically during both recording AND replay!
  const bigReadLen = 0x180000; // 1.5 MiB (> 1 MiB)
  const bigBufStream = new GpuCommandStreamBuilder()
    .createBuffer(1, bigReadLen, GPU_BUF_USAGE.READBACK)
    .uploadBuffer(1, 0, Uint8Array.from([0xde, 0xad, 0xbe, 0xef]))
    .build();
  const bigWords: number[] = [
    0xf9401413, // 00: ldr x19, [x0, #40] (scratch)
    0xa9007e7f, // 04: stp xzr, xzr, [x19, #0]
    0xa9017e7f, // 08: stp xzr, xzr, [x19, #16]
    0xa9027e7f, // 0c: stp xzr, xzr, [x19, #32]
    0xa9047e7f, // 10: stp xzr, xzr, [x19, #64]
    0xa9057e7f, // 14: stp xzr, xzr, [x19, #80]
    0x52800801, // 18: mov w1, #64
    0xb9000261, // 1c: str w1, [x19, #0]
    0xb9000661, // 20: str w1, [x19, #4]
    0xaa1303e0, // 24: mov x0, x19
    0x9100c261, // 28: add x1, x19, #0x30
    0xd2800002, // 2c: mov x2, #0
    arm64Bl(0x30, slotOffset(33)), // 30: host_win_create -> x20
    0xaa0003f4, // 34: mov x20, x0
    0xaa1403e0, // 38: mov x0, x20
    0x91010261, // 3c: add x1, x19, #0x40
    arm64Bl(0x40, slotOffset(47)), // 40: host_gpu_init -> x21
    0xaa0003f5, // 44: mov x21, x0
    0xd2a00300, // 48: movz x0, #0x18, lsl #16 (0x180000 = 1.5 MiB)
    arm64Bl(0x4c, slotOffset(4)), // 4c: host_mem_alloc(1.5 MiB) -> x22
    0xaa0003f6, // 50: mov x22, x0
    0xf10002df, // 54: cmp x22, #0
    0x540002ed, // 58: b.le 0xb4 (+23 insns = 0x5c -> 0xb4 = 0x58 + 0x5c)
    0xaa1503e0, // 5c: mov x0, x21
    0x90008001, // 60: adrp x1, +0x1000000 (rodata)
    (0xd2800002 | ((bigBufStream.length & 0xffff) << 5)) >>> 0, // 64: movz x2, #bigBufStream.length
    0x91020263, // 68: add x3, x19, #0x80
    arm64Bl(0x6c, slotOffset(48)), // 6c: host_gpu_submit
    0xaa1503e0, // 70: mov x0, x21
    0xd2800021, // 74: mov x1, #1 (res_id = 1)
    0xaa1603e2, // 78: mov x2, x22 (1.5 MiB alloc buf)
    0xd2a00303, // 7c: movz x3, #0x18, lsl #16 (1.5 MiB)
    arm64Bl(0x80, slotOffset(49)), // 80: host_gpu_readback(1.5 MiB)
    0xaa1503e0, // 84: mov x0, x21
    arm64Bl(0x88, slotOffset(50)), // 88: host_gpu_destroy
    0xaa1403e0, // 8c: mov x0, x20
    arm64Bl(0x90, slotOffset(34)), // 90: host_win_destroy
    0xd2800020, // 94: mov x0, #1
    0xaa1603e1, // 98: mov x1, x22
    0xd2800082, // 9c: mov x2, #4
    arm64Bl(0xa0, slotOffset(2)), // a0: host_write(1, x22, 4) -> "deadbeef"
    0xaa1603e0, // a4: mov x0, x22
    0xd2a00301, // a8: movz x1, #0x18, lsl #16
    arm64Bl(0xac, slotOffset(5)), // ac: host_mem_free(x22, 1.5 MiB)
    0xd2800000, // b0: mov x0, #0
    arm64Bl(0xb4, slotOffset(0)), // b4: host_exit(0) (also b.le landing -> exits with x0 = err)
  ];
  const bigCoreBytes = arm64Le(bigWords);
  const bigSlots = [...gpuSlotNames, "host_mem_alloc", "host_mem_free"];
  const bigRec = runHeadlessAppV2({
    coreBytes: bigCoreBytes,
    rodataBytes: Array.from(bigBufStream),
    allowedHostSlots: bigSlots,
    enableGpuV1: true,
    maxTranscriptBytes: 16 * 1024 * 1024,
  });
  assert.equal(bigRec.ok, true, bigRec.ok ? "" : bigRec.message);
  if (bigRec.ok) {
    assert.equal(bigRec.outcome, "exited", bigRec.detail);
    assert.equal(Buffer.from(bigRec.stdout).toString("hex"), "deadbeef");
    const bigRep = replayHeadlessAppV2(
      {
        coreBytes: bigCoreBytes,
        rodataBytes: Array.from(bigBufStream),
        allowedHostSlots: bigSlots,
        enableGpuV1: true,
        maxTranscriptBytes: 16 * 1024 * 1024,
      },
      bigRec.transcript,
    );
    assert.equal(bigRep.ok, true, bigRep.ok ? "" : bigRep.message);
    if (bigRep.ok) {
      assert.equal(bigRep.outcome, "exited", `>1 MiB GPU readback replay failed: ${bigRep.detail}`);
      assert.equal(bigRep.transcript.transcript_sha256, bigRec.transcript.transcript_sha256);
    }
  }

  // 3. End-to-end CLI test (`zero xplat-app-pack --gpu --strict-reads` & `zero xplat-app-run --gpu --strict-reads`)!
  const tmp = mkdtempSync(join(tmpdir(), "zl-gpu-v1-cli-"));
  try {
    const coreHexPath = join(tmp, "gpu-ocean.hex");
    const roBinPath = join(tmp, "gpu-ocean.rodata");
    const outPayPath = join(tmp, "gpu-ocean.pay");
    const receiptPath = join(tmp, "gpu-ocean.receipt.json");
    writeFileSync(coreHexPath, gpuCoreBytes.map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n", "utf8");
    writeFileSync(roBinPath, oceanStream);

    const slotsCsv = gpuSlotNames.join(",");

    // CLI negative: --allow-unverified-shaders without --gpu -> exit 2 (usage)
    assert.equal(
      runCli(["xplat-app-pack", "--target", "darwin-aarch64", "--file", coreHexPath, "--out", outPayPath, "--allow-unverified-shaders"]).status,
      2,
    );

    // CLI negative: GPU slot without --gpu -> exit 1 (`host-slot-profile-required`)
    const rNoGpu = runCli([
      "xplat-app-pack",
      "--target",
      "darwin-aarch64",
      "--file",
      coreHexPath,
      "--rodata",
      roBinPath,
      "--slots",
      slotsCsv,
      "--out",
      outPayPath,
    ]);
    assert.equal(rNoGpu.status, 1);
    assert.equal((JSON.parse(rNoGpu.stdout) as { code: string }).code, "host-slot-profile-required");

    // CLI positive: pack with --gpu --strict-reads --receipt
    const rPack = runCli([
      "xplat-app-pack",
      "--target",
      "darwin-aarch64",
      "--file",
      coreHexPath,
      "--rodata",
      roBinPath,
      "--slots",
      slotsCsv,
      "--gpu",
      "--strict-reads",
      "--receipt",
      receiptPath,
      "--out",
      outPayPath,
    ]);
    assert.equal(rPack.status, 0, `CLI gpu pack failed: ${rPack.stdout} ${rPack.stderr}`);
    const jPack = JSON.parse(rPack.stdout) as { ok: boolean; gpu_v1: boolean; strict_reads: boolean };
    assert.equal(jPack.ok, true);
    assert.equal(jPack.gpu_v1, true);
    assert.equal(jPack.strict_reads, true);
    const rec = JSON.parse(readFileSync(receiptPath, "utf8")) as { profile: string; gpu_v1: boolean };
    assert.equal(rec.profile, "app-v1+gpu-v1");
    assert.equal(rec.gpu_v1, true);

    // CLI positive: headless run with --gpu --strict-reads produces identical pixels & stats!
    const rRun = runCli([
      "xplat-app-run",
      "--target",
      "darwin-aarch64",
      "--mode",
      "headless",
      "--file",
      coreHexPath,
      "--rodata",
      roBinPath,
      "--slots",
      slotsCsv,
      "--gpu",
      "--strict-reads",
    ]);
    assert.equal(rRun.status, 0, `CLI gpu run failed: ${rRun.stdout} ${rRun.stderr}`);
    const jRun = JSON.parse(rRun.stdout) as {
      ok: boolean;
      gpu_v1: boolean;
      gpu_submits: number;
      gpu_frames: number;
      shader_bytes: number;
      stdout_hex: string;
    };
    assert.equal(jRun.ok, true);
    assert.equal(jRun.gpu_v1, true);
    assert.equal(jRun.gpu_submits, 1);
    assert.equal(jRun.gpu_frames, 1);
    assert.equal(jRun.shader_bytes, 0);
    assert.equal(jRun.stdout_hex, Buffer.from(hRun.stdout).toString("hex"));

    // Custom shader stream: MUST return -EPERM (-1) without --allow-unverified-shaders, and SUCCEED with shader_bytes > 0 WITH it!
    const shaderSrc = new TextEncoder().encode("fragment float4 main() { return float4(1,0,0,1); }");
    const customStream = new GpuCommandStreamBuilder()
      .createShaderPipeline(7, 3, shaderSrc)
      .beginPass(0, 0xff000000)
      .bindPipeline(GPU_PIPE_KIND.CUSTOM_UNVERIFIED, 7)
      .draw(3, 1, 0)
      .endPass()
      .presentSwapchain(0)
      .build();
    // Patch movz x2, #customStream.length at word index 20 (offset 0x50):
    const customWords = words.slice();
    customWords[20] = (0xd2800002 | ((customStream.length & 0xffff) << 5)) >>> 0;
    const customCorePath = join(tmp, "gpu-custom.hex");
    const customRoPath = join(tmp, "gpu-custom.rodata");
    writeFileSync(customCorePath, arm64Le(customWords).map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n", "utf8");
    writeFileSync(customRoPath, customStream);

    const rNoShader = runCli([
      "xplat-app-run",
      "--target",
      "darwin-aarch64",
      "--mode",
      "headless",
      "--file",
      customCorePath,
      "--rodata",
      customRoPath,
      "--slots",
      slotsCsv,
      "--gpu",
      "--strict-reads",
    ]);
    assert.equal(rNoShader.status, 0, rNoShader.stdout);
    const jNoShader = JSON.parse(rNoShader.stdout) as { gpu_submits: number; shader_bytes: number; stdout_hex: string };
    assert.equal(jNoShader.gpu_submits, 0, "unverified shader submit must be rejected without opt-in");
    assert.equal(jNoShader.shader_bytes, 0);
    const noShaderBuf = Buffer.from(jNoShader.stdout_hex, "hex");
    assert.equal(noShaderBuf.readInt32LE(32), -1, "submit_rc must be -EPERM (-1) without --allow-unverified-shaders");

    const rWithShader = runCli([
      "xplat-app-run",
      "--target",
      "darwin-aarch64",
      "--mode",
      "headless",
      "--file",
      customCorePath,
      "--rodata",
      customRoPath,
      "--slots",
      slotsCsv,
      "--gpu",
      "--allow-unverified-shaders",
      "--strict-reads",
    ]);
    assert.equal(rWithShader.status, 0, rWithShader.stdout);
    const jWithShader = JSON.parse(rWithShader.stdout) as {
      ok: boolean;
      gpu_shader_unverified: boolean;
      gpu_submits: number;
      gpu_frames: number;
      shader_bytes: number;
    };
    assert.equal(jWithShader.ok, true);
    assert.equal(jWithShader.gpu_shader_unverified, true);
    assert.equal(jWithShader.gpu_submits, 1);
    assert.equal(jWithShader.gpu_frames, 1);
    assert.equal(jWithShader.shader_bytes, shaderSrc.length);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("GPU readback copies strictly the requested range without cloning large resources on zero-length or tiny reads", () => {
  // 1. Direct GpuNullBackend ranged readback check on a 16 MiB resource:
  const largeSize = 16 * 1024 * 1024;
  const gpu = new GpuNullBackend(64, 64, { maxMemBytes: 32 * 1024 * 1024 });
  const initStream = new GpuCommandStreamBuilder()
    .createBuffer(1, largeSize, GPU_BUF_USAGE.READBACK)
    .uploadBuffer(1, 0, Uint8Array.from([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]))
    .build();
  const sRes = gpu.submit(initStream);
  assert.equal(sRes.ok, true, sRes.ok ? "" : sRes.message);
  assert.equal(gpu.getTotalReadbackBytesCopied(), 0);

  // 1,000 zero-length readbacks of the 16 MiB buffer MUST copy 0 bytes total (never 16 GiB)!
  for (let i = 0; i < 1000; i++) {
    const z = gpu.readbackRange(1, 0, 0);
    assert.ok(z !== null && z.length === 0);
  }
  assert.equal(gpu.getTotalReadbackBytesCopied(), 0, "zero-length readbacks must copy 0 bytes");

  // 1,000 4-byte readbacks MUST copy strictly 4,000 bytes total!
  for (let i = 0; i < 1000; i++) {
    const b4 = gpu.readbackRange(1, 4, 0);
    assert.ok(b4 !== null && b4.length === 4);
    assert.deepEqual(Array.from(b4), [0x11, 0x22, 0x33, 0x44]);
  }
  assert.equal(gpu.getTotalReadbackBytesCopied(), 4000, "small readbacks must copy strictly the requested byte count");

  // Out-of-bounds offset or unknown resource fails closed with null!
  assert.equal(gpu.readbackRange(1, 4, largeSize + 1), null);
  assert.equal(gpu.readbackRange(999, 0, 0), null);

  // 2. End-to-end Headless Replay v2 guest loop performing 128 zero-length + 128 4-byte readbacks
  //    from a 16 MiB GPU buffer must complete swiftly and stay strictly bounded.
  const loopWords: number[] = [
    0xf9401413, // 00: ldr x19, [x0, #40] (scratch)
    0xa9007e7f, // 04: stp xzr, xzr, [x19, #0]
    0xa9017e7f, // 08: stp xzr, xzr, [x19, #16]
    0xa9027e7f, // 0c: stp xzr, xzr, [x19, #32]
    0xa9047e7f, // 10: stp xzr, xzr, [x19, #64]
    0xa9057e7f, // 14: stp xzr, xzr, [x19, #80]
    0x52800801, // 18: mov w1, #64
    0xb9000261, // 1c: str w1, [x19, #0]
    0xb9000661, // 20: str w1, [x19, #4]
    0xaa1303e0, // 24: mov x0, x19
    0x9100c261, // 28: add x1, x19, #0x30
    0xd2800002, // 2c: mov x2, #0
    arm64Bl(0x30, slotOffset(33)), // 30: host_win_create -> x20
    0xaa0003f4, // 34: mov x20, x0
    0xaa1403e0, // 38: mov x0, x20
    0x91010261, // 3c: add x1, x19, #0x40
    arm64Bl(0x40, slotOffset(47)), // 40: host_gpu_init -> x21
    0xaa0003f5, // 44: mov x21, x0
    0xaa1503e0, // 48: mov x0, x21
    0x90008001, // 4c: adrp x1, +0x1000000 (rodata)
    (0xd2800002 | ((initStream.length & 0xffff) << 5)) >>> 0, // 50: movz x2, #initStream.length
    0x91020263, // 54: add x3, x19, #0x80
    arm64Bl(0x58, slotOffset(48)), // 58: host_gpu_submit(16 MiB READBACK buffer)
    0xd2801016, // 5c: mov x22, #128 (loop counter)
    // loop_top (0x60):
    0xaa1503e0, // 60: mov x0, x21
    0xd2800021, // 64: mov x1, #1
    0x91040262, // 68: add x2, x19, #0x100
    0xd2800003, // 6c: mov x3, #0 (zero-length readback!)
    arm64Bl(0x70, slotOffset(49)), // 70: host_gpu_readback(0 B)
    0xaa1503e0, // 74: mov x0, x21
    0xd2800021, // 78: mov x1, #1
    0x91040262, // 7c: add x2, x19, #0x100
    0xd2800083, // 80: mov x3, #4 (4-byte readback!)
    arm64Bl(0x84, slotOffset(49)), // 84: host_gpu_readback(4 B)
    0xd10006d6, // 88: sub x22, x22, #1
    0xb5fffea6, // 8c: cbnz x22, 0x60 (-11 insns -> 0x60 = 0x8c - 44; (-11 & 0x7ffff) << 5 | 22 = 0xb5fffea6? Check exact!)
    0xaa1503e0, // 90: mov x0, x21
    arm64Bl(0x94, slotOffset(50)), // 94: host_gpu_destroy
    0xaa1403e0, // 98: mov x0, x20
    arm64Bl(0x9c, slotOffset(34)), // 9c: host_win_destroy
    0xd2800020, // a0: mov x0, #1
    0x91040261, // a4: add x1, x19, #0x100
    0xd2800082, // a8: mov x2, #4
    arm64Bl(0xac, slotOffset(2)), // ac: host_write(1, x19+0x100, 4) -> "11223344"
    0xd2800000, // b0: mov x0, #0
    arm64Bl(0xb4, slotOffset(0)), // b4: host_exit(0)
  ];
  // Encode exact `cbnz x22, 0x60` from 0x8c: delta = -11 insns => imm19 = (-11 & 0x7ffff) = 0x7fff5 => (0xb5000000 | (0x7fff5 << 5) | 22)
  loopWords[0x8c / 4] = (0xb5000000 | (((-11) & 0x7ffff) << 5) | 22) >>> 0;

  const loopRes = runHeadlessAppV2({
    coreBytes: arm64Le(loopWords),
    rodataBytes: Array.from(initStream),
    allowedHostSlots: [
      "host_exit",
      "host_write",
      "host_win_create",
      "host_win_destroy",
      "host_gpu_init",
      "host_gpu_submit",
      "host_gpu_readback",
      "host_gpu_destroy",
    ],
    enableGpuV1: true,
    maxPayloadBytes: 4096, // Strict 4 KiB total payload budget — full-clone would exceed by 1000x!
  });
  assert.equal(loopRes.ok, true, loopRes.ok ? "" : loopRes.message);
  if (loopRes.ok) {
    assert.equal(loopRes.outcome, "exited", loopRes.detail);
    assert.equal(loopRes.exitCode, 0);
    assert.equal(Buffer.from(loopRes.stdout).toString("hex"), "11223344");

    // Regression (`discussion_r5077063661`): legacy v2 transcripts without `payload_out` on entries
    // MUST still replay cleanly!
    const legacyEntries = loopRes.transcript.entries.map((e) => ({
      seq: e.seq,
      step: e.step,
      virtual_ns: e.virtual_ns,
      slot_index: e.slot_index,
      slot_name: e.slot_name,
      args: e.args,
      result: e.result,
      payload_in: e.payload_in,
      out_hex: e.out_hex,
    }));
    const { transcript_sha256: _oldHash, ...baseLegacy } = loopRes.transcript;
    const legacyBase = { ...baseLegacy, entries: legacyEntries };
    const legacyTranscript = { ...legacyBase, transcript_sha256: computeTranscriptV2Digest(legacyBase) };
    const legacyRep = replayHeadlessAppV2(
      {
        coreBytes: arm64Le(loopWords),
        rodataBytes: Array.from(initStream),
        allowedHostSlots: [
          "host_exit",
          "host_write",
          "host_win_create",
          "host_win_destroy",
          "host_gpu_init",
          "host_gpu_submit",
          "host_gpu_readback",
          "host_gpu_destroy",
        ],
        enableGpuV1: true,
        maxPayloadBytes: 4096,
      },
      legacyTranscript,
    );
    assert.equal(legacyRep.ok, true, legacyRep.ok ? "" : legacyRep.message);
    if (legacyRep.ok) {
      assert.equal(legacyRep.outcome, "exited", `legacy v2 transcript without payload_out failed replay: ${legacyRep.detail}`);
    }
  }
});

test("native OS templates wire host-abi-gpu-v1 (slots 47..50) with bit-for-bit Linux native execution + C validator parity", () => {
  // 1. All 3 native OS templates include the shared audited `zl-gpu-v1.h` engine and dispatch slots 47..50.
  for (const rel of [
    "native/app-template-linux.c",
    "native/app-template-win32.c",
    "native/app-template-macos.m",
  ]) {
    const src = readFileSync(join(ROOT, rel), "utf8");
    assert.ok(src.includes('#include "zl-gpu-v1.h"'), `${rel} must include native/zl-gpu-v1.h`);
    assert.ok(src.includes("case 47:"), `${rel} must dispatch slot 47 (host_gpu_init)`);
    assert.ok(src.includes("case 48:"), `${rel} must dispatch slot 48 (host_gpu_submit)`);
    assert.ok(src.includes("case 49:"), `${rel} must dispatch slot 49 (host_gpu_readback)`);
    assert.ok(src.includes("case 50:"), `${rel} must dispatch slot 50 (host_gpu_destroy)`);
    assert.ok(src.includes("ZL_PAYLOAD_FLAG_GPU_V1"), `${rel} must gate slots 47..50 behind ZL_PAYLOAD_FLAG_GPU_V1`);
    assert.ok(src.includes("ZL_PAYLOAD_FLAG_GPU_SHADER"), `${rel} must gate custom shaders behind ZL_PAYLOAD_FLAG_GPU_SHADER`);
  }
  const macSrc = readFileSync(join(ROOT, "native/app-template-macos.m"), "utf8");
  assert.ok(
    macSrc.includes("zl_metal_present_staged(present_sid, ZL_PRESENT_SCALE_NEAREST)"),
    "macOS GPU presentation must scale logical-sized swapchain frames onto Retina drawables",
  );

  // 2. On Linux x86-64 with clang, compile & live-test both `native/zl-gpu-v1.h` directly and a full
  //    `xplat-app-pack --gpu --strict-reads --verify-image` + `xplat-app-verify-image` + native `xplat-app-run`!
  if (process.platform !== "linux" || process.arch !== "x64") return;
  const cc = spawnSync("clang", ["--version"], { encoding: "utf8" });
  if (cc.status !== 0) return;

  const tmp = mkdtempSync(join(tmpdir(), "zl-native-gpu-v1-"));
  try {
    // 2a. Compile `native/app-template-linux.c` with `-std=c11 -O2 -Wall -Wextra -Werror`.
    const tplPath = join(tmp, "app-template-linux");
    const cTpl = spawnSync(
      "clang",
      ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o", tplPath, join(ROOT, "native/app-template-linux.c")],
      { encoding: "utf8" },
    );
    assert.equal(cTpl.status, 0, `linux template compile failed: ${cTpl.stderr}`);

    // 2b. Pack & verify a strict-read SysV x86-64 OCEAN_WAVE_3D core into the Linux ELF64 template,
    //     run natively via `zero xplat-app-run --gpu --strict-reads --mode native`, and assert exact
    //     56-byte bit-for-bit parity with Headless Replay v2!
    const ocean = new GpuCommandStreamBuilder()
      .beginPass(0, 0xff101820)
      .bindPipeline(GPU_PIPE_KIND.BUILTIN, GPU_BUILTIN_PIPE.OCEAN_WAVE_3D)
      .draw(3, 1, 0)
      .endPass()
      .presentSwapchain(0)
      .build();
    const roPath = join(tmp, "ocean.ro");
    writeFileSync(roPath, ocean);

    const x64Call = (from: number, target: number): number[] => {
      const rel = (target - (from + 5)) | 0;
      return [0xe8, rel & 0xff, (rel >>> 8) & 0xff, (rel >>> 16) & 0xff, (rel >>> 24) & 0xff];
    };
    const x: number[] = [];
    const push = (...bs: number[]): void => {
      for (const b of bs) x.push(b);
    };
    push(0x4c, 0x8b, 0x67, 0x28); // mov r12, [rdi + 40] (scratch)
    push(0x31, 0xc9); // xor ecx, ecx
    const zloop = x.length;
    push(0x49, 0xc7, 0x04, 0xcc, 0x00, 0x00, 0x00, 0x00); // mov qword [r12 + rcx*8], 0
    push(0x48, 0x83, 0xc1, 0x01, 0x48, 0x83, 0xf9, 0x20, 0x72, (zloop - (x.length + 2)) & 0xff);
    push(0x41, 0xc7, 0x04, 0x24, 0x40, 0x00, 0x00, 0x00); // w = 64
    push(0x41, 0xc7, 0x44, 0x24, 0x04, 0x40, 0x00, 0x00, 0x00); // h = 64
    push(0x4c, 0x89, 0xe7, 0x49, 0x8d, 0x74, 0x24, 0x30, 0x31, 0xd2);
    push(...x64Call(x.length, slotOffset(33))); // host_win_create
    push(0x49, 0x89, 0xc5);
    push(0x4c, 0x89, 0xef, 0x49, 0x8d, 0x74, 0x24, 0x40);
    push(...x64Call(x.length, slotOffset(47))); // host_gpu_init
    push(0x49, 0x89, 0xc6);
    push(0x4c, 0x89, 0xf7);
    const leaDisp = (0x1000000 - (x.length + 7)) | 0;
    push(0x48, 0x8d, 0x35, leaDisp & 0xff, (leaDisp >>> 8) & 0xff, (leaDisp >>> 16) & 0xff, (leaDisp >>> 24) & 0xff);
    push(0xba, ocean.length & 0xff, (ocean.length >>> 8) & 0xff, 0, 0);
    push(0x49, 0x8d, 0x8c, 0x24, 0x80, 0x00, 0x00, 0x00);
    push(...x64Call(x.length, slotOffset(48))); // host_gpu_submit
    push(0x41, 0x89, 0x84, 0x24, 0x00, 0x01, 0x00, 0x00);
    push(0x4c, 0x89, 0xf7, 0x31, 0xf6, 0x49, 0x8d, 0x94, 0x24, 0x04, 0x01, 0x00, 0x00, 0xb9, 16, 0, 0, 0);
    push(...x64Call(x.length, slotOffset(49))); // host_gpu_readback
    push(0x41, 0x89, 0x84, 0x24, 0x14, 0x01, 0x00, 0x00);
    push(0x4c, 0x89, 0xf7, ...x64Call(x.length + 3, slotOffset(50))); // host_gpu_destroy
    push(0x4c, 0x89, 0xef, ...x64Call(x.length + 3, slotOffset(34))); // host_win_destroy
    push(0xbf, 1, 0, 0, 0, 0x49, 0x8d, 0xb4, 0x24, 0x80, 0x00, 0x00, 0x00, 0xba, 32, 0, 0, 0);
    push(...x64Call(x.length, slotOffset(2)));
    push(0xbf, 1, 0, 0, 0, 0x49, 0x8d, 0xb4, 0x24, 0x00, 0x01, 0x00, 0x00, 0xba, 24, 0, 0, 0);
    push(...x64Call(x.length, slotOffset(2)));
    push(0x31, 0xff, ...x64Call(x.length + 2, slotOffset(0)));

    const hexPath = join(tmp, "ocean-x64.hex");
    const imgPath = join(tmp, "ocean-linux");
    writeFileSync(hexPath, x.map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n");
    const slotsArg =
      "host_exit,host_write,host_win_create,host_win_destroy,host_gpu_init,host_gpu_submit,host_gpu_readback,host_gpu_destroy";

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
    assert.equal(packRun.status, 0, `native gpu-v1 pack failed: ${packRun.stdout} ${packRun.stderr}`);

    const verRun = runCli([
      "xplat-app-verify-image",
      "--target",
      "linux-x86_64",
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
    assert.equal(verRun.status, 0, `native gpu-v1 verify-image failed: ${verRun.stdout} ${verRun.stderr}`);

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
    assert.equal(natRun.status, 0, `native gpu-v1 run failed: ${natRun.stdout} ${natRun.stderr}`);
    const natJson = JSON.parse(natRun.stdout.trim()) as { ok: boolean; exit: number; stdout_hex: string };
    assert.equal(natJson.ok, true);
    assert.equal(natJson.exit, 0);
    // Must match Headless Replay v2 bit-for-bit (GpuSubmitResult + submit_rc=0 + 4 OCEAN_WAVE_3D px + readback_rc=16)!
    assert.equal(
      natJson.stdout_hex,
      "05000000010000000100000001000000010000000000000000000000000000000000000048d848ff4cd84dff50d852ff54d857ff10000000",
    );

    // 2c. Direct C11 harness against `native/zl-gpu-v1.h` verifying atomic refusal of invalid/unverified-shader
    //     streams and bounded ranged readback!
    const harnessC = join(tmp, "gpu-unit.c");
    const harnessBin = join(tmp, "gpu-unit");
    const badShaderStream = new GpuCommandStreamBuilder()
      .createBuffer(1, 64, GPU_BUF_USAGE.READBACK)
      .createShaderPipeline(2, 1, new TextEncoder().encode("shader"))
      .build();
    const shaderArr = Array.from(badShaderStream).join(",");
    // Create/destroy-heavy stream: logical live memory never exceeds 512 KiB,
    // but 16 repeated 512 KiB allocations would preallocate 8 MiB against a 1 MiB budget -> MUST fail closed!
    const churnBuilder = new GpuCommandStreamBuilder();
    for (let ci = 0; ci < 16; ci++) {
      churnBuilder.createBuffer(1, 512 * 1024, GPU_BUF_USAGE.VERTEX);
      churnBuilder.destroyResource(1);
    }
    const churnArr = Array.from(churnBuilder.build()).join(",");
    writeFileSync(
      harnessC,
      [
        "#include <assert.h>",
        "#include <stdint.h>",
        `#include "${join(ROOT, "native/zl-gpu-v1.h")}"`,
        "int main(void) {",
        "  ZLGpuContext ctx;",
        "  assert(zl_gpu_init(&ctx, 64, 64, 1024 * 1024, 0) == ZL_GPU_ERR_OK);",
        `  static const uint8_t bad_shader[] = { ${shaderArr} };`,
        `  static const uint8_t churn_stream[] = { ${churnArr} };`,
        "  ZLGpuSubmitResult res;",
        "  /* Custom shader without opt-in MUST fail atomically with -EPERM and ZERO live memory mutation! */",
        "  assert(zl_gpu_submit(&ctx, bad_shader, sizeof(bad_shader), &res) == ZL_GPU_ERR_EPERM);",
        "  assert(ctx.live_mem_bytes == 0);",
        "  assert(ctx.res_count == 0);",
        "  /* Repeated create/destroy stream whose cumulative preallocations exceed max_mem_bytes MUST fail closed! */",
        "  assert(zl_gpu_submit(&ctx, churn_stream, sizeof(churn_stream), &res) == ZL_GPU_ERR_ENOMEM);",
        "  assert(ctx.live_mem_bytes == 0);",
        "  assert(ctx.res_count == 0);",
        "  /* Zero-length readback of swapchain succeeds with 0 bytes; unknown resource fails closed! */",
        "  uint8_t px[4] = {0};",
        "  assert(zl_gpu_readback_range(&ctx, 0, px, 0) == 0);",
        "  assert(zl_gpu_readback_range(&ctx, 999, px, 0) == ZL_GPU_ERR_EINVAL);",
        "  zl_gpu_destroy(&ctx);",
        "  return 0;",
        "}",
      ].join("\n"),
    );
    const cUnit = spawnSync("clang", ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o", harnessBin, harnessC], {
      encoding: "utf8",
    });
    assert.equal(cUnit.status, 0, `zl-gpu-v1.h C harness compile failed: ${cUnit.stderr}`);
    const rUnit = spawnSync(harnessBin, [], { encoding: "utf8" });
    assert.equal(rUnit.status, 0, `zl-gpu-v1.h C harness failed: ${rUnit.stderr}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Headless Replay v2 meters GPU pixel rendering and framebuffer hashing against maxPayloadBytes and fails closed", () => {
  const buildGpuSubmitLoopCore = (width: number, height: number, streamLen: number, iters: number): number[] => {
    const words: number[] = [
      0xf9401413, // 00: ldr x19, [x0, #40] (scratch)
      0xa9007e7f, // 04: stp xzr, xzr, [x19, #0]
      0xa9017e7f, // 08: stp xzr, xzr, [x19, #16]
      0xa9027e7f, // 0c: stp xzr, xzr, [x19, #32]
      0xa9047e7f, // 10: stp xzr, xzr, [x19, #64]
      0xa9057e7f, // 14: stp xzr, xzr, [x19, #80]
      (0x52800001 | ((width & 0xffff) << 5)) >>> 0,  // 18: mov w1, #width
      0xb9000261,                                   // 1c: str w1, [x19, #0]
      (0x52800001 | ((height & 0xffff) << 5)) >>> 0, // 20: mov w1, #height
      0xb9000661,                                   // 24: str w1, [x19, #4]
      0xaa1303e0, // 28: mov x0, x19
      0x9100c261, // 2c: add x1, x19, #0x30
      0xd2800002, // 30: mov x2, #0
      arm64Bl(0x34, slotOffset(33)), // 34: host_win_create -> x20
      0xaa0003f4, // 38: mov x20, x0
      0xaa1403e0, // 3c: mov x0, x20
      0x91010261, // 40: add x1, x19, #0x40
      arm64Bl(0x44, slotOffset(47)), // 44: host_gpu_init -> x21
      0xaa0003f5, // 48: mov x21, x0
      (0xd2800016 | ((iters & 0xffff) << 5)) >>> 0, // 4c: mov x22, #iters
      // loop_top (0x50):
      0xaa1503e0, // 50: mov x0, x21
      0x90008001, // 54: adrp x1, +0x1000000 (rodata)
      (0xd2800002 | ((streamLen & 0xffff) << 5)) >>> 0, // 58: mov x2, #streamLen
      0x91020263, // 5c: add x3, x19, #0x80
      arm64Bl(0x60, slotOffset(48)), // 60: host_gpu_submit
      0xd10006d6, // 64: sub x22, x22, #1
      (0xb5000000 | (((-6) & 0x7ffff) << 5) | 22) >>> 0, // 68: cbnz x22, 0x50 (-6 insns)
      0xaa1503e0, // 6c: mov x0, x21
      arm64Bl(0x70, slotOffset(50)), // 70: host_gpu_destroy
      0xaa1403e0, // 74: mov x0, x20
      arm64Bl(0x78, slotOffset(34)), // 78: host_win_destroy
      0xd2800000, // 7c: mov x0, #0
      arm64Bl(0x80, slotOffset(0)), // 80: host_exit(0)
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

  // 1. Negative: 20 tiny clear streams (40 B each = 800 B total stream bytes) clearing a 512x512 (1 MiB)
  //    framebuffer would write 20 MiB of pixels; against a 4 MiB maxPayloadBytes budget this MUST fail closed.
  const clearStream = new GpuCommandStreamBuilder().beginPass(0, 0xff112233).endPass().build();
  assert.ok(clearStream.length < 64, "clear stream should be tiny");
  const rClearSpam = runHeadlessAppV2({
    coreBytes: buildGpuSubmitLoopCore(512, 512, clearStream.length, 20),
    rodataBytes: Array.from(clearStream),
    allowedHostSlots: slots,
    enableGpuV1: true,
    maxPayloadBytes: 4 * 1024 * 1024,
  });
  assert.equal(rClearSpam.ok, true, rClearSpam.ok ? "" : rClearSpam.message);
  if (rClearSpam.ok) {
    assert.equal(rClearSpam.outcome, "transcript-cap-exceeded", `expected clear spam to fail closed on budget, got ${rClearSpam.outcome} (submits=${String(rClearSpam.gpuSubmits)})`);
    assert.ok(rClearSpam.gpuSubmits < 4, `expected < 4 MiB-clears under 4 MiB budget, got ${String(rClearSpam.gpuSubmits)}`);
    assert.match(rClearSpam.detail, /maxPayloadBytes/);
  }

  // 2. Negative: 10 tiny present-only streams (28 B each) hashing a 512x512 (1 MiB) swapchain must also
  //    be metered against maxPayloadBytes and fail closed.
  const presentStream = new GpuCommandStreamBuilder().presentSwapchain(0).build();
  const rPresentSpam = runHeadlessAppV2({
    coreBytes: buildGpuSubmitLoopCore(512, 512, presentStream.length, 10),
    rodataBytes: Array.from(presentStream),
    allowedHostSlots: slots,
    enableGpuV1: true,
    maxPayloadBytes: 4 * 1024 * 1024,
  });
  assert.equal(rPresentSpam.ok, true, rPresentSpam.ok ? "" : rPresentSpam.message);
  if (rPresentSpam.ok) {
    assert.equal(rPresentSpam.outcome, "transcript-cap-exceeded", `expected present spam to fail closed on budget, got ${rPresentSpam.outcome} (submits=${String(rPresentSpam.gpuSubmits)})`);
    assert.ok(rPresentSpam.gpuSubmits < 4, `expected < 4 MiB-presents under 4 MiB budget, got ${String(rPresentSpam.gpuSubmits)}`);
    assert.match(rPresentSpam.detail, /maxPayloadBytes/);
  }

  // 3. Positive: bounded 64x64 (16 KiB) clear + present loop well inside budget exits cleanly and replays identically.
  const okStream = new GpuCommandStreamBuilder().beginPass(0, 0xff224466).endPass().presentSwapchain(0).build();
  const okOpts = {
    coreBytes: buildGpuSubmitLoopCore(64, 64, okStream.length, 2),
    rodataBytes: Array.from(okStream),
    allowedHostSlots: slots,
    enableGpuV1: true,
    maxPayloadBytes: 1024 * 1024,
  };
  const rOk = runHeadlessAppV2(okOpts);
  assert.equal(rOk.ok, true, rOk.ok ? "" : rOk.message);
  if (rOk.ok) {
    assert.equal(rOk.outcome, "exited", rOk.detail);
    assert.equal(rOk.gpuSubmits, 2);
    assert.equal(rOk.gpuFramesRendered, 2);
    const rep = replayHeadlessAppV2(okOpts, rOk.transcript);
    assert.equal(rep.ok, true, rep.ok ? "" : rep.message);
    if (rep.ok) {
      assert.equal(rep.outcome, "exited", rep.detail);
      assert.equal(rep.gpuFramesRendered, 2);
    }
  }
});
