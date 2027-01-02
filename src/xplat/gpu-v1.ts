/**
 * Compact `<= 4`-slot opt-in `host-abi-gpu-v1` profile (`47..50`), atomic binary command
 * stream validator (`ZLGPU1`), and deterministic differential null backend.
 *
 * Key invariants:
 * - Exactly 4 slots (`47..50`), every slot strictly `<= 4` register arguments:
 *   `host_gpu_init`, `host_gpu_submit`, `host_gpu_readback`, `host_gpu_destroy`.
 * - Non-colliding built-in pipelines use an explicit `GPU_PIPE_KIND` tag operand
 *   (`BUILTIN` vs `CUSTOM_UNVERIFIED`), never overloading bit 31 of `packTaggedHandle`.
 * - Atomic whole-stream validation completes BEFORE any state mutation (zero side effects
 *   on malformed streams).
 * - Custom shaders are refused fail-closed unless `allowUnverifiedShaders: true` is opted
 *   in, and report `shaderBytes` separately as the 4th accounting class.
 * - Differential null backend executes valid streams deterministically (rendering non-blank
 *   animated frames for built-in pipelines) so valid-acceptance and invalid-rejection tests
 *   remain strictly separated.
 *
 * Strictly isolated under `src/xplat/` and statically typed for `scriptc --strict`.
 */
import { createHash } from "node:crypto";

import { slotOffset, type HostSlotSpec } from "./host-abi.ts";

export const GPU_V1_PROFILE_ID = "host-abi-gpu-v1-draft";
export const GPU_V1_REQUIRES: readonly string[] = ["host-abi-app-v1-draft"];
export const GPU_V1_SLOT_START = 47;
export const GPU_V1_SLOT_COUNT = 4;
export const GPU_V1_SLOT_END = GPU_V1_SLOT_START + GPU_V1_SLOT_COUNT; // 51

export const GPU_CMD_STREAM_MAGIC = "ZLGPU1\0\0";
export const GPU_CMD_STREAM_V2_MAGIC = "ZLGPU2\0\0";
export const GPU_CMD_STREAM_HEADER_BYTES = 16;

export const GPU_WIRE_SIZES = {
  INIT_DESC: 32,
  SUBMIT_RESULT: 32,
} as const;

export const GPU_LIMITS = {
  DEFAULT_MEM_BUDGET_BYTES: 128 * 1024 * 1024, // 128 MiB
  MAX_STREAM_BYTES: 4 * 1024 * 1024, // 4 MiB
  MAX_COMMANDS_PER_SUBMIT: 4096,
  MAX_RESOURCES: 1024,
  MAX_TEX_DIM: 4096,
  MAX_VERTICES_PER_DRAW: 1_000_000,
  MAX_INSTANCES_PER_DRAW: 65536,
  MAX_DRAWS_PER_SUBMIT: 1024,
  MAX_SHADER_SOURCE_BYTES: 256 * 1024,
  /** Pixel writes one submitted stream may charge to the null backend: a draw or a clear writes
   *  the whole target, so a few large frames per stream is the whole budget. */
  MAX_PIXEL_WORK_PER_SUBMIT: 16 * 1024 * 1024,
} as const;

export const GPU_ERR = {
  OK: 0,
  EPERM: -1,
  EBADF: -9,
  ENOMEM: -12,
  EFAULT: -14,
  EINVAL: -22,
  DEVICE_LOST: -108,
} as const;

/** Non-colliding pipeline kind tag operand (never bit 31 of tagged handles). */
export const GPU_PIPE_KIND = {
  BUILTIN: 1,
  CUSTOM_UNVERIFIED: 2,
} as const;

/** Verified host-pinned zero-shader built-in pipelines (default mode). */
export const GPU_BUILTIN_PIPE = {
  SOLID_QUAD_2D: 1,
  MESH_LIT_3D: 2,
  OCEAN_WAVE_3D: 3,
} as const;

export const GPU_TEX_FMT = {
  BGRA8_UNORM_SRGB: 1,
  RGBA8_UNORM: 2,
  DEPTH32_FLOAT: 3,
} as const;

export const GPU_BUF_USAGE = {
  VERTEX: 1 << 0,
  INDEX: 1 << 1,
  UNIFORM: 1 << 2,
  STORAGE: 1 << 3,
  READBACK: 1 << 4,
  ALL_MASK: 0x1f,
} as const;

/** Binary command stream opcodes (`ZLGPU1`). */
export const GPU_CMD = {
  CREATE_BUFFER: 1,
  UPLOAD_BUFFER: 2,
  DESTROY_RESOURCE: 3,
  CREATE_TEXTURE_2D: 4,
  CREATE_SHADER_PIPELINE: 5,
  BEGIN_PASS: 6,
  BIND_PIPELINE: 7,
  BIND_VERTEX_BUFFER: 8,
  DRAW: 9,
  END_PASS: 10,
  PRESENT_SWAPCHAIN: 11,
} as const;

/** Canonical 4-slot `host-abi-gpu-v1` table (`47..50`), every slot strictly `<= 4` args. */
export const HOST_GPU_V1_SLOTS: readonly HostSlotSpec[] = [
  {
    index: 47,
    name: "host_gpu_init",
    tier: "core",
    offset: slotOffset(47),
    args: [
      { name: "win_h", kind: "u32", lenArgIndex: -1, fixedBytes: 0 },
      { name: "desc", kind: "ptr_r", lenArgIndex: -1, fixedBytes: GPU_WIRE_SIZES.INIT_DESC },
    ],
    returnKind: "handle_or_errno",
    noreturn: false,
    allocEffect: "none",
    implementingPr: "PR 4d",
  },
  {
    index: 48,
    name: "host_gpu_submit",
    tier: "core",
    offset: slotOffset(48),
    args: [
      { name: "gpu_h", kind: "u32", lenArgIndex: -1, fixedBytes: 0 },
      { name: "stream", kind: "ptr_r", lenArgIndex: 2, fixedBytes: 0 },
      { name: "stream_len", kind: "u64", lenArgIndex: -1, fixedBytes: 0 },
      { name: "out_result", kind: "ptr_w", lenArgIndex: -1, fixedBytes: GPU_WIRE_SIZES.SUBMIT_RESULT },
    ],
    returnKind: "i64",
    noreturn: false,
    allocEffect: "none",
    implementingPr: "PR 4d",
  },
  {
    index: 49,
    name: "host_gpu_readback",
    tier: "core",
    offset: slotOffset(49),
    args: [
      { name: "gpu_h", kind: "u32", lenArgIndex: -1, fixedBytes: 0 },
      { name: "res_id", kind: "u32", lenArgIndex: -1, fixedBytes: 0 },
      { name: "out_buf", kind: "ptr_w", lenArgIndex: 3, fixedBytes: 0 },
      { name: "byte_len", kind: "u64", lenArgIndex: -1, fixedBytes: 0 },
    ],
    returnKind: "i64",
    noreturn: false,
    allocEffect: "none",
    implementingPr: "PR 4d",
  },
  {
    index: 50,
    name: "host_gpu_destroy",
    tier: "core",
    offset: slotOffset(50),
    args: [{ name: "gpu_h", kind: "u32", lenArgIndex: -1, fixedBytes: 0 }],
    returnKind: "i64",
    noreturn: false,
    allocEffect: "none",
    implementingPr: "PR 4d",
  },
];

export function computeGpuV1ExtensionDigest(): string {
  const payload = JSON.stringify({
    profile: GPU_V1_PROFILE_ID,
    requires: GPU_V1_REQUIRES,
    slot_start: GPU_V1_SLOT_START,
    slot_count: GPU_V1_SLOT_COUNT,
    pipe_kind: GPU_PIPE_KIND,
    builtin_pipe: GPU_BUILTIN_PIPE,
    cmd: GPU_CMD,
    tex_fmt: GPU_TEX_FMT,
    buf_usage: GPU_BUF_USAGE,
    limits: GPU_LIMITS,
    slots: HOST_GPU_V1_SLOTS,
  });
  return "sha256:" + createHash("sha256").update(payload).digest("hex");
}

export const GPU_V1_SEMANTICS_REV: string =
  "sha256:" +
  createHash("sha256")
    .update(
      JSON.stringify({
        profile: GPU_V1_PROFILE_ID,
        atomic_validation: true,
        sync_upload_copy: true,
        zero_init_resources: true,
        deferred_fenced_retirement: true,
        custom_shader_opt_in: "gpu-shader-unverified",
        shader_accounting_class: 4,
      }),
    )
    .digest("hex");

/** Backend classes that scale the opt-in `ZLGPU2` per-submit pixel-work budget. */
export const GPU_BACKEND_KIND = {
  NULL: "null",
  HARDWARE: "hardware",
} as const;

export type GpuBackendKind = "null" | "hardware";

/** Index element formats for `ZLGPU2` `BIND_INDEX_BUFFER`. */
export const GPU_INDEX_FMT = {
  U16: 1,
  U32: 2,
} as const;

/** Sampler option flags for `ZLGPU2` `BIND_TEXTURE_2D`. */
export const GPU_SAMPLER_FLAGS = {
  FILTER_NEAREST: 0,
  FILTER_LINEAR: 1 << 0,
  ADDRESS_CLAMP: 0,
  ADDRESS_REPEAT: 1 << 1,
  ALL_MASK: (1 << 0) | (1 << 1),
} as const;

/** Additive `ZLGPU2` opcodes (all `ZLGPU1` opcodes 1..11 plus 12..16). */
export const GPU_CMD_V2 = {
  CREATE_BUFFER: 1,
  UPLOAD_BUFFER: 2,
  DESTROY_RESOURCE: 3,
  CREATE_TEXTURE_2D: 4,
  CREATE_SHADER_PIPELINE: 5,
  BEGIN_PASS: 6,
  BIND_PIPELINE: 7,
  BIND_VERTEX_BUFFER: 8,
  DRAW: 9,
  END_PASS: 10,
  PRESENT_SWAPCHAIN: 11,
  BIND_INDEX_BUFFER: 12,
  DRAW_INDEXED: 13,
  BIND_UNIFORM_BUFFER: 14,
  UPLOAD_TEXTURE_2D: 15,
  BIND_TEXTURE_2D: 16,
} as const;

/** Additive `ZLGPU2` resource binding and backend-scaled pixel-work limits. */
export const GPU_LIMITS_V2 = {
  MAX_VERTEX_SLOTS: 4,
  MAX_UNIFORM_SLOTS: 8,
  MAX_TEXTURE_SLOTS: 8,
  MAX_UNIFORM_BIND_BYTES: 64 * 1024,
  UNIFORM_OFFSET_ALIGN: 16,
  MAX_INDICES_PER_DRAW: 1_000_000,
  MAX_INDICES_PER_SUBMIT: 4_000_000,
  NULL_BASE_PIXEL_WORK_PER_SUBMIT: 16 * 1024 * 1024,
  NULL_PIXEL_WORK_TARGET_SCALE: 8,
  NULL_MAX_PIXEL_WORK_PER_SUBMIT: 128 * 1024 * 1024,
  HARDWARE_BASE_PIXEL_WORK_PER_SUBMIT: 256 * 1024 * 1024,
  HARDWARE_PIXEL_WORK_TARGET_SCALE: 64,
  HARDWARE_MAX_PIXEL_WORK_PER_SUBMIT: 512 * 1024 * 1024,
} as const;

export function computeGpuV2StreamDigest(): string {
  const payload = JSON.stringify({
    magic: GPU_CMD_STREAM_V2_MAGIC,
    base_profile: GPU_V1_PROFILE_ID,
    cmd_v2: GPU_CMD_V2,
    index_fmt: GPU_INDEX_FMT,
    sampler_flags: GPU_SAMPLER_FLAGS,
    limits_v2: GPU_LIMITS_V2,
  });
  return "sha256:" + createHash("sha256").update(payload).digest("hex");
}

export const GPU_V2_SEMANTICS_REV: string =
  "sha256:" +
  createHash("sha256")
    .update(
      JSON.stringify({
        magic: GPU_CMD_STREAM_V2_MAGIC,
        atomic_validation: true,
        indexed_bounds_checked: true,
        uniform_alignment_bytes: GPU_LIMITS_V2.UNIFORM_OFFSET_ALIGN,
        texture_target_hazard_forbidden: true,
        backend_scaled_pixel_budget: true,
      }),
    )
    .digest("hex");

export function gpuV2HardPixelWorkCap(backendKind: GpuBackendKind): number {
  return backendKind === "hardware"
    ? GPU_LIMITS_V2.HARDWARE_MAX_PIXEL_WORK_PER_SUBMIT
    : GPU_LIMITS_V2.NULL_MAX_PIXEL_WORK_PER_SUBMIT;
}

/**
 * Computes the fail-closed `ZLGPU2` pixel-work budget for a backend and target resolution.
 * Scales smoothly for 4K (`3840x2160`) and `4096x4096` render targets while preserving a strict
 * hard ceiling per backend (`128M` pixels on `"null"`, `512M` pixels on `"hardware"`).
 */
export function computeGpuV2PixelBudget(
  backendKind: GpuBackendKind,
  swapchainWidth: number,
  swapchainHeight: number,
  maxPassTargetPixels: number = 0,
): number {
  const swW = Number.isSafeInteger(swapchainWidth) && swapchainWidth > 0 ? Math.min(swapchainWidth, GPU_LIMITS.MAX_TEX_DIM) : 0;
  const swH = Number.isSafeInteger(swapchainHeight) && swapchainHeight > 0 ? Math.min(swapchainHeight, GPU_LIMITS.MAX_TEX_DIM) : 0;
  const maxPassPx =
    Number.isSafeInteger(maxPassTargetPixels) && maxPassTargetPixels > 0
      ? Math.min(maxPassTargetPixels, GPU_LIMITS.MAX_TEX_DIM * GPU_LIMITS.MAX_TEX_DIM)
      : 0;
  const refPixels = Math.max(swW * swH, maxPassPx);
  if (backendKind === "hardware") {
    const scaled = Math.max(
      GPU_LIMITS_V2.HARDWARE_BASE_PIXEL_WORK_PER_SUBMIT,
      refPixels * GPU_LIMITS_V2.HARDWARE_PIXEL_WORK_TARGET_SCALE,
    );
    return Math.min(GPU_LIMITS_V2.HARDWARE_MAX_PIXEL_WORK_PER_SUBMIT, scaled);
  }
  const scaled = Math.max(
    GPU_LIMITS_V2.NULL_BASE_PIXEL_WORK_PER_SUBMIT,
    refPixels * GPU_LIMITS_V2.NULL_PIXEL_WORK_TARGET_SCALE,
  );
  return Math.min(GPU_LIMITS_V2.NULL_MAX_PIXEL_WORK_PER_SUBMIT, scaled);
}

export type GpuResourceKind = "buffer" | "texture2d" | "pipeline";

export type GpuResourceState = {
  readonly id: number;
  readonly kind: GpuResourceKind;
  readonly byteSize: number;
  readonly usage: number;
  readonly width: number;
  readonly height: number;
  readonly fmt: number;
  readonly data: Uint8Array;
};

export type GpuValidationOptions = {
  readonly maxMemBytes?: number;
  readonly allowUnverifiedShaders?: boolean;
  /** Pixel size of the swapchain a stream renders to; a pass on target 0 writes all of it. */
  readonly swapchainWidth?: number;
  readonly swapchainHeight?: number;
  /** Allow additive `ZLGPU2` streams (`true` by default; set `false` to enforce `ZLGPU1`-only). */
  readonly allowV2?: boolean;
  /** Backend class scaling the `ZLGPU2` pixel-work budget (`"null"` by default). */
  readonly backendKind?: GpuBackendKind;
  /** Explicit positive `ZLGPU2` pixel-work budget override, strictly bounded by the backend hard cap. */
  readonly maxPixelWork?: number;
  /** Optional fail-closed cap on total `DRAW_INDEXED` indices allowed in this stream (metered by headless runs). */
  readonly maxIndexScanCount?: number;
  /** Optional per-buffer range max-index memo cache for unmodified existing buffers (`resId -> rangeKey -> maxIndex`). */
  readonly maxIndexCache?: Map<number, Map<string, number>>;
};

export type GpuCommandSummary = {
  readonly commandCount: number;
  readonly drawCount: number;
  readonly indexedDrawCount: number;
  readonly indexedVerticesScanned: number;
  readonly passCount: number;
  readonly presentCount: number;
  readonly shaderBytesAdded: number;
  readonly allocatedBytesDelta: number;
  readonly pixelWork: number;
  readonly pixelWorkBudget: number;
  readonly streamVersion: 1 | 2;
};

export type GpuSubmitOptions = {
  /** Skip computing `swapchainSha256` when the submitted stream contains no `PRESENT_SWAPCHAIN`. */
  readonly skipUnpresentedHash?: boolean;
};

export type GpuStreamValidationResult =
  | { readonly ok: true; readonly summary: GpuCommandSummary }
  | {
      readonly ok: false;
      readonly code: string;
      readonly offset: number;
      readonly message: string;
      readonly indexedVerticesScanned?: number;
    };

/** Builder helper for tests and apps constructing valid `ZLGPU1` or `ZLGPU2` binary command streams. */
export class GpuCommandStreamBuilder {
  private readonly chunks: Uint8Array[] = [];
  private readonly version: 1 | 2;
  private cmdCount = 0;

  public constructor(version: 1 | 2 = 1) {
    this.version = version;
  }

  public static v2(): GpuCommandStreamBuilder {
    return new GpuCommandStreamBuilder(2);
  }

  private pushU32s(vals: readonly number[]): void {
    const b = new Uint8Array(vals.length * 4);
    const dv = new DataView(b.buffer);
    for (let i = 0; i < vals.length; i++) dv.setUint32(i * 4, vals[i]! >>> 0, true);
    this.chunks.push(b);
  }

  public createBuffer(resId: number, byteLen: number, usage: number): this {
    this.cmdCount += 1;
    this.pushU32s([GPU_CMD.CREATE_BUFFER, 16, resId, byteLen, usage]);
    return this;
  }

  public uploadBuffer(resId: number, dstOff: number, data: Uint8Array): this {
    this.cmdCount += 1;
    const padded = (data.length + 3) & ~3;
    this.pushU32s([GPU_CMD.UPLOAD_BUFFER, 16 + padded, resId, dstOff, data.length]);
    const pay = new Uint8Array(padded);
    pay.set(data, 0);
    this.chunks.push(pay);
    return this;
  }

  public destroyResource(resId: number): this {
    this.cmdCount += 1;
    this.pushU32s([GPU_CMD.DESTROY_RESOURCE, 8, resId]);
    return this;
  }

  public createTexture2D(resId: number, width: number, height: number, fmt: number): this {
    this.cmdCount += 1;
    this.pushU32s([GPU_CMD.CREATE_TEXTURE_2D, 20, resId, width, height, fmt]);
    return this;
  }

  public createShaderPipeline(pipeId: number, stageFlags: number, source: Uint8Array): this {
    this.cmdCount += 1;
    const padded = (source.length + 3) & ~3;
    this.pushU32s([GPU_CMD.CREATE_SHADER_PIPELINE, 16 + padded, pipeId, stageFlags, source.length]);
    const pay = new Uint8Array(padded);
    pay.set(source, 0);
    this.chunks.push(pay);
    return this;
  }

  public beginPass(targetTexId: number, clearRgba: number): this {
    this.cmdCount += 1;
    this.pushU32s([GPU_CMD.BEGIN_PASS, 12, targetTexId, clearRgba]);
    return this;
  }

  public bindPipeline(pipeKind: number, pipeId: number): this {
    this.cmdCount += 1;
    this.pushU32s([GPU_CMD.BIND_PIPELINE, 12, pipeKind, pipeId]);
    return this;
  }

  public bindVertexBuffer(slot: number, resId: number, offset: number, stride: number): this {
    this.cmdCount += 1;
    this.pushU32s([GPU_CMD.BIND_VERTEX_BUFFER, 20, slot, resId, offset, stride]);
    return this;
  }

  public draw(vertexCount: number, instanceCount: number, firstVertex: number): this {
    this.cmdCount += 1;
    this.pushU32s([GPU_CMD.DRAW, 16, vertexCount, instanceCount, firstVertex]);
    return this;
  }

  public endPass(): this {
    this.cmdCount += 1;
    this.pushU32s([GPU_CMD.END_PASS, 4]);
    return this;
  }

  public presentSwapchain(flags: number = 0): this {
    this.cmdCount += 1;
    this.pushU32s([GPU_CMD.PRESENT_SWAPCHAIN, 8, flags]);
    return this;
  }

  /** `ZLGPU2`: bind an `INDEX` buffer inside a render pass (`format`: `GPU_INDEX_FMT.U16` or `U32`). */
  public bindIndexBuffer(resId: number, offset: number, format: number): this {
    this.cmdCount += 1;
    this.pushU32s([GPU_CMD_V2.BIND_INDEX_BUFFER, 16, resId, offset, format]);
    return this;
  }

  /** `ZLGPU2`: indexed draw inside a render pass using the currently bound index buffer. */
  public drawIndexed(
    indexCount: number,
    instanceCount: number,
    firstIndex: number,
    baseVertex: number = 0,
    firstInstance: number = 0,
  ): this {
    this.cmdCount += 1;
    this.pushU32s([GPU_CMD_V2.DRAW_INDEXED, 24, indexCount, instanceCount, firstIndex, baseVertex, firstInstance]);
    return this;
  }

  /** `ZLGPU2`: bind a `UNIFORM` buffer slice (`16 B`-aligned offset, `1..65536 B`) inside a render pass. */
  public bindUniformBuffer(slot: number, resId: number, offset: number, byteSize: number): this {
    this.cmdCount += 1;
    this.pushU32s([GPU_CMD_V2.BIND_UNIFORM_BUFFER, 20, slot, resId, offset, byteSize]);
    return this;
  }

  /** `ZLGPU2`: upload texels (`width * height * 4` bytes) to a 2D texture outside a render pass. */
  public uploadTexture2D(
    resId: number,
    dstX: number,
    dstY: number,
    width: number,
    height: number,
    pixels: Uint8Array,
  ): this {
    this.cmdCount += 1;
    const padded = (pixels.length + 3) & ~3;
    this.pushU32s([GPU_CMD_V2.UPLOAD_TEXTURE_2D, 28 + padded, resId, dstX, dstY, width, height, pixels.length]);
    const pay = new Uint8Array(padded);
    pay.set(pixels, 0);
    this.chunks.push(pay);
    return this;
  }

  /** `ZLGPU2`: bind a sampled 2D texture (`slot` in `0..7`) inside a render pass. */
  public bindTexture2D(slot: number, resId: number, samplerFlags: number = 0): this {
    this.cmdCount += 1;
    this.pushU32s([GPU_CMD_V2.BIND_TEXTURE_2D, 16, slot, resId, samplerFlags]);
    return this;
  }

  public build(): Uint8Array {
    let bodyLen = 0;
    for (let i = 0; i < this.chunks.length; i++) bodyLen += this.chunks[i]!.length;
    const out = new Uint8Array(GPU_CMD_STREAM_HEADER_BYTES + bodyLen);
    const magic = this.version === 2 ? GPU_CMD_STREAM_V2_MAGIC : GPU_CMD_STREAM_MAGIC;
    for (let i = 0; i < magic.length; i++) out[i] = magic.charCodeAt(i);
    const dv = new DataView(out.buffer);
    dv.setUint32(8, this.cmdCount, true);
    dv.setUint32(12, bodyLen, true);
    let pos = GPU_CMD_STREAM_HEADER_BYTES;
    for (let i = 0; i < this.chunks.length; i++) {
      out.set(this.chunks[i]!, pos);
      pos += this.chunks[i]!.length;
    }
    return out;
  }
}

export type GpuShadowResource = {
  readonly kind: GpuResourceKind;
  readonly byteSize: number;
  readonly usage: number;
  readonly width: number;
  readonly height: number;
  readonly fmt: number;
  readonly data?: Uint8Array;
};

type GpuVbBinding = {
  readonly resId: number;
  readonly offset: number;
  readonly stride: number;
};

type GpuIbBinding = {
  readonly resId: number;
  readonly offset: number;
  readonly format: number;
  readonly elemSize: number;
};

type GpuUboBinding = {
  readonly resId: number;
  readonly offset: number;
  readonly byteSize: number;
};

type GpuTexBinding = {
  readonly resId: number;
  readonly samplerFlags: number;
};

const GPU_INDEX_SHADOW_PAGE_SHIFT = 10;
const GPU_INDEX_SHADOW_PAGE_BYTES = 1 << GPU_INDEX_SHADOW_PAGE_SHIFT; // 1024 B (multiple of 2 and 4)
const GPU_INDEX_SHADOW_KNOWN_BYTES = GPU_INDEX_SHADOW_PAGE_BYTES >>> 3; // 128 B bitset (1 bit/byte)

type GpuIndexShadowPage = {
  readonly data: Uint8Array;
  readonly dv: DataView;
  readonly known: Uint8Array;
};

function matchesMagic(stream: Uint8Array, magic: string): boolean {
  if (stream.length < magic.length) return false;
  for (let i = 0; i < magic.length; i++) {
    if (stream[i] !== magic.charCodeAt(i)) return false;
  }
  return true;
}

type IndexedVertexCheckResult =
  | { readonly status: "ok"; readonly maxIndex: number }
  | { readonly status: "oob" }
  | { readonly status: "unknown" };

const GPU_MAX_CACHED_RANGES_PER_BUFFER = 64;

function markKnownBits(known: Uint8Array, start: number, end: number): void {
  let i = start;
  while (i < end && (i & 7) !== 0) {
    known[i >>> 3] = (known[i >>> 3]! | (1 << (i & 7))) & 0xff;
    i += 1;
  }
  while (i + 8 <= end) {
    known[i >>> 3] = 0xff;
    i += 8;
  }
  while (i < end) {
    known[i >>> 3] = (known[i >>> 3]! | (1 << (i & 7))) & 0xff;
    i += 1;
  }
}

function isKnownBit(known: Uint8Array, off: number): boolean {
  return (known[off >>> 3]! & (1 << (off & 7))) !== 0;
}

function applyIndexBufferUploadToSparseShadow(
  pages: Map<number, GpuIndexShadowPage>,
  backingData: Uint8Array | undefined,
  createdZeroed: boolean,
  stream: Uint8Array,
  streamOff: number,
  dstOff: number,
  byteLen: number,
): void {
  let cur = dstOff;
  const end = dstOff + byteLen;
  while (cur < end) {
    const pageIdx = cur >>> GPU_INDEX_SHADOW_PAGE_SHIFT;
    const pageStart = pageIdx * GPU_INDEX_SHADOW_PAGE_BYTES;
    const offInPage = cur - pageStart;
    const take = Math.min(GPU_INDEX_SHADOW_PAGE_BYTES - offInPage, end - cur);
    let page = pages.get(pageIdx);
    if (page === undefined) {
      const data = new Uint8Array(GPU_INDEX_SHADOW_PAGE_BYTES);
      const known = new Uint8Array(GPU_INDEX_SHADOW_KNOWN_BYTES);
      if (createdZeroed) {
        known.fill(0xff);
      } else if (backingData !== undefined && pageStart < backingData.length) {
        const avail = Math.min(GPU_INDEX_SHADOW_PAGE_BYTES, backingData.length - pageStart);
        data.set(backingData.subarray(pageStart, pageStart + avail), 0);
        markKnownBits(known, 0, avail);
      }
      page = { data, dv: new DataView(data.buffer), known };
      pages.set(pageIdx, page);
    }
    const srcPos = streamOff + (cur - dstOff);
    page.data.set(stream.subarray(srcPos, srcPos + take), offInPage);
    markKnownBits(page.known, offInPage, offInPage + take);
    cur += take;
  }
}

function validateIndexedVerticesFromSparseShadow(
  backingData: Uint8Array | undefined,
  createdZeroed: boolean,
  pages: ReadonlyMap<number, GpuIndexShadowPage> | undefined,
  byteStart: number,
  byteEnd: number,
  elemSize: number,
  baseVertex: number,
  minVbVerts: number,
): IndexedVertexCheckResult {
  const backingDv =
    backingData !== undefined
      ? new DataView(backingData.buffer, backingData.byteOffset, backingData.byteLength)
      : null;
  let hasUnknown = false;
  let maxIndex = 0;
  let cur = byteStart;
  while (cur < byteEnd) {
    const pageIdx = cur >>> GPU_INDEX_SHADOW_PAGE_SHIFT;
    const pageStart = pageIdx * GPU_INDEX_SHADOW_PAGE_BYTES;
    const offInPage = cur - pageStart;
    const take = Math.min(GPU_INDEX_SHADOW_PAGE_BYTES - offInPage, byteEnd - cur);
    const page = pages !== undefined ? pages.get(pageIdx) : undefined;
    if (page !== undefined) {
      const lim = offInPage + take;
      if (elemSize === 2) {
        for (let o = offInPage; o < lim; o += 2) {
          if (isKnownBit(page.known, o) && isKnownBit(page.known, o + 1)) {
            const idx = page.dv.getUint16(o, true);
            if (idx > maxIndex) maxIndex = idx;
            if (baseVertex + idx >= minVbVerts) return { status: "oob" };
          } else {
            hasUnknown = true;
          }
        }
      } else {
        for (let o = offInPage; o < lim; o += 4) {
          if (
            isKnownBit(page.known, o) &&
            isKnownBit(page.known, o + 1) &&
            isKnownBit(page.known, o + 2) &&
            isKnownBit(page.known, o + 3)
          ) {
            const idx = page.dv.getUint32(o, true);
            if (idx > maxIndex) maxIndex = idx;
            if (baseVertex + idx >= minVbVerts) return { status: "oob" };
          } else {
            hasUnknown = true;
          }
        }
      }
    } else if (createdZeroed) {
      // Untouched page of a newly created zero-initialized buffer holds only index 0 (already <= minVbVerts - 1 - baseVertex).
    } else if (backingData !== undefined && backingDv !== null) {
      const sliceEnd = cur + take;
      const availEnd = Math.min(sliceEnd, backingData.length);
      if (availEnd < sliceEnd) hasUnknown = true;
      if (elemSize === 2) {
        for (let o = cur; o + 2 <= availEnd; o += 2) {
          const idx = backingDv.getUint16(o, true);
          if (idx > maxIndex) maxIndex = idx;
          if (baseVertex + idx >= minVbVerts) return { status: "oob" };
        }
      } else {
        for (let o = cur; o + 4 <= availEnd; o += 4) {
          const idx = backingDv.getUint32(o, true);
          if (idx > maxIndex) maxIndex = idx;
          if (baseVertex + idx >= minVbVerts) return { status: "oob" };
        }
      }
    } else {
      hasUnknown = true;
    }
    cur += take;
  }
  return hasUnknown ? { status: "unknown" } : { status: "ok", maxIndex };
}

type IndexScanCounter = {
  scanned: number;
};

/**
 * Pure atomic whole-stream validator against existing resource state.
 * Mutates ZERO caller GPU resource state — safe to call before committing on any GPU backend.
 */
export function validateGpuCommandStream(
  stream: Uint8Array,
  existingResources: ReadonlyMap<number, GpuShadowResource>,
  existingMemBytes: number,
  opts: GpuValidationOptions = {},
): GpuStreamValidationResult {
  const counter: IndexScanCounter = { scanned: 0 };
  const res = validateGpuCommandStreamWithCounter(stream, existingResources, existingMemBytes, opts, counter);
  if (res.ok) return res;
  return {
    ok: false,
    code: res.code,
    offset: res.offset,
    message: res.message,
    indexedVerticesScanned: counter.scanned,
  };
}

function validateGpuCommandStreamWithCounter(
  stream: Uint8Array,
  existingResources: ReadonlyMap<number, GpuShadowResource>,
  existingMemBytes: number,
  opts: GpuValidationOptions,
  counter: IndexScanCounter,
): GpuStreamValidationResult {
  const maxMem = opts.maxMemBytes ?? GPU_LIMITS.DEFAULT_MEM_BUDGET_BYTES;
  const allowShaders = opts.allowUnverifiedShaders === true;
  const backendKind: GpuBackendKind = opts.backendKind ?? GPU_BACKEND_KIND.NULL;
  const hardPixelCap = gpuV2HardPixelWorkCap(backendKind);
  const maxIndexScanCount = opts.maxIndexScanCount;

  if (maxIndexScanCount !== undefined) {
    if (!Number.isSafeInteger(maxIndexScanCount) || maxIndexScanCount < 0) {
      return {
        ok: false,
        code: "gpu-index-budget-invalid",
        offset: 0,
        message: `maxIndexScanCount ${String(maxIndexScanCount)} must be a non-negative safe integer`,
      };
    }
  }

  if (opts.maxPixelWork !== undefined) {
    if (!Number.isSafeInteger(opts.maxPixelWork) || opts.maxPixelWork <= 0 || opts.maxPixelWork > hardPixelCap) {
      return {
        ok: false,
        code: "gpu-work-budget-invalid",
        offset: 0,
        message: `maxPixelWork ${String(opts.maxPixelWork)} outside valid backend bounds [1, ${String(hardPixelCap)}]`,
      };
    }
  }

  if (stream.length < GPU_CMD_STREAM_HEADER_BYTES || stream.length > GPU_LIMITS.MAX_STREAM_BYTES) {
    return { ok: false, code: "gpu-stream-size-invalid", offset: 0, message: `stream length ${String(stream.length)} outside valid bounds` };
  }
  let streamVersion: 1 | 2;
  if (matchesMagic(stream, GPU_CMD_STREAM_MAGIC)) {
    streamVersion = 1;
  } else if (matchesMagic(stream, GPU_CMD_STREAM_V2_MAGIC)) {
    if (opts.allowV2 === false) {
      return {
        ok: false,
        code: "gpu-stream-version-unsupported",
        offset: 0,
        message: "ZLGPU2 command stream rejected because allowV2 is disabled",
      };
    }
    streamVersion = 2;
  } else {
    return { ok: false, code: "gpu-stream-bad-magic", offset: 0, message: "missing ZLGPU1/ZLGPU2 magic header" };
  }

  const dv = new DataView(stream.buffer, stream.byteOffset, stream.byteLength);
  const declaredCmds = dv.getUint32(8, true);
  const declaredBody = dv.getUint32(12, true);
  if (declaredCmds > GPU_LIMITS.MAX_COMMANDS_PER_SUBMIT) {
    return { ok: false, code: "gpu-command-quota-exceeded", offset: 8, message: `command count ${String(declaredCmds)} exceeds quota` };
  }
  if (GPU_CMD_STREAM_HEADER_BYTES + declaredBody !== stream.length) {
    return { ok: false, code: "gpu-stream-length-mismatch", offset: 12, message: "stream length disagrees with header body length" };
  }

  const shadow = new Map<number, GpuShadowResource>(existingResources);
  const createdInStream = new Set<number>();
  const indexShadowPages = new Map<number, Map<number, GpuIndexShadowPage>>();
  let curMem = existingMemBytes;
  let inPass = false;
  let activeTargetId = 0;
  // Pixel writes this stream charges to the backend, checked here so an over-budget stream is
  // refused before it can modify a resource, the framebuffer, or the presentation counter.
  let pixelWork = 0;
  let passW = 0;
  let passH = 0;
  let maxPassTargetPixels = 0;
  const swW = opts.swapchainWidth ?? 0;
  const swH = opts.swapchainHeight ?? 0;
  const currentPixelBudget = (): number => {
    if (streamVersion === 1) return GPU_LIMITS.MAX_PIXEL_WORK_PER_SUBMIT;
    if (opts.maxPixelWork !== undefined) return opts.maxPixelWork;
    return computeGpuV2PixelBudget(backendKind, swW, swH, maxPassTargetPixels);
  };
  const chargeWork = (at: number): { ok: false; code: string; offset: number; message: string } | null => {
    pixelWork += passW * passH;
    const budget = currentPixelBudget();
    if (pixelWork > budget) {
      return {
        ok: false,
        code: "gpu-work-budget-exceeded",
        offset: at,
        message: `submitted stream charges ${String(pixelWork)} pixel writes, over the ${String(budget)} budget`,
      };
    }
    return null;
  };
  let boundPipeKind = 0;
  let boundPipeId = 0;
  const boundVbs = new Map<number, GpuVbBinding>();
  let boundIb: GpuIbBinding | null = null;
  const boundUbos = new Map<number, GpuUboBinding>();
  const boundTextures = new Map<number, GpuTexBinding>();
  let cmdIdx = 0;
  let drawCount = 0;
  let indexedDrawCount = 0;
  let totalIndexedVertices = 0;
  let passCount = 0;
  let presentCount = 0;
  let shaderBytesAdded = 0;
  let pos = GPU_CMD_STREAM_HEADER_BYTES;

  while (pos < stream.length) {
    if (pos + 8 > stream.length) {
      return { ok: false, code: "gpu-cmd-truncated", offset: pos, message: "truncated command header" };
    }
    const op = dv.getUint32(pos, true);
    const payloadBytes = dv.getUint32(pos + 4, true);
    const totalCmdBytes = 4 + payloadBytes;
    if (payloadBytes < 4 || (payloadBytes & 3) !== 0 || pos + totalCmdBytes > stream.length) {
      return { ok: false, code: "gpu-cmd-length-invalid", offset: pos, message: `invalid command length ${String(payloadBytes)}` };
    }
    cmdIdx += 1;
    if (cmdIdx > declaredCmds) {
      return { ok: false, code: "gpu-cmd-count-mismatch", offset: pos, message: "stream contains more commands than header declared" };
    }

    if (op === GPU_CMD.CREATE_BUFFER) {
      if (inPass) return { ok: false, code: "gpu-cmd-in-pass", offset: pos, message: "CREATE_BUFFER forbidden inside render pass" };
      if (payloadBytes !== 16) return { ok: false, code: "gpu-cmd-length-invalid", offset: pos, message: "CREATE_BUFFER expects 16 B payload" };
      const resId = dv.getUint32(pos + 8, true);
      const byteLen = dv.getUint32(pos + 12, true);
      const usage = dv.getUint32(pos + 16, true);
      if (resId === 0 || shadow.has(resId)) return { ok: false, code: "gpu-resource-id-invalid", offset: pos, message: `invalid or duplicate resource id ${String(resId)}` };
      if (shadow.size >= GPU_LIMITS.MAX_RESOURCES) return { ok: false, code: "gpu-resource-quota-exceeded", offset: pos, message: "resource quota exceeded" };
      if (byteLen === 0 || (usage & ~GPU_BUF_USAGE.ALL_MASK) !== 0 || usage === 0) {
        return { ok: false, code: "gpu-buffer-desc-invalid", offset: pos, message: "invalid buffer size or usage flags" };
      }
      if (curMem + byteLen > maxMem) return { ok: false, code: "gpu-mem-quota-exceeded", offset: pos, message: "GPU memory budget exceeded" };
      shadow.set(resId, { kind: "buffer", byteSize: byteLen, usage, width: 0, height: 0, fmt: 0 });
      createdInStream.add(resId);
      indexShadowPages.delete(resId);
      curMem += byteLen;
    } else if (op === GPU_CMD.UPLOAD_BUFFER) {
      if (inPass) return { ok: false, code: "gpu-cmd-in-pass", offset: pos, message: "UPLOAD_BUFFER forbidden inside render pass" };
      if (payloadBytes < 16) return { ok: false, code: "gpu-cmd-length-invalid", offset: pos, message: "UPLOAD_BUFFER truncated" };
      const resId = dv.getUint32(pos + 8, true);
      const dstOff = dv.getUint32(pos + 12, true);
      const byteLen = dv.getUint32(pos + 16, true);
      if (byteLen > GPU_LIMITS.MAX_STREAM_BYTES) return { ok: false, code: "gpu-cmd-length-invalid", offset: pos, message: "UPLOAD_BUFFER length exceeds stream limit" };
      const padded = Math.ceil(byteLen / 4) * 4;
      if (payloadBytes !== 16 + padded) return { ok: false, code: "gpu-cmd-length-invalid", offset: pos, message: "UPLOAD_BUFFER payload mismatch" };
      const res = shadow.get(resId);
      if (res === undefined || res.kind !== "buffer") return { ok: false, code: "gpu-resource-unknown", offset: pos, message: `unknown buffer ${String(resId)}` };
      if (dstOff > res.byteSize || byteLen > res.byteSize - dstOff) return { ok: false, code: "gpu-buffer-oob", offset: pos, message: "UPLOAD_BUFFER exceeds buffer bounds" };
      if (streamVersion >= 2 && byteLen > 0 && (res.usage & GPU_BUF_USAGE.INDEX) !== 0) {
        let pages = indexShadowPages.get(resId);
        if (pages === undefined) {
          pages = new Map<number, GpuIndexShadowPage>();
          indexShadowPages.set(resId, pages);
        }
        applyIndexBufferUploadToSparseShadow(
          pages,
          res.data,
          createdInStream.has(resId),
          stream,
          pos + 20,
          dstOff,
          byteLen,
        );
      }
    } else if (op === GPU_CMD.DESTROY_RESOURCE) {
      if (inPass) return { ok: false, code: "gpu-cmd-in-pass", offset: pos, message: "DESTROY_RESOURCE forbidden inside render pass" };
      if (payloadBytes !== 8) return { ok: false, code: "gpu-cmd-length-invalid", offset: pos, message: "DESTROY_RESOURCE expects 8 B payload" };
      const resId = dv.getUint32(pos + 8, true);
      const res = shadow.get(resId);
      if (res === undefined) return { ok: false, code: "gpu-resource-unknown", offset: pos, message: `cannot destroy unknown resource ${String(resId)}` };
      shadow.delete(resId);
      createdInStream.delete(resId);
      indexShadowPages.delete(resId);
      curMem = Math.max(0, curMem - res.byteSize);
    } else if (op === GPU_CMD.CREATE_TEXTURE_2D) {
      if (inPass) return { ok: false, code: "gpu-cmd-in-pass", offset: pos, message: "CREATE_TEXTURE_2D forbidden inside render pass" };
      if (payloadBytes !== 20) return { ok: false, code: "gpu-cmd-length-invalid", offset: pos, message: "CREATE_TEXTURE_2D expects 20 B payload" };
      const resId = dv.getUint32(pos + 8, true);
      const w = dv.getUint32(pos + 12, true);
      const h = dv.getUint32(pos + 16, true);
      const fmt = dv.getUint32(pos + 20, true);
      if (resId === 0 || shadow.has(resId)) return { ok: false, code: "gpu-resource-id-invalid", offset: pos, message: `invalid or duplicate texture id ${String(resId)}` };
      if (shadow.size >= GPU_LIMITS.MAX_RESOURCES) return { ok: false, code: "gpu-resource-quota-exceeded", offset: pos, message: "resource quota exceeded" };
      if (w === 0 || h === 0 || w > GPU_LIMITS.MAX_TEX_DIM || h > GPU_LIMITS.MAX_TEX_DIM) {
        return { ok: false, code: "gpu-texture-dim-invalid", offset: pos, message: "invalid texture dimensions" };
      }
      if (fmt !== GPU_TEX_FMT.BGRA8_UNORM_SRGB && fmt !== GPU_TEX_FMT.RGBA8_UNORM && fmt !== GPU_TEX_FMT.DEPTH32_FLOAT) {
        return { ok: false, code: "gpu-texture-fmt-invalid", offset: pos, message: "unknown texture format" };
      }
      const byteSize = w * h * 4;
      if (curMem + byteSize > maxMem) return { ok: false, code: "gpu-mem-quota-exceeded", offset: pos, message: "GPU memory budget exceeded" };
      shadow.set(resId, { kind: "texture2d", byteSize, usage: 0, width: w, height: h, fmt });
      createdInStream.add(resId);
      curMem += byteSize;
    } else if (op === GPU_CMD.CREATE_SHADER_PIPELINE) {
      if (inPass) return { ok: false, code: "gpu-cmd-in-pass", offset: pos, message: "CREATE_SHADER_PIPELINE forbidden inside render pass" };
      if (!allowShaders) {
        return {
          ok: false,
          code: "gpu-shader-unverified-disallowed",
          offset: pos,
          message: "custom shader pipelines require explicit opt-in capability 'gpu-shader-unverified'",
        };
      }
      if (payloadBytes < 16) return { ok: false, code: "gpu-cmd-length-invalid", offset: pos, message: "CREATE_SHADER_PIPELINE truncated" };
      const pipeId = dv.getUint32(pos + 8, true);
      const stageFlags = dv.getUint32(pos + 12, true);
      const srcLen = dv.getUint32(pos + 16, true);
      if (srcLen === 0 || srcLen > GPU_LIMITS.MAX_SHADER_SOURCE_BYTES || (stageFlags & ~0x3) !== 0 || stageFlags === 0) {
        return { ok: false, code: "gpu-shader-desc-invalid", offset: pos, message: "invalid custom shader pipeline descriptor" };
      }
      const padded = Math.ceil(srcLen / 4) * 4;
      if (payloadBytes !== 16 + padded) {
        return { ok: false, code: "gpu-shader-desc-invalid", offset: pos, message: "invalid custom shader pipeline payload length" };
      }
      if (pipeId === 0 || shadow.has(pipeId)) return { ok: false, code: "gpu-resource-id-invalid", offset: pos, message: `invalid or duplicate pipeline id ${String(pipeId)}` };
      if (shadow.size >= GPU_LIMITS.MAX_RESOURCES) return { ok: false, code: "gpu-resource-quota-exceeded", offset: pos, message: "resource quota exceeded" };
      if (curMem + srcLen > maxMem) return { ok: false, code: "gpu-mem-quota-exceeded", offset: pos, message: "GPU memory budget exceeded by shader pipeline" };
      shadow.set(pipeId, { kind: "pipeline", byteSize: srcLen, usage: stageFlags, width: 0, height: 0, fmt: 0 });
      createdInStream.add(pipeId);
      curMem += srcLen;
      shaderBytesAdded += srcLen;
    } else if (op === GPU_CMD.BEGIN_PASS) {
      if (inPass) return { ok: false, code: "gpu-pass-nested", offset: pos, message: "nested render pass is forbidden" };
      if (payloadBytes !== 12) return { ok: false, code: "gpu-cmd-length-invalid", offset: pos, message: "BEGIN_PASS expects 12 B payload" };
      const targetId = dv.getUint32(pos + 8, true);
      if (targetId !== 0) {
        const t = shadow.get(targetId);
        if (t === undefined || t.kind !== "texture2d") return { ok: false, code: "gpu-resource-unknown", offset: pos, message: `unknown render target texture ${String(targetId)}` };
        if (t.fmt !== GPU_TEX_FMT.BGRA8_UNORM_SRGB && t.fmt !== GPU_TEX_FMT.RGBA8_UNORM) {
          return { ok: false, code: "gpu-texture-fmt-invalid", offset: pos, message: "render pass color target must be BGRA8_UNORM_SRGB or RGBA8_UNORM" };
        }
      }
      passW = targetId === 0 ? swW : (shadow.get(targetId)!.width as number);
      passH = targetId === 0 ? swH : (shadow.get(targetId)!.height as number);
      if (passW * passH > maxPassTargetPixels) {
        maxPassTargetPixels = passW * passH;
      }
      const clearOver = chargeWork(pos);
      if (clearOver !== null) return clearOver;
      inPass = true;
      activeTargetId = targetId;
      boundPipeKind = 0;
      boundPipeId = 0;
      boundVbs.clear();
      boundIb = null;
      boundUbos.clear();
      boundTextures.clear();
      passCount += 1;
    } else if (op === GPU_CMD.BIND_PIPELINE) {
      if (!inPass) return { ok: false, code: "gpu-cmd-outside-pass", offset: pos, message: "BIND_PIPELINE requires an active render pass" };
      if (payloadBytes !== 12) return { ok: false, code: "gpu-cmd-length-invalid", offset: pos, message: "BIND_PIPELINE expects 12 B payload" };
      const pipeKind = dv.getUint32(pos + 8, true);
      const pipeId = dv.getUint32(pos + 12, true);
      if (pipeKind === GPU_PIPE_KIND.BUILTIN) {
        if (
          pipeId !== GPU_BUILTIN_PIPE.SOLID_QUAD_2D &&
          pipeId !== GPU_BUILTIN_PIPE.MESH_LIT_3D &&
          pipeId !== GPU_BUILTIN_PIPE.OCEAN_WAVE_3D
        ) {
          return { ok: false, code: "gpu-builtin-pipe-unknown", offset: pos, message: `unknown built-in pipeline ${String(pipeId)}` };
        }
      } else if (pipeKind === GPU_PIPE_KIND.CUSTOM_UNVERIFIED) {
        if (!allowShaders) {
          return { ok: false, code: "gpu-shader-unverified-disallowed", offset: pos, message: "custom pipeline requires 'gpu-shader-unverified'" };
        }
        const p = shadow.get(pipeId);
        if (p === undefined || p.kind !== "pipeline") return { ok: false, code: "gpu-resource-unknown", offset: pos, message: `unknown custom pipeline ${String(pipeId)}` };
      } else {
        return { ok: false, code: "gpu-pipe-kind-invalid", offset: pos, message: `invalid pipeline kind ${String(pipeKind)}` };
      }
      boundPipeKind = pipeKind;
      boundPipeId = pipeId;
    } else if (op === GPU_CMD.BIND_VERTEX_BUFFER) {
      if (!inPass) return { ok: false, code: "gpu-cmd-outside-pass", offset: pos, message: "BIND_VERTEX_BUFFER requires an active render pass" };
      if (payloadBytes !== 20) return { ok: false, code: "gpu-cmd-length-invalid", offset: pos, message: "BIND_VERTEX_BUFFER expects 20 B payload" };
      const slot = dv.getUint32(pos + 8, true);
      const resId = dv.getUint32(pos + 12, true);
      const off = dv.getUint32(pos + 16, true);
      const stride = dv.getUint32(pos + 20, true);
      const buf = shadow.get(resId);
      if (slot >= 4 || stride === 0 || stride > 256 || buf === undefined || buf.kind !== "buffer" || (buf.usage & GPU_BUF_USAGE.VERTEX) === 0 || off >= buf.byteSize) {
        return { ok: false, code: "gpu-vertex-binding-invalid", offset: pos, message: "invalid vertex buffer binding" };
      }
      boundVbs.set(slot, { resId, offset: off, stride });
    } else if (op === GPU_CMD.DRAW) {
      if (!inPass) return { ok: false, code: "gpu-cmd-outside-pass", offset: pos, message: "DRAW requires an active render pass" };
      if (boundPipeKind === 0 || boundPipeId === 0) return { ok: false, code: "gpu-no-pipeline-bound", offset: pos, message: "DRAW requires a bound pipeline" };
      if (payloadBytes !== 16) return { ok: false, code: "gpu-cmd-length-invalid", offset: pos, message: "DRAW expects 16 B payload" };
      const drawOver = chargeWork(pos);
      if (drawOver !== null) return drawOver;
      const vCount = dv.getUint32(pos + 8, true);
      const iCount = dv.getUint32(pos + 12, true);
      const firstV = dv.getUint32(pos + 16, true);
      if (vCount === 0 || vCount > GPU_LIMITS.MAX_VERTICES_PER_DRAW || iCount === 0 || iCount > GPU_LIMITS.MAX_INSTANCES_PER_DRAW || firstV > GPU_LIMITS.MAX_VERTICES_PER_DRAW) {
        return { ok: false, code: "gpu-draw-quota-exceeded", offset: pos, message: "DRAW vertex/instance count exceeds quota" };
      }
      // Every bound vertex buffer MUST contain `[offset, offset + (firstVertex + vertexCount) * stride)`!
      for (const [, vb] of boundVbs) {
        const buf = shadow.get(vb.resId);
        const endByte = vb.offset + (firstV + vCount) * vb.stride;
        if (buf === undefined || endByte > buf.byteSize) {
          return {
            ok: false,
            code: "gpu-vertex-oob",
            offset: pos,
            message: `DRAW vertex range [${String(firstV)}, ${String(firstV + vCount)}) * stride ${String(vb.stride)} + ${String(vb.offset)} exceeds bound buffer ${String(vb.resId)} (${String(buf?.byteSize ?? 0)} B)`,
          };
        }
      }
      drawCount += 1;
      if (drawCount > GPU_LIMITS.MAX_DRAWS_PER_SUBMIT) {
        return { ok: false, code: "gpu-draw-quota-exceeded", offset: pos, message: "draw count exceeds per-submit quota" };
      }
    } else if (op === GPU_CMD.END_PASS) {
      if (!inPass) return { ok: false, code: "gpu-pass-not-active", offset: pos, message: "END_PASS without matching BEGIN_PASS" };
      if (payloadBytes !== 4) return { ok: false, code: "gpu-cmd-length-invalid", offset: pos, message: "END_PASS expects 4 B payload" };
      inPass = false;
      activeTargetId = 0;
      boundPipeKind = 0;
      boundPipeId = 0;
      boundVbs.clear();
      boundIb = null;
      boundUbos.clear();
      boundTextures.clear();
    } else if (op === GPU_CMD.PRESENT_SWAPCHAIN) {
      if (inPass) return { ok: false, code: "gpu-cmd-in-pass", offset: pos, message: "PRESENT_SWAPCHAIN forbidden inside render pass" };
      if (payloadBytes !== 8) return { ok: false, code: "gpu-cmd-length-invalid", offset: pos, message: "PRESENT_SWAPCHAIN expects 8 B payload" };
      presentCount += 1;
    } else if (op === GPU_CMD_V2.BIND_INDEX_BUFFER) {
      if (streamVersion < 2) {
        return { ok: false, code: "gpu-cmd-unknown-opcode", offset: pos, message: `opcode ${String(op)} requires ZLGPU2 stream` };
      }
      if (!inPass) return { ok: false, code: "gpu-cmd-outside-pass", offset: pos, message: "BIND_INDEX_BUFFER requires an active render pass" };
      if (payloadBytes !== 16) return { ok: false, code: "gpu-cmd-length-invalid", offset: pos, message: "BIND_INDEX_BUFFER expects 16 B payload" };
      const resId = dv.getUint32(pos + 8, true);
      const off = dv.getUint32(pos + 12, true);
      const fmt = dv.getUint32(pos + 16, true);
      const elemSize = fmt === GPU_INDEX_FMT.U16 ? 2 : fmt === GPU_INDEX_FMT.U32 ? 4 : 0;
      const buf = shadow.get(resId);
      if (
        elemSize === 0 ||
        (off & (elemSize - 1)) !== 0 ||
        buf === undefined ||
        buf.kind !== "buffer" ||
        (buf.usage & GPU_BUF_USAGE.INDEX) === 0 ||
        off >= buf.byteSize
      ) {
        return { ok: false, code: "gpu-index-binding-invalid", offset: pos, message: "invalid index buffer binding" };
      }
      boundIb = { resId, offset: off, format: fmt, elemSize };
    } else if (op === GPU_CMD_V2.DRAW_INDEXED) {
      if (streamVersion < 2) {
        return { ok: false, code: "gpu-cmd-unknown-opcode", offset: pos, message: `opcode ${String(op)} requires ZLGPU2 stream` };
      }
      if (!inPass) return { ok: false, code: "gpu-cmd-outside-pass", offset: pos, message: "DRAW_INDEXED requires an active render pass" };
      if (boundPipeKind === 0 || boundPipeId === 0) return { ok: false, code: "gpu-no-pipeline-bound", offset: pos, message: "DRAW_INDEXED requires a bound pipeline" };
      if (boundIb === null) return { ok: false, code: "gpu-no-index-buffer-bound", offset: pos, message: "DRAW_INDEXED requires a bound index buffer" };
      if (payloadBytes !== 24) return { ok: false, code: "gpu-cmd-length-invalid", offset: pos, message: "DRAW_INDEXED expects 24 B payload" };
      const drawOver = chargeWork(pos);
      if (drawOver !== null) return drawOver;
      const indexCount = dv.getUint32(pos + 8, true);
      const instanceCount = dv.getUint32(pos + 12, true);
      const firstIndex = dv.getUint32(pos + 16, true);
      const baseVertex = dv.getUint32(pos + 20, true);
      const firstInstance = dv.getUint32(pos + 24, true);
      if (
        indexCount === 0 ||
        indexCount > GPU_LIMITS_V2.MAX_INDICES_PER_DRAW ||
        instanceCount === 0 ||
        instanceCount > GPU_LIMITS.MAX_INSTANCES_PER_DRAW ||
        firstIndex > GPU_LIMITS_V2.MAX_INDICES_PER_DRAW ||
        baseVertex > GPU_LIMITS.MAX_VERTICES_PER_DRAW ||
        firstInstance > GPU_LIMITS.MAX_INSTANCES_PER_DRAW
      ) {
        return { ok: false, code: "gpu-draw-quota-exceeded", offset: pos, message: "DRAW_INDEXED count/offset exceeds quota" };
      }
      if (totalIndexedVertices + indexCount > GPU_LIMITS_V2.MAX_INDICES_PER_SUBMIT) {
        return { ok: false, code: "gpu-draw-quota-exceeded", offset: pos, message: "indexed draw total indices exceed per-submit quota" };
      }
      if (maxIndexScanCount !== undefined && totalIndexedVertices + indexCount > maxIndexScanCount) {
        counter.scanned = totalIndexedVertices + indexCount;
        return {
          ok: false,
          code: "gpu-index-budget-exceeded",
          offset: pos,
          message: `DRAW_INDEXED index scan total (${String(totalIndexedVertices + indexCount)}) exceeds remaining index work budget (${String(maxIndexScanCount)})`,
        };
      }
      totalIndexedVertices += indexCount;
      counter.scanned = totalIndexedVertices;
      const ibBuf = shadow.get(boundIb.resId);
      const indexByteStart = boundIb.offset + firstIndex * boundIb.elemSize;
      const indexByteEnd = indexByteStart + indexCount * boundIb.elemSize;
      if (ibBuf === undefined || indexByteEnd > ibBuf.byteSize) {
        return {
          ok: false,
          code: "gpu-index-oob",
          offset: pos,
          message: `DRAW_INDEXED index range [${String(firstIndex)}, ${String(firstIndex + indexCount)}) * ${String(boundIb.elemSize)} + ${String(boundIb.offset)} exceeds bound index buffer ${String(boundIb.resId)} (${String(ibBuf?.byteSize ?? 0)} B)`,
        };
      }
      if (boundVbs.size > 0) {
        let minVbVerts = Number.MAX_SAFE_INTEGER;
        for (const [, vb] of boundVbs) {
          const vBuf = shadow.get(vb.resId);
          if (vBuf === undefined || vb.offset >= vBuf.byteSize) {
            return { ok: false, code: "gpu-vertex-oob", offset: pos, message: `DRAW_INDEXED bound vertex buffer ${String(vb.resId)} out of bounds` };
          }
          const vertsCap = Math.floor((vBuf.byteSize - vb.offset) / vb.stride);
          if (baseVertex >= vertsCap) {
            return {
              ok: false,
              code: "gpu-vertex-oob",
              offset: pos,
              message: `DRAW_INDEXED baseVertex ${String(baseVertex)} exceeds bound vertex buffer ${String(vb.resId)} capacity (${String(vertsCap)} vertices)`,
            };
          }
          if (vertsCap < minVbVerts) minVbVerts = vertsCap;
        }
        const pagesForIb = indexShadowPages.get(boundIb.resId);
        const createdZeroed = createdInStream.has(boundIb.resId);
        const canUseRangeCache =
          opts.maxIndexCache !== undefined &&
          !createdZeroed &&
          ibBuf.data !== undefined &&
          indexByteEnd <= ibBuf.data.length &&
          (pagesForIb === undefined || pagesForIb.size === 0);
        const rangeKey = canUseRangeCache
          ? `${String(boundIb.elemSize)}:${String(indexByteStart)}:${String(indexByteEnd)}`
          : "";
        let resCache: Map<string, number> | undefined;
        let cachedMax: number | undefined;
        if (canUseRangeCache && opts.maxIndexCache !== undefined) {
          resCache = opts.maxIndexCache.get(boundIb.resId);
          if (resCache !== undefined) {
            cachedMax = resCache.get(rangeKey);
          }
        }
        if (cachedMax !== undefined) {
          if (baseVertex + cachedMax >= minVbVerts) {
            return {
              ok: false,
              code: "gpu-vertex-oob",
              offset: pos,
              message: `DRAW_INDEXED references a vertex index exceeding bound vertex buffer capacity (${String(minVbVerts)} vertices)`,
            };
          }
        } else {
          const vertCheck = validateIndexedVerticesFromSparseShadow(
            ibBuf.data,
            createdZeroed,
            pagesForIb,
            indexByteStart,
            indexByteEnd,
            boundIb.elemSize,
            baseVertex,
            minVbVerts,
          );
          if (vertCheck.status === "oob") {
            return {
              ok: false,
              code: "gpu-vertex-oob",
              offset: pos,
              message: `DRAW_INDEXED references a vertex index exceeding bound vertex buffer capacity (${String(minVbVerts)} vertices)`,
            };
          }
          if (vertCheck.status === "unknown") {
            return {
              ok: false,
              code: "gpu-index-data-unavailable",
              offset: pos,
              message: `DRAW_INDEXED cannot verify index buffer ${String(boundIb.resId)} without backing data or full stream upload coverage`,
            };
          }
          if (canUseRangeCache && opts.maxIndexCache !== undefined) {
            if (resCache === undefined) {
              resCache = new Map<string, number>();
              opts.maxIndexCache.set(boundIb.resId, resCache);
            }
            if (resCache.size < GPU_MAX_CACHED_RANGES_PER_BUFFER) {
              resCache.set(rangeKey, vertCheck.maxIndex);
            }
          }
        }
      }
      drawCount += 1;
      indexedDrawCount += 1;
      if (drawCount > GPU_LIMITS.MAX_DRAWS_PER_SUBMIT) {
        return { ok: false, code: "gpu-draw-quota-exceeded", offset: pos, message: "draw count exceeds per-submit quota" };
      }
    } else if (op === GPU_CMD_V2.BIND_UNIFORM_BUFFER) {
      if (streamVersion < 2) {
        return { ok: false, code: "gpu-cmd-unknown-opcode", offset: pos, message: `opcode ${String(op)} requires ZLGPU2 stream` };
      }
      if (!inPass) return { ok: false, code: "gpu-cmd-outside-pass", offset: pos, message: "BIND_UNIFORM_BUFFER requires an active render pass" };
      if (payloadBytes !== 20) return { ok: false, code: "gpu-cmd-length-invalid", offset: pos, message: "BIND_UNIFORM_BUFFER expects 20 B payload" };
      const slot = dv.getUint32(pos + 8, true);
      const resId = dv.getUint32(pos + 12, true);
      const off = dv.getUint32(pos + 16, true);
      const byteSize = dv.getUint32(pos + 20, true);
      const buf = shadow.get(resId);
      if (
        slot >= GPU_LIMITS_V2.MAX_UNIFORM_SLOTS ||
        byteSize === 0 ||
        byteSize > GPU_LIMITS_V2.MAX_UNIFORM_BIND_BYTES ||
        (off & (GPU_LIMITS_V2.UNIFORM_OFFSET_ALIGN - 1)) !== 0 ||
        buf === undefined ||
        buf.kind !== "buffer" ||
        (buf.usage & GPU_BUF_USAGE.UNIFORM) === 0 ||
        off > buf.byteSize ||
        byteSize > buf.byteSize - off
      ) {
        return { ok: false, code: "gpu-uniform-binding-invalid", offset: pos, message: "invalid uniform buffer binding" };
      }
      boundUbos.set(slot, { resId, offset: off, byteSize });
    } else if (op === GPU_CMD_V2.UPLOAD_TEXTURE_2D) {
      if (streamVersion < 2) {
        return { ok: false, code: "gpu-cmd-unknown-opcode", offset: pos, message: `opcode ${String(op)} requires ZLGPU2 stream` };
      }
      if (inPass) return { ok: false, code: "gpu-cmd-in-pass", offset: pos, message: "UPLOAD_TEXTURE_2D forbidden inside render pass" };
      if (payloadBytes < 28) return { ok: false, code: "gpu-cmd-length-invalid", offset: pos, message: "UPLOAD_TEXTURE_2D truncated" };
      const resId = dv.getUint32(pos + 8, true);
      const dstX = dv.getUint32(pos + 12, true);
      const dstY = dv.getUint32(pos + 16, true);
      const w = dv.getUint32(pos + 20, true);
      const h = dv.getUint32(pos + 24, true);
      const byteLen = dv.getUint32(pos + 28, true);
      const res = shadow.get(resId);
      if (res === undefined || res.kind !== "texture2d") {
        return { ok: false, code: "gpu-resource-unknown", offset: pos, message: `unknown texture ${String(resId)}` };
      }
      if (w === 0 || h === 0 || w > res.width || h > res.height || dstX > res.width - w || dstY > res.height - h) {
        return { ok: false, code: "gpu-texture-oob", offset: pos, message: "UPLOAD_TEXTURE_2D region exceeds texture bounds" };
      }
      const needBytes = w * h * 4;
      if (byteLen > GPU_LIMITS.MAX_STREAM_BYTES || byteLen !== needBytes || payloadBytes !== 28 + byteLen) {
        return { ok: false, code: "gpu-cmd-length-invalid", offset: pos, message: "UPLOAD_TEXTURE_2D payload length mismatch" };
      }
    } else if (op === GPU_CMD_V2.BIND_TEXTURE_2D) {
      if (streamVersion < 2) {
        return { ok: false, code: "gpu-cmd-unknown-opcode", offset: pos, message: `opcode ${String(op)} requires ZLGPU2 stream` };
      }
      if (!inPass) return { ok: false, code: "gpu-cmd-outside-pass", offset: pos, message: "BIND_TEXTURE_2D requires an active render pass" };
      if (payloadBytes !== 16) return { ok: false, code: "gpu-cmd-length-invalid", offset: pos, message: "BIND_TEXTURE_2D expects 16 B payload" };
      const slot = dv.getUint32(pos + 8, true);
      const resId = dv.getUint32(pos + 12, true);
      const samplerFlags = dv.getUint32(pos + 16, true);
      if (slot >= GPU_LIMITS_V2.MAX_TEXTURE_SLOTS || (samplerFlags & ~GPU_SAMPLER_FLAGS.ALL_MASK) !== 0) {
        return { ok: false, code: "gpu-texture-binding-invalid", offset: pos, message: "invalid texture slot or sampler flags" };
      }
      const tex = shadow.get(resId);
      if (tex === undefined || tex.kind !== "texture2d") {
        return { ok: false, code: "gpu-texture-binding-invalid", offset: pos, message: `unknown texture ${String(resId)}` };
      }
      if (activeTargetId !== 0 && resId === activeTargetId) {
        return {
          ok: false,
          code: "gpu-texture-target-hazard",
          offset: pos,
          message: `texture ${String(resId)} cannot be sampled while bound as active render pass color target`,
        };
      }
      boundTextures.set(slot, { resId, samplerFlags });
    } else {
      return { ok: false, code: "gpu-cmd-unknown-opcode", offset: pos, message: `unknown GPU command opcode ${String(op)}` };
    }
    pos += totalCmdBytes;
  }

  if (inPass) {
    return { ok: false, code: "gpu-pass-unclosed", offset: pos, message: "render pass left open at end of command stream" };
  }
  if (cmdIdx !== declaredCmds) {
    return { ok: false, code: "gpu-cmd-count-mismatch", offset: pos, message: `declared ${String(declaredCmds)} commands, found ${String(cmdIdx)}` };
  }
  return {
    ok: true,
    summary: {
      commandCount: cmdIdx,
      drawCount,
      indexedDrawCount,
      indexedVerticesScanned: totalIndexedVertices,
      passCount,
      presentCount,
      shaderBytesAdded,
      allocatedBytesDelta: curMem - existingMemBytes,
      pixelWork,
      pixelWorkBudget: currentPixelBudget(),
      streamVersion,
    },
  };
}

export type GpuSubmitOutcome =
  | {
      readonly ok: true;
      readonly summary: GpuCommandSummary;
      readonly swapchainSha256: string;
      readonly framesPresented: number;
      readonly totalShaderBytes: number;
      readonly liveMemBytes: number;
    }
  | { readonly ok: false; readonly code: string; readonly offset: number; readonly message: string };

/**
 * Deterministic differential null backend for `host-abi-gpu-v1`.
 * Validates every stream atomically before applying any side effects, renders a
 * non-blank animated framebuffer for built-in pipelines, and supports device-loss recovery.
 */
export class GpuNullBackend {
  private readonly resources = new Map<number, GpuResourceState>();
  private readonly maxIndexCache = new Map<number, Map<string, number>>();
  private readonly swapchainW: number;
  private readonly swapchainH: number;
  private readonly swapchainPixels: Uint8Array;
  private readonly opts: GpuValidationOptions;
  private liveMemBytes = 0;
  private totalShaderBytes = 0;
  private totalReadbackBytesCopied = 0;
  private framesPresented = 0;
  private deviceLost = false;
  private swapchainDirty = true;
  private cachedSwapchainSha256: string | null = null;

  public constructor(swapchainW: number = 64, swapchainH: number = 64, opts: GpuValidationOptions = {}) {
    this.swapchainW = swapchainW;
    this.swapchainH = swapchainH;
    this.swapchainPixels = new Uint8Array(swapchainW * swapchainH * 4);
    this.opts = opts;
  }

  public triggerDeviceLoss(): void {
    this.deviceLost = true;
  }

  public resetAfterDeviceLoss(): void {
    this.resources.clear();
    this.maxIndexCache.clear();
    this.liveMemBytes = 0;
    this.swapchainPixels.fill(0);
    this.deviceLost = false;
    this.swapchainDirty = true;
    this.cachedSwapchainSha256 = null;
  }

  public getLiveResourceCount(): number {
    return this.resources.size;
  }

  public getLiveMemBytes(): number {
    return this.liveMemBytes;
  }

  public getTotalShaderBytes(): number {
    return this.totalShaderBytes;
  }

  public getTotalReadbackBytesCopied(): number {
    return this.totalReadbackBytesCopied;
  }

  public getSwapchainByteLength(): number {
    return this.swapchainPixels.length;
  }

  public getSwapchainPixels(): Uint8Array {
    this.totalReadbackBytesCopied += this.swapchainPixels.length;
    return this.swapchainPixels.slice();
  }

  public readbackResource(resId: number): Uint8Array | null {
    if (this.deviceLost) return null;
    const r = this.resources.get(resId);
    if (r === undefined) return null;
    if (r.kind === "buffer" && (r.usage & GPU_BUF_USAGE.READBACK) === 0) return null;
    this.totalReadbackBytesCopied += r.data.length;
    return r.data.slice();
  }

  /**
   * Bounded ranged readback: validates `resId`, `offset`, and `maxBytes` against the backing
   * buffer without cloning the whole resource, copying strictly `min(maxBytes, available)` bytes
   * (zero bytes copied when `maxBytes === 0`).
   */
  public readbackRange(resId: number, maxBytes: number, offset: number = 0): Uint8Array | null {
    if (this.deviceLost) return null;
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 0 || !Number.isSafeInteger(offset) || offset < 0) {
      return null;
    }
    let src: Uint8Array;
    if (resId === 0) {
      src = this.swapchainPixels;
    } else {
      const r = this.resources.get(resId);
      if (r === undefined) return null;
      if (r.kind === "buffer" && (r.usage & GPU_BUF_USAGE.READBACK) === 0) return null;
      src = r.data;
    }
    if (offset > src.length) return null;
    if (maxBytes === 0) return new Uint8Array(0);
    const take = Math.min(maxBytes, src.length - offset);
    if (take === 0) return new Uint8Array(0);
    this.totalReadbackBytesCopied += take;
    return src.slice(offset, offset + take);
  }

  private computeSwapchainSha256(): string {
    if (this.swapchainDirty || this.cachedSwapchainSha256 === null) {
      this.cachedSwapchainSha256 = "sha256:" + createHash("sha256").update(this.swapchainPixels).digest("hex");
      this.swapchainDirty = false;
    }
    return this.cachedSwapchainSha256;
  }

  /** Pure atomic whole-stream pre-validation without executing rendering or hashing. */
  public validateStream(
    stream: Uint8Array,
    overrideOpts: { readonly maxIndexScanCount?: number } = {},
  ): GpuStreamValidationResult {
    if (this.deviceLost) {
      return { ok: false, code: "gpu-device-lost", offset: 0, message: "GPU device is lost; call resetAfterDeviceLoss()" };
    }
    const shadow = new Map<number, GpuShadowResource>();
    for (const [id, r] of this.resources) {
      shadow.set(id, { kind: r.kind, byteSize: r.byteSize, usage: r.usage, width: r.width, height: r.height, fmt: r.fmt, data: r.data });
    }
    return validateGpuCommandStream(stream, shadow, this.liveMemBytes, {
      ...this.opts,
      ...overrideOpts,
      swapchainWidth: this.swapchainW,
      swapchainHeight: this.swapchainH,
      maxIndexCache: this.maxIndexCache,
    });
  }

  private renderDrawToTarget(
    activeTarget: Uint8Array,
    activeW: number,
    activeH: number,
    activeFmt: number,
    baseSeed: number,
    boundUbos: readonly (GpuUboBinding | null)[],
    boundTextures: readonly (GpuTexBinding | null)[],
  ): void {
    let seed = baseSeed >>> 0;
    for (let s = 0; s < GPU_LIMITS_V2.MAX_UNIFORM_SLOTS; s++) {
      const ubo = boundUbos[s];
      if (ubo === null || ubo === undefined) continue;
      const buf = this.resources.get(ubo.resId)!;
      const d = buf.data;
      const off = ubo.offset;
      const word0 =
        ubo.byteSize >= 4
          ? ((d[off]! | (d[off + 1]! << 8) | (d[off + 2]! << 16) | (d[off + 3]! << 24)) >>> 0)
          : d[off]!;
      seed = (seed + Math.imul(s + 1, 131) + Math.imul(ubo.resId, 19) + ubo.offset + ubo.byteSize + word0) >>> 0;
    }
    for (let s = 0; s < GPU_LIMITS_V2.MAX_TEXTURE_SLOTS; s++) {
      const tb = boundTextures[s];
      if (tb === null || tb === undefined) continue;
      const tex = this.resources.get(tb.resId)!;
      const td = tex.data;
      const tex0 = (td[0]! | (td[1]! << 8) | (td[2]! << 16) | (td[3]! << 24)) >>> 0;
      seed = (seed + Math.imul(s + 1, 257) + Math.imul(tb.resId, 23) + Math.imul(tb.samplerFlags, 11) + tex0) >>> 0;
    }

    const isRgba = activeFmt === GPU_TEX_FMT.RGBA8_UNORM;
    const seed3 = Math.imul(seed, 3) >>> 0;
    const slot0Bind = boundTextures[0] ?? null;
    if (slot0Bind === null) {
      // Deterministic non-blank animated pattern honoring target channel order (`RGBA8` vs `BGRA8`)!
      for (let y = 0; y < activeH; y++) {
        for (let x = 0; x < activeW; x++) {
          const p = (y * activeW + x) * 4;
          const b = (x * 4 + seed) & 0xff;
          const g = (y * 4 + seed3) & 0xff;
          const r = ((x ^ y) * 5 + seed) & 0xff;
          activeTarget[p] = isRgba ? r : b;
          activeTarget[p + 1] = g;
          activeTarget[p + 2] = isRgba ? b : r;
          activeTarget[p + 3] = 0xff;
        }
      }
      return;
    }

    const tex0Res = this.resources.get(slot0Bind.resId)!;
    const tw = tex0Res.width;
    const th = tex0Res.height;
    const td = tex0Res.data;
    const texIsRgba = tex0Res.fmt === GPU_TEX_FMT.RGBA8_UNORM;
    for (let y = 0; y < activeH; y++) {
      const ty = y % th;
      for (let x = 0; x < activeW; x++) {
        const tx = x % tw;
        const tp = (ty * tw + tx) * 4;
        const tr = texIsRgba ? td[tp]! : td[tp + 2]!;
        const tg = td[tp + 1]!;
        const tb = texIsRgba ? td[tp + 2]! : td[tp]!;
        const p = (y * activeW + x) * 4;
        const b = (tb ^ ((x * 4 + seed) & 0xff)) & 0xff;
        const g = (tg ^ ((y * 4 + seed3) & 0xff)) & 0xff;
        const r = (tr ^ (((x ^ y) * 5 + seed) & 0xff)) & 0xff;
        activeTarget[p] = isRgba ? r : b;
        activeTarget[p + 1] = g;
        activeTarget[p + 2] = isRgba ? b : r;
        activeTarget[p + 3] = 0xff;
      }
    }
  }

  public submit(stream: Uint8Array, submitOpts: GpuSubmitOptions = {}): GpuSubmitOutcome {
    const val = this.validateStream(stream);
    if (!val.ok) return val;

    // Commit validated commands atomically!
    const dv = new DataView(stream.buffer, stream.byteOffset, stream.byteLength);
    let pos = GPU_CMD_STREAM_HEADER_BYTES;
    let activeTarget: Uint8Array = this.swapchainPixels;
    let activeW = this.swapchainW;
    let activeH = this.swapchainH;
    let activeFmt: number = GPU_TEX_FMT.BGRA8_UNORM_SRGB;
    let boundPipeKind = 0;
    let boundPipeId = 0;
    let boundIb: GpuIbBinding | null = null;
    const boundUbos: (GpuUboBinding | null)[] = new Array<GpuUboBinding | null>(GPU_LIMITS_V2.MAX_UNIFORM_SLOTS).fill(null);
    const boundTextures: (GpuTexBinding | null)[] = new Array<GpuTexBinding | null>(GPU_LIMITS_V2.MAX_TEXTURE_SLOTS).fill(null);

    while (pos < stream.length) {
      const op = dv.getUint32(pos, true);
      const payloadBytes = dv.getUint32(pos + 4, true);
      if (op === GPU_CMD.CREATE_BUFFER) {
        const id = dv.getUint32(pos + 8, true);
        const len = dv.getUint32(pos + 12, true);
        const usage = dv.getUint32(pos + 16, true);
        this.resources.set(id, { id, kind: "buffer", byteSize: len, usage, width: 0, height: 0, fmt: 0, data: new Uint8Array(len) });
        this.maxIndexCache.delete(id);
        this.liveMemBytes += len;
      } else if (op === GPU_CMD.UPLOAD_BUFFER) {
        const id = dv.getUint32(pos + 8, true);
        const off = dv.getUint32(pos + 12, true);
        const len = dv.getUint32(pos + 16, true);
        const r = this.resources.get(id)!;
        r.data.set(stream.subarray(pos + 20, pos + 20 + len), off);
        this.maxIndexCache.delete(id);
      } else if (op === GPU_CMD.DESTROY_RESOURCE) {
        const id = dv.getUint32(pos + 8, true);
        const r = this.resources.get(id)!;
        this.resources.delete(id);
        this.maxIndexCache.delete(id);
        this.liveMemBytes = Math.max(0, this.liveMemBytes - r.byteSize);
      } else if (op === GPU_CMD.CREATE_TEXTURE_2D) {
        const id = dv.getUint32(pos + 8, true);
        const w = dv.getUint32(pos + 12, true);
        const h = dv.getUint32(pos + 16, true);
        const fmt = dv.getUint32(pos + 20, true);
        const len = w * h * 4;
        this.resources.set(id, { id, kind: "texture2d", byteSize: len, usage: 0, width: w, height: h, fmt, data: new Uint8Array(len) });
        this.liveMemBytes += len;
      } else if (op === GPU_CMD.CREATE_SHADER_PIPELINE) {
        const id = dv.getUint32(pos + 8, true);
        const stage = dv.getUint32(pos + 12, true);
        const len = dv.getUint32(pos + 16, true);
        // An owned copy, not a view: `stream` is a Buffer, whose slice would keep the whole
        // submitted allocation alive while `byteSize` accounted only these bytes.
        const src = new Uint8Array(len);
        src.set(stream.subarray(pos + 20, pos + 20 + len));
        this.resources.set(id, { id, kind: "pipeline", byteSize: len, usage: stage, width: 0, height: 0, fmt: 0, data: src });
        this.liveMemBytes += len;
        this.totalShaderBytes += len;
      } else if (op === GPU_CMD_V2.UPLOAD_TEXTURE_2D) {
        const id = dv.getUint32(pos + 8, true);
        const dstX = dv.getUint32(pos + 12, true);
        const dstY = dv.getUint32(pos + 16, true);
        const w = dv.getUint32(pos + 20, true);
        const h = dv.getUint32(pos + 24, true);
        const t = this.resources.get(id)!;
        const rowBytes = w * 4;
        for (let row = 0; row < h; row++) {
          const srcOff = pos + 32 + row * rowBytes;
          const dstOff = ((dstY + row) * t.width + dstX) * 4;
          t.data.set(stream.subarray(srcOff, srcOff + rowBytes), dstOff);
        }
      } else if (op === GPU_CMD.BEGIN_PASS) {
        const tid = dv.getUint32(pos + 8, true);
        const clear = dv.getUint32(pos + 12, true);
        if (tid === 0) {
          activeTarget = this.swapchainPixels;
          activeW = this.swapchainW;
          activeH = this.swapchainH;
          activeFmt = GPU_TEX_FMT.BGRA8_UNORM_SRGB;
          this.swapchainDirty = true;
        } else {
          const t = this.resources.get(tid)!;
          activeTarget = t.data;
          activeW = t.width;
          activeH = t.height;
          activeFmt = t.fmt;
        }
        boundPipeKind = 0;
        boundPipeId = 0;
        boundIb = null;
        for (let s = 0; s < GPU_LIMITS_V2.MAX_UNIFORM_SLOTS; s++) boundUbos[s] = null;
        for (let s = 0; s < GPU_LIMITS_V2.MAX_TEXTURE_SLOTS; s++) boundTextures[s] = null;
        // `clear` is canonical `0xAARRGGBB`; store bytes in the target's exact channel order!
        const b = clear & 0xff;
        const g = (clear >>> 8) & 0xff;
        const r = (clear >>> 16) & 0xff;
        const a = (clear >>> 24) & 0xff;
        const isRgba = activeFmt === GPU_TEX_FMT.RGBA8_UNORM;
        for (let p = 0; p < activeTarget.length; p += 4) {
          activeTarget[p] = isRgba ? r : b;
          activeTarget[p + 1] = g;
          activeTarget[p + 2] = isRgba ? b : r;
          activeTarget[p + 3] = a;
        }
      } else if (op === GPU_CMD.BIND_PIPELINE) {
        boundPipeKind = dv.getUint32(pos + 8, true);
        boundPipeId = dv.getUint32(pos + 12, true);
      } else if (op === GPU_CMD_V2.BIND_INDEX_BUFFER) {
        const resId = dv.getUint32(pos + 8, true);
        const off = dv.getUint32(pos + 12, true);
        const fmt = dv.getUint32(pos + 16, true);
        boundIb = { resId, offset: off, format: fmt, elemSize: fmt === GPU_INDEX_FMT.U16 ? 2 : 4 };
      } else if (op === GPU_CMD_V2.BIND_UNIFORM_BUFFER) {
        const slot = dv.getUint32(pos + 8, true);
        const resId = dv.getUint32(pos + 12, true);
        const off = dv.getUint32(pos + 16, true);
        const byteSize = dv.getUint32(pos + 20, true);
        boundUbos[slot] = { resId, offset: off, byteSize };
      } else if (op === GPU_CMD_V2.BIND_TEXTURE_2D) {
        const slot = dv.getUint32(pos + 8, true);
        const resId = dv.getUint32(pos + 12, true);
        const samplerFlags = dv.getUint32(pos + 16, true);
        boundTextures[slot] = { resId, samplerFlags };
      } else if (op === GPU_CMD.DRAW) {
        const vCount = dv.getUint32(pos + 8, true);
        const frameSeed =
          (Math.imul(this.framesPresented + 1, 31) + Math.imul(boundPipeKind, 17) + Math.imul(boundPipeId, 7) + vCount) >>> 0;
        this.renderDrawToTarget(activeTarget, activeW, activeH, activeFmt, frameSeed, boundUbos, boundTextures);
      } else if (op === GPU_CMD_V2.DRAW_INDEXED) {
        const indexCount = dv.getUint32(pos + 8, true);
        const firstIndex = dv.getUint32(pos + 16, true);
        const baseVertex = dv.getUint32(pos + 20, true);
        const firstInstance = dv.getUint32(pos + 24, true);
        const ib = boundIb!;
        const ibRes = this.resources.get(ib.resId)!;
        const idxOff = ib.offset + firstIndex * ib.elemSize;
        const idx0 =
          ib.elemSize === 2
            ? ((ibRes.data[idxOff]! | (ibRes.data[idxOff + 1]! << 8)) >>> 0)
            : ((ibRes.data[idxOff]! |
                (ibRes.data[idxOff + 1]! << 8) |
                (ibRes.data[idxOff + 2]! << 16) |
                (ibRes.data[idxOff + 3]! << 24)) >>>
              0);
        const frameSeed =
          (Math.imul(this.framesPresented + 1, 31) +
            Math.imul(boundPipeKind, 17) +
            Math.imul(boundPipeId, 7) +
            Math.imul(indexCount, 3) +
            Math.imul(firstIndex, 5) +
            Math.imul(baseVertex, 13) +
            Math.imul(firstInstance, 29) +
            Math.imul(idx0, 41) +
            Math.imul(ib.format, 53)) >>>
          0;
        this.renderDrawToTarget(activeTarget, activeW, activeH, activeFmt, frameSeed, boundUbos, boundTextures);
      } else if (op === GPU_CMD.END_PASS) {
        boundPipeKind = 0;
        boundPipeId = 0;
        boundIb = null;
        for (let s = 0; s < GPU_LIMITS_V2.MAX_UNIFORM_SLOTS; s++) boundUbos[s] = null;
        for (let s = 0; s < GPU_LIMITS_V2.MAX_TEXTURE_SLOTS; s++) boundTextures[s] = null;
      } else if (op === GPU_CMD.PRESENT_SWAPCHAIN) {
        this.framesPresented += 1;
      }
      pos += 4 + payloadBytes;
    }

    const swapchainSha256 =
      submitOpts.skipUnpresentedHash === true && val.summary.presentCount === 0
        ? ""
        : this.computeSwapchainSha256();
    return {
      ok: true,
      summary: val.summary,
      swapchainSha256,
      framesPresented: this.framesPresented,
      totalShaderBytes: this.totalShaderBytes,
      liveMemBytes: this.liveMemBytes,
    };
  }
}
