/**
 * Deterministic `ZLAPPV1` payload container (`xplat-gui-v1` / `host-abi-app-v1`) and
 * strict byte-for-byte template-embedding / re-derivation verification for native OS
 * app templates (e.g. `native/app-template-macos.m`).
 *
 * Guest bytes (`core_code`, `core_rodata`) contain zero generated code; the compiled OS
 * host template is pinned by SHA-256 and never checked into git as a binary.
 *
 * Strictly isolated under `src/xplat/` and statically typed for `scriptc --strict`.
 */
import { createHash } from "node:crypto";

import {
  APP_V1_PROFILE_ID,
  APP_V2_PROFILE_ID,
  HOST_APP_INFO_LAYOUT,
  HOST_APP_V1_SLOTS,
  resolveAppV2Caps,
} from "./app-v1.ts";
import { GPU_V1_PROFILE_ID, GPU_V1_SLOT_END, HOST_GPU_V1_SLOTS } from "./gpu-v1.ts";
import { HOST_ABI_SLOTS } from "./host-abi.ts";
import { verifyComposedCore, type ComposedPlacement } from "./verify-composed.ts";
import { verifyWriteSafety } from "./write-safety.ts";

export const APP_PAYLOAD_MAGIC = "ZLAPPV1\0";
export const APP_PAYLOAD_VERSION = 1;
export const APP_PAYLOAD_HEADER_BYTES = 72;
export const APP_PAYLOAD_MAX_CORE_BYTES = 0x40000; // 256 KiB
export const APP_PAYLOAD_MAX_RODATA_BYTES = 0x100000; // 1 MiB
export const APP_PAYLOAD_ACTIVE_SLOTS = 47; // app-v1 slots 0..46; 47..63 forbidden without GPU_V1
export const APP_PAYLOAD_GPU_ACTIVE_SLOTS = GPU_V1_SLOT_END; // 51 (slots 0..50 when GPU_V1 opted in)

export const APP_PAYLOAD_FLAGS = {
  FTZ_DAZ: 1 << 0,
  GPU_V1: 1 << 1,
  GPU_SHADER_UNVERIFIED: 1 << 2,
  APP_V2: 1 << 3,
  ALL_MASK: (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3),
} as const;

export const APP_SUB_OP_BITS = {
  CURSOR_SHAPE: 1 << 0,
  FULLSCREEN: 1 << 1,
  CURSOR_LOCK: 1 << 2,
  CLOSE_ACK: 1 << 3,
  ALL_MASK: 0x0f,
} as const;

export type AppPayloadIsa = "aarch64" | "x86_64";

export type AppPayloadVerifyOptions = {
  /** Enable Phase 3 strict full read safety (proves every memory read and stack initialization). */
  readonly strictReadSafety?: boolean;
  /** Optional verified catalog routine placements embedded inside `coreBytes`. */
  readonly placements?: readonly ComposedPlacement[];
};

export type PackAppPayloadOptions = {
  /** Target guest ISA (`"aarch64"` default for macOS; `"x86_64"` for Linux/Win64). */
  readonly isa?: AppPayloadIsa;
  readonly coreBytes: readonly number[];
  readonly rodataBytes?: readonly number[];
  readonly allowedSlotIndices: readonly number[];
  readonly allowedSubOpMask?: number;
  readonly ftzDaz?: boolean;
  readonly strictReadSafety?: boolean;
  readonly enableAppV2?: boolean;
  readonly maxWindows?: number;
  readonly maxAudioStreams?: number;
  readonly enableGpuV1?: boolean;
  readonly allowUnverifiedShaders?: boolean;
  readonly placements?: readonly ComposedPlacement[];
};

export type PackAppPayloadResult =
  | {
      readonly ok: true;
      readonly payload: Uint8Array;
      readonly payloadSha256: string;
      readonly bodySha256: string;
      readonly slotMaskLo: number;
      readonly slotMaskHi: number;
      readonly authoredCoreBytes: number;
      readonly catalogBytes: number;
      readonly shaderBytes: number;
      readonly strictReads: boolean;
      readonly appV2: boolean;
      readonly maxWindows: number;
      readonly maxAudioStreams: number;
      readonly gpuV1: boolean;
      readonly gpuShaderUnverified: boolean;
    }
  | { readonly ok: false; readonly code: string; readonly message: string };

export type VerifyAppPayloadResult =
  | {
      readonly ok: true;
      readonly version: number;
      readonly flags: number;
      readonly appV2: boolean;
      readonly maxWindows: number;
      readonly maxAudioStreams: number;
      readonly slotMaskLo: number;
      readonly slotMaskHi: number;
      readonly allowedSubOpMask: number;
      readonly coreBytes: Uint8Array;
      readonly rodataBytes: Uint8Array;
      readonly bodySha256: string;
      readonly payloadSha256: string;
    }
  | { readonly ok: false; readonly code: string; readonly message: string };

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function validateByteArray(bytes: readonly number[], label: string): Uint8Array | string {
  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    const v = bytes[i]!;
    if (!Number.isInteger(v) || v < 0 || v > 255) {
      return `${label}[${String(i)}] is not an integer byte 0..255`;
    }
    out[i] = v;
  }
  return out;
}

function allowedSlotNamesFromMask(
  slotMaskLo: number,
  slotMaskHi: number,
  allowGpuV1: boolean,
): { readonly ok: true; readonly slotNames: readonly string[] } | { readonly ok: false; readonly code: string; readonly message: string } {
  const slotNames: string[] = [];
  const maxActive = allowGpuV1 ? APP_PAYLOAD_GPU_ACTIVE_SLOTS : APP_PAYLOAD_ACTIVE_SLOTS;
  for (let idx = 0; idx < 64; idx++) {
    const bit = idx < 32 ? ((slotMaskLo >>> idx) & 1) : ((slotMaskHi >>> (idx - 32)) & 1);
    if (bit === 0) continue;
    if (idx < HOST_ABI_SLOTS.length) {
      slotNames.push(HOST_ABI_SLOTS[idx]!.name);
    } else if (idx - HOST_ABI_SLOTS.length < HOST_APP_V1_SLOTS.length) {
      slotNames.push(HOST_APP_V1_SLOTS[idx - HOST_ABI_SLOTS.length]!.name);
    } else if (allowGpuV1 && idx < APP_PAYLOAD_GPU_ACTIVE_SLOTS) {
      slotNames.push(HOST_GPU_V1_SLOTS[idx - APP_PAYLOAD_ACTIVE_SLOTS]!.name);
    } else {
      return {
        ok: false,
        code: "app-payload-reserved-slot",
        message: `slot index ${String(idx)} is outside verifiable active slots 0..${String(maxActive - 1)}`,
      };
    }
  }
  return { ok: true, slotNames };
}

function computeCatalogBytes(placements: readonly ComposedPlacement[] | undefined): number {
  if (placements === undefined || placements.length === 0) return 0;
  let total = 0;
  for (let i = 0; i < placements.length; i++) {
    const p = placements[i]!;
    if (p.rangeEnd > p.rangeStart) total += p.rangeEnd - p.rangeStart;
  }
  return total;
}

/**
 * Shared fail-closed static code-safety and host-slot verification enforced by both
 * `packAppPayloadV1` and every pinned OS app-image patcher before any runtime pin is minted.
 */
export function verifyAppPayloadCodeSafety(opts: {
  readonly isa: AppPayloadIsa;
  readonly coreBytes: Uint8Array;
  readonly rodataLength: number;
  readonly allowedHostSlots: readonly string[];
  readonly strictReadSafety?: boolean;
  readonly enableAppV2?: boolean;
  readonly enableGpuV1?: boolean;
  readonly placements?: readonly ComposedPlacement[];
}): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly message: string } {
  const bytes = Array.from(opts.coreBytes);
  const appContextBytes = HOST_APP_INFO_LAYOUT.baseOffset + HOST_APP_INFO_LAYOUT.sizeBytes;
  const appProfileId = opts.enableAppV2 === true ? APP_V2_PROFILE_ID : APP_V1_PROFILE_ID;
  const activeProfiles =
    opts.enableGpuV1 === true ? [appProfileId, GPU_V1_PROFILE_ID] : [appProfileId];
  if (opts.placements !== undefined && opts.placements.length > 0) {
    const comp = verifyComposedCore({
      isa: opts.isa,
      bytes,
      allowedHostSlots: opts.allowedHostSlots,
      activeProfiles,
      placements: opts.placements,
      entryMode: "core-program",
      strictReadSafety: opts.strictReadSafety === true,
      contextBytes: appContextBytes,
      rodataOffsetFromCore: APP_PAYLOAD_MAX_CORE_BYTES,
      rodataLimitBytes: opts.rodataLength,
    });
    if (!comp.ok) {
      return {
        ok: false,
        code: comp.code,
        message: `guest core failed composed verification at 0x${comp.offset.toString(16)}: ${comp.message}`,
      };
    }
    return { ok: true };
  }
  const ws = verifyWriteSafety({
    isa: opts.isa,
    bytes,
    allowedHostSlots: opts.allowedHostSlots,
    activeProfiles,
    entryMode: "core-program",
    strictReadSafety: opts.strictReadSafety === true,
    contextBytes: appContextBytes,
    rodataOffsetFromCore: APP_PAYLOAD_MAX_CORE_BYTES,
    rodataLimitBytes: opts.rodataLength,
  });
  if (!ws.ok) {
    return {
      ok: false,
      code: ws.code,
      message: `guest core failed verification at 0x${ws.offset.toString(16)}: ${ws.message}`,
    };
  }
  return { ok: true };
}

/**
 * Packs verified guest `coreBytes` + `rodataBytes` and capability ceilings into the exact
 * 72-byte-header `ZLAPPV1` binary payload consumed by `native/app-template-macos.m`.
 */
export function packAppPayloadV1(opts: PackAppPayloadOptions): PackAppPayloadResult {
  const core = validateByteArray(opts.coreBytes, "coreBytes");
  if (typeof core === "string") {
    return { ok: false, code: "app-payload-invalid-byte", message: core };
  }
  if (core.length === 0 || core.length > APP_PAYLOAD_MAX_CORE_BYTES) {
    return {
      ok: false,
      code: "app-payload-core-size",
      message: `coreBytes length ${String(core.length)} outside (0, ${String(APP_PAYLOAD_MAX_CORE_BYTES)}]`,
    };
  }
  const rodata = validateByteArray(opts.rodataBytes ?? [], "rodataBytes");
  if (typeof rodata === "string") {
    return { ok: false, code: "app-payload-invalid-byte", message: rodata };
  }
  if (rodata.length > APP_PAYLOAD_MAX_RODATA_BYTES) {
    return {
      ok: false,
      code: "app-payload-rodata-size",
      message: `rodataBytes length ${String(rodata.length)} exceeds ${String(APP_PAYLOAD_MAX_RODATA_BYTES)}`,
    };
  }

  const enableAppV2 = opts.enableAppV2 === true;
  if (!enableAppV2 && (opts.maxWindows !== undefined || opts.maxAudioStreams !== undefined)) {
    return {
      ok: false,
      code: "app-v2-profile-required",
      message: "maxWindows and maxAudioStreams require enableAppV2",
    };
  }
  let maxWindows = 1;
  let maxAudioStreams = 1;
  if (enableAppV2) {
    const capsRes = resolveAppV2Caps({
      maxWindows: opts.maxWindows,
      maxAudioStreams: opts.maxAudioStreams,
    });
    if (!capsRes.ok) return capsRes;
    maxWindows = capsRes.caps.maxWindows;
    maxAudioStreams = capsRes.caps.maxAudioStreams;
  }

  const enableGpuV1 = opts.enableGpuV1 === true;
  const allowUnverifiedShaders = opts.allowUnverifiedShaders === true;
  if (allowUnverifiedShaders && !enableGpuV1) {
    return {
      ok: false,
      code: "app-payload-reserved-bits",
      message: "allowUnverifiedShaders requires enableGpuV1",
    };
  }
  const maxActiveSlots = enableGpuV1 ? APP_PAYLOAD_GPU_ACTIVE_SLOTS : APP_PAYLOAD_ACTIVE_SLOTS;

  let maskLo = 0;
  let maskHi = 0;
  const baseSlotNames: string[] = [];
  for (let i = 0; i < opts.allowedSlotIndices.length; i++) {
    const idx = opts.allowedSlotIndices[i]!;
    if (!Number.isInteger(idx) || idx < 0 || idx >= maxActiveSlots) {
      return {
        ok: false,
        code: "app-payload-reserved-slot",
        message: `slot index ${String(idx)} is outside verifiable active slots 0..${String(maxActiveSlots - 1)}`,
      };
    }
    baseSlotNames.push(
      idx < HOST_ABI_SLOTS.length
        ? HOST_ABI_SLOTS[idx]!.name
        : idx < APP_PAYLOAD_ACTIVE_SLOTS
          ? HOST_APP_V1_SLOTS[idx - HOST_ABI_SLOTS.length]!.name
          : HOST_GPU_V1_SLOTS[idx - APP_PAYLOAD_ACTIVE_SLOTS]!.name,
    );
    if (idx < 32) {
      maskLo = (maskLo | (1 << idx)) >>> 0;
    } else {
      maskHi = (maskHi | (1 << (idx - 32))) >>> 0;
    }
  }

  // Mandatory fail-closed verification: refuse any unverified or unsafe guest core before packing!
  // Uses exact `xplat-gui-v1` rodata placement (`core + 0x40000`) and actual mapped rodata byte length.
  const strictReads = opts.strictReadSafety === true;
  const safety = verifyAppPayloadCodeSafety({
    isa: opts.isa ?? "aarch64",
    coreBytes: core,
    rodataLength: rodata.length,
    allowedHostSlots: baseSlotNames,
    strictReadSafety: strictReads,
    enableAppV2,
    enableGpuV1,
    placements: opts.placements,
  });
  if (!safety.ok) return safety;
  const catalogBytes = computeCatalogBytes(opts.placements);
  const authoredCoreBytes = core.length >= catalogBytes ? core.length - catalogBytes : 0;

  const subOps = (opts.allowedSubOpMask ?? 0) >>> 0;
  if ((subOps & ~APP_SUB_OP_BITS.ALL_MASK) !== 0) {
    return {
      ok: false,
      code: "app-payload-invalid-subops",
      message: `allowedSubOpMask 0x${subOps.toString(16)} sets reserved bits`,
    };
  }

  let flags = opts.ftzDaz === false ? 0 : APP_PAYLOAD_FLAGS.FTZ_DAZ;
  if (enableGpuV1) flags |= APP_PAYLOAD_FLAGS.GPU_V1;
  if (allowUnverifiedShaders) flags |= APP_PAYLOAD_FLAGS.GPU_SHADER_UNVERIFIED;
  if (enableAppV2) flags |= APP_PAYLOAD_FLAGS.APP_V2;
  const capsField = enableAppV2
    ? (((maxWindows & 0xff) | ((maxAudioStreams & 0xff) << 8)) >>> 0)
    : 0;
  const body = new Uint8Array(core.length + rodata.length);
  body.set(core, 0);
  body.set(rodata, core.length);
  const bodyDigestBytes = createHash("sha256").update(body).digest();

  const out = new Uint8Array(APP_PAYLOAD_HEADER_BYTES + body.length);
  for (let i = 0; i < APP_PAYLOAD_MAGIC.length; i++) {
    out[i] = APP_PAYLOAD_MAGIC.charCodeAt(i);
  }
  const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
  dv.setUint32(8, APP_PAYLOAD_VERSION, true);
  dv.setUint32(12, flags, true);
  dv.setUint32(16, maskLo, true);
  dv.setUint32(20, maskHi, true);
  dv.setUint32(24, subOps, true);
  dv.setUint32(28, core.length, true);
  dv.setUint32(32, rodata.length, true);
  dv.setUint32(36, capsField, true);
  out.set(bodyDigestBytes, 40);
  out.set(body, APP_PAYLOAD_HEADER_BYTES);

  return {
    ok: true,
    payload: out,
    payloadSha256: "sha256:" + sha256Hex(out),
    bodySha256: "sha256:" + bodyDigestBytes.toString("hex"),
    slotMaskLo: maskLo,
    slotMaskHi: maskHi,
    authoredCoreBytes,
    catalogBytes,
    shaderBytes: 0,
    strictReads,
    appV2: enableAppV2,
    maxWindows,
    maxAudioStreams,
    gpuV1: enableGpuV1,
    gpuShaderUnverified: allowUnverifiedShaders,
  };
}

/** Fail-closed verification of a `ZLAPPV1` payload buffer (header, masks, bounds, and SHA-256). */
export function verifyAppPayloadV1(bytes: Uint8Array): VerifyAppPayloadResult {
  if (bytes.length < APP_PAYLOAD_HEADER_BYTES) {
    return { ok: false, code: "app-payload-truncated", message: "payload shorter than 72-byte header" };
  }
  for (let i = 0; i < APP_PAYLOAD_MAGIC.length; i++) {
    if (bytes[i] !== APP_PAYLOAD_MAGIC.charCodeAt(i)) {
      return { ok: false, code: "app-payload-bad-magic", message: "missing ZLAPPV1 magic header" };
    }
  }
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const version = dv.getUint32(8, true);
  const flags = dv.getUint32(12, true);
  const maskLo = dv.getUint32(16, true);
  const maskHi = dv.getUint32(20, true);
  const subOps = dv.getUint32(24, true);
  const coreLen = dv.getUint32(28, true);
  const rodataLen = dv.getUint32(32, true);
  const reserved = dv.getUint32(36, true);

  if (version !== APP_PAYLOAD_VERSION) {
    return { ok: false, code: "app-payload-bad-version", message: `unsupported payload version ${String(version)}` };
  }
  if ((flags & ~APP_PAYLOAD_FLAGS.ALL_MASK) !== 0) {
    return { ok: false, code: "app-payload-reserved-bits", message: "reserved header flags or fields are non-zero" };
  }
  const hasAppV2 = (flags & APP_PAYLOAD_FLAGS.APP_V2) !== 0;
  let maxWindows = 1;
  let maxAudioStreams = 1;
  if (!hasAppV2) {
    if (reserved !== 0) {
      return { ok: false, code: "app-payload-reserved-bits", message: "reserved header flags or fields are non-zero" };
    }
  } else {
    if ((reserved >>> 16) !== 0) {
      return { ok: false, code: "app-payload-reserved-bits", message: "app-v2 header cap field sets reserved upper bits" };
    }
    const capsRes = resolveAppV2Caps({
      maxWindows: reserved & 0xff,
      maxAudioStreams: (reserved >>> 8) & 0xff,
    });
    if (!capsRes.ok) return capsRes;
    maxWindows = capsRes.caps.maxWindows;
    maxAudioStreams = capsRes.caps.maxAudioStreams;
  }
  const hasGpuV1 = (flags & APP_PAYLOAD_FLAGS.GPU_V1) !== 0;
  const hasUnverifiedShader = (flags & APP_PAYLOAD_FLAGS.GPU_SHADER_UNVERIFIED) !== 0;
  if (hasUnverifiedShader && !hasGpuV1) {
    return { ok: false, code: "app-payload-reserved-bits", message: "GPU_SHADER_UNVERIFIED flag requires GPU_V1 flag" };
  }
  // Without GPU_V1: bits 47..63 (maskHi & ~0x7fff) are forbidden.
  // With GPU_V1: bits 51..63 (maskHi & ~0x7ffff) are forbidden.
  const allowedHiMask = hasGpuV1 ? 0x7ffff : 0x7fff;
  if ((maskHi & ~allowedHiMask) !== 0) {
    return {
      ok: false,
      code: "app-payload-reserved-slot",
      message: hasGpuV1 ? "slot mask enables reserved slot >= 51" : "slot mask enables reserved slot >= 47",
    };
  }
  if ((subOps & ~APP_SUB_OP_BITS.ALL_MASK) !== 0) {
    return { ok: false, code: "app-payload-invalid-subops", message: "sub-op mask sets reserved bits" };
  }
  if (coreLen === 0 || coreLen > APP_PAYLOAD_MAX_CORE_BYTES || rodataLen > APP_PAYLOAD_MAX_RODATA_BYTES) {
    return { ok: false, code: "app-payload-size-invalid", message: "core or rodata length out of xplat-gui-v1 bounds" };
  }
  if (APP_PAYLOAD_HEADER_BYTES + coreLen + rodataLen !== bytes.length) {
    return { ok: false, code: "app-payload-length-mismatch", message: "payload byte length disagrees with header lengths" };
  }
  const body = bytes.subarray(APP_PAYLOAD_HEADER_BYTES);
  const actualDigest = createHash("sha256").update(body).digest();
  for (let i = 0; i < 32; i++) {
    if (bytes[40 + i] !== actualDigest[i]) {
      return { ok: false, code: "app-payload-sha256-mismatch", message: "payload body SHA-256 digest mismatch" };
    }
  }
  return {
    ok: true,
    version,
    flags,
    appV2: hasAppV2,
    maxWindows,
    maxAudioStreams,
    slotMaskLo: maskLo,
    slotMaskHi: maskHi,
    allowedSubOpMask: subOps,
    coreBytes: bytes.slice(APP_PAYLOAD_HEADER_BYTES, APP_PAYLOAD_HEADER_BYTES + coreLen),
    rodataBytes: bytes.slice(APP_PAYLOAD_HEADER_BYTES + coreLen),
    bodySha256: "sha256:" + actualDigest.toString("hex"),
    payloadSha256: "sha256:" + sha256Hex(bytes),
  };
}

/**
 * Full fail-closed verification of a `ZLAPPV1` payload for a target ISA: validates header,
 * bounds, body SHA-256, active slot mask, AND runs the same static code-safety and host-slot
 * verification enforced by `packAppPayloadV1`.
 */
export function verifyAppPayloadV1ForIsa(
  bytes: Uint8Array,
  isa: AppPayloadIsa,
  opts?: AppPayloadVerifyOptions,
): VerifyAppPayloadResult {
  const pv = verifyAppPayloadV1(bytes);
  if (!pv.ok) return pv;
  const enableGpuV1 = (pv.flags & APP_PAYLOAD_FLAGS.GPU_V1) !== 0;
  const slots = allowedSlotNamesFromMask(pv.slotMaskLo, pv.slotMaskHi, enableGpuV1);
  if (!slots.ok) return slots;
  const safety = verifyAppPayloadCodeSafety({
    isa,
    coreBytes: pv.coreBytes,
    rodataLength: pv.rodataBytes.length,
    allowedHostSlots: slots.slotNames,
    strictReadSafety: opts?.strictReadSafety === true,
    enableAppV2: pv.appV2,
    enableGpuV1,
    placements: opts?.placements,
  });
  if (!safety.ok) return safety;
  return pv;
}

/**
 * Strict byte-for-byte re-derivation verifier for template + payload bundles:
 * checks pinned template SHA-256, verifies payload integrity, and confirms exact byte
 * equality against the expected deterministic image (zero excluded fields).
 */
export function verifyPinnedTemplateImage(opts: {
  readonly expectedTemplateSha256: string;
  readonly templateBytes: Uint8Array;
  readonly payloadBytes: Uint8Array;
  readonly imageBytes: Uint8Array;
  readonly deriveImage: (templateBytes: Uint8Array, payloadBytes: Uint8Array) => Uint8Array;
}): { readonly ok: true; readonly imageSha256: string } | { readonly ok: false; readonly code: string; readonly message: string } {
  const actualTplSha = "sha256:" + sha256Hex(opts.templateBytes);
  if (actualTplSha !== opts.expectedTemplateSha256) {
    return {
      ok: false,
      code: "app-template-digest-mismatch",
      message: `template digest ${actualTplSha} disagrees with pinned ${opts.expectedTemplateSha256}`,
    };
  }
  const pCheck = verifyAppPayloadV1(opts.payloadBytes);
  if (!pCheck.ok) return pCheck;
  const expected = opts.deriveImage(opts.templateBytes, opts.payloadBytes);
  if (expected.length !== opts.imageBytes.length) {
    return {
      ok: false,
      code: "app-image-rederive-mismatch",
      message: `image length ${String(opts.imageBytes.length)} != derived ${String(expected.length)}`,
    };
  }
  for (let i = 0; i < expected.length; i++) {
    if (expected[i] !== opts.imageBytes[i]) {
      return {
        ok: false,
        code: "app-image-rederive-mismatch",
        message: `byte mismatch at offset 0x${i.toString(16)}`,
      };
    }
  }
  return { ok: true, imageSha256: "sha256:" + sha256Hex(opts.imageBytes) };
}
