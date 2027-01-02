/**
 * Headless Replay v2 (`zerolang-host-transcript-v2`) and unified deterministic event
 * scheduler for opt-in `host-abi-app-v1` AArch64 cores running on `src/arm64/emu/`.
 *
 * Key properties:
 * - Maps the exact `XPLAT_GUI_V1_LAYOUT` (`256 KiB` code VA, `1 MiB` rodata VA,
 *   `HostContext [0..63]` + `HostAppInfo [64..127]` + `argv[]/envp[] [128+]` flipped RO).
 * - Models `FPCR.FZ` flush-to-zero on `Arm64Cpu` (`HostContext.flags |= FTZ_ACTIVE`).
 * - Implements all 14 `app-v1` slots (`33..46`) + base core/file slots with strict 9-kind
 *   handle separation and non-wrapping generation retirement.
 * - Stores pixel & PCM payloads as `{ sha256, bytes }` digests in `zerolang-host-transcript-v2`
 *   so multi-second / >60-frame headless runs never truncate (failing closed on cap overflow).
 * - Drives clocks, vsync, audio drain, scripted input, and `host_timer_wait_until` from one
 *   deterministic virtual scheduler with fixed tie-break order.
 *
 * Strictly isolated under `src/xplat/` and statically typed for `scriptc --strict`.
 */
import { createHash } from "node:crypto";

import { stepCpu } from "../arm64/emu/cpu.ts";
import {
  EMU_PAGE_SIZE,
  EmuMemory,
  PERM_NONE,
  PERM_R,
  PERM_W,
  PERM_X,
} from "../arm64/emu/memory.ts";
import {
  Arm64Cpu,
  FPCR_FZ,
  SIGILL,
  SIGTRAP,
  STEP_BRK,
  STEP_FAULT,
  STEP_ILL,
  STEP_OK,
  STEP_SVC,
} from "../arm64/emu/state.ts";

import {
  APP_V1_MMAP_SLOT,
  APP_V1_PROFILE_ID,
  APP_V1_SEMANTICS_REV,
  HOST_APP_INFO_LAYOUT,
  HOST_APP_MAX_OPEN_FILES,
  HOST_APP_SUB_OP_NAMES,
  HOST_APP_WIRE_SIZES,
  HOST_AUDIO_FMT,
  HOST_AUDIO_STATUS_FLAGS,
  HOST_CTX_FLAGS,
  HOST_INPUT_KIND,
  HOST_INPUT_MODS,
  HOST_PRESENT_FLAGS,
  HOST_PRESENT_RESULT,
  HOST_TIMER_WAIT_FLAGS,
  HOST_TIMER_WAKE_REASON,
  HOST_WIN_FLAGS,
  HOST_WIN_MODE_OP,
  HOST_WIN_STATE_FLAGS,
  XPLAT_GUI_V1_LAYOUT,
  computeAppV1ExtensionDigest,
  resolveHostSlotsWithProfiles,
  validateAppAssetRelativePath,
} from "./app-v1.ts";
import {
  GPU_ERR,
  GPU_LIMITS,
  GPU_V1_PROFILE_ID,
  GPU_V1_SEMANTICS_REV,
  GPU_WIRE_SIZES,
  GpuNullBackend,
  computeGpuV1ExtensionDigest,
} from "./gpu-v1.ts";
import {
  HOST_CONTEXT_EXTENSION_RESERVE_BYTES,
  HOST_CONTEXT_LAYOUT,
  HOST_ERRNO,
  HOST_HANDLE_TABLE_CAPACITY,
  HOST_MAX_PATH_BYTES,
  HOST_OPEN_FLAGS,
  HOST_SEEK_WHENCE,
  HOST_TABLE_SLOTS,
  computeHostAbiSummaryDigest,
  isReadOnlyHostOpenFlags,
  nextHandleGeneration,
  packTaggedHandle,
  slotIndexFromOffset,
  unpackTaggedHandle,
  type HostSlotSpec,
} from "./host-abi.ts";
import { computeVerifiedSubjectV2Digest } from "./receipt.ts";
import { MAX_PORTABLE_STACK_BYTES } from "./targets.ts";
import { MAX_PORTABLE_CORE_INSNS, minPossibleInsnCount } from "./verify-core.ts";
import { verifyWriteSafety } from "./write-safety.ts";

export const HOST_TRANSCRIPT_V2_SCHEMA = "zerolang-host-transcript-v2";

const HEADLESS_GUI_CORE_VA = 0x4000;
const HEADLESS_GUI_RODATA_VA = HEADLESS_GUI_CORE_VA + XPLAT_GUI_V1_LAYOUT.rodataOffsetFromCore; // coreVa + 16 MiB = 0x1004000
const HEADLESS_GUI_CONTEXT_VA = HEADLESS_GUI_RODATA_VA + XPLAT_GUI_V1_LAYOUT.rodataMaxBytes; // rodataVa + 64 MiB = 0x5004000
const HEADLESS_GUI_GUARD_VA = HEADLESS_GUI_CONTEXT_VA + XPLAT_GUI_V1_LAYOUT.contextBytes; // 0x5008000
const HEADLESS_GUI_GUARD_BYTES = 0x8000;
const HEADLESS_GUI_SCRATCH_VA = HEADLESS_GUI_GUARD_VA + HEADLESS_GUI_GUARD_BYTES; // 0x5010000

const HEADLESS_GUI_MAP = {
  trampolineVa: 0x3c00,
  coreVa: HEADLESS_GUI_CORE_VA,
  rodataVa: HEADLESS_GUI_RODATA_VA,
  contextVa: HEADLESS_GUI_CONTEXT_VA,
  guardVa: HEADLESS_GUI_GUARD_VA,
  guardBytes: HEADLESS_GUI_GUARD_BYTES,
  scratchVa: HEADLESS_GUI_SCRATCH_VA,
  stackBottomVa: 0x7f000000,
  stackTopVa: 0x7f030000,
} as const;

const ECANCELED_ERRNO = -125;
const EPERM_ERRNO = -1;
const DEFAULT_MAX_STEPS = 2_000_000;
const DEFAULT_MAX_TRANSCRIPT_ENTRIES = 8192;
const DEFAULT_REFRESH_MHZ = 60_000;
const MIN_REFRESH_MHZ = 1_000; // 1 Hz
const MAX_REFRESH_MHZ = 1_000_000; // 1000 Hz
const DEFAULT_VBLANK_PERIOD_NS = 16_666_667;
const MAX_VIRTUAL_NS = 9_000_000_000_000_000; // safely below Number.MAX_SAFE_INTEGER
const INPUT_QUEUE_CAPACITY = 256;
const MAX_HEADLESS_ALLOC_CAP = 128;
const MAX_HEADLESS_ALLOC_BYTES = 64 * 1024 * 1024;
const DEFAULT_MAX_HEADLESS_OUTPUT_BYTES = 8 * 1024 * 1024;
const DEFAULT_MAX_TRANSCRIPT_BYTES = 8 * 1024 * 1024;
const DEFAULT_MAX_PAYLOAD_BYTES = 64 * 1024 * 1024;
const REPLAY_ALLOC_MIN_VA = 0x10000000;
const REPLAY_ALLOC_MAX_VA = 0x70000000;

export type ScheduledInputEvent = {
  readonly timestamp_ns: number;
  readonly kind: number;
  readonly mods?: number;
  readonly code?: number;
  readonly payload?: readonly number[]; // up to 16 bytes
};

export type HeadlessDialogFixture = {
  readonly openData?: Uint8Array | null; // null => user canceled (-ECANCELED)
  readonly saveAllowed?: boolean; // false => user canceled (-ECANCELED)
};

export type HeadlessAppRunOptions = {
  readonly coreBytes: readonly number[] | Uint8Array;
  readonly rodataBytes?: readonly number[] | Uint8Array;
  readonly allowedHostSlots: readonly string[];
  readonly allowedSubOps?: readonly string[];
  readonly argv?: readonly string[];
  readonly env?: readonly string[];
  readonly stdin?: Uint8Array;
  readonly fpMode?: "ftz-daz" | "ieee-default";
  readonly refreshMhz?: number;
  readonly nullAudioSink?: boolean;
  readonly scriptedInput?: readonly ScheduledInputEvent[];
  readonly dialogFixture?: HeadlessDialogFixture;
  /** Read-only app-bundle asset files keyed by canonical relative POSIX path (e.g. `"assets/logo.bin"`). */
  readonly assetFiles?: Readonly<Record<string, Uint8Array>>;
  readonly maxSteps?: number;
  readonly maxTranscriptEntries?: number;
  /** Single shared total byte budget across all captured stdout, stderr, and dialog writes (default 8 MiB). */
  readonly maxOutputBytes?: number;
  /** Budget for the payload bytes the transcript keeps (one entry per host call, default 8 MiB).
   *  Without it a guest that reads a dialog over and over grows host memory without limit. */
  readonly maxTranscriptBytes?: number;
  /** Aggregate per-run byte budget across all pixel (`host_win_present`) and PCM (`host_audio_write`)
   *  payloads copied and hashed by the host (default 64 MiB). */
  readonly maxPayloadBytes?: number;
  /** Opt into `host-abi-gpu-v1` (slots `47..50`) backed by `GpuNullBackend`. */
  readonly enableGpuV1?: boolean;
  /** Explicit opt-in for `CUSTOM_UNVERIFIED` shader pipelines (`gpu-shader-unverified`). */
  readonly allowUnverifiedShaders?: boolean;
  readonly allowUnverified?: boolean;
};

/** Bytes one retained payload reference costs: the `sha256:` digest text and its length. */
export const PAYLOAD_DIGEST_REF_BYTES = 80;

export type PayloadDigestRef = {
  readonly sha256: string;
  readonly bytes: number;
};

export type HostTranscriptV2Entry = {
  readonly seq: number;
  readonly step: number;
  readonly virtual_ns: number;
  readonly slot_index: number;
  readonly slot_name: string;
  readonly args: readonly number[];
  readonly result: number;
  readonly payload_in: PayloadDigestRef | null;
  readonly payload_out?: PayloadDigestRef | null;
  readonly out_hex: string;
};

export type HostCallTranscriptV2 = {
  readonly schema: typeof HOST_TRANSCRIPT_V2_SCHEMA;
  readonly isa: "aarch64";
  readonly profile_id: string;
  readonly verified_subject_digest: string;
  readonly core_sha256: string;
  readonly rodata_sha256: string;
  readonly fp_mode: "ftz-daz" | "ieee-default";
  readonly allowed_host_slots: readonly string[];
  readonly allowed_sub_ops: readonly string[];
  readonly argv: readonly string[];
  readonly env: readonly string[];
  readonly outcome: HeadlessAppOutcome;
  readonly exit_code: number | null;
  readonly signal: number | null;
  readonly frames_presented: number;
  readonly audio_writes: number;
  readonly entries: readonly HostTranscriptV2Entry[];
  readonly transcript_sha256: string;
};

export type HeadlessAppOutcome =
  | "exited"
  | "fault"
  | "trap"
  | "timeout"
  | "transcript-cap-exceeded"
  | "replay-mismatch";

export type HeadlessAppRunSuccess = {
  readonly ok: true;
  readonly outcome: HeadlessAppOutcome;
  readonly exitCode: number | null;
  readonly signal: number | null;
  readonly steps: number;
  readonly virtualNowNs: number;
  readonly framesPresented: number;
  readonly presentedDigests: readonly PayloadDigestRef[];
  readonly audioWrites: number;
  readonly audioDigests: readonly PayloadDigestRef[];
  readonly gpuSubmits: number;
  readonly gpuFramesRendered: number;
  readonly gpuShaderBytes: number;
  readonly savedDocuments: readonly Uint8Array[];
  readonly stdout: Uint8Array;
  readonly stderr: Uint8Array;
  readonly transcript: HostCallTranscriptV2;
  readonly detail: string;
};

export type HeadlessAppRunFailure = {
  readonly ok: false;
  readonly code: string;
  readonly offset: number;
  readonly message: string;
};

export type HeadlessAppRunResult = HeadlessAppRunSuccess | HeadlessAppRunFailure;

function sha256Prefixed(bytes: Uint8Array): string {
  return "sha256:" + createHash("sha256").update(bytes).digest("hex");
}

function bytesToHex(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += bytes[i]!.toString(16).padStart(2, "0");
  return s;
}

function concatByteChunks(chunks: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (let i = 0; i < chunks.length; i++) total += chunks[i]!.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (let i = 0; i < chunks.length; i++) {
    const c = chunks[i]!;
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function hexToBytesStrict(hex: string): Uint8Array | null {
  if ((hex.length & 1) !== 0) return null;
  const out = new Uint8Array(hex.length >>> 1);
  for (let i = 0; i < out.length; i++) {
    const hi = hex.charCodeAt(i * 2);
    const lo = hex.charCodeAt(i * 2 + 1);
    const hn =
      hi >= 48 && hi <= 57 ? hi - 48 : hi >= 97 && hi <= 102 ? hi - 87 : hi >= 65 && hi <= 70 ? hi - 55 : -1;
    const ln =
      lo >= 48 && lo <= 57 ? lo - 48 : lo >= 97 && lo <= 102 ? lo - 87 : lo >= 65 && lo <= 70 ? lo - 55 : -1;
    if (hn < 0 || ln < 0) return null;
    out[i] = (hn << 4) | ln;
  }
  return out;
}

function writeU64LE(buf: Uint8Array, off: number, val: number): void {
  const lo = val >>> 0;
  const hi = Math.floor(val / 0x1_0000_0000) >>> 0;
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  dv.setUint32(off, lo, true);
  dv.setUint32(off + 4, hi, true);
}

function writeI64ToCpu(cpu: Arm64Cpu, reg: number, val: number): void {
  if (val >= 0) {
    cpu.setReg(reg, val >>> 0, Math.floor(val / 0x1_0000_0000) >>> 0, true, false);
  } else {
    const abs = -val;
    const lo = ((~abs + 1) >>> 0);
    const borrow = lo === 0 ? 0 : 1;
    const hi = ((~Math.floor(abs / 0x1_0000_0000) - borrow + 1) >>> 0);
    cpu.setReg(reg, lo, hi, true, false);
  }
}

function readU64FromCpu(cpu: Arm64Cpu, reg: number): number {
  const lo = cpu.getRegLo(reg, false) >>> 0;
  const hi = cpu.getRegHi(reg, false) >>> 0;
  return hi * 0x1_0000_0000 + lo;
}

function readI64FromCpu(cpu: Arm64Cpu, reg: number): number {
  const lo = cpu.getRegLo(reg, false) >>> 0;
  const hi = cpu.getRegHi(reg, false) >>> 0;
  if ((hi & 0x80000000) === 0) {
    return hi * 0x1_0000_0000 + lo;
  }
  const invLo = (~lo) >>> 0;
  const invHi = (~hi) >>> 0;
  return -(invHi * 0x1_0000_0000 + invLo + 1);
}

function alignUp(v: number, align: number): number {
  return Math.ceil(v / align) * align;
}

function poisonArm64CallerSaved(cpu: Arm64Cpu): void {
  for (let r = 1; r <= 17; r++) {
    cpu.setReg(r, 0xdeadbeef, 0xdeadbeef, true, false);
  }
  for (let v = 0; v < 8; v++) {
    const b = v * 4;
    cpu.v[b] = 0xfeedface;
    cpu.v[b + 1] = 0xfeedface;
    cpu.v[b + 2] = 0xfeedface;
    cpu.v[b + 3] = 0xfeedface;
  }
  for (let v = 8; v < 16; v++) {
    const b = v * 4;
    cpu.v[b + 2] = 0xfeedface;
    cpu.v[b + 3] = 0xfeedface;
  }
  for (let v = 16; v < 32; v++) {
    const b = v * 4;
    cpu.v[b] = 0xfeedface;
    cpu.v[b + 1] = 0xfeedface;
    cpu.v[b + 2] = 0xfeedface;
    cpu.v[b + 3] = 0xfeedface;
  }
  cpu.nzcv = 0xf0000000 >>> 0;
}

export function computeTranscriptV2Digest(
  t: Omit<HostCallTranscriptV2, "transcript_sha256">,
): string {
  const payload = JSON.stringify({
    schema: t.schema,
    isa: t.isa,
    profile_id: t.profile_id,
    verified_subject_digest: t.verified_subject_digest,
    core_sha256: t.core_sha256,
    rodata_sha256: t.rodata_sha256,
    fp_mode: t.fp_mode,
    allowed_host_slots: t.allowed_host_slots,
    allowed_sub_ops: t.allowed_sub_ops,
    argv: t.argv,
    env: t.env,
    outcome: t.outcome,
    exit_code: t.exit_code,
    signal: t.signal,
    frames_presented: t.frames_presented,
    audio_writes: t.audio_writes,
    entries: t.entries,
  });
  return "sha256:" + createHash("sha256").update(payload, "utf8").digest("hex");
}

type AppHandleKind = "stdio" | "file" | "window" | "audio" | "gpu";

type HeadlessHandleSlot = {
  active: boolean;
  retired: boolean;
  gen: number;
  kind: AppHandleKind;
  // File fields (dialog open/save and bundle assets)
  fileData: number[];
  fileBytes: Uint8Array | null;
  fileOffset: number;
  fileReadable: boolean;
  fileWritable: boolean;
  isDialogSave: boolean;
  // Window fields
  winW: number;
  winH: number;
  winStateFlags: number;
  winSubmittedId: number;
  winPresentedId: number;
  winLastPresentNs: number;
  winNextVblankNs: number;
  winKeyBitmap: Uint8Array;
  winInputQueue: ScheduledInputEvent[];
  winStickyClose: boolean;
  // Audio fields
  audioRate: number;
  audioChannels: number;
  audioBytesPerFrame: number;
  audioCapFrames: number;
  audioQueuedFrames: number;
  audioPlayedFrames: number;
  audioUnderruns: number;
  audioLastDrainNs: number;
  audioNullSink: boolean;
  gpuBackend: GpuNullBackend | null;
};

function runHeadlessAppInternal(
  opts: HeadlessAppRunOptions,
  replayTranscript: HostCallTranscriptV2 | null,
): HeadlessAppRunResult {
  const enableGpuV1 = opts.enableGpuV1 === true;
  const allowUnverifiedShaders = opts.allowUnverifiedShaders === true;
  if (allowUnverifiedShaders && !enableGpuV1) {
    return {
      ok: false,
      code: "app-invalid-option",
      offset: 0,
      message: "allowUnverifiedShaders requires enableGpuV1",
    };
  }
  const activeProfiles = enableGpuV1 ? [APP_V1_PROFILE_ID, GPU_V1_PROFILE_ID] : [APP_V1_PROFILE_ID];
  const slotRes = resolveHostSlotsWithProfiles(opts.allowedHostSlots, activeProfiles);
  if (!slotRes.ok) {
    return { ok: false, code: slotRes.code, offset: 0, message: slotRes.message };
  }
  if (opts.coreBytes.length === 0 || opts.coreBytes.length > XPLAT_GUI_V1_LAYOUT.coreCodeMaxBytes) {
    return {
      ok: false,
      code: "app-core-size-invalid",
      offset: 0,
      message: `core length ${String(opts.coreBytes.length)} B outside (0, ${String(XPLAT_GUI_V1_LAYOUT.coreCodeMaxBytes)} B]`,
    };
  }
  const rawRodata = opts.rodataBytes ?? [];
  if (rawRodata.length > XPLAT_GUI_V1_LAYOUT.rodataMaxBytes) {
    return {
      ok: false,
      code: "app-rodata-size-invalid",
      offset: 0,
      message: `rodata length ${String(rawRodata.length)} B exceeds ${String(XPLAT_GUI_V1_LAYOUT.rodataMaxBytes)} B`,
    };
  }
  let coreBuf: Uint8Array;
  if (opts.coreBytes instanceof Uint8Array) {
    coreBuf = opts.coreBytes;
  } else {
    for (let i = 0; i < opts.coreBytes.length; i++) {
      const b = opts.coreBytes[i]!;
      if (!Number.isInteger(b) || b < 0 || b > 255) {
        return { ok: false, code: "app-core-byte-invalid", offset: i, message: `coreBytes[${String(i)}] must be an integer in [0, 255]` };
      }
    }
    coreBuf = Uint8Array.from(opts.coreBytes);
  }
  let rodataBuf: Uint8Array;
  if (rawRodata instanceof Uint8Array) {
    rodataBuf = rawRodata;
  } else {
    for (let i = 0; i < rawRodata.length; i++) {
      const b = rawRodata[i]!;
      if (!Number.isInteger(b) || b < 0 || b > 255) {
        return { ok: false, code: "app-rodata-byte-invalid", offset: i, message: `rodataBytes[${String(i)}] must be an integer in [0, 255]` };
      }
    }
    rodataBuf = Uint8Array.from(rawRodata);
  }
  if (
    opts.refreshMhz !== undefined &&
    (!Number.isSafeInteger(opts.refreshMhz) || opts.refreshMhz < MIN_REFRESH_MHZ || opts.refreshMhz > MAX_REFRESH_MHZ)
  ) {
    return {
      ok: false,
      code: "app-invalid-option",
      offset: 0,
      message: `refreshMhz must be an integer in [${String(MIN_REFRESH_MHZ)}, ${String(MAX_REFRESH_MHZ)}]`,
    };
  }
  const maxSteps =
    opts.maxSteps !== undefined && Number.isSafeInteger(opts.maxSteps) && opts.maxSteps >= 0
      ? opts.maxSteps
      : DEFAULT_MAX_STEPS;
  const maxEntries =
    opts.maxTranscriptEntries !== undefined && Number.isSafeInteger(opts.maxTranscriptEntries) && opts.maxTranscriptEntries >= 0
      ? opts.maxTranscriptEntries
      : DEFAULT_MAX_TRANSCRIPT_ENTRIES;
  const maxOutputBytes =
    opts.maxOutputBytes !== undefined && Number.isSafeInteger(opts.maxOutputBytes) && opts.maxOutputBytes >= 0
      ? opts.maxOutputBytes
      : DEFAULT_MAX_HEADLESS_OUTPUT_BYTES;
  const maxTranscriptBytes =
    opts.maxTranscriptBytes !== undefined && Number.isSafeInteger(opts.maxTranscriptBytes) && opts.maxTranscriptBytes >= 0
      ? opts.maxTranscriptBytes
      : DEFAULT_MAX_TRANSCRIPT_BYTES;
  const maxPayloadBytes =
    opts.maxPayloadBytes !== undefined && Number.isSafeInteger(opts.maxPayloadBytes) && opts.maxPayloadBytes >= 0
      ? opts.maxPayloadBytes
      : DEFAULT_MAX_PAYLOAD_BYTES;

  const fpMode = opts.fpMode ?? "ftz-daz";
  const allowedSubOps = Array.from(new Set(opts.allowedSubOps ?? [])).sort();
  const allowedSubOpSet = new Set<string>(allowedSubOps);

  const assetFileMap = new Map<string, Uint8Array>();
  const assetDirSet = new Set<string>();
  if (opts.assetFiles !== undefined) {
    const keys = Object.keys(opts.assetFiles);
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i]!;
      const pv = validateAppAssetRelativePath(k);
      if (!pv.ok) {
        return {
          ok: false,
          code: "app-invalid-option",
          offset: 0,
          message: `assetFiles key '${k}' is invalid: ${pv.message}`,
        };
      }
      const data = opts.assetFiles[k]!;
      assetFileMap.set(pv.path, data);
      let dirPrefix = "";
      for (let si = 0; si + 1 < pv.segments.length; si++) {
        dirPrefix = si === 0 ? pv.segments[si]! : `${dirPrefix}/${pv.segments[si]!}`;
        assetDirSet.add(dirPrefix);
      }
    }
    for (const dirPath of assetDirSet) {
      if (assetFileMap.has(dirPath)) {
        return {
          ok: false,
          code: "app-invalid-option",
          offset: 0,
          message: `assetFiles path '${dirPath}' conflicts with a directory prefix`,
        };
      }
    }
  }

  if (opts.allowUnverified !== true) {
    if (minPossibleInsnCount("aarch64", coreBuf.length) > MAX_PORTABLE_CORE_INSNS) {
      return {
        ok: false,
        code: "instruction-budget-exceeded",
        offset: 0,
        message: `authored core (${String(coreBuf.length)} B) exceeds ${String(MAX_PORTABLE_CORE_INSNS)}-instruction verification budget`,
      };
    }
    const coreArr = opts.coreBytes instanceof Uint8Array ? Array.from(coreBuf) : opts.coreBytes;
    const ws = verifyWriteSafety({
      isa: "aarch64",
      bytes: coreArr,
      allowedHostSlots: opts.allowedHostSlots,
      activeProfiles,
    });
    if (!ws.ok) {
      return { ok: false, code: ws.code, offset: ws.offset, message: ws.message };
    }
  }

  const coreSha = sha256Prefixed(coreBuf);
  const rodataSha = sha256Prefixed(rodataBuf);
  const subjectRes = computeVerifiedSubjectV2Digest({
    isa: "aarch64",
    cpu_level: "armv8.0-a",
    entry_mode: "core-program",
    core_sha256: coreSha,
    rodata_sha256: rodataSha,
    relative_layout_id: XPLAT_GUI_V1_LAYOUT.id,
    max_stack_bytes: MAX_PORTABLE_STACK_BYTES,
    verifier_version: "xplat-verifier-v2",
    base_host_abi_digest: computeHostAbiSummaryDigest(),
    base_semantics_rev: "sha256:" + "0".repeat(64),
    profiles: enableGpuV1
      ? [
          {
            id: APP_V1_PROFILE_ID,
            digest: computeAppV1ExtensionDigest(),
            semantics_rev: APP_V1_SEMANTICS_REV,
          },
          {
            id: GPU_V1_PROFILE_ID,
            digest: computeGpuV1ExtensionDigest(),
            semantics_rev: GPU_V1_SEMANTICS_REV,
          },
        ]
      : [
          {
            id: APP_V1_PROFILE_ID,
            digest: computeAppV1ExtensionDigest(),
            semantics_rev: APP_V1_SEMANTICS_REV,
          },
        ],
    actual_rodata_bytes: rodataBuf.length,
    proof_policy: {
      read_safety: "strict-all-reads",
      fp_mode: fpMode,
      composed_contracts: false,
    },
    placements: [],
    effective_capability_ceiling: {
      allowed_host_slots: slotRes.canonicalNames,
      allowed_sub_ops: allowedSubOps,
      fs_scope: "dialog-brokered",
    },
  });
  if (!subjectRes.ok) {
    return { ok: false, code: subjectRes.code, offset: 0, message: subjectRes.message };
  }
  const verifiedSubjectDigest = subjectRes.digest;
  const effectiveArgv: readonly string[] = opts.argv !== undefined ? [...opts.argv] : ["app"];
  const effectiveEnv: readonly string[] = opts.env !== undefined ? [...opts.env] : [];

  const stringArraysEqual = (a: readonly string[] | null | undefined, b: readonly string[]): boolean => {
    if (a === null || a === undefined || !Array.isArray(a) || a.length !== b.length) return false;
    for (let i = 0; i < b.length; i++) {
      if (a[i] !== b[i]) return false;
    }
    return true;
  };

  // Fail-closed replay pre-checks BEFORE executing a single instruction!
  if (replayTranscript !== null) {
    const emptyRes = (detail: string): HeadlessAppRunSuccess => ({
      ok: true,
      outcome: "replay-mismatch",
      exitCode: null,
      signal: null,
      steps: 0,
      virtualNowNs: 0,
      framesPresented: 0,
      presentedDigests: [],
      audioWrites: 0,
      audioDigests: [],
      gpuSubmits: 0,
      gpuFramesRendered: 0,
      gpuShaderBytes: 0,
      savedDocuments: [],
      stdout: new Uint8Array(0),
      stderr: new Uint8Array(0),
      transcript: replayTranscript,
      detail,
    });
    if (replayTranscript.schema !== HOST_TRANSCRIPT_V2_SCHEMA) {
      return emptyRes(`unexpected transcript schema '${String(replayTranscript.schema)}'`);
    }
    if (replayTranscript.profile_id !== APP_V1_PROFILE_ID) {
      return emptyRes(`cross-profile transcript mismatch: '${replayTranscript.profile_id}' != '${APP_V1_PROFILE_ID}'`);
    }
    if (replayTranscript.verified_subject_digest !== verifiedSubjectDigest) {
      return emptyRes("verified_subject_digest mismatch (slot mask, sub-ops, fp_mode, or core/rodata changed)");
    }
    if (
      replayTranscript.core_sha256 !== coreSha ||
      replayTranscript.rodata_sha256 !== rodataSha ||
      replayTranscript.fp_mode !== fpMode
    ) {
      return emptyRes("transcript core/rodata/fp_mode mismatch");
    }
    if (
      !stringArraysEqual(replayTranscript.argv, effectiveArgv) ||
      !stringArraysEqual(replayTranscript.env, effectiveEnv)
    ) {
      return emptyRes("transcript argv/env mismatch");
    }
    if (!Array.isArray(replayTranscript.entries)) {
      return emptyRes("replay transcript entries must be an array");
    }
    if (replayTranscript.entries.length > maxEntries) {
      return emptyRes(`replay transcript exceeds maxTranscriptEntries (${String(maxEntries)})`);
    }
    let replayPreBytes = 0;
    let replayPayloadBytes = 0;
    let prevReplayNs = 0;
    for (let ei = 0; ei < replayTranscript.entries.length; ei++) {
      const e = replayTranscript.entries[ei]!;
      if (
        typeof e !== "object" ||
        e === null ||
        typeof e.out_hex !== "string" ||
        !Number.isSafeInteger(e.seq) ||
        e.seq !== ei ||
        !Number.isSafeInteger(e.step) ||
        e.step <= 0 ||
        !Number.isSafeInteger(e.virtual_ns) ||
        e.virtual_ns < prevReplayNs ||
        e.virtual_ns > MAX_VIRTUAL_NS ||
        !Number.isSafeInteger(e.result) ||
        !Array.isArray(e.args)
      ) {
        return emptyRes(`replay transcript entry[${String(ei)}] has invalid seq/step/virtual_ns/result/out_hex`);
      }
      if (e.payload_in !== null) {
        if (
          typeof e.payload_in !== "object" ||
          typeof e.payload_in.sha256 !== "string" ||
          !Number.isSafeInteger(e.payload_in.bytes) ||
          e.payload_in.bytes < 0
        ) {
          return emptyRes(`replay transcript entry[${String(ei)}] has invalid payload_in`);
        }
        replayPayloadBytes += e.payload_in.bytes;
        if (replayPayloadBytes > maxPayloadBytes) {
          return emptyRes(
            `replay transcript payload bytes exceed maxPayloadBytes (${String(replayPayloadBytes)}/${String(maxPayloadBytes)} bytes)`,
          );
        }
      }
      const ePayloadOut: PayloadDigestRef | null =
        e.payload_out !== undefined ? e.payload_out : null;
      if (ePayloadOut !== null) {
        if (
          typeof ePayloadOut !== "object" ||
          typeof ePayloadOut.sha256 !== "string" ||
          !Number.isSafeInteger(ePayloadOut.bytes) ||
          ePayloadOut.bytes < 0
        ) {
          return emptyRes(`replay transcript entry[${String(ei)}] has invalid payload_out`);
        }
        replayPayloadBytes += ePayloadOut.bytes;
        if (replayPayloadBytes > maxPayloadBytes) {
          return emptyRes(
            `replay transcript payload bytes exceed maxPayloadBytes (${String(replayPayloadBytes)}/${String(maxPayloadBytes)} bytes)`,
          );
        }
      }
      prevReplayNs = e.virtual_ns;
      const eOutHex: string = e.out_hex;
      const eBytes =
        eOutHex.length +
        (e.payload_in === null ? 0 : PAYLOAD_DIGEST_REF_BYTES) +
        (ePayloadOut === null ? 0 : PAYLOAD_DIGEST_REF_BYTES);
      replayPreBytes += eBytes;
      if (replayPreBytes > maxTranscriptBytes) {
        return emptyRes(`replay transcript payload exceeds maxTranscriptBytes (${String(replayPreBytes)}/${String(maxTranscriptBytes)} bytes)`);
      }
    }
    const { transcript_sha256: claimedHash, ...baseT } = replayTranscript;
    if (computeTranscriptV2Digest(baseT) !== claimedHash) {
      return emptyRes("transcript_sha256 digest mismatch");
    }
  }

  // Build XPLAT_GUI_V1_LAYOUT memory map inside EmuMemory (fits max 16 MiB code + 64 MiB rodata + 64 MiB heap + stack/ctx/scratch).
  const mem = new EmuMemory(192 * 1024 * 1024);
  const cpu = new Arm64Cpu();
  if (fpMode === "ftz-daz") {
    cpu.fpcr = FPCR_FZ;
  }

  const trampPageLen = alignUp(XPLAT_GUI_V1_LAYOUT.trampolineBytes, EMU_PAGE_SIZE);
  mem.mapPages(HEADLESS_GUI_MAP.trampolineVa & ~(EMU_PAGE_SIZE - 1), trampPageLen, PERM_R | PERM_X, true);
  const codeMapLen = alignUp(coreBuf.length, XPLAT_GUI_V1_LAYOUT.pageAlignBytes);
  mem.mapPages(HEADLESS_GUI_MAP.coreVa, codeMapLen, PERM_R | PERM_X, true);
  mem.loadBytes(HEADLESS_GUI_MAP.coreVa, coreBuf);

  if (rodataBuf.length > 0) {
    const roMapLen = alignUp(rodataBuf.length, XPLAT_GUI_V1_LAYOUT.pageAlignBytes);
    mem.mapPages(HEADLESS_GUI_MAP.rodataVa, roMapLen, PERM_R, true);
    mem.loadBytes(HEADLESS_GUI_MAP.rodataVa, rodataBuf);
  }

  mem.mapPages(HEADLESS_GUI_MAP.guardVa, HEADLESS_GUI_MAP.guardBytes, PERM_NONE, true);
  mem.mapPages(HEADLESS_GUI_MAP.scratchVa, XPLAT_GUI_V1_LAYOUT.scratchBytes, PERM_R | PERM_W, true);
  mem.mapPages(HEADLESS_GUI_MAP.stackBottomVa, HEADLESS_GUI_MAP.stackTopVa - HEADLESS_GUI_MAP.stackBottomVa, PERM_R | PERM_W, true);

  // Populate HostContext [0..63] + HostAppInfo [64..127] + argv/env [128+], then flip RO!
  const argv = effectiveArgv;
  const env = effectiveEnv;
  const ptrBytes = (argv.length + 1 + env.length + 1) * 8;
  const strStart = ((HOST_CONTEXT_EXTENSION_RESERVE_BYTES + ptrBytes + 15) & ~15) >>> 0;
  const encArgv = argv.map((a) => Buffer.from(a, "utf8"));
  const encEnv = env.map((e) => Buffer.from(e, "utf8"));
  let totalStr = 0;
  for (let i = 0; i < encArgv.length; i++) totalStr += encArgv[i]!.length + 1;
  for (let i = 0; i < encEnv.length; i++) totalStr += encEnv[i]!.length + 1;
  if (strStart + totalStr > XPLAT_GUI_V1_LAYOUT.contextBytes) {
    return { ok: false, code: "context-overflow", offset: 0, message: "argv/env exceeds 16 KiB HostContext" };
  }

  mem.mapPages(HEADLESS_GUI_MAP.contextVa, XPLAT_GUI_V1_LAYOUT.contextBytes, PERM_R | PERM_W, true);
  const ctxBuf = new Uint8Array(XPLAT_GUI_V1_LAYOUT.contextBytes);
  const ctxDv = new DataView(ctxBuf.buffer);
  let strCur = strStart;
  const argvVas: number[] = [];
  for (let i = 0; i < encArgv.length; i++) {
    ctxBuf.set(encArgv[i]!, strCur);
    argvVas.push(HEADLESS_GUI_MAP.contextVa + strCur);
    strCur += encArgv[i]!.length + 1;
  }
  const envVas: number[] = [];
  for (let i = 0; i < encEnv.length; i++) {
    ctxBuf.set(encEnv[i]!, strCur);
    envVas.push(HEADLESS_GUI_MAP.contextVa + strCur);
    strCur += encEnv[i]!.length + 1;
  }
  let ptrCur = HOST_CONTEXT_EXTENSION_RESERVE_BYTES;
  const argvTableVa = HEADLESS_GUI_MAP.contextVa + ptrCur;
  for (let i = 0; i < argvVas.length; i++) {
    writeU64LE(ctxBuf, ptrCur, argvVas[i]!);
    ptrCur += 8;
  }
  ptrCur += 8; // NULL terminator
  const envTableVa = HEADLESS_GUI_MAP.contextVa + ptrCur;
  for (let i = 0; i < envVas.length; i++) {
    writeU64LE(ctxBuf, ptrCur, envVas[i]!);
    ptrCur += 8;
  }

  // HostContext [0..63]
  ctxDv.setUint32(HOST_CONTEXT_LAYOUT.abiVersionOffset, 1, true);
  ctxDv.setUint32(HOST_CONTEXT_LAYOUT.flagsOffset, fpMode === "ftz-daz" ? HOST_CTX_FLAGS.FTZ_ACTIVE : 0, true);
  writeU64LE(ctxBuf, HOST_CONTEXT_LAYOUT.argcOffset, argvVas.length);
  writeU64LE(ctxBuf, HOST_CONTEXT_LAYOUT.argvPtrOffset, argvTableVa);
  writeU64LE(ctxBuf, HOST_CONTEXT_LAYOUT.envcOffset, envVas.length);
  writeU64LE(ctxBuf, HOST_CONTEXT_LAYOUT.envpPtrOffset, envTableVa);
  writeU64LE(ctxBuf, HOST_CONTEXT_LAYOUT.scratchPtrOffset, HEADLESS_GUI_MAP.scratchVa);
  writeU64LE(ctxBuf, HOST_CONTEXT_LAYOUT.scratchLenOffset, XPLAT_GUI_V1_LAYOUT.scratchBytes);
  // HostAppInfo [64..127]
  ctxDv.setUint32(HOST_APP_INFO_LAYOUT.appAbiVersionOffset, 1, true);
  ctxDv.setUint32(HOST_APP_INFO_LAYOUT.maxWindowsOffset, 1, true);
  ctxDv.setUint32(HOST_APP_INFO_LAYOUT.maxAudioStreamsOffset, 1, true);
  writeU64LE(ctxBuf, HOST_APP_INFO_LAYOUT.maxFbBytesOffset, XPLAT_GUI_V1_LAYOUT.maxFramebufferBytes);
  writeU64LE(ctxBuf, HOST_APP_INFO_LAYOUT.actualRodataBytesOffset, rodataBuf.length);
  writeU64LE(ctxBuf, HOST_APP_INFO_LAYOUT.coreCodeBytesOffset, coreBuf.length);
  writeU64LE(ctxBuf, HOST_APP_INFO_LAYOUT.gpuMemBudgetBytesOffset, 0);
  mem.loadBytes(HEADLESS_GUI_MAP.contextVa, ctxBuf);
  mem.protectPages(HEADLESS_GUI_MAP.contextVa, XPLAT_GUI_V1_LAYOUT.contextBytes, PERM_R);

  cpu.setPc(HEADLESS_GUI_MAP.coreVa);
  cpu.setRegAddr(31, HEADLESS_GUI_MAP.stackTopVa, true);
  cpu.setRegAddr(0, HEADLESS_GUI_MAP.contextVa, false);

  const enabledSlots = new Map<number, HostSlotSpec>();
  for (let i = 0; i < slotRes.slots.length; i++) {
    enabledSlots.set(slotRes.slots[i]!.index, slotRes.slots[i]!);
  }

  // Handle table (9-kind separation + non-wrapping generation retirement).
  const handles: HeadlessHandleSlot[] = [];
  for (let i = 0; i < HOST_HANDLE_TABLE_CAPACITY; i++) {
    handles.push({
      active: i <= 2,
      retired: false,
      gen: i <= 2 ? 0 : 1,
      kind: "stdio",
      fileData: i === 0 && opts.stdin !== undefined ? Array.from(opts.stdin) : [],
      fileBytes: null,
      fileOffset: 0,
      fileReadable: i === 0,
      fileWritable: i === 1 || i === 2,
      isDialogSave: false,
      winW: 0,
      winH: 0,
      winStateFlags: HOST_WIN_STATE_FLAGS.FOCUSED,
      winSubmittedId: 0,
      winPresentedId: 0,
      winLastPresentNs: 0,
      winNextVblankNs: DEFAULT_VBLANK_PERIOD_NS,
      winKeyBitmap: new Uint8Array(32),
      winInputQueue: [],
      winStickyClose: false,
      audioRate: 48000,
      audioChannels: 2,
      audioBytesPerFrame: 4,
      audioCapFrames: 2048,
      audioQueuedFrames: 0,
      audioPlayedFrames: 0,
      audioUnderruns: 0,
      audioLastDrainNs: 0,
      audioNullSink: opts.nullAudioSink === true,
      gpuBackend: null,
    });
  }

  const resolveHandle = (rawH: number): HeadlessHandleSlot | null => {
    if (!Number.isSafeInteger(rawH) || rawH < 0 || rawH > 0xffffffff) return null;
    const u = unpackTaggedHandle(rawH >>> 0);
    if (u === null) return null;
    const s = handles[u.idx]!;
    if (!s.active || s.retired || s.gen !== u.gen) return null;
    return s;
  };

  let openFileCount = 0;

  const allocSlot = (kind: AppHandleKind): { readonly handle: number; readonly slot: HeadlessHandleSlot } | null => {
    if (kind === "file" && openFileCount >= HOST_APP_MAX_OPEN_FILES) {
      return null;
    }
    for (let i = 3; i < HOST_HANDLE_TABLE_CAPACITY; i++) {
      const s = handles[i]!;
      if (!s.active && !s.retired) {
        s.active = true;
        s.kind = kind;
        s.fileData = [];
        s.fileBytes = null;
        s.fileOffset = 0;
        s.fileReadable = false;
        s.fileWritable = false;
        s.isDialogSave = false;
        s.winKeyBitmap = new Uint8Array(32);
        s.winInputQueue = [];
        s.winStickyClose = false;
        if (kind === "file") openFileCount += 1;
        return { handle: packTaggedHandle(s.gen, i), slot: s };
      }
    }
    return null;
  };

  const retireSlot = (s: HeadlessHandleSlot): void => {
    if (s.active && s.kind === "file" && openFileCount > 0) {
      openFileCount -= 1;
    }
    s.active = false;
    s.fileData = [];
    s.fileBytes = null;
    s.winInputQueue = [];
    s.gpuBackend = null;
    const ng = nextHandleGeneration(s.gen);
    if (ng === null) s.retired = true;
    else s.gen = ng;
  };

  // Unified deterministic scheduler state.
  const refreshMhz = opts.refreshMhz ?? DEFAULT_REFRESH_MHZ;
  const vblankPeriodNs = Math.round((1_000_000_000 * 1000) / refreshMhz);
  let virtualNowNs = 1_000_000; // start at 1 ms
  const pendingScripted = (opts.scriptedInput ?? [])
    .slice()
    .sort((a, b) => a.timestamp_ns - b.timestamp_ns);
  let scriptedCursor = 0;

  let activeWindowSlot: HeadlessHandleSlot | null = null;
  let activeAudioSlot: HeadlessHandleSlot | null = null;
  let activeGpuSlot: HeadlessHandleSlot | null = null;
  let gpuSubmits = 0;
  let gpuFramesRendered = 0;
  let gpuShaderBytes = 0;
  type HeadlessAllocRec = {
    readonly mappedBytes: number;
    readonly guestLen: number;
    readonly readOnly: boolean;
  };
  const liveAllocs = new Map<number, HeadlessAllocRec>();
  let totalAllocBytes = 0;
  const replayHandleAssets = new Map<number, Uint8Array>();
  const stdoutChunks: Uint8Array[] = [];
  const stderrChunks: Uint8Array[] = [];
  let transcriptBytes = 0;
  let processedPayloadBytes = 0;
  // One copy of the dialog fixture for every open, made once and charged once: each open used to
  // copy the whole fixture into host memory outside any budget.
  let dialogOpenData: number[] | null = null;
  let totalCapturedOutputBytes = 0;
  const presentedDigests: PayloadDigestRef[] = [];
  const audioDigests: PayloadDigestRef[] = [];
  const savedDocuments: Uint8Array[] = [];
  const entries: HostTranscriptV2Entry[] = [];

  const pumpScheduledInputUpTo = (nowNs: number): void => {
    if (activeWindowSlot === null) return;
    while (scriptedCursor < pendingScripted.length && pendingScripted[scriptedCursor]!.timestamp_ns <= nowNs) {
      const ev = pendingScripted[scriptedCursor]!;
      scriptedCursor += 1;
      if (ev.kind === HOST_INPUT_KIND.WIN_CLOSE) {
        activeWindowSlot.winStateFlags |= HOST_WIN_STATE_FLAGS.CLOSE_REQUESTED;
        activeWindowSlot.winStickyClose = true;
      } else if (ev.kind === HOST_INPUT_KIND.KEY_DOWN) {
        const code = (ev.code ?? 0) & 0xff;
        const idx = code >>> 3;
        activeWindowSlot.winKeyBitmap[idx] = (activeWindowSlot.winKeyBitmap[idx] ?? 0) | (1 << (code & 7));
      } else if (ev.kind === HOST_INPUT_KIND.KEY_UP) {
        const code = (ev.code ?? 0) & 0xff;
        const idx = code >>> 3;
        activeWindowSlot.winKeyBitmap[idx] = (activeWindowSlot.winKeyBitmap[idx] ?? 0) & ~(1 << (code & 7));
      }
      if (activeWindowSlot.winInputQueue.length >= INPUT_QUEUE_CAPACITY) {
        // Overflow policy: drop oldest MOUSE_MOVE if present, set LOST + INPUT_OVERFLOW, and
        // never grow winInputQueue past INPUT_QUEUE_CAPACITY.
        const mmIdx = activeWindowSlot.winInputQueue.findIndex((e) => e.kind === HOST_INPUT_KIND.MOUSE_MOVE);
        activeWindowSlot.winStateFlags |= HOST_WIN_STATE_FLAGS.INPUT_OVERFLOW;
        if (mmIdx >= 0) {
          activeWindowSlot.winInputQueue.splice(mmIdx, 1);
          activeWindowSlot.winInputQueue.push(ev);
        } else if (ev.kind === HOST_INPUT_KIND.WIN_CLOSE) {
          const nonCloseIdx = activeWindowSlot.winInputQueue.findIndex((e) => e.kind !== HOST_INPUT_KIND.WIN_CLOSE);
          if (nonCloseIdx >= 0) {
            activeWindowSlot.winInputQueue.splice(nonCloseIdx, 1);
            activeWindowSlot.winInputQueue.push(ev);
          }
        }
      } else {
        activeWindowSlot.winInputQueue.push(ev);
      }
    }
  };

  const drainAudioUpTo = (nowNs: number): void => {
    if (activeAudioSlot === null || !activeAudioSlot.active) return;
    const elapsedNs = Math.max(0, nowNs - activeAudioSlot.audioLastDrainNs);
    const framesDue = Math.floor((elapsedNs * activeAudioSlot.audioRate) / 1_000_000_000);
    if (framesDue <= 0) return;
    activeAudioSlot.audioLastDrainNs = nowNs;
    if (framesDue <= activeAudioSlot.audioQueuedFrames) {
      activeAudioSlot.audioQueuedFrames -= framesDue;
      activeAudioSlot.audioPlayedFrames += framesDue;
    } else {
      activeAudioSlot.audioPlayedFrames += activeAudioSlot.audioQueuedFrames;
      activeAudioSlot.audioQueuedFrames = 0;
      activeAudioSlot.audioUnderruns += 1;
    }
  };

  let steps = 0;
  let replayCursor = 0;
  let outcome: HeadlessAppOutcome = "timeout";
  let exitCode: number | null = null;
  let signal: number | null = null;
  let detail = "";

  const finalize = (): HeadlessAppRunSuccess => {
    if (replayTranscript !== null && outcome !== "replay-mismatch") {
      if (
        replayCursor !== replayTranscript.entries.length ||
        outcome !== replayTranscript.outcome ||
        exitCode !== replayTranscript.exit_code ||
        signal !== replayTranscript.signal ||
        presentedDigests.length !== replayTranscript.frames_presented ||
        audioDigests.length !== replayTranscript.audio_writes
      ) {
        const observedOutcome = outcome;
        outcome = "replay-mismatch";
        detail = `terminal outcome mismatch (observed=${observedOutcome}/exit=${String(exitCode)}/sig=${String(signal)}/entries=${String(replayCursor)}, recorded=${replayTranscript.outcome}/exit=${String(replayTranscript.exit_code)}/sig=${String(replayTranscript.signal)}/entries=${String(replayTranscript.entries.length)})`;
      }
    }
    const baseT: Omit<HostCallTranscriptV2, "transcript_sha256"> = {
      schema: HOST_TRANSCRIPT_V2_SCHEMA,
      isa: "aarch64",
      profile_id: APP_V1_PROFILE_ID,
      verified_subject_digest: verifiedSubjectDigest,
      core_sha256: coreSha,
      rodata_sha256: rodataSha,
      fp_mode: fpMode,
      allowed_host_slots: slotRes.canonicalNames,
      allowed_sub_ops: allowedSubOps,
      argv: effectiveArgv,
      env: effectiveEnv,
      outcome,
      exit_code: exitCode,
      signal,
      frames_presented: presentedDigests.length,
      audio_writes: audioDigests.length,
      entries,
    };
    const transcript: HostCallTranscriptV2 = {
      ...baseT,
      transcript_sha256: computeTranscriptV2Digest(baseT),
    };
    return {
      ok: true,
      outcome,
      exitCode,
      signal,
      steps,
      virtualNowNs,
      framesPresented: presentedDigests.length,
      presentedDigests,
      audioWrites: audioDigests.length,
      audioDigests,
      gpuSubmits,
      gpuFramesRendered,
      gpuShaderBytes,
      savedDocuments,
      stdout: concatByteChunks(stdoutChunks),
      stderr: concatByteChunks(stderrChunks),
      transcript,
      detail,
    };
  };

  while (steps < maxSteps) {
    const pc = cpu.getPc();
    if (pc >= HEADLESS_GUI_MAP.trampolineVa && pc < HEADLESS_GUI_MAP.coreVa) {
      const relOff = pc - HEADLESS_GUI_MAP.coreVa;
      const slotIdx = slotIndexFromOffset(relOff);
      const spec = slotIdx >= 0 ? enabledSlots.get(slotIdx) : undefined;
      if (spec === undefined) {
        outcome = "trap";
        signal = SIGTRAP;
        detail = `disabled or reserved host slot at 0x${pc.toString(16)}`;
        return finalize();
      }
      steps += 1;
      const rawArgs: number[] = [];
      for (let a = 0; a < spec.args.length; a++) {
        rawArgs.push(spec.args[a]!.kind === "i64" ? readI64FromCpu(cpu, a) : readU64FromCpu(cpu, a));
      }

      // Compute payload_in digest for pixel/PCM/title/desc inputs.
      let payloadIn: PayloadDigestRef | null = null;
      let payloadOut: PayloadDigestRef | null = null;
      let outHex = "";
      let result = 0;

      if (slotIdx === 2) {
        // host_write(h, buf, len): hash pointed-to guest bytes so replay strictly compares write contents.
        const bufPtr = rawArgs[1]!;
        const rawLen = rawArgs[2]!;
        if (Number.isSafeInteger(rawLen) && rawLen >= 0 && rawLen <= XPLAT_GUI_V1_LAYOUT.maxIoBytes) {
          if (processedPayloadBytes + rawLen > maxPayloadBytes) {
            outcome = "transcript-cap-exceeded";
            detail = `payload processing exceeded budget (${String(processedPayloadBytes + rawLen)}/${String(maxPayloadBytes)} bytes)`;
            return finalize();
          }
          const wBytes = Number.isSafeInteger(bufPtr)
            ? mem.readGuestBytes(bufPtr, rawLen, XPLAT_GUI_V1_LAYOUT.maxIoBytes)
            : null;
          if (wBytes !== null) {
            processedPayloadBytes += wBytes.length;
            payloadIn = { sha256: sha256Prefixed(wBytes), bytes: wBytes.length };
          }
        }
      } else if (slotIdx === 12) {
        // host_open(path, plen, flags, mode): hash pointed-to relative asset path bytes for strict replay.
        const pathPtr = rawArgs[0]!;
        const pathLen = rawArgs[1]!;
        if (Number.isSafeInteger(pathLen) && pathLen > 0 && pathLen <= HOST_MAX_PATH_BYTES) {
          const pBytes = Number.isSafeInteger(pathPtr) ? mem.readGuestBytes(pathPtr, pathLen, HOST_MAX_PATH_BYTES) : null;
          if (pBytes !== null) {
            payloadIn = { sha256: sha256Prefixed(pBytes), bytes: pBytes.length };
          }
        }
      } else if (slotIdx === 36) {
        // host_win_present(win_h, desc, pixels, pixel_bytes)
        const pixPtr = rawArgs[2]!;
        const pixLen = rawArgs[3]!;
        if (Number.isSafeInteger(pixLen) && pixLen >= 0 && pixLen <= XPLAT_GUI_V1_LAYOUT.maxFramebufferBytes) {
          if (processedPayloadBytes + pixLen > maxPayloadBytes) {
            outcome = "transcript-cap-exceeded";
            detail = `payload processing exceeded budget (${String(processedPayloadBytes + pixLen)}/${String(maxPayloadBytes)} bytes)`;
            return finalize();
          }
          const pix = mem.readGuestBytes(pixPtr, pixLen, XPLAT_GUI_V1_LAYOUT.maxFramebufferBytes);
          if (pix !== null) {
            processedPayloadBytes += pix.length;
            payloadIn = { sha256: sha256Prefixed(pix), bytes: pix.length };
          }
        }
      } else if (slotIdx === 41) {
        // host_audio_write(audio_h, samples, byte_len)
        const smpPtr = rawArgs[1]!;
        const smpLen = rawArgs[2]!;
        if (Number.isSafeInteger(smpLen) && smpLen >= 0 && smpLen <= XPLAT_GUI_V1_LAYOUT.maxIoBytes) {
          if (processedPayloadBytes + smpLen > maxPayloadBytes) {
            outcome = "transcript-cap-exceeded";
            detail = `payload processing exceeded budget (${String(processedPayloadBytes + smpLen)}/${String(maxPayloadBytes)} bytes)`;
            return finalize();
          }
          const smp = mem.readGuestBytes(smpPtr, smpLen, XPLAT_GUI_V1_LAYOUT.maxIoBytes);
          if (smp !== null) {
            processedPayloadBytes += smp.length;
            payloadIn = { sha256: sha256Prefixed(smp), bytes: smp.length };
          }
        }
      } else if (slotIdx === 48) {
        // host_gpu_submit(gpu_h, stream, stream_len, out_result[32])
        const streamPtr = rawArgs[1]!;
        const streamLen = rawArgs[2]!;
        if (Number.isSafeInteger(streamLen) && streamLen > 0 && streamLen <= GPU_LIMITS.MAX_STREAM_BYTES) {
          if (processedPayloadBytes + streamLen > maxPayloadBytes) {
            outcome = "transcript-cap-exceeded";
            detail = `GPU command stream exceeded maxPayloadBytes (${String(processedPayloadBytes + streamLen)}/${String(maxPayloadBytes)} bytes)`;
            return finalize();
          }
          const stBytes = mem.readGuestBytes(streamPtr, streamLen, GPU_LIMITS.MAX_STREAM_BYTES);
          if (stBytes !== null) {
            processedPayloadBytes += stBytes.length;
            payloadIn = { sha256: sha256Prefixed(stBytes), bytes: stBytes.length };
          }
        }
      }

      if (replayTranscript !== null) {
        if (replayCursor >= replayTranscript.entries.length) {
          outcome = "replay-mismatch";
          detail = `guest made extra host call '${spec.name}' past transcript end`;
          return finalize();
        }
        const rec = replayTranscript.entries[replayCursor]!;
        replayCursor += 1;
        if (rec.step !== steps || rec.slot_index !== slotIdx || rec.slot_name !== spec.name || rec.args.length !== rawArgs.length) {
          outcome = "replay-mismatch";
          detail = `transcript mismatch at seq ${String(rec.seq)}: expected ${rec.slot_name}@step=${String(rec.step)}, got ${spec.name}@step=${String(steps)}`;
          return finalize();
        }
        for (let ai = 0; ai < rawArgs.length; ai++) {
          if (rec.args[ai] !== rawArgs[ai]) {
            outcome = "replay-mismatch";
            detail = `arg[${String(ai)}] mismatch at seq ${String(rec.seq)}`;
            return finalize();
          }
        }
        if (
          (rec.payload_in === null) !== (payloadIn === null) ||
          (rec.payload_in !== null && payloadIn !== null && (rec.payload_in.sha256 !== payloadIn.sha256 || rec.payload_in.bytes !== payloadIn.bytes))
        ) {
          outcome = "replay-mismatch";
          detail = `payload_in digest mismatch at seq ${String(rec.seq)} (${spec.name})`;
          return finalize();
        }
        result = rec.result;
        outHex = rec.out_hex;
        virtualNowNs = rec.virtual_ns;
        if (outHex.length > 0) {
          const outArgIdx = spec.args.findIndex((a) => a.kind === "ptr_w");
          if (outArgIdx < 0) {
            outcome = "replay-mismatch";
            detail = `replay out_hex present on slot '${spec.name}' with no ptr_w output argument`;
            return finalize();
          }
          const outBytes = hexToBytesStrict(outHex);
          if (outBytes === null) {
            outcome = "replay-mismatch";
            detail = `replay out_hex is not valid even-length hex at seq ${String(rec.seq)} (${spec.name})`;
            return finalize();
          }
          const outArgSpec = spec.args[outArgIdx]!;
          let maxOutBytes = outArgSpec.fixedBytes;
          if (outArgSpec.lenArgIndex >= 0) {
            const rawLenArg = rawArgs[outArgSpec.lenArgIndex]!;
            if (!Number.isSafeInteger(rawLenArg) || rawLenArg < 0) {
              outcome = "replay-mismatch";
              detail = `replay ptr_w length arg invalid at seq ${String(rec.seq)} (${spec.name})`;
              return finalize();
            }
            const elemCap =
              slotIdx === 39
                ? Math.min(rawLenArg, XPLAT_GUI_V1_LAYOUT.maxInputPollBatch)
                : slotIdx === 49
                  ? Math.min(rawLenArg, GPU_LIMITS.MAX_STREAM_BYTES)
                  : Math.min(rawLenArg, XPLAT_GUI_V1_LAYOUT.maxIoBytes);
            maxOutBytes = outArgSpec.fixedBytes > 0 ? elemCap * outArgSpec.fixedBytes : elemCap;
          }
          const outAddr = rawArgs[outArgIdx]!;
          if (
            !Number.isSafeInteger(outAddr) ||
            !Number.isSafeInteger(maxOutBytes) ||
            outBytes.length > maxOutBytes ||
            !mem.canWriteRange(outAddr, outBytes.length)
          ) {
            outcome = "replay-mismatch";
            detail = `replay out_hex (${String(outBytes.length)} B) exceeds declared ptr_w ceiling (${String(maxOutBytes)} B) or unmapped range at seq ${String(rec.seq)} (${spec.name})`;
            return finalize();
          }
          mem.writeGuestBytes(outAddr, outBytes, outBytes.length);
        }
        if (slotIdx === 4 && result >= 0) {
          const reqLen = rawArgs[0]!;
          if (!Number.isSafeInteger(reqLen) || reqLen <= 0 || reqLen > MAX_HEADLESS_ALLOC_BYTES) {
            outcome = "replay-mismatch";
            detail = `replay host_mem_alloc invalid size ${String(reqLen)}`;
            return finalize();
          }
          const aligned = alignUp(reqLen, EMU_PAGE_SIZE);
          if (
            !Number.isSafeInteger(result) ||
            result < REPLAY_ALLOC_MIN_VA ||
            result % EMU_PAGE_SIZE !== 0 ||
            !Number.isSafeInteger(result + aligned) ||
            result + aligned > REPLAY_ALLOC_MAX_VA ||
            liveAllocs.size >= MAX_HEADLESS_ALLOC_CAP ||
            totalAllocBytes + aligned > MAX_HEADLESS_ALLOC_BYTES ||
            !mem.mapFreshPages(result, aligned, PERM_R | PERM_W, true)
          ) {
            outcome = "replay-mismatch";
            detail = `replay host_mem_alloc refused invalid or overlapping range 0x${result.toString(16)} (${String(aligned)} B)`;
            return finalize();
          }
          liveAllocs.set(result, { mappedBytes: aligned, guestLen: reqLen, readOnly: false });
          totalAllocBytes += aligned;
        } else if (slotIdx === 5 && result === 0) {
          const ptr = rawArgs[0]!;
          const reqLen = rawArgs[1]!;
          const allocRec = Number.isSafeInteger(ptr) ? liveAllocs.get(ptr) : undefined;
          const lenOk =
            allocRec !== undefined &&
            Number.isSafeInteger(reqLen) &&
            reqLen > 0 &&
            reqLen <= MAX_HEADLESS_ALLOC_BYTES &&
            (allocRec.readOnly
              ? reqLen === allocRec.guestLen
              : alignUp(reqLen, EMU_PAGE_SIZE) <= allocRec.mappedBytes);
          if (allocRec === undefined || !lenOk) {
            outcome = "replay-mismatch";
            detail = `replay host_mem_free invalid live allocation 0x${ptr.toString(16)}`;
            return finalize();
          }
          mem.unmapPages(ptr, allocRec.mappedBytes);
          totalAllocBytes -= allocRec.mappedBytes;
          liveAllocs.delete(ptr);
        } else if (slotIdx === 12 && result >= 0) {
          const pathPtr = rawArgs[0]!;
          const pathLen = rawArgs[1]!;
          const pBytes =
            Number.isSafeInteger(pathPtr) && Number.isSafeInteger(pathLen) && pathLen > 0 && pathLen <= HOST_MAX_PATH_BYTES
              ? mem.readGuestBytes(pathPtr, pathLen, HOST_MAX_PATH_BYTES)
              : null;
          const pv = pBytes !== null ? validateAppAssetRelativePath(pBytes) : null;
          const data = pv !== null && pv.ok ? assetFileMap.get(pv.path) : undefined;
          if (data === undefined) {
            outcome = "replay-mismatch";
            detail = `replay host_open asset missing at seq ${String(rec.seq)}`;
            return finalize();
          }
          replayHandleAssets.set(result, data);
        } else if (slotIdx === 45 && result >= 0) {
          if (opts.dialogFixture?.openData !== undefined && opts.dialogFixture.openData !== null) {
            replayHandleAssets.set(result, opts.dialogFixture.openData);
          }
        } else if (slotIdx === 3 && result === 0) {
          replayHandleAssets.delete(rawArgs[0]!);
        } else if (slotIdx === APP_V1_MMAP_SLOT && result >= 0) {
          const hArg = rawArgs[0]!;
          const off = rawArgs[1]!;
          const reqLen = rawArgs[2]!;
          const recPayloadOut: PayloadDigestRef | null =
            rec.payload_out !== undefined ? rec.payload_out : null;
          const asset = replayHandleAssets.get(hArg);
          if (
            asset === undefined ||
            recPayloadOut === null ||
            !Number.isSafeInteger(off) ||
            off < 0 ||
            !Number.isSafeInteger(reqLen) ||
            reqLen <= 0 ||
            reqLen > MAX_HEADLESS_ALLOC_BYTES ||
            off > asset.length ||
            reqLen > asset.length - off
          ) {
            outcome = "replay-mismatch";
            detail = `replay host_mmap_ro missing asset or invalid range at seq ${String(rec.seq)}`;
            return finalize();
          }
          const slice = asset.subarray(off, off + reqLen);
          if (slice.length !== recPayloadOut.bytes || sha256Prefixed(slice) !== recPayloadOut.sha256) {
            outcome = "replay-mismatch";
            detail = `replay host_mmap_ro payload digest mismatch at seq ${String(rec.seq)}`;
            return finalize();
          }
          const aligned = alignUp(reqLen, EMU_PAGE_SIZE);
          if (
            !Number.isSafeInteger(result) ||
            result < REPLAY_ALLOC_MIN_VA ||
            result % EMU_PAGE_SIZE !== 0 ||
            !Number.isSafeInteger(result + aligned) ||
            result + aligned > REPLAY_ALLOC_MAX_VA ||
            liveAllocs.size >= MAX_HEADLESS_ALLOC_CAP ||
            totalAllocBytes + aligned > MAX_HEADLESS_ALLOC_BYTES ||
            !mem.mapFreshPages(result, aligned, PERM_R | PERM_W, true)
          ) {
            outcome = "replay-mismatch";
            detail = `replay host_mmap_ro refused invalid or overlapping range 0x${result.toString(16)} (${String(aligned)} B)`;
            return finalize();
          }
          mem.loadBytes(result, slice);
          mem.protectPages(result, aligned, PERM_R);
          liveAllocs.set(result, { mappedBytes: aligned, guestLen: reqLen, readOnly: true });
          totalAllocBytes += aligned;
        }
        if (slotIdx === 36 && payloadIn !== null && result >= 0) presentedDigests.push(payloadIn);
        if (slotIdx === 41 && payloadIn !== null && result >= 0) audioDigests.push(payloadIn);
        if (slotIdx === 48 && payloadIn !== null && result === 0) {
          gpuSubmits += 1;
          const resBytes = hexToBytesStrict(outHex);
          if (resBytes !== null && resBytes.length >= GPU_WIRE_SIZES.SUBMIT_RESULT) {
            const rdv = new DataView(resBytes.buffer, resBytes.byteOffset, resBytes.byteLength);
            const presentCount = rdv.getUint32(12, true);
            gpuFramesRendered = rdv.getUint32(16, true);
            gpuShaderBytes = rdv.getUint32(24, true);
            if (presentCount > 0) {
              const recPayloadOut: PayloadDigestRef | null =
                rec.payload_out !== undefined ? rec.payload_out : null;
              if (recPayloadOut === null) {
                outcome = "replay-mismatch";
                detail = `replay host_gpu_submit missing rendered frame payload_out at seq ${String(rec.seq)}`;
                return finalize();
              }
              presentedDigests.push(recPayloadOut);
            }
          }
        }
        entries.push(rec);
        if (slotIdx === 0) {
          outcome = "exited";
          exitCode = rawArgs[0]! & 0xff;
          if (replayCursor !== replayTranscript.entries.length) {
            outcome = "replay-mismatch";
            detail = "trailing unconsumed transcript entries after host_exit";
          }
          return finalize();
        }
        writeI64ToCpu(cpu, 0, result);
        poisonArm64CallerSaved(cpu);
        cpu.setPc(cpu.getRegAddr(30, false));
        continue;
      }

      // Live headless execution of host slot.
      pumpScheduledInputUpTo(virtualNowNs);
      drainAudioUpTo(virtualNowNs);

      if (slotIdx === 0) {
        // host_exit(code)
        if (entries.length >= maxEntries) {
          outcome = "transcript-cap-exceeded";
          detail = `transcript exceeded max entries (${String(maxEntries)})`;
          return finalize();
        }
        {
        // The entry keeps the payload as a digest reference, not the bytes: charge the hex it
        // does keep plus that reference, so a normal render or audio run is not cut short by
        // bytes the transcript never holds.
        const entryBytes = outHex.length + (payloadIn === null ? 0 : PAYLOAD_DIGEST_REF_BYTES);
        if (transcriptBytes + entryBytes > maxTranscriptBytes) {
          outcome = "transcript-cap-exceeded";
          detail = `transcript payload exceeded its budget (${String(transcriptBytes + entryBytes)}/${String(maxTranscriptBytes)} bytes)`;
          return finalize();
        }
        transcriptBytes += entryBytes;
      }
      entries.push({
          seq: entries.length,
          step: steps,
          virtual_ns: virtualNowNs,
          slot_index: 0,
          slot_name: spec.name,
          args: rawArgs,
          result: 0,
          payload_in: null,
          payload_out: null,
          out_hex: "",
        });
        outcome = "exited";
        exitCode = rawArgs[0]! & 0xff;
        return finalize();
      } else if (slotIdx === 1) {
        // host_read(h, buf, len)
        const s = resolveHandle(rawArgs[0]!);
        const bufAddr = rawArgs[1]!;
        const rawLen = rawArgs[2]!;
        const len =
          Number.isSafeInteger(rawLen) && rawLen >= 0 && rawLen <= XPLAT_GUI_V1_LAYOUT.maxIoBytes
            ? rawLen
            : -1;
        if (s === null || !s.fileReadable || (s.kind !== "file" && s.kind !== "stdio")) {
          result = HOST_ERRNO.EBADF;
        } else if (len < 0) {
          result = HOST_ERRNO.EINVAL;
        } else if (!Number.isSafeInteger(bufAddr) || !mem.canWriteRange(bufAddr, len)) {
          result = HOST_ERRNO.EFAULT;
        } else {
          const totalLen = s.fileBytes !== null ? s.fileBytes.length : s.fileData.length;
          const avail = Math.min(len, Math.max(0, totalLen - s.fileOffset));
          const slice =
            s.fileBytes !== null
              ? s.fileBytes.subarray(s.fileOffset, s.fileOffset + avail)
              : Uint8Array.from(s.fileData.slice(s.fileOffset, s.fileOffset + avail));
          if (avail > 0) mem.writeGuestBytes(bufAddr, slice, avail);
          s.fileOffset += avail;
          outHex = bytesToHex(slice);
          result = avail;
        }
      } else if (slotIdx === 2) {
        // host_write(h, buf, len)
        const h = rawArgs[0]!;
        const s = resolveHandle(h);
        const bufAddr = rawArgs[1]!;
        const rawLen = rawArgs[2]!;
        const len =
          Number.isSafeInteger(rawLen) && rawLen >= 0 && rawLen <= XPLAT_GUI_V1_LAYOUT.maxIoBytes
            ? rawLen
            : -1;
        if (s === null || !s.fileWritable || (s.kind !== "stdio" && s.kind !== "file")) {
          result = HOST_ERRNO.EBADF;
        } else if (len < 0) {
          result = HOST_ERRNO.EINVAL;
        } else {
          const data = Number.isSafeInteger(bufAddr)
            ? mem.readGuestBytes(bufAddr, len, XPLAT_GUI_V1_LAYOUT.maxIoBytes)
            : null;
          if (data === null) {
            result = HOST_ERRNO.EFAULT;
          } else if (totalCapturedOutputBytes + data.length > maxOutputBytes) {
            result = HOST_ERRNO.ENOSPC;
          } else if (s.kind === "stdio") {
            const dst = (h >>> 0) === 1 ? stdoutChunks : stderrChunks;
            if (data.length > 0) dst.push(data);
            totalCapturedOutputBytes += data.length;
            result = data.length;
          } else {
            for (let i = 0; i < data.length; i++) s.fileData.push(data[i]!);
            totalCapturedOutputBytes += data.length;
            result = data.length;
          }
        }
      } else if (slotIdx === 3) {
        // host_close(h): strictly permits FILE handles (refuses WINDOW, AUDIO, STDIO with -EBADF!)
        const s = resolveHandle(rawArgs[0]!);
        if (s === null || s.kind !== "file") {
          result = HOST_ERRNO.EBADF;
        } else {
          if (s.isDialogSave) {
            // Atomic replacement on close!
            savedDocuments.push(Uint8Array.from(s.fileData));
          }
          retireSlot(s);
          result = 0;
        }
      } else if (slotIdx === 4) {
        // host_mem_alloc(len)
        const reqLen = rawArgs[0]!;
        if (!Number.isSafeInteger(reqLen) || reqLen <= 0 || reqLen > MAX_HEADLESS_ALLOC_BYTES) {
          result = !Number.isSafeInteger(reqLen) || reqLen <= 0 ? HOST_ERRNO.EINVAL : HOST_ERRNO.ENOMEM;
        } else {
          const aligned = alignUp(reqLen, EMU_PAGE_SIZE);
          if (liveAllocs.size >= MAX_HEADLESS_ALLOC_CAP || totalAllocBytes + aligned > MAX_HEADLESS_ALLOC_BYTES) {
            result = HOST_ERRNO.ENOMEM;
          } else {
            const addr = mem.allocAnonymous(aligned, PERM_R | PERM_W);
            if (addr <= 0) {
              result = HOST_ERRNO.ENOMEM;
            } else {
              liveAllocs.set(addr, { mappedBytes: aligned, guestLen: reqLen, readOnly: false });
              totalAllocBytes += aligned;
              result = addr;
            }
          }
        }
      } else if (slotIdx === 5) {
        // host_mem_free(ptr, len)
        const ptr = rawArgs[0]!;
        const reqLen = rawArgs[1]!;
        const allocRec = Number.isSafeInteger(ptr) ? liveAllocs.get(ptr) : undefined;
        const lenOk =
          allocRec !== undefined &&
          Number.isSafeInteger(reqLen) &&
          reqLen > 0 &&
          reqLen <= MAX_HEADLESS_ALLOC_BYTES &&
          (allocRec.readOnly
            ? reqLen === allocRec.guestLen
            : alignUp(reqLen, EMU_PAGE_SIZE) <= allocRec.mappedBytes);
        if (allocRec === undefined || !lenOk) {
          result = HOST_ERRNO.EINVAL;
        } else {
          mem.unmapPages(ptr, allocRec.mappedBytes);
          totalAllocBytes -= allocRec.mappedBytes;
          liveAllocs.delete(ptr);
          result = 0;
        }
      } else if (slotIdx === 6) {
        // host_clock_mono_ns()
        result = virtualNowNs;
      } else if (slotIdx === 8) {
        // host_sleep_ns(ns)
        const deltaNs = Math.min(rawArgs[0]!, 10_000_000_000);
        virtualNowNs = Math.min(MAX_VIRTUAL_NS, virtualNowNs + deltaNs);
        pumpScheduledInputUpTo(virtualNowNs);
        drainAudioUpTo(virtualNowNs);
        result = 0;
      } else if (slotIdx === 12) {
        // host_open(path, plen, flags, mode): read-only app-bundle relative asset file open.
        const pathPtr = rawArgs[0]!;
        const pathLen = rawArgs[1]!;
        const flags = rawArgs[2]!;
        if (!Number.isSafeInteger(pathLen) || pathLen === 0) {
          result = HOST_ERRNO.EINVAL;
        } else if (pathLen > HOST_MAX_PATH_BYTES) {
          result = HOST_ERRNO.ENAMETOOLONG;
        } else {
          const pBytes = Number.isSafeInteger(pathPtr) ? mem.readGuestBytes(pathPtr, pathLen, HOST_MAX_PATH_BYTES) : null;
          if (pBytes === null) {
            result = HOST_ERRNO.EFAULT;
          } else if (
            !Number.isSafeInteger(flags) ||
            flags < 0 ||
            flags > 0xffffffff ||
            (flags & ~HOST_OPEN_FLAGS.ALL_MASK) !== 0 ||
            (flags & HOST_OPEN_FLAGS.ACCESS_MASK) === 0
          ) {
            result = HOST_ERRNO.EINVAL;
          } else if (!isReadOnlyHostOpenFlags(flags)) {
            result = HOST_ERRNO.EACCES;
          } else {
            const pv = validateAppAssetRelativePath(pBytes);
            if (!pv.ok) {
              result = pv.errno;
            } else {
              let parentIsFile = false;
              let prefix = "";
              for (let si = 0; si + 1 < pv.segments.length; si++) {
                prefix = si === 0 ? pv.segments[si]! : `${prefix}/${pv.segments[si]!}`;
                if (assetFileMap.has(prefix)) {
                  parentIsFile = true;
                  break;
                }
              }
              if (parentIsFile) {
                result = HOST_ERRNO.ENOTDIR;
              } else if (assetDirSet.has(pv.path)) {
                result = HOST_ERRNO.EISDIR;
              } else {
                const assetData = assetFileMap.get(pv.path);
                if (assetData === undefined) {
                  result = HOST_ERRNO.ENOENT;
                } else {
                  const alloc = allocSlot("file");
                  if (alloc === null) {
                    result = HOST_ERRNO.EMFILE;
                  } else {
                    alloc.slot.fileBytes = assetData;
                    alloc.slot.fileOffset = 0;
                    alloc.slot.fileReadable = true;
                    alloc.slot.fileWritable = false;
                    alloc.slot.isDialogSave = false;
                    result = alloc.handle;
                  }
                }
              }
            }
          }
        }
      } else if (slotIdx === 25) {
        // host_seek(h, off, whence) -> new offset or -errno (file handles only; refuses stdio/window/audio/gpu).
        const s = resolveHandle(rawArgs[0]!);
        const off = rawArgs[1]!;
        const whence = rawArgs[2]!;
        if (s === null || s.kind !== "file") {
          result = HOST_ERRNO.EBADF;
        } else if (!Number.isSafeInteger(off)) {
          result = HOST_ERRNO.EINVAL;
        } else {
          const fileLen = s.fileBytes !== null ? s.fileBytes.length : s.fileData.length;
          let target = -1;
          if (whence === HOST_SEEK_WHENCE.SET) target = off;
          else if (whence === HOST_SEEK_WHENCE.CUR) target = s.fileOffset + off;
          else if (whence === HOST_SEEK_WHENCE.END) target = fileLen + off;
          if (!Number.isSafeInteger(target) || target < 0) {
            result = HOST_ERRNO.EINVAL;
          } else {
            s.fileOffset = target;
            result = target;
          }
        }
      } else if (slotIdx === 33) {
        // host_win_create(desc, title, title_len)
        const descBytes = mem.readGuestBytes(rawArgs[0]!, HOST_APP_WIRE_SIZES.WIN_DESC, HOST_APP_WIRE_SIZES.WIN_DESC);
        const titleLen = rawArgs[2]!;
        if (descBytes === null || titleLen > XPLAT_GUI_V1_LAYOUT.maxTitleBytes) {
          result = descBytes === null ? HOST_ERRNO.EFAULT : HOST_ERRNO.EINVAL;
        } else if (activeWindowSlot !== null) {
          result = HOST_ERRNO.EMFILE;
        } else {
          const dv = new DataView(descBytes.buffer, descBytes.byteOffset, descBytes.byteLength);
          const w = dv.getUint32(0, true);
          const h = dv.getUint32(4, true);
          const flags = dv.getUint32(8, true);
          const titleOk = titleLen === 0 || mem.readGuestBytes(rawArgs[1]!, titleLen, XPLAT_GUI_V1_LAYOUT.maxTitleBytes) !== null;
          if (!titleOk) {
            result = HOST_ERRNO.EFAULT;
          } else if (w === 0 || h === 0 || w > 16384 || h > 16384 || (flags & ~HOST_WIN_FLAGS.ALL_MASK) !== 0) {
            result = HOST_ERRNO.EINVAL;
          } else if ((flags & HOST_WIN_FLAGS.FULLSCREEN) !== 0 && !allowedSubOpSet.has("gui-fullscreen")) {
            result = EPERM_ERRNO;
          } else {
            const alloc = allocSlot("window");
            if (alloc === null) {
              result = HOST_ERRNO.EMFILE;
            } else {
              alloc.slot.winW = w;
              alloc.slot.winH = h;
              alloc.slot.winStateFlags = HOST_WIN_STATE_FLAGS.FOCUSED | ((flags & HOST_WIN_FLAGS.FULLSCREEN) !== 0 ? HOST_WIN_STATE_FLAGS.FULLSCREEN : 0);
              alloc.slot.winNextVblankNs = Math.min(MAX_VIRTUAL_NS, virtualNowNs + vblankPeriodNs);
              activeWindowSlot = alloc.slot;
              result = alloc.handle;
            }
          }
        }
      } else if (slotIdx === 34) {
        // host_win_destroy(win_h)
        const s = resolveHandle(rawArgs[0]!);
        if (s === null || s.kind !== "window") {
          result = HOST_ERRNO.EBADF;
        } else {
          if (activeGpuSlot !== null) {
            retireSlot(activeGpuSlot);
            activeGpuSlot = null;
          }
          if (activeWindowSlot === s) activeWindowSlot = null;
          retireSlot(s);
          result = 0;
        }
      } else if (slotIdx === 35) {
        // host_win_info(win_h, out[96])
        const s = resolveHandle(rawArgs[0]!);
        const outAddr = rawArgs[1]!;
        if (s === null || s.kind !== "window") {
          result = HOST_ERRNO.EBADF;
        } else if (!mem.canWriteRange(outAddr, HOST_APP_WIRE_SIZES.WIN_INFO)) {
          result = HOST_ERRNO.EFAULT;
        } else {
          const out = new Uint8Array(HOST_APP_WIRE_SIZES.WIN_INFO);
          const dv = new DataView(out.buffer);
          dv.setUint32(0, s.winW, true);
          dv.setUint32(4, s.winH, true);
          dv.setUint32(8, s.winW, true);
          dv.setUint32(12, s.winH, true);
          dv.setUint32(16, 1000, true); // scale_num = 1.0x
          dv.setUint32(20, refreshMhz, true);
          dv.setUint32(24, s.winStateFlags, true);
          dv.setUint32(28, s.gen, true);
          dv.setUint32(32, s.winSubmittedId, true);
          dv.setUint32(36, s.winPresentedId, true);
          dv.setUint32(40, 0, true); // dropped_frames
          writeU64LE(out, 48, s.winLastPresentNs);
          dv.setUint32(56, vblankPeriodNs, true);
          // 32-byte (256-bit) authoritative HID key-pressed bitmap at [64..95]
          out.set(s.winKeyBitmap, 64);
          mem.writeGuestBytes(outAddr, out, out.length);
          outHex = bytesToHex(out);
          result = 0;
        }
      } else if (slotIdx === 36) {
        // host_win_present(win_h, desc[32], pixels, pixel_bytes)
        const s = resolveHandle(rawArgs[0]!);
        const descBytes = mem.readGuestBytes(rawArgs[1]!, HOST_APP_WIRE_SIZES.PRESENT_DESC, HOST_APP_WIRE_SIZES.PRESENT_DESC);
        const pixLen = rawArgs[3]!;
        if (s === null || s.kind !== "window") {
          result = HOST_ERRNO.EBADF;
        } else if (descBytes === null) {
          result = HOST_ERRNO.EFAULT;
        } else {
          const dv = new DataView(descBytes.buffer, descBytes.byteOffset, descBytes.byteLength);
          const w = dv.getUint32(0, true);
          const h = dv.getUint32(4, true);
          const stride = dv.getUint32(8, true);
          const flags = dv.getUint32(12, true);
          const needBytes = stride * h;
          if (
            w === 0 ||
            h === 0 ||
            w > 16384 ||
            h > 16384 ||
            stride < w * 4 ||
            stride > XPLAT_GUI_V1_LAYOUT.maxFramebufferBytes ||
            !Number.isSafeInteger(needBytes) ||
            needBytes > XPLAT_GUI_V1_LAYOUT.maxFramebufferBytes ||
            needBytes > pixLen ||
            (flags & ~HOST_PRESENT_FLAGS.ALL_MASK) !== 0
          ) {
            result = HOST_ERRNO.EINVAL;
          } else if (payloadIn === null) {
            result = HOST_ERRNO.EFAULT;
          } else {
            s.winSubmittedId += 1;
            if ((flags & HOST_PRESENT_FLAGS.WAIT_VSYNC) !== 0) {
              if (virtualNowNs < s.winNextVblankNs) {
                virtualNowNs = Math.min(MAX_VIRTUAL_NS, s.winNextVblankNs);
              }
              s.winNextVblankNs = Math.min(MAX_VIRTUAL_NS, virtualNowNs + vblankPeriodNs);
              pumpScheduledInputUpTo(virtualNowNs);
              drainAudioUpTo(virtualNowNs);
            }
            s.winPresentedId = s.winSubmittedId;
            s.winLastPresentNs = virtualNowNs;
            presentedDigests.push(payloadIn);
            result = HOST_PRESENT_RESULT.OK;
          }
        }
      } else if (slotIdx === 37) {
        // host_win_set_title(win_h, title, title_len)
        const s = resolveHandle(rawArgs[0]!);
        const tLen = rawArgs[2]!;
        if (s === null || s.kind !== "window") {
          result = HOST_ERRNO.EBADF;
        } else if (tLen > XPLAT_GUI_V1_LAYOUT.maxTitleBytes) {
          result = HOST_ERRNO.EINVAL;
        } else if (tLen > 0 && mem.readGuestBytes(rawArgs[1]!, tLen, XPLAT_GUI_V1_LAYOUT.maxTitleBytes) === null) {
          result = HOST_ERRNO.EFAULT;
        } else {
          result = 0;
        }
      } else if (slotIdx === 38) {
        // host_win_set_mode(win_h, mode_op, val)
        const s = resolveHandle(rawArgs[0]!);
        const modeOp = rawArgs[1]!;
        const val = rawArgs[2]!;
        const subOpName = HOST_APP_SUB_OP_NAMES.get(modeOp);
        if (s === null || s.kind !== "window") {
          result = HOST_ERRNO.EBADF;
        } else if (subOpName === undefined) {
          result = HOST_ERRNO.EINVAL;
        } else if (!allowedSubOpSet.has(subOpName)) {
          result = EPERM_ERRNO;
        } else {
          if (modeOp === HOST_WIN_MODE_OP.FULLSCREEN) {
            if (val !== 0) s.winStateFlags |= HOST_WIN_STATE_FLAGS.FULLSCREEN;
            else s.winStateFlags &= ~HOST_WIN_STATE_FLAGS.FULLSCREEN;
          }
          result = 0;
        }
      } else if (slotIdx === 39) {
        // host_input_poll(win_h, out, max)
        const s = resolveHandle(rawArgs[0]!);
        const outAddr = rawArgs[1]!;
        const maxCount = Math.min(rawArgs[2]!, XPLAT_GUI_V1_LAYOUT.maxInputPollBatch);
        if (s === null || s.kind !== "window") {
          result = HOST_ERRNO.EBADF;
        } else if (!mem.canWriteRange(outAddr, maxCount * HOST_APP_WIRE_SIZES.INPUT_EVENT)) {
          result = HOST_ERRNO.EFAULT;
        } else {
          const n = Math.min(maxCount, s.winInputQueue.length);
          const out = new Uint8Array(n * HOST_APP_WIRE_SIZES.INPUT_EVENT);
          const dv = new DataView(out.buffer);
          for (let i = 0; i < n; i++) {
            const ev = s.winInputQueue.shift()!;
            const base = i * HOST_APP_WIRE_SIZES.INPUT_EVENT;
            const lostBit = (s.winStateFlags & HOST_WIN_STATE_FLAGS.INPUT_OVERFLOW) !== 0 ? HOST_INPUT_MODS.LOST : 0;
            dv.setUint16(base + 0, ev.kind, true);
            dv.setUint16(base + 2, (ev.mods ?? 0) | lostBit, true);
            dv.setUint32(base + 4, ev.code ?? 0, true);
            writeU64LE(out, base + 8, ev.timestamp_ns);
            if (ev.payload !== undefined) {
              for (let p = 0; p < Math.min(16, ev.payload.length); p++) {
                out[base + 16 + p] = ev.payload[p]! & 0xff;
              }
            }
          }
          if (n > 0) {
            s.winStateFlags &= ~HOST_WIN_STATE_FLAGS.INPUT_OVERFLOW;
            mem.writeGuestBytes(outAddr, out, out.length);
            outHex = bytesToHex(out);
          }
          result = n;
        }
      } else if (slotIdx === 40) {
        // host_audio_open(desc[24])
        const descBytes = mem.readGuestBytes(rawArgs[0]!, HOST_APP_WIRE_SIZES.AUDIO_DESC, HOST_APP_WIRE_SIZES.AUDIO_DESC);
        if (descBytes === null) {
          result = HOST_ERRNO.EFAULT;
        } else if (activeAudioSlot !== null) {
          result = HOST_ERRNO.EMFILE;
        } else {
          const dv = new DataView(descBytes.buffer, descBytes.byteOffset, descBytes.byteLength);
          const rate = dv.getUint32(0, true);
          const ch = dv.getUint32(4, true);
          const fmt = dv.getUint32(8, true);
          const bufFrames = dv.getUint32(12, true);
          if (
            rate < 8000 ||
            rate > 192000 ||
            ch !== 2 ||
            (fmt !== HOST_AUDIO_FMT.S16_LE && fmt !== HOST_AUDIO_FMT.F32_LE) ||
            bufFrames < 64 ||
            bufFrames > 65536
          ) {
            result = HOST_ERRNO.EINVAL;
          } else {
            const alloc = allocSlot("audio");
            if (alloc === null) {
              result = HOST_ERRNO.EMFILE;
            } else {
              alloc.slot.audioRate = rate;
              alloc.slot.audioChannels = ch;
              alloc.slot.audioBytesPerFrame = ch * (fmt === HOST_AUDIO_FMT.F32_LE ? 4 : 2);
              alloc.slot.audioCapFrames = bufFrames;
              alloc.slot.audioQueuedFrames = 0;
              alloc.slot.audioPlayedFrames = 0;
              alloc.slot.audioUnderruns = 0;
              alloc.slot.audioLastDrainNs = virtualNowNs;
              alloc.slot.audioNullSink = opts.nullAudioSink === true;
              activeAudioSlot = alloc.slot;
              result = alloc.handle;
            }
          }
        }
      } else if (slotIdx === 41) {
        // host_audio_write(audio_h, samples, byte_len)
        const s = resolveHandle(rawArgs[0]!);
        const byteLen = rawArgs[2]!;
        if (s === null || s.kind !== "audio") {
          result = HOST_ERRNO.EBADF;
        } else if (!Number.isSafeInteger(byteLen) || byteLen < 0 || byteLen > XPLAT_GUI_V1_LAYOUT.maxIoBytes) {
          result = HOST_ERRNO.EINVAL;
        } else if (payloadIn === null) {
          result = HOST_ERRNO.EFAULT;
        } else {
          const reqFrames = Math.floor(byteLen / s.audioBytesPerFrame);
          const freeFrames = Math.max(0, s.audioCapFrames - s.audioQueuedFrames);
          const acceptedFrames = Math.min(reqFrames, freeFrames);
          if (s.audioQueuedFrames === 0 && acceptedFrames > 0) {
            s.audioLastDrainNs = virtualNowNs;
          }
          s.audioQueuedFrames += acceptedFrames;
          const acceptedBytes = acceptedFrames * s.audioBytesPerFrame;
          audioDigests.push(payloadIn);
          result = acceptedBytes;
        }
      } else if (slotIdx === 42) {
        // host_audio_status(audio_h, out[32])
        const s = resolveHandle(rawArgs[0]!);
        const outAddr = rawArgs[1]!;
        if (s === null || s.kind !== "audio") {
          result = HOST_ERRNO.EBADF;
        } else if (!mem.canWriteRange(outAddr, HOST_APP_WIRE_SIZES.AUDIO_STATUS)) {
          result = HOST_ERRNO.EFAULT;
        } else {
          const out = new Uint8Array(HOST_APP_WIRE_SIZES.AUDIO_STATUS);
          const dv = new DataView(out.buffer);
          const statusFlags = s.audioNullSink ? HOST_AUDIO_STATUS_FLAGS.NO_DEVICE : 0;
          dv.setUint32(0, s.audioQueuedFrames, true);
          dv.setUint32(4, (s.audioCapFrames & 0x00ff_ffff) | ((statusFlags & 0xff) << 24), true);
          dv.setUint32(8, s.audioUnderruns, true);
          dv.setUint32(12, s.audioRate, true);
          writeU64LE(out, 16, s.audioPlayedFrames);
          writeU64LE(out, 24, 5_000_000); // 5 ms nominal device latency
          mem.writeGuestBytes(outAddr, out, out.length);
          outHex = bytesToHex(out);
          result = 0;
        }
      } else if (slotIdx === 43) {
        // host_audio_close(audio_h)
        const s = resolveHandle(rawArgs[0]!);
        if (s === null || s.kind !== "audio") {
          result = HOST_ERRNO.EBADF;
        } else {
          if (activeAudioSlot === s) activeAudioSlot = null;
          retireSlot(s);
          result = 0;
        }
      } else if (slotIdx === 44) {
        // host_timer_wait_until(win_h, deadline_ns, flags) -> wake_reason bitmask
        const s = resolveHandle(rawArgs[0]!);
        const rawDeadlineNs = rawArgs[1]!;
        const flags = rawArgs[2]!;
        if (s === null || s.kind !== "window") {
          result = HOST_ERRNO.EBADF;
        } else if (
          !Number.isSafeInteger(flags) ||
          flags < 0 ||
          flags > 0xffffffff ||
          (flags & ~HOST_TIMER_WAIT_FLAGS.ALL_MASK) !== 0
        ) {
          result = HOST_ERRNO.EINVAL;
        } else {
          const deadlineNs = Math.min(rawDeadlineNs, MAX_VIRTUAL_NS);
          let wakeNs = Math.max(virtualNowNs, deadlineNs);
          // Already-pending sticky CLOSE or queued input (when WAKE_ON_INPUT) wakes immediately at virtualNowNs!
          const wakeOnInput = (flags & HOST_TIMER_WAIT_FLAGS.WAKE_ON_INPUT) !== 0;
          const wakeOnAudio = (flags & HOST_TIMER_WAIT_FLAGS.WAKE_ON_AUDIO) !== 0;
          if (s.winStickyClose || (wakeOnInput && s.winInputQueue.length > 0)) {
            wakeNs = virtualNowNs;
          } else {
            // Check earliest scheduled input (or sticky WIN_CLOSE) before deadlineNs.
            if (wakeOnInput && scriptedCursor < pendingScripted.length) {
              const nextInputNs = pendingScripted[scriptedCursor]!.timestamp_ns;
              if (nextInputNs < wakeNs) wakeNs = Math.max(virtualNowNs, nextInputNs);
            } else {
              for (let si = scriptedCursor; si < pendingScripted.length; si++) {
                const ev = pendingScripted[si]!;
                if (ev.timestamp_ns >= wakeNs) break;
                if (ev.kind === HOST_INPUT_KIND.WIN_CLOSE) {
                  wakeNs = Math.max(virtualNowNs, ev.timestamp_ns);
                  break;
                }
              }
            }
            // Check earliest audio <= 50% watermark wake time when WAKE_ON_AUDIO is requested!
            if (wakeOnAudio && activeAudioSlot !== null && activeAudioSlot.active) {
              const watermark = Math.floor(activeAudioSlot.audioCapFrames / 2);
              if (activeAudioSlot.audioQueuedFrames <= watermark) {
                wakeNs = virtualNowNs;
              } else {
                const framesToDrain = activeAudioSlot.audioQueuedFrames - watermark;
                const deltaNs = Math.ceil((framesToDrain * 1_000_000_000) / activeAudioSlot.audioRate);
                const audioWakeNs = Math.min(
                  MAX_VIRTUAL_NS,
                  Math.max(virtualNowNs, activeAudioSlot.audioLastDrainNs + deltaNs),
                );
                if (audioWakeNs < wakeNs) wakeNs = audioWakeNs;
              }
            }
          }
          virtualNowNs = Math.min(MAX_VIRTUAL_NS, wakeNs);
          pumpScheduledInputUpTo(virtualNowNs);
          drainAudioUpTo(virtualNowNs);
          let reason = 0;
          if (s.winStickyClose) reason |= HOST_TIMER_WAKE_REASON.CLOSE;
          if (wakeOnInput && s.winInputQueue.length > 0) {
            reason |= HOST_TIMER_WAKE_REASON.INPUT;
          }
          if (
            wakeOnAudio &&
            activeAudioSlot !== null &&
            activeAudioSlot.audioQueuedFrames * 2 <= activeAudioSlot.audioCapFrames
          ) {
            reason |= HOST_TIMER_WAKE_REASON.AUDIO;
          }
          if (virtualNowNs >= deadlineNs || reason === 0) {
            reason |= HOST_TIMER_WAKE_REASON.DEADLINE;
          }
          result = reason;
        }
      } else if (slotIdx === 45) {
        // host_dialog_open(win_h, desc[32]) -> FILE handle or -ECANCELED
        const s = resolveHandle(rawArgs[0]!);
        const descBytes = mem.readGuestBytes(rawArgs[1]!, HOST_APP_WIRE_SIZES.DIALOG_DESC, HOST_APP_WIRE_SIZES.DIALOG_DESC);
        if (s === null || s.kind !== "window") {
          result = HOST_ERRNO.EBADF;
        } else if (descBytes === null) {
          result = HOST_ERRNO.EFAULT;
        } else if (opts.dialogFixture?.openData === undefined || opts.dialogFixture.openData === null) {
          result = ECANCELED_ERRNO;
        } else {
          const alloc = allocSlot("file");
          if (alloc === null) {
            result = HOST_ERRNO.EMFILE;
          } else {
            // The fixture is copied and charged once per run; check budget BEFORE copying so an
            // oversized fixture never allocates host memory on a rejected open.
            if (dialogOpenData === null) {
              const openLen = opts.dialogFixture.openData.length;
              if (totalCapturedOutputBytes + openLen > maxOutputBytes) {
                retireSlot(alloc.slot);
                result = HOST_ERRNO.ENOSPC;
              } else {
                dialogOpenData = Array.from(opts.dialogFixture.openData);
                totalCapturedOutputBytes += openLen;
              }
            }
            if (dialogOpenData !== null) {
              alloc.slot.fileData = dialogOpenData;
              alloc.slot.fileOffset = 0;
              alloc.slot.fileReadable = true;
              alloc.slot.fileWritable = false;
              result = alloc.handle;
            }
          }
        }
      } else if (slotIdx === 46) {
        // host_dialog_save(win_h, desc[32]) -> FILE handle (atomic replace on host_close) or -ECANCELED
        const s = resolveHandle(rawArgs[0]!);
        const descBytes = mem.readGuestBytes(rawArgs[1]!, HOST_APP_WIRE_SIZES.DIALOG_DESC, HOST_APP_WIRE_SIZES.DIALOG_DESC);
        if (s === null || s.kind !== "window") {
          result = HOST_ERRNO.EBADF;
        } else if (descBytes === null) {
          result = HOST_ERRNO.EFAULT;
        } else if (opts.dialogFixture?.saveAllowed !== true) {
          result = ECANCELED_ERRNO;
        } else {
          const alloc = allocSlot("file");
          if (alloc === null) {
            result = HOST_ERRNO.EMFILE;
          } else {
            alloc.slot.fileData = [];
            alloc.slot.fileOffset = 0;
            alloc.slot.fileReadable = false;
            alloc.slot.fileWritable = true;
            alloc.slot.isDialogSave = true;
            result = alloc.handle;
          }
        }
      } else if (slotIdx === 47) {
        // host_gpu_init(win_h, desc[32]) -> GPU handle or -errno
        const winS = resolveHandle(rawArgs[0]!);
        const descBytes = mem.readGuestBytes(rawArgs[1]!, GPU_WIRE_SIZES.INIT_DESC, GPU_WIRE_SIZES.INIT_DESC);
        if (winS === null || winS.kind !== "window") {
          result = GPU_ERR.EBADF;
        } else if (descBytes === null) {
          result = GPU_ERR.EFAULT;
        } else if (activeGpuSlot !== null) {
          result = HOST_ERRNO.EMFILE;
        } else {
          const dv = new DataView(descBytes.buffer, descBytes.byteOffset, descBytes.byteLength);
          const reqMem = dv.getUint32(0, true);
          const flags = dv.getUint32(4, true);
          let badReserved = flags !== 0;
          for (let ri = 8; ri < GPU_WIRE_SIZES.INIT_DESC; ri += 4) {
            if (dv.getUint32(ri, true) !== 0) badReserved = true;
          }
          const swW = Math.min(winS.winW, GPU_LIMITS.MAX_TEX_DIM);
          const swH = Math.min(winS.winH, GPU_LIMITS.MAX_TEX_DIM);
          if (badReserved || swW === 0 || swH === 0 || reqMem > GPU_LIMITS.DEFAULT_MEM_BUDGET_BYTES) {
            result = GPU_ERR.EINVAL;
          } else {
            const alloc = allocSlot("gpu");
            if (alloc === null) {
              result = HOST_ERRNO.EMFILE;
            } else {
              const memBudget = reqMem === 0 ? GPU_LIMITS.DEFAULT_MEM_BUDGET_BYTES : reqMem;
              alloc.slot.gpuBackend = new GpuNullBackend(swW, swH, {
                maxMemBytes: memBudget,
                allowUnverifiedShaders,
              });
              activeGpuSlot = alloc.slot;
              result = alloc.handle;
            }
          }
        }
      } else if (slotIdx === 48) {
        // host_gpu_submit(gpu_h, stream, stream_len, out_result[32]) -> 0 or -errno
        const s = resolveHandle(rawArgs[0]!);
        const streamAddr = rawArgs[1]!;
        const streamLen = rawArgs[2]!;
        const outAddr = rawArgs[3]!;
        if (s === null || s.kind !== "gpu" || s.gpuBackend === null) {
          result = GPU_ERR.EBADF;
        } else if (!Number.isSafeInteger(streamLen) || streamLen <= 0 || streamLen > GPU_LIMITS.MAX_STREAM_BYTES) {
          result = GPU_ERR.EINVAL;
        } else if (!mem.canWriteRange(outAddr, GPU_WIRE_SIZES.SUBMIT_RESULT)) {
          result = GPU_ERR.EFAULT;
        } else {
          const streamBytes = mem.readGuestBytes(streamAddr, streamLen, GPU_LIMITS.MAX_STREAM_BYTES);
          if (streamBytes === null) {
            result = GPU_ERR.EFAULT;
          } else {
            // Pre-validate stream and meter all pixel rendering, indexed-draw validation scans, and
            // swapchain hashing work against `maxPayloadBytes` BEFORE executing clear/draw loops.
            const remainingBudgetBytes = Math.max(0, maxPayloadBytes - processedPayloadBytes);
            const maxIndexScanCount = Math.floor(remainingBudgetBytes / 4);
            const preview = s.gpuBackend.validateStream(streamBytes, { maxIndexScanCount });
            if (!preview.ok) {
              const scannedBytes = (preview.indexedVerticesScanned ?? 0) * 4;
              if (preview.code === "gpu-index-budget-exceeded" || processedPayloadBytes + scannedBytes > maxPayloadBytes) {
                outcome = "transcript-cap-exceeded";
                detail = `GPU index validation exceeded maxPayloadBytes (${String(processedPayloadBytes + scannedBytes)}/${String(maxPayloadBytes)} bytes)`;
                return finalize();
              }
              processedPayloadBytes += scannedBytes;
              if (preview.code === "gpu-shader-unverified-disallowed") result = GPU_ERR.EPERM;
              else if (preview.code === "gpu-mem-quota-exceeded" || preview.code === "gpu-resource-quota-exceeded") result = GPU_ERR.ENOMEM;
              else if (preview.code === "gpu-device-lost") result = GPU_ERR.DEVICE_LOST;
              else result = GPU_ERR.EINVAL;
            } else {
              const pixelBytes = preview.summary.pixelWork * 4;
              const indexScanBytes = preview.summary.indexedVerticesScanned * 4;
              const hashBytes = preview.summary.presentCount > 0 ? s.gpuBackend.getSwapchainByteLength() : 0;
              const gpuWorkBytes = pixelBytes + indexScanBytes + hashBytes;
              if (processedPayloadBytes + gpuWorkBytes > maxPayloadBytes) {
                outcome = "transcript-cap-exceeded";
                detail = `GPU rendering/index-validation/hashing exceeded maxPayloadBytes (${String(processedPayloadBytes + gpuWorkBytes)}/${String(maxPayloadBytes)} bytes)`;
                return finalize();
              }
              processedPayloadBytes += gpuWorkBytes;
              const sub = s.gpuBackend.submit(streamBytes, { skipUnpresentedHash: true });
              if (!sub.ok) {
                if (sub.code === "gpu-shader-unverified-disallowed") result = GPU_ERR.EPERM;
                else if (sub.code === "gpu-mem-quota-exceeded" || sub.code === "gpu-resource-quota-exceeded") result = GPU_ERR.ENOMEM;
                else if (sub.code === "gpu-device-lost") result = GPU_ERR.DEVICE_LOST;
                else result = GPU_ERR.EINVAL;
              } else {
                gpuSubmits += 1;
                gpuFramesRendered = sub.framesPresented;
                gpuShaderBytes = sub.totalShaderBytes;
                if (sub.summary.presentCount > 0) {
                  const swLen = s.gpuBackend.getSwapchainByteLength();
                  payloadOut = { sha256: sub.swapchainSha256, bytes: swLen };
                  presentedDigests.push(payloadOut);
                }
                const out = new Uint8Array(GPU_WIRE_SIZES.SUBMIT_RESULT);
                const dv = new DataView(out.buffer);
                dv.setUint32(0, sub.summary.commandCount, true);
                dv.setUint32(4, sub.summary.drawCount, true);
                dv.setUint32(8, sub.summary.passCount, true);
                dv.setUint32(12, sub.summary.presentCount, true);
                dv.setUint32(16, sub.framesPresented, true);
                dv.setUint32(20, sub.liveMemBytes >>> 0, true);
                dv.setUint32(24, sub.totalShaderBytes >>> 0, true);
                dv.setUint32(28, 0, true);
                mem.writeGuestBytes(outAddr, out, out.length);
                outHex = bytesToHex(out);
                result = GPU_ERR.OK;
              }
            }
          }
        }
      } else if (slotIdx === 49) {
        // host_gpu_readback(gpu_h, res_id, out_buf, byte_len) -> bytes_read or -errno
        const s = resolveHandle(rawArgs[0]!);
        const resId = rawArgs[1]!;
        const outAddr = rawArgs[2]!;
        const byteLen = rawArgs[3]!;
        if (s === null || s.kind !== "gpu" || s.gpuBackend === null) {
          result = GPU_ERR.EBADF;
        } else if (!Number.isSafeInteger(byteLen) || byteLen < 0 || byteLen > GPU_LIMITS.MAX_STREAM_BYTES) {
          result = GPU_ERR.EINVAL;
        } else if (processedPayloadBytes + byteLen > maxPayloadBytes) {
          outcome = "transcript-cap-exceeded";
          detail = `GPU readback exceeded maxPayloadBytes (${String(processedPayloadBytes + byteLen)}/${String(maxPayloadBytes)} bytes)`;
          return finalize();
        } else if (byteLen > 0 && !mem.canWriteRange(outAddr, byteLen)) {
          result = GPU_ERR.EFAULT;
        } else {
          const slice = s.gpuBackend.readbackRange(resId, byteLen, 0);
          if (slice === null) {
            result = GPU_ERR.EINVAL;
          } else {
            const copyLen = slice.length;
            if (copyLen > 0) {
              processedPayloadBytes += copyLen;
              mem.writeGuestBytes(outAddr, slice, copyLen);
              outHex = bytesToHex(slice);
            }
            result = copyLen;
          }
        }
      } else if (slotIdx === 50) {
        // host_gpu_destroy(gpu_h) -> 0 or -EBADF
        const s = resolveHandle(rawArgs[0]!);
        if (s === null || s.kind !== "gpu") {
          result = GPU_ERR.EBADF;
        } else {
          if (activeGpuSlot === s) activeGpuSlot = null;
          retireSlot(s);
          result = GPU_ERR.OK;
        }
      } else if (slotIdx === APP_V1_MMAP_SLOT) {
        // host_mmap_ro(h, off, len, flags) -> read-only guest ptr or -errno
        const s = resolveHandle(rawArgs[0]!);
        const off = rawArgs[1]!;
        const reqLen = rawArgs[2]!;
        const flags = rawArgs[3]!;
        if (s === null || s.kind !== "file" || !s.fileReadable || s.fileWritable) {
          result = HOST_ERRNO.EBADF;
        } else if (!Number.isSafeInteger(flags) || flags !== 0) {
          result = HOST_ERRNO.EINVAL;
        } else if (!Number.isSafeInteger(reqLen) || reqLen <= 0) {
          result = HOST_ERRNO.EINVAL;
        } else if (reqLen > MAX_HEADLESS_ALLOC_BYTES) {
          result = HOST_ERRNO.ENOMEM;
        } else {
          const fileLen = s.fileBytes !== null ? s.fileBytes.length : s.fileData.length;
          if (!Number.isSafeInteger(off) || off < 0 || off > fileLen || reqLen > fileLen - off) {
            result = HOST_ERRNO.EINVAL;
          } else if (processedPayloadBytes + reqLen > maxPayloadBytes) {
            outcome = "transcript-cap-exceeded";
            detail = `host_mmap_ro exceeded maxPayloadBytes (${String(processedPayloadBytes + reqLen)}/${String(maxPayloadBytes)} bytes)`;
            return finalize();
          } else {
            const aligned = alignUp(reqLen, EMU_PAGE_SIZE);
            if (liveAllocs.size >= MAX_HEADLESS_ALLOC_CAP || totalAllocBytes + aligned > MAX_HEADLESS_ALLOC_BYTES) {
              result = HOST_ERRNO.ENOMEM;
            } else {
              const addr = mem.allocAnonymous(aligned, PERM_R | PERM_W);
              if (addr <= 0) {
                result = HOST_ERRNO.ENOMEM;
              } else {
                const slice =
                  s.fileBytes !== null
                    ? s.fileBytes.subarray(off, off + reqLen)
                    : Uint8Array.from(s.fileData.slice(off, off + reqLen));
                mem.loadBytes(addr, slice);
                mem.protectPages(addr, aligned, PERM_R);
                processedPayloadBytes += slice.length;
                payloadOut = { sha256: sha256Prefixed(slice), bytes: slice.length };
                liveAllocs.set(addr, { mappedBytes: aligned, guestLen: reqLen, readOnly: true });
                totalAllocBytes += aligned;
                result = addr;
              }
            }
          }
        }
      } else {
        result = HOST_ERRNO.ENOSYS;
      }

      if (entries.length >= maxEntries) {
        outcome = "transcript-cap-exceeded";
        detail = `transcript exceeded max entries (${String(maxEntries)})`;
        return finalize();
      }
      {
        // The entry keeps the payload as a digest reference, not the bytes: charge the hex it
        // does keep plus that reference, so a normal render or audio run is not cut short by
        // bytes the transcript never holds.
        const entryBytes =
          outHex.length +
          (payloadIn === null ? 0 : PAYLOAD_DIGEST_REF_BYTES) +
          (payloadOut === null ? 0 : PAYLOAD_DIGEST_REF_BYTES);
        if (transcriptBytes + entryBytes > maxTranscriptBytes) {
          outcome = "transcript-cap-exceeded";
          detail = `transcript payload exceeded its budget (${String(transcriptBytes + entryBytes)}/${String(maxTranscriptBytes)} bytes)`;
          return finalize();
        }
        transcriptBytes += entryBytes;
      }
      entries.push({
        seq: entries.length,
        step: steps,
        virtual_ns: virtualNowNs,
        slot_index: slotIdx,
        slot_name: spec.name,
        args: rawArgs,
        result,
        payload_in: payloadIn,
        payload_out: payloadOut,
        out_hex: outHex,
      });

      writeI64ToCpu(cpu, 0, result);
      poisonArm64CallerSaved(cpu);
      cpu.setPc(cpu.getRegAddr(30, false));
      continue;
    }

    const stepRes = stepCpu(cpu, mem);
    steps += 1;
    if (stepRes === STEP_OK) continue;
    if (stepRes === STEP_BRK) {
      outcome = "trap";
      signal = SIGTRAP;
      detail = `brk #${String(cpu.lastImm)} at 0x${cpu.getPc().toString(16)}`;
      return finalize();
    }
    if (stepRes === STEP_SVC) {
      outcome = "fault";
      signal = 31; // SIGSYS
      detail = `raw svc at 0x${cpu.getPc().toString(16)}`;
      return finalize();
    }
    if (stepRes === STEP_FAULT) {
      outcome = "fault";
      signal = cpu.faultSignal;
      detail = `fault signal=${String(cpu.faultSignal)} addr=0x${cpu.faultAddr.toString(16)}`;
      return finalize();
    }
    if (stepRes === STEP_ILL) {
      outcome = "fault";
      signal = SIGILL;
      detail = `illegal instruction at 0x${cpu.getPc().toString(16)}`;
      return finalize();
    }
  }

  outcome = "timeout";
  detail = `exceeded maxSteps (${String(maxSteps)})`;
  return finalize();
}

/** Runs an AArch64 `app-v1` core headlessly and records a `zerolang-host-transcript-v2`. */
export function runHeadlessAppV2(opts: HeadlessAppRunOptions): HeadlessAppRunResult {
  return runHeadlessAppInternal(opts, null);
}

/** Strictly replays a `zerolang-host-transcript-v2` fail-closed against `(core, rodata, slots, sub_ops, fp_mode)`. */
export function replayHeadlessAppV2(
  opts: HeadlessAppRunOptions,
  transcript: HostCallTranscriptV2,
): HeadlessAppRunResult {
  return runHeadlessAppInternal(opts, transcript);
}
