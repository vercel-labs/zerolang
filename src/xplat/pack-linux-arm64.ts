/**
 * Linux AArch64 (`linux-aarch64`) 112 KiB PIE ELF64 portable packer and byte-for-byte
 * re-derivation verifier.
 *
 * Strictly zero code generation: `packLinuxArm64PortableElf` stamps only verbatim hand-authored
 * ELF64 header (`EM_AARCH64 = 0xB7`), audited AArch64 shim, enabled/trap trampoline, core, and
 * rodata bytes into fixed offsets after proving both `verifyCore` and `verifyWriteSafety`.
 * `verifyLinuxArm64PortableElf` reconstructs the expected image from the same inputs and
 * requires exact byte-for-byte equality (`AR3` + `S7`).
 */
import { createHash } from "node:crypto";

import { parseHexInput } from "../verify/parse-hex.ts";

import {
  computeHostAbiSummaryDigest,
  resolveAllowedHostSlots,
  resolvePortableLayout,
} from "./host-abi.ts";
import {
  LINUX_ARM64_CORE_MAX_BYTES,
  LINUX_ARM64_CORE_VA,
  LINUX_ARM64_CPU_GATE_VA,
  LINUX_ARM64_ELF_HEADER_HEX,
  LINUX_ARM64_ENABLED_TRAMPOLINES_HEX,
  LINUX_ARM64_FILE_BYTES,
  LINUX_ARM64_LARGE_CORE_MAX_BYTES,
  LINUX_ARM64_LARGE_CORE_SEG_BYTES,
  LINUX_ARM64_LARGE_CORE_SEG_OFF,
  LINUX_ARM64_LARGE_CORE_SEG_VA,
  LINUX_ARM64_LARGE_CORE_VA,
  LINUX_ARM64_LARGE_ENABLED_TRAMPOLINES_HEX,
  LINUX_ARM64_LARGE_ENTRY_BRIDGE_HEX,
  LINUX_ARM64_LARGE_FILE_BYTES,
  LINUX_ARM64_LARGE_RODATA_MAX_BYTES,
  LINUX_ARM64_LARGE_RODATA_OFF,
  LINUX_ARM64_LARGE_RODATA_VA,
  LINUX_ARM64_LARGE_SHIM_FILE_BYTES,
  LINUX_ARM64_LARGE_TRAMPOLINE_BASE,
  LINUX_ARM64_MAX_THUNK_BYTES,
  LINUX_ARM64_MAX_TOTAL_SHIM_BYTES,
  LINUX_ARM64_RODATA_MAX_BYTES,
  LINUX_ARM64_RODATA_VA,
  LINUX_ARM64_SHIM_CHUNKS,
  LINUX_ARM64_TRAMPOLINE_BASE,
  buildLinuxArm64TrampolineTable,
  measureLinuxArm64ShimStats,
  parseLinuxArm64CpuGateBytes,
  parseLinuxArm64ShimChunkBytes,
} from "./linux-arm64-shim.ts";
import {
  PORTABLE_RECEIPT_SCHEMA,
  computeVerifiedSubjectDigest,
  validatePortableReceipt,
  type CoreEntryMode,
  type PortableReceipt,
} from "./receipt.ts";
import {
  MAX_PORTABLE_STACK_BYTES,
  MAX_PROBED_PORTABLE_STACK_BYTES,
  PORTABLE_LAYOUT_LARGE_V1,
} from "./targets.ts";
import { resolvePortableCpuLevel, verifyCore } from "./verify-core.ts";
import { verifyWriteSafety } from "./write-safety.ts";

export const LINUX_ARM64_VERIFIER_VERSION = "0.22.0-xplat-arm64";

export type PackLinuxArm64PortableOptions = {
  readonly coreBytes: readonly number[];
  readonly rodataBytes?: readonly number[];
  readonly allowedHostSlots: readonly string[];
  readonly entryMode?: CoreEntryMode;
  readonly maxStackBytes?: number;
  readonly cpuLevel?: string;
  /** Opt-in portable layout (`xplat-112k-v1` default, or `xplat-large-v1`). */
  readonly layout?: string;
};

export type PackLinuxArm64PortableSuccess = {
  readonly ok: true;
  readonly image: Uint8Array;
  readonly receipt: PortableReceipt;
  readonly maxStackBytes: number;
  readonly storesChecked: number;
  readonly hostBuffersChecked: number;
};

export type PackLinuxArm64PortableFailure = {
  readonly ok: false;
  readonly code: string;
  readonly offset: number;
  readonly message: string;
};

export type PackLinuxArm64PortableResult =
  | PackLinuxArm64PortableSuccess
  | PackLinuxArm64PortableFailure;

function sha256Bytes(bytes: Uint8Array): string {
  return "sha256:" + createHash("sha256").update(bytes).digest("hex");
}

function fail(code: string, offset: number, message: string): PackLinuxArm64PortableFailure {
  return { ok: false, code, offset, message };
}

function parseFixedHex(label: string, hex: string): number[] {
  const parsed = parseHexInput(hex);
  if (!parsed.ok) {
    throw new Error(`invalid ${label} hex: ${parsed.error.message}`);
  }
  return parsed.bytes;
}

function writeU64LE(view: DataView, off: number, val: number): void {
  const lo = val >>> 0;
  const hi = Math.floor(val / 0x1_0000_0000) >>> 0;
  view.setUint32(off, lo, true);
  view.setUint32(off + 4, hi, true);
}

function buildLinuxArm64ElfHeader(
  isLarge: boolean,
  entryVa: number,
  stackReserveBytes: number,
): Uint8Array {
  if (!isLarge && entryVa === 0x1000 && stackReserveBytes === 0) {
    return new Uint8Array(parseFixedHex("linux-arm64-elf-header", LINUX_ARM64_ELF_HEADER_HEX));
  }
  const phnum = isLarge ? 5 : 4;
  const buf = new Uint8Array(64 + phnum * 56);
  const view = new DataView(buf.buffer);
  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  view.setUint16(16, 3, true); // ET_DYN
  view.setUint16(18, 0xb7, true); // EM_AARCH64
  view.setUint32(20, 1, true);
  writeU64LE(view, 24, entryVa);
  writeU64LE(view, 32, 64);
  writeU64LE(view, 40, 0);
  view.setUint32(48, 0, true);
  view.setUint16(52, 64, true);
  view.setUint16(54, 56, true);
  view.setUint16(56, phnum, true);
  const writePhdr = (
    idx: number,
    pType: number,
    pFlags: number,
    pOff: number,
    pVaddr: number,
    pFilesz: number,
    pMemsz: number,
    pAlign: number,
  ): void => {
    const o = 64 + idx * 56;
    view.setUint32(o + 0, pType, true);
    view.setUint32(o + 4, pFlags, true);
    writeU64LE(view, o + 8, pOff);
    writeU64LE(view, o + 16, pVaddr);
    writeU64LE(view, o + 24, pVaddr);
    writeU64LE(view, o + 32, pFilesz);
    writeU64LE(view, o + 40, pMemsz);
    writeU64LE(view, o + 48, pAlign);
  };
  if (!isLarge) {
    writePhdr(0, 1, 5, 0, 0, 0x18000, 0x18000, 0x1000);
    writePhdr(1, 1, 4, 0x18000, 0x18000, 0x4000, 0x4000, 0x1000);
    writePhdr(2, 1, 6, 0x1c000, 0x20000, 0, 0x1c000, 0x1000);
    writePhdr(3, 0x6474e551, 6, 0, 0, 0, stackReserveBytes, 16);
  } else {
    // 16 KiB aligned segments: shim RX -> RW BSS (unchanged 0x20000..0x3BFFF) -> core RX (0x3C000..0x7FFFF) -> rodata R (0x80000..0x17FFFF) -> PT_GNU_STACK
    writePhdr(0, 1, 5, 0, 0, LINUX_ARM64_LARGE_SHIM_FILE_BYTES, LINUX_ARM64_LARGE_SHIM_FILE_BYTES, 0x4000);
    writePhdr(1, 1, 6, LINUX_ARM64_LARGE_SHIM_FILE_BYTES, 0x20000, 0, 0x1c000, 0x4000);
    writePhdr(
      2,
      1,
      5,
      LINUX_ARM64_LARGE_CORE_SEG_OFF,
      LINUX_ARM64_LARGE_CORE_SEG_VA,
      LINUX_ARM64_LARGE_CORE_SEG_BYTES,
      LINUX_ARM64_LARGE_CORE_SEG_BYTES,
      0x4000,
    );
    writePhdr(
      3,
      1,
      4,
      LINUX_ARM64_LARGE_RODATA_OFF,
      LINUX_ARM64_LARGE_RODATA_VA,
      LINUX_ARM64_LARGE_RODATA_MAX_BYTES,
      LINUX_ARM64_LARGE_RODATA_MAX_BYTES,
      0x4000,
    );
    writePhdr(4, 0x6474e551, 6, 0, 0, 0, stackReserveBytes, 16);
  }
  return buf;
}

/** Computes the pinned template digest of the Linux AArch64 ELF64 header + 4 program headers. */
export function computeLinuxArm64TemplateDigest(): string {
  const hdr = new Uint8Array(parseFixedHex("linux-arm64-elf-header", LINUX_ARM64_ELF_HEADER_HEX));
  return sha256Bytes(hdr);
}

/** Computes the pinned shim bundle digest across all audited Linux AArch64 shim chunks & trampolines. */
export function computeLinuxArm64ShimBundleDigest(
  isLarge: boolean = false,
  cpuGateBytes: readonly number[] | null = null,
): string {
  const h = createHash("sha256");
  for (let i = 0; i < LINUX_ARM64_SHIM_CHUNKS.length; i++) {
    const c = LINUX_ARM64_SHIM_CHUNKS[i]!;
    h.update(`${c.name}@0x${c.va.toString(16)}:`, "utf8");
    h.update(new Uint8Array(parseLinuxArm64ShimChunkBytes(c)));
  }
  const tramps = isLarge ? LINUX_ARM64_LARGE_ENABLED_TRAMPOLINES_HEX : LINUX_ARM64_ENABLED_TRAMPOLINES_HEX;
  for (let i = 0; i < tramps.length; i++) {
    h.update(new Uint8Array(parseFixedHex(`arm64-trampoline-${String(i)}`, tramps[i]!)));
  }
  if (isLarge) {
    h.update("entry_bridge@0x4000:", "utf8");
    h.update(new Uint8Array(parseFixedHex("arm64-large-bridge", LINUX_ARM64_LARGE_ENTRY_BRIDGE_HEX)));
  }
  if (cpuGateBytes !== null) {
    h.update(`cpu_gate@0x${LINUX_ARM64_CPU_GATE_VA.toString(16)}:`, "utf8");
    h.update(new Uint8Array(cpuGateBytes));
  }
  return "sha256:" + h.digest("hex");
}

function validateByteArray(
  input: readonly number[],
  code: string,
  label: string,
): { readonly ok: true; readonly bytes: Uint8Array; readonly numbers: number[] } | PackLinuxArm64PortableFailure {
  const bytes = new Uint8Array(input.length);
  const numbers: number[] = new Array(input.length);
  for (let i = 0; i < input.length; i++) {
    const b = input[i]!;
    if (!Number.isInteger(b) || b < 0 || b > 255) {
      return fail(code, i, `${label} element at offset 0x${i.toString(16)} is not an integer in 0..255`);
    }
    bytes[i] = b;
    numbers[i] = b;
  }
  return { ok: true, bytes, numbers };
}

/**
 * Verifies (`verifyCore` + `verifyWriteSafety`) and packs an OS-free `arch-aarch64` core
 * into a 112 KiB Linux AArch64 PIE ELF64 executable, emitting a validated `PortableReceipt`.
 */
export function packLinuxArm64PortableElf(
  opts: PackLinuxArm64PortableOptions,
): PackLinuxArm64PortableResult {
  const layoutRes = resolvePortableLayout(opts.layout);
  if (!layoutRes.ok) {
    return fail(layoutRes.code, 0, layoutRes.message);
  }
  const isLarge = layoutRes.id === PORTABLE_LAYOUT_LARGE_V1;
  const coreMaxBytes = isLarge ? LINUX_ARM64_LARGE_CORE_MAX_BYTES : LINUX_ARM64_CORE_MAX_BYTES;
  const rodataMaxBytes = isLarge ? LINUX_ARM64_LARGE_RODATA_MAX_BYTES : LINUX_ARM64_RODATA_MAX_BYTES;

  const cpuRes = resolvePortableCpuLevel("aarch64", opts.cpuLevel);
  if (!cpuRes.ok) {
    return fail(cpuRes.code, 0, cpuRes.message);
  }
  const requestedCpuLevel = cpuRes.portableLevel;

  const maxStackBytes = opts.maxStackBytes ?? MAX_PORTABLE_STACK_BYTES;
  if (
    !Number.isInteger(maxStackBytes) ||
    maxStackBytes < 0 ||
    maxStackBytes > MAX_PROBED_PORTABLE_STACK_BYTES
  ) {
    return fail(
      "core-stack-ceiling-invalid",
      0,
      `maxStackBytes must be an integer in [0, ${String(MAX_PROBED_PORTABLE_STACK_BYTES)}]`,
    );
  }

  const rodataInput = opts.rodataBytes ?? [];
  if (opts.coreBytes.length === 0) {
    return fail("core-empty", 0, "coreBytes must not be empty");
  }
  if (opts.coreBytes.length % 4 !== 0) {
    return fail(
      "core-unaligned",
      0,
      `AArch64 coreBytes length (${String(opts.coreBytes.length)} B) must be a multiple of 4`,
    );
  }
  if (opts.coreBytes.length > coreMaxBytes) {
    return fail(
      "core-too-large",
      0,
      `coreBytes (${String(opts.coreBytes.length)} B) exceeds ${String(coreMaxBytes)} B region`,
    );
  }
  if (rodataInput.length > rodataMaxBytes) {
    return fail(
      "rodata-too-large",
      0,
      `rodataBytes (${String(rodataInput.length)} B) exceeds ${String(rodataMaxBytes)} B region`,
    );
  }

  const coreValidated = validateByteArray(opts.coreBytes, "core-invalid-byte", "coreBytes");
  if (!coreValidated.ok) return coreValidated;
  const rodataValidated = validateByteArray(rodataInput, "rodata-invalid-byte", "rodataBytes");
  if (!rodataValidated.ok) return rodataValidated;
  const coreBuf = coreValidated.bytes;
  const rodataBuf = rodataValidated.bytes;

  // Enforce hard audited shim ceilings before stamping.
  const shimStats = measureLinuxArm64ShimStats();
  if (
    shimStats.maxThunkBytes > LINUX_ARM64_MAX_THUNK_BYTES ||
    shimStats.totalAuditedBytes > LINUX_ARM64_MAX_TOTAL_SHIM_BYTES
  ) {
    return fail(
      "shim-budget-exceeded",
      0,
      `Linux AArch64 shim exceeds audited byte ceiling (total=${String(shimStats.totalAuditedBytes)}, maxThunk=${String(shimStats.maxThunkBytes)})`,
    );
  }

  const slotRes = resolveAllowedHostSlots(opts.allowedHostSlots);
  if (!slotRes.ok) {
    return fail(slotRes.code, 0, slotRes.message);
  }
  const enabledSlots = new Set<number>();
  for (let i = 0; i < slotRes.slots.length; i++) {
    enabledSlots.add(slotRes.slots[i]!.index);
  }
  // When host_dir_close (slot 17) is enabled, it tail-jumps to host_close (slot 3).
  const needThunkBody = new Set<number>(enabledSlots);
  if (enabledSlots.has(17)) needThunkBody.add(3);

  const verifyOpts = {
    isa: "aarch64" as const,
    bytes: coreValidated.numbers,
    allowedHostSlots: opts.allowedHostSlots,
    entryMode: opts.entryMode ?? "core-program",
    maxStackBytes,
    cpuLevel: requestedCpuLevel,
    layout: layoutRes.id,
    ...(opts.rodataBytes !== undefined && opts.rodataBytes.length > 0 ? { rodataBytes: opts.rodataBytes } : {}),
    deferCalleeSpillCheck: (opts.entryMode ?? "core-program") !== "leaf",
  };

  const coreRes = verifyCore(verifyOpts);
  if (!coreRes.ok) {
    return fail(coreRes.code, coreRes.offset, coreRes.message);
  }
  const wsRes = verifyWriteSafety(verifyOpts);
  if (!wsRes.ok) {
    return fail(wsRes.code, wsRes.offset, wsRes.message);
  }

  const cpuGateBytes = parseLinuxArm64CpuGateBytes(requestedCpuLevel);
  const entryVa = cpuGateBytes !== null ? LINUX_ARM64_CPU_GATE_VA : 0x1000;
  const stackReserveBytes =
    maxStackBytes > MAX_PORTABLE_STACK_BYTES
      ? Math.ceil((coreRes.maxStackBytes + 0x10000) / 0x10000) * 0x10000
      : 0;

  // Construct the ELF64 PIE image by stamping verbatim bytes only.
  const totalFileBytes = isLarge ? LINUX_ARM64_LARGE_FILE_BYTES : LINUX_ARM64_FILE_BYTES;
  const image = new Uint8Array(totalFileBytes);
  const hdrBytes = buildLinuxArm64ElfHeader(isLarge, entryVa, stackReserveBytes);
  image.set(hdrBytes, 0);

  // Fill executable RX regions with AArch64 `brk #0` (0xD4200000) trap padding.
  const view = new DataView(image.buffer);
  const rxEndFileOff = isLarge
    ? LINUX_ARM64_LARGE_CORE_SEG_OFF + LINUX_ARM64_LARGE_CORE_SEG_BYTES
    : LINUX_ARM64_RODATA_VA;
  for (let off = 0x1000; off < rxEndFileOff; off += 4) {
    view.setUint32(off, 0xd4200000, true);
  }

  // Stamp startup, helpers, and enabled slot thunks verbatim (disabled thunks stay `brk #0`).
  for (let i = 0; i < LINUX_ARM64_SHIM_CHUNKS.length; i++) {
    const chunk = LINUX_ARM64_SHIM_CHUNKS[i]!;
    if (chunk.slotIndex >= 0 && !needThunkBody.has(chunk.slotIndex)) {
      continue;
    }
    const chunkBytes = parseLinuxArm64ShimChunkBytes(chunk);
    for (let j = 0; j < chunkBytes.length; j++) {
      image[chunk.va + j] = chunkBytes[j]!;
    }
  }
  if (cpuGateBytes !== null) {
    for (let j = 0; j < cpuGateBytes.length; j++) {
      image[LINUX_ARM64_CPU_GATE_VA + j] = cpuGateBytes[j]!;
    }
  }

  const trampTable = buildLinuxArm64TrampolineTable(enabledSlots, isLarge);
  if (!isLarge) {
    image.set(trampTable, LINUX_ARM64_TRAMPOLINE_BASE);
    image.set(coreBuf, LINUX_ARM64_CORE_VA);
    if (rodataBuf.length > 0) {
      image.set(rodataBuf, LINUX_ARM64_RODATA_VA);
    }
  } else {
    // Stamp verbatim 4-byte bridge at 0x4000 (`b +0x3c000 -> 0x40000`).
    const bridgeBytes = parseFixedHex("arm64-large-bridge", LINUX_ARM64_LARGE_ENTRY_BRIDGE_HEX);
    image.set(bridgeBytes, LINUX_ARM64_CORE_VA);
    // Stamp trampolines at file offset corresponding to VA 0x3FC00 and core at VA 0x40000.
    const trampFileOff =
      LINUX_ARM64_LARGE_CORE_SEG_OFF + (LINUX_ARM64_LARGE_TRAMPOLINE_BASE - LINUX_ARM64_LARGE_CORE_SEG_VA);
    const coreFileOff =
      LINUX_ARM64_LARGE_CORE_SEG_OFF + (LINUX_ARM64_LARGE_CORE_VA - LINUX_ARM64_LARGE_CORE_SEG_VA);
    image.set(trampTable, trampFileOff);
    image.set(coreBuf, coreFileOff);
    if (rodataBuf.length > 0) {
      image.set(rodataBuf, LINUX_ARM64_LARGE_RODATA_OFF);
    }
  }

  const coreSha = sha256Bytes(coreBuf);
  const rodataSha = sha256Bytes(rodataBuf);
  const subjectDigest = computeVerifiedSubjectDigest({
    isa: "aarch64",
    cpu_level: requestedCpuLevel,
    entry_mode: opts.entryMode ?? "core-program",
    core_sha256: coreSha,
    rodata_sha256: rodataSha,
    relative_layout_id: layoutRes.id,
    allowed_host_slots: slotRes.canonicalNames,
    max_stack_bytes: coreRes.maxStackBytes,
    host_abi_summary_digest: computeHostAbiSummaryDigest(),
    verifier_version: LINUX_ARM64_VERIFIER_VERSION,
  });

  const receipt: PortableReceipt = {
    schema: PORTABLE_RECEIPT_SCHEMA,
    target: "linux-aarch64",
    isa: "aarch64",
    verified_subject_digest: subjectDigest,
    core_sha256: coreSha,
    rodata_sha256: rodataSha,
    write_safety: "proved-in-bounds",
    load_safety: "proved-in-bounds",
    memory_spatial: "reads-and-stores",
    os_boundary: "host-table-only",
    launcher_policy: "not-run",
    template_digest: sha256Bytes(hdrBytes),
    shim_bundle_digest: computeLinuxArm64ShimBundleDigest(isLarge, cpuGateBytes),
    signing_profile: "none",
    image_sha256: sha256Bytes(image),
    allowed_host_slots: slotRes.canonicalNames,
  };

  const receiptCheck = validatePortableReceipt(receipt);
  if (!receiptCheck.ok) {
    return fail(receiptCheck.code, 0, receiptCheck.message);
  }

  return {
    ok: true,
    image,
    receipt,
    maxStackBytes: coreRes.maxStackBytes,
    storesChecked: wsRes.storesChecked,
    hostBuffersChecked: wsRes.hostBuffersChecked,
  };
}

export type VerifyLinuxArm64PortableResult =
  | { readonly ok: true; readonly receipt: PortableReceipt }
  | { readonly ok: false; readonly code: string; readonly offset: number; readonly message: string };

/**
 * Verifies a packed Linux AArch64 portable ELF64 PIE executable by exact byte-for-byte
 * re-derivation from `(coreBytes, rodataBytes, allowedHostSlots)`.
 */
export function verifyLinuxArm64PortableElf(
  imageBytes: Uint8Array,
  opts: PackLinuxArm64PortableOptions,
): VerifyLinuxArm64PortableResult {
  const expected = packLinuxArm64PortableElf(opts);
  if (!expected.ok) {
    return expected;
  }
  if (imageBytes.length !== expected.image.length) {
    return {
      ok: false,
      code: "elf-rederivation-mismatch",
      offset: 0,
      message: `image length ${String(imageBytes.length)} differs from re-derived length ${String(expected.image.length)}`,
    };
  }
  for (let i = 0; i < imageBytes.length; i++) {
    if (imageBytes[i] !== expected.image[i]) {
      return {
        ok: false,
        code: "elf-rederivation-mismatch",
        offset: i,
        message: `byte mismatch at file offset 0x${i.toString(16)}: got 0x${imageBytes[i]!.toString(16)}, expected 0x${expected.image[i]!.toString(16)}`,
      };
    }
  }
  return { ok: true, receipt: expected.receipt };
}
