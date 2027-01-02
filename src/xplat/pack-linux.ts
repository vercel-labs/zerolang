/**
 * Linux x86-64 112 KiB PIE ELF64 portable packer and byte-for-byte re-derivation verifier.
 *
 * Strictly zero code generation: `packLinuxPortableElf` stamps only verbatim hand-authored
 * header, shim, enabled/trap trampoline, core, and rodata bytes into fixed offsets after
 * proving both Phase 2 `verifyCore` and Phase 3 `verifyWriteSafety`.
 * `verifyLinuxPortableElf` reconstructs the expected image from the same inputs and
 * requires exact byte-for-byte equality (`AR3` + `S7`).
 */
import { createHash } from "node:crypto";

import { parseHexInput } from "../verify/parse-hex.ts";

import {
  HOST_ABI_SLOTS,
  computeHostAbiSummaryDigest,
  resolveAllowedHostSlots,
  resolvePortableLayout,
} from "./host-abi.ts";
import {
  LINUX_X64_CORE_MAX_BYTES,
  LINUX_X64_CORE_VA,
  LINUX_X64_CPU_GATE_VA,
  LINUX_X64_DISABLED_TRAMPOLINE_HEX,
  LINUX_X64_ELF_HEADER_HEX,
  LINUX_X64_ENABLED_TRAMPOLINES_HEX,
  LINUX_X64_FILE_BYTES,
  LINUX_X64_LARGE_BSS_VA,
  LINUX_X64_LARGE_CORE_MAX_BYTES,
  LINUX_X64_LARGE_FILE_BYTES,
  LINUX_X64_LARGE_RODATA_MAX_BYTES,
  LINUX_X64_LARGE_RODATA_VA,
  LINUX_X64_RODATA_MAX_BYTES,
  LINUX_X64_RODATA_VA,
  LINUX_X64_SHIM_CHUNKS,
  MAX_AUDITED_THUNK_BYTES,
  MAX_TOTAL_AUDITED_SHIM_BYTES,
  linuxX64ShimChunksForLayout,
  measureLinuxX64ShimStats,
  parseLinuxX64CpuGateBytes,
  parseShimChunkBytes,
} from "./linux-x64-shim.ts";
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

export const XPLAT_VERIFIER_VERSION = "0.18.1-xplat-p3";

export type PackLinuxPortableOptions = {
  readonly coreBytes: readonly number[];
  readonly rodataBytes?: readonly number[];
  readonly allowedHostSlots: readonly string[];
  readonly entryMode?: CoreEntryMode;
  readonly maxStackBytes?: number;
  readonly cpuLevel?: string;
  /** Opt-in portable layout (`xplat-112k-v1` default, or `xplat-large-v1`). */
  readonly layout?: string;
};

export type PackLinuxPortableSuccess = {
  readonly ok: true;
  readonly image: Uint8Array;
  readonly receipt: PortableReceipt;
  readonly maxStackBytes: number;
  readonly storesChecked: number;
  readonly hostBuffersChecked: number;
};

export type PackLinuxPortableFailure = {
  readonly ok: false;
  readonly code: string;
  readonly offset: number;
  readonly message: string;
};

export type PackLinuxPortableResult = PackLinuxPortableSuccess | PackLinuxPortableFailure;

function sha256Bytes(bytes: Uint8Array): string {
  return "sha256:" + createHash("sha256").update(bytes).digest("hex");
}

function fail(code: string, offset: number, message: string): PackLinuxPortableFailure {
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

function buildLinuxX64ElfHeader(
  isLarge: boolean,
  entryVa: number,
  stackReserveBytes: number,
): Uint8Array {
  if (!isLarge && entryVa === 0x1000 && stackReserveBytes === 0) {
    return new Uint8Array(parseFixedHex("linux-x64-elf-header", LINUX_X64_ELF_HEADER_HEX));
  }
  const rxSize = isLarge ? LINUX_X64_LARGE_RODATA_VA : LINUX_X64_RODATA_VA;
  const roVa = rxSize;
  const roSize = isLarge ? LINUX_X64_LARGE_RODATA_MAX_BYTES : LINUX_X64_RODATA_MAX_BYTES;
  const fileBytes = isLarge ? LINUX_X64_LARGE_FILE_BYTES : LINUX_X64_FILE_BYTES;
  const bssVa = isLarge ? LINUX_X64_LARGE_BSS_VA : 0x20000;
  const buf = new Uint8Array(64 + 4 * 56);
  const view = new DataView(buf.buffer);
  // ELF64 header
  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  view.setUint16(16, 3, true); // ET_DYN
  view.setUint16(18, 0x3e, true); // EM_X86_64
  view.setUint32(20, 1, true); // EV_CURRENT
  writeU64LE(view, 24, entryVa);
  writeU64LE(view, 32, 64); // e_phoff
  writeU64LE(view, 40, 0); // e_shoff
  view.setUint32(48, 0, true);
  view.setUint16(52, 64, true); // ehsize
  view.setUint16(54, 56, true); // phentsize
  view.setUint16(56, 4, true); // phnum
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
  writePhdr(0, 1, 5, 0, 0, rxSize, rxSize, 0x1000);
  writePhdr(1, 1, 4, roVa, roVa, roSize, roSize, 0x1000);
  writePhdr(2, 1, 6, fileBytes, bssVa, 0, 0x1c000, 0x1000);
  writePhdr(3, 0x6474e551, 6, 0, 0, 0, stackReserveBytes, 16);
  return buf;
}

/** Computes the pinned template digest of the ELF64 header + program headers. */
export function computeLinuxX64TemplateDigest(): string {
  const hdr = new Uint8Array(parseFixedHex("linux-x64-elf-header", LINUX_X64_ELF_HEADER_HEX));
  return sha256Bytes(hdr);
}

/** Computes the pinned shim bundle digest across all audited Linux x86-64 shim chunks & trampolines. */
export function computeLinuxX64ShimBundleDigest(
  isLarge: boolean = false,
  cpuGateBytes: readonly number[] | null = null,
): string {
  const chunks = linuxX64ShimChunksForLayout(isLarge);
  const h = createHash("sha256");
  for (let i = 0; i < chunks.length; i++) {
    const c = chunks[i]!;
    h.update(`${c.name}@0x${c.va.toString(16)}:`, "utf8");
    h.update(new Uint8Array(parseShimChunkBytes(c)));
  }
  for (let i = 0; i < LINUX_X64_ENABLED_TRAMPOLINES_HEX.length; i++) {
    h.update(new Uint8Array(parseFixedHex(`trampoline-${String(i)}`, LINUX_X64_ENABLED_TRAMPOLINES_HEX[i]!)));
  }
  if (cpuGateBytes !== null) {
    h.update(`cpu_gate@0x${LINUX_X64_CPU_GATE_VA.toString(16)}:`, "utf8");
    h.update(new Uint8Array(cpuGateBytes));
  }
  return "sha256:" + h.digest("hex");
}

function validateLinuxByteArray(
  input: readonly number[],
  code: string,
  label: string,
): { readonly ok: true; readonly bytes: Uint8Array; readonly numbers: number[] } | PackLinuxPortableFailure {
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
 * Verifies (`verifyCore` + `verifyWriteSafety`) and packs an OS-free `arch-x86_64` core
 * into a 112 KiB Linux x86-64 PIE ELF64 executable, emitting a validated `PortableReceipt`.
 */
export function packLinuxPortableElf(opts: PackLinuxPortableOptions): PackLinuxPortableResult {
  const layoutRes = resolvePortableLayout(opts.layout);
  if (!layoutRes.ok) {
    return fail(layoutRes.code, 0, layoutRes.message);
  }
  const isLarge = layoutRes.id === PORTABLE_LAYOUT_LARGE_V1;
  const coreMaxBytes = isLarge ? LINUX_X64_LARGE_CORE_MAX_BYTES : LINUX_X64_CORE_MAX_BYTES;
  const rodataVa = isLarge ? LINUX_X64_LARGE_RODATA_VA : LINUX_X64_RODATA_VA;
  const rodataMaxBytes = isLarge ? LINUX_X64_LARGE_RODATA_MAX_BYTES : LINUX_X64_RODATA_MAX_BYTES;
  const fileBytes = isLarge ? LINUX_X64_LARGE_FILE_BYTES : LINUX_X64_FILE_BYTES;

  const cpuRes = resolvePortableCpuLevel("x86_64", opts.cpuLevel);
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

  const coreValidated = validateLinuxByteArray(opts.coreBytes, "core-invalid-byte", "coreBytes");
  if (!coreValidated.ok) {
    return coreValidated;
  }
  const rodataValidated = validateLinuxByteArray(rodataInput, "rodata-invalid-byte", "rodataBytes");
  if (!rodataValidated.ok) {
    return rodataValidated;
  }
  const coreBuf = coreValidated.bytes;
  const rodataBuf = rodataValidated.bytes;

  // Enforce hard audited shim ceilings before stamping.
  const shimStats = measureLinuxX64ShimStats();
  if (shimStats.maxThunkBytes > MAX_AUDITED_THUNK_BYTES || shimStats.totalAuditedBytes > MAX_TOTAL_AUDITED_SHIM_BYTES) {
    return fail(
      "shim-budget-exceeded",
      0,
      `Linux x86-64 shim exceeds audited byte ceiling (total=${String(shimStats.totalAuditedBytes)}, maxThunk=${String(shimStats.maxThunkBytes)})`,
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
  // When host_dir_close (slot 17) is enabled, it tail-jumps to host_close (slot 3), so keep slot 3 thunk body stamped.
  const needThunkBody = new Set<number>(enabledSlots);
  if (enabledSlots.has(17)) needThunkBody.add(3);

  const verifyOpts = {
    isa: "x86_64" as const,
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

  const cpuGateBytes = parseLinuxX64CpuGateBytes(requestedCpuLevel);
  const entryVa = cpuGateBytes !== null ? LINUX_X64_CPU_GATE_VA : 0x1000;
  const stackReserveBytes =
    maxStackBytes > MAX_PORTABLE_STACK_BYTES
      ? Math.ceil((coreRes.maxStackBytes + 0x10000) / 0x10000) * 0x10000
      : 0;

  // Construct the ELF64 PIE image by stamping verbatim shim/gate/trampoline/core/rodata bytes only.
  const image = new Uint8Array(fileBytes);
  const hdrBytes = buildLinuxX64ElfHeader(isLarge, entryVa, stackReserveBytes);
  image.set(hdrBytes, 0);
  // 0x1000..rodataVa: fill entire RX region with 0xCC trap padding first.
  image.fill(0xcc, 0x1000, rodataVa);

  // Stamp startup, helpers, and enabled slot thunks verbatim (disabled thunks stay 0xCC).
  const shimChunks = linuxX64ShimChunksForLayout(isLarge);
  for (let i = 0; i < shimChunks.length; i++) {
    const chunk = shimChunks[i]!;
    if (chunk.slotIndex >= 0 && !needThunkBody.has(chunk.slotIndex)) {
      continue;
    }
    const chunkBytes = parseShimChunkBytes(chunk);
    for (let j = 0; j < chunkBytes.length; j++) {
      image[chunk.va + j] = chunkBytes[j]!;
    }
  }
  if (cpuGateBytes !== null) {
    for (let j = 0; j < cpuGateBytes.length; j++) {
      image[LINUX_X64_CPU_GATE_VA + j] = cpuGateBytes[j]!;
    }
  }

  // Stamp the 64-slot trampoline table (0x3C00..0x3FFF): enabled slots jump to thunk; disabled & reserved stay 0xCC.
  const disabledEntry = parseFixedHex("disabled-trampoline", LINUX_X64_DISABLED_TRAMPOLINE_HEX);
  for (let slot = 0; slot < HOST_ABI_SLOTS.length; slot++) {
    const slotVa = LINUX_X64_CORE_VA - 16 * (slot + 1);
    const entry = enabledSlots.has(slot)
      ? parseFixedHex(`trampoline-${String(slot)}`, LINUX_X64_ENABLED_TRAMPOLINES_HEX[slot]!)
      : disabledEntry;
    for (let j = 0; j < 16; j++) {
      image[slotVa + j] = entry[j]!;
    }
  }

  // Stamp core bytes verbatim at 0x4000.
  image.set(coreBuf, LINUX_X64_CORE_VA);

  // Stamp rodata bytes verbatim at rodataVa.
  if (rodataBuf.length > 0) {
    image.set(rodataBuf, rodataVa);
  }

  const coreSha = sha256Bytes(coreBuf);
  const rodataSha = sha256Bytes(rodataBuf);
  const subjectDigest = computeVerifiedSubjectDigest({
    isa: "x86_64",
    cpu_level: requestedCpuLevel,
    entry_mode: opts.entryMode ?? "core-program",
    core_sha256: coreSha,
    rodata_sha256: rodataSha,
    relative_layout_id: layoutRes.id,
    allowed_host_slots: slotRes.canonicalNames,
    max_stack_bytes: coreRes.maxStackBytes,
    host_abi_summary_digest: computeHostAbiSummaryDigest(),
    verifier_version: XPLAT_VERIFIER_VERSION,
  });

  const receipt: PortableReceipt = {
    schema: PORTABLE_RECEIPT_SCHEMA,
    target: "linux-x86_64",
    isa: "x86_64",
    verified_subject_digest: subjectDigest,
    core_sha256: coreSha,
    rodata_sha256: rodataSha,
    write_safety: "proved-in-bounds",
    load_safety: "proved-in-bounds",
    memory_spatial: "reads-and-stores",
    os_boundary: "host-table-only",
    launcher_policy: "not-run",
    template_digest: sha256Bytes(hdrBytes),
    shim_bundle_digest: computeLinuxX64ShimBundleDigest(isLarge, cpuGateBytes),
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

export type VerifyLinuxPortableResult =
  | { readonly ok: true; readonly receipt: PortableReceipt }
  | { readonly ok: false; readonly code: string; readonly offset: number; readonly message: string };

/**
 * Verifies a packed Linux x86-64 portable ELF64 PIE executable by exact byte-for-byte
 * re-derivation from `(coreBytes, rodataBytes, allowedHostSlots)`.
 */
export function verifyLinuxPortableElf(
  imageBytes: Uint8Array,
  opts: PackLinuxPortableOptions,
): VerifyLinuxPortableResult {
  const expected = packLinuxPortableElf(opts);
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
