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
} from "./host-abi.ts";
import {
  LINUX_ARM64_CORE_MAX_BYTES,
  LINUX_ARM64_CORE_VA,
  LINUX_ARM64_ELF_HEADER_HEX,
  LINUX_ARM64_ENABLED_TRAMPOLINES_HEX,
  LINUX_ARM64_FILE_BYTES,
  LINUX_ARM64_MAX_THUNK_BYTES,
  LINUX_ARM64_MAX_TOTAL_SHIM_BYTES,
  LINUX_ARM64_RODATA_MAX_BYTES,
  LINUX_ARM64_RODATA_VA,
  LINUX_ARM64_SHIM_CHUNKS,
  LINUX_ARM64_TRAMPOLINE_BASE,
  buildLinuxArm64TrampolineTable,
  measureLinuxArm64ShimStats,
  parseLinuxArm64ShimChunkBytes,
} from "./linux-arm64-shim.ts";
import {
  PORTABLE_RECEIPT_SCHEMA,
  computeVerifiedSubjectDigest,
  validatePortableReceipt,
  type CoreEntryMode,
  type PortableReceipt,
} from "./receipt.ts";
import { MAX_PORTABLE_STACK_BYTES, PORTABLE_LAYOUT_112K_V1 } from "./targets.ts";
import { verifyCore } from "./verify-core.ts";
import { verifyWriteSafety } from "./write-safety.ts";

export const LINUX_ARM64_VERIFIER_VERSION = "0.20.0-xplat-arm64";

export type PackLinuxArm64PortableOptions = {
  readonly coreBytes: readonly number[];
  readonly rodataBytes?: readonly number[];
  readonly allowedHostSlots: readonly string[];
  readonly entryMode?: CoreEntryMode;
  readonly maxStackBytes?: number;
  readonly cpuLevel?: string;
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

/** Computes the pinned template digest of the Linux AArch64 ELF64 header + 4 program headers. */
export function computeLinuxArm64TemplateDigest(): string {
  const hdr = new Uint8Array(parseFixedHex("linux-arm64-elf-header", LINUX_ARM64_ELF_HEADER_HEX));
  return sha256Bytes(hdr);
}

/** Computes the pinned shim bundle digest across all audited Linux AArch64 shim chunks & trampolines. */
export function computeLinuxArm64ShimBundleDigest(): string {
  const h = createHash("sha256");
  for (let i = 0; i < LINUX_ARM64_SHIM_CHUNKS.length; i++) {
    const c = LINUX_ARM64_SHIM_CHUNKS[i]!;
    h.update(`${c.name}@0x${c.va.toString(16)}:`, "utf8");
    h.update(new Uint8Array(parseLinuxArm64ShimChunkBytes(c)));
  }
  for (let i = 0; i < LINUX_ARM64_ENABLED_TRAMPOLINES_HEX.length; i++) {
    h.update(
      new Uint8Array(
        parseFixedHex(`arm64-trampoline-${String(i)}`, LINUX_ARM64_ENABLED_TRAMPOLINES_HEX[i]!),
      ),
    );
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
  if (opts.coreBytes.length > LINUX_ARM64_CORE_MAX_BYTES) {
    return fail(
      "core-too-large",
      0,
      `coreBytes (${String(opts.coreBytes.length)} B) exceeds ${String(LINUX_ARM64_CORE_MAX_BYTES)} B region`,
    );
  }
  if (rodataInput.length > LINUX_ARM64_RODATA_MAX_BYTES) {
    return fail(
      "rodata-too-large",
      0,
      `rodataBytes (${String(rodataInput.length)} B) exceeds ${String(LINUX_ARM64_RODATA_MAX_BYTES)} B region`,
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

  const requestedCpuLevel = opts.cpuLevel ?? "armv8.0-a";
  if (requestedCpuLevel !== "armv8.0-a") {
    return fail(
      "pack-cpu-level-unsupported",
      0,
      `Linux AArch64 v1 portable shim enforces armv8.0-a baseline (unsupported cpuLevel '${requestedCpuLevel}')`,
    );
  }

  const verifyOpts = {
    isa: "aarch64" as const,
    bytes: coreValidated.numbers,
    allowedHostSlots: opts.allowedHostSlots,
    entryMode: opts.entryMode ?? "core-program",
    maxStackBytes: opts.maxStackBytes ?? MAX_PORTABLE_STACK_BYTES,
    cpuLevel: requestedCpuLevel,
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

  // Construct the 112 KiB (0x1C000 B) ELF64 PIE image by stamping verbatim bytes only.
  const image = new Uint8Array(LINUX_ARM64_FILE_BYTES);
  const hdrBytes = parseFixedHex("linux-arm64-elf-header", LINUX_ARM64_ELF_HEADER_HEX);
  for (let i = 0; i < hdrBytes.length; i++) {
    image[i] = hdrBytes[i]!;
  }

  // Fill entire RX region (0x1000..0x17FFF) with AArch64 `brk #0` (0xD4200000) trap padding.
  const view = new DataView(image.buffer);
  for (let off = 0x1000; off < LINUX_ARM64_RODATA_VA; off += 4) {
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

  // Stamp the 64-slot trampoline table (0x3C00..0x3FFF).
  const trampTable = buildLinuxArm64TrampolineTable(enabledSlots);
  image.set(trampTable, LINUX_ARM64_TRAMPOLINE_BASE);

  // Stamp verified OS-free `arch-aarch64` core bytes verbatim at 0x4000.
  image.set(coreBuf, LINUX_ARM64_CORE_VA);

  // Stamp rodata bytes verbatim at 0x18000 (rest of 0x18000..0x1BFFF stays 0x00).
  if (rodataBuf.length > 0) {
    image.set(rodataBuf, LINUX_ARM64_RODATA_VA);
  }

  const coreSha = sha256Bytes(coreBuf);
  const rodataSha = sha256Bytes(rodataBuf);
  const subjectDigest = computeVerifiedSubjectDigest({
    isa: "aarch64",
    cpu_level: requestedCpuLevel,
    entry_mode: opts.entryMode ?? "core-program",
    core_sha256: coreSha,
    rodata_sha256: rodataSha,
    relative_layout_id: PORTABLE_LAYOUT_112K_V1,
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
    template_digest: computeLinuxArm64TemplateDigest(),
    shim_bundle_digest: computeLinuxArm64ShimBundleDigest(),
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
