/**
 * The whole-image ELF64 verifier.
 *
 * It reads an image's own bytes: the ELF header, the program headers, and the bytes of
 * every segment. It never shells out to `readelf`, never trusts a section name, and never
 * repairs what it reads. The policy it enforces is `docs/artifact-contract.md` §2:
 *
 *   - ELF64 little-endian x86_64, `ET_EXEC` or static PIE `ET_DYN`, with no interpreter,
 *     no dynamic section, and no relocations;
 *   - every `PT_LOAD` segment strictly `W^X`, readable, and page-aligned;
 *   - a non-executable `PT_GNU_STACK`;
 *   - `e_entry` at the pinned startup envelope, whose bytes are hashed and checked by SHA-256;
 *   - every executable byte covered by the envelope, an authored range, a catalog range,
 *     or `0xCC` padding, with no inline data in an executable segment;
 *   - a raw `syscall` only in the envelope or an audited catalog syscall primitive.
 *
 * Every check runs on numbers taken from the image, and every number is bounds-checked
 * before it is used. A malformed header is a refusal, never an exception.
 *
 * This module reads bytes only. It does not write an ELF file, build one from a
 * description, or assemble anything.
 */
import { createHash } from "node:crypto";

import { verifyAllocLiveness, type AllocLivenessSpan } from "./alloc-liveness.ts";
import {
  AARCH64_ARCH,
  DEFAULT_ARCH,
  X86_64_ARCH,
  firstNonTrapOffset,
  trapByteAt,
  type ArchDescriptor,
} from "../arch/descriptor.ts";
import { profileVerdictForArch } from "../arch/dispatch.ts";
import { createSpanDecodeMemo, decodeSpanMemoized, type SpanDecodeMemo } from "./span-decode-memo.ts";
import { certifyJumpTablesSelfContained } from "./bounds.ts";
import { toHex } from "./bytes.ts";
import {
  ARM64_FEAT_AES,
  ARM64_FEAT_CRC32,
  ARM64_FEAT_DOTPROD,
  ARM64_FEAT_LSE,
  ARM64_FEAT_PMULL,
  ARM64_FEAT_SHA1,
  ARM64_FEAT_SHA256,
  ARM64_FEAT_SVE,
  ARM64_FEAT_SVE2,
  X64_FEAT_ADX,
  X64_FEAT_AES,
  X64_FEAT_CX16,
  X64_FEAT_PCLMUL,
  X64_FEAT_SHA,
  X64_FEAT_V2,
  X64_FEAT_V3,
  X64_FEAT_V4,
  formatFeatureMask,
  isProjectSupportedProfile,
  lookupX64FormPolicy,
  maxCpuLevel,
  scanArm64RequiredFeatures,
  scanX64RequiredIsaBytes,
  x64LevelToFeatureMask,
  type CpuLevel,
} from "./isa-policy.ts";
import type { LeafProfile } from "./isa-profile.ts";
import { extractElfRoRegions, type JumpTableContext, type RoDataRegion } from "./jump-tables.ts";
import {
  auditedSyscallPrimitives,
  type AuditedSyscallEntry,
  type CatalogSnapshotRegistry,
} from "../catalog/place.ts";
import {
  ENVELOPE_PROVED_SYSCALLS,
  syscallPolicy,
  type ImageSpanKind,
  type SyscallPolicyEvaluator,
  type SyscallPolicyResult,
  type SyscallSite,
  type SyscallSpan,
} from "./syscalls.ts";
import { decodeArm64Leaf } from "./decode-arm64.ts";
import { decodeLeaf } from "./decode-x64.ts";
import {
  computeProvedCalleePreservedRegs,
  verifyNativeCloneCallSites,
  type CertifiedNativeJumpTable,
  type NativeCloneSpanRange,
  type NativeCloneSpanSummaryInput,
} from "./native-thread-entry.ts";

export {
  ENVELOPE_PROVED_SYSCALLS,
  type SyscallPolicyEvaluator,
  type SyscallPolicyResult,
  type SyscallSite,
  type SyscallSpan,
};

export const IMAGE_BASE: number = X86_64_ARCH.imageBase;
export const PAGE_BYTES: number = X86_64_ARCH.pageBytes;
export const MAX_IMAGE_BYTES: number = 1048576;
export const MAX_HARDENING_IMAGE_BYTES: number = 64 * 1024 * 1024;
export const MAX_BSS_BYTES: number = 256 * 1024 * 1024;
export const MAX_ELF_RANGES: number = 4096;
export const MAX_BSS_BYTES_USAGE: string =
  "--max-bss-bytes must be an integer between " + String(MAX_IMAGE_BYTES) + " and " + String(MAX_BSS_BYTES);
export const MAX_IMAGE_BYTES_USAGE: string =
  "--max-image-bytes must be an integer between " + String(MAX_IMAGE_BYTES) + " and " + String(MAX_HARDENING_IMAGE_BYTES);

/**
 * Parses an opt-in `--max-bss-bytes` CLI value (decimal or `0x`-prefixed hex) and enforces
 * `[MAX_IMAGE_BYTES, MAX_BSS_BYTES]`. Returns `null` on any invalid or out-of-range value.
 */
export function parseMaxBssBytes(raw: string): number | null {
  const hex = raw.startsWith("0x") || raw.startsWith("0X");
  const digits = hex ? raw.slice(2) : raw;
  if (digits.length === 0) return null;
  if (hex ? /^[0-9a-fA-F]+$/.test(digits) === false : /^[0-9]+$/.test(digits) === false) {
    return null;
  }
  const value = parseInt(digits, hex ? 16 : 10);
  if (!Number.isSafeInteger(value) || value < MAX_IMAGE_BYTES || value > MAX_BSS_BYTES) {
    return null;
  }
  return value;
}

/**
 * Parses an opt-in `--max-image-bytes` CLI value (decimal or `0x`-prefixed hex) and enforces
 * `[MAX_IMAGE_BYTES, MAX_HARDENING_IMAGE_BYTES]`. Returns `null` on any invalid or out-of-range value.
 */
export function parseMaxImageBytes(raw: string): number | null {
  const hex = raw.startsWith("0x") || raw.startsWith("0X");
  const digits = hex ? raw.slice(2) : raw;
  if (digits.length === 0) return null;
  if (hex ? /^[0-9a-fA-F]+$/.test(digits) === false : /^[0-9]+$/.test(digits) === false) {
    return null;
  }
  const value = parseInt(digits, hex ? 16 : 10);
  if (!Number.isSafeInteger(value) || value < MAX_IMAGE_BYTES || value > MAX_HARDENING_IMAGE_BYTES) {
    return null;
  }
  return value;
}

/**
 * Clamps an optional image byte bound to `[MAX_IMAGE_BYTES, MAX_HARDENING_IMAGE_BYTES]`.
 * Non-finite or omitted values fall back fail-closed to `MAX_IMAGE_BYTES` (1 MiB).
 */
export function normalizeMaxImageBytes(raw: number | undefined): number {
  if (raw === undefined || Number.isFinite(raw) === false) {
    return MAX_IMAGE_BYTES;
  }
  const floored = Math.floor(raw);
  if (floored < MAX_IMAGE_BYTES) return MAX_IMAGE_BYTES;
  if (floored > MAX_HARDENING_IMAGE_BYTES) return MAX_HARDENING_IMAGE_BYTES;
  return floored;
}

/** Every image is entered here, at the first byte of the pinned envelope. */
export const ENVELOPE_VA: number = X86_64_ARCH.envelopeVa;

/**
 * The v1 startup envelope, hand-authored machine code.
 *
 * It reads up to 4096 bytes from stdin into `0x402000`, calls the leaf at `0x401100` with
 * `rdi` = buffer and `rsi` = the byte count, prints `rax` as a signed decimal followed by
 * a newline, and exits through `exit_group(0)`. The digits are written downward from
 * `0x403800`, inside the read-write segment.
 */
export const ENVELOPE_HEX: string = X86_64_ARCH.envelopeHex;

export const ENVELOPE_SHA256: string = X86_64_ARCH.envelopeSha256;

/** Where the envelope calls the leaf. The envelope's `call rel32` is pinned to it. */
export const LEAF_VA: number = X86_64_ARCH.leafVa;

/** Image-relative entry address of the pinned static PIE (`ET_DYN`) startup envelope. */
export const PIE_ENVELOPE_VA: number = 0x1000;

/** Image-relative address where the static PIE envelope calls `leaf_main`. */
export const PIE_LEAF_VA: number = 0x1100;

/**
 * The v1 static PIE startup envelope, hand-authored position-independent machine code.
 *
 * Every buffer address is RIP-relative (`lea reg, [rip + disp32]`) and the leaf call is
 * relative (`call rel32`), so the image runs at any load base chosen by the kernel without
 * relocations. It reads up to 4096 bytes from stdin into `envelope + 0x1000` (`0x2000`),
 * calls the leaf at `envelope + 0x100` (`0x1100`) with `rdi` = buffer and `rsi` = byte count,
 * formats `rax` as a signed decimal downward from `envelope + 0x2800` (`0x3800`), writes it
 * to stdout, and exits through `exit_group(0)`.
 */
export const PIE_ENVELOPE_HEX: string =
  "31c0" +
  "31ff" +
  "488d35f50f0000" +
  "ba00100000" +
  "0f05" +
  "4889c6" +
  "4885c0" +
  "7902" +
  "31f6" +
  "488d3ddd0f0000" +
  "e8d8000000" +
  "4889c3" +
  "4531c0" +
  "4885db" +
  "7909" +
  "48f7db" +
  "41b801000000" +
  "488d3dbd270000" +
  "c6070a" +
  "4989fa" +
  "41b90a000000" +
  "4889d8" +
  "31d2" +
  "49f7f1" +
  "80c230" +
  "48ffcf" +
  "8817" +
  "4889c3" +
  "4885db" +
  "75e8" +
  "4585c0" +
  "7406" +
  "48ffcf" +
  "c6072d" +
  "4889fe" +
  "4c89d2" +
  "4829fa" +
  "48ffc2" +
  "bf01000000" +
  "b801000000" +
  "0f05" +
  "31ff" +
  "b8e7000000" +
  "0f05";

export const PIE_ENVELOPE_SHA256: string =
  "sha256:01c35801f39129af106085f2ad2340621e7f78ba070e221ddf9e021ac34d018e";

/** Image-relative entry address of the CET-hardened static PIE (`ET_DYN`) startup envelope. */
export const PIE_CET_ENVELOPE_VA: number = 0x2000;

/** Image-relative address where the CET-hardened static PIE envelope calls `leaf_main`. */
export const PIE_CET_LEAF_VA: number = 0x2100;

/**
 * The CET-hardened v1 static PIE startup envelope (151 bytes): begins with `endbr64`
 * (`f3 0f 1e fa`), sits at vaddr `0x2000` (after a 4 KiB guard gap above the header page),
 * reads stdin into `envelope + 0x2000` (`0x4000`, after a 4 KiB guard gap above the code page),
 * calls `leaf_main` at `envelope + 0x100` (`0x2100`), formats `rax` downward from `0x5800`,
 * writes stdout, and exits via `exit_group(0)`.
 */
export const PIE_CET_ENVELOPE_HEX: string =
  "f30f1efa" +
  "31c0" +
  "31ff" +
  "488d35f11f0000" +
  "ba00100000" +
  "0f05" +
  "4889c6" +
  "4885c0" +
  "7902" +
  "31f6" +
  "488d3dd91f0000" +
  "e8d4000000" +
  "4889c3" +
  "4531c0" +
  "4885db" +
  "7909" +
  "48f7db" +
  "41b801000000" +
  "488d3db9370000" +
  "c6070a" +
  "4989fa" +
  "41b90a000000" +
  "4889d8" +
  "31d2" +
  "49f7f1" +
  "80c230" +
  "48ffcf" +
  "8817" +
  "4889c3" +
  "4885db" +
  "75e8" +
  "4585c0" +
  "7406" +
  "48ffcf" +
  "c6072d" +
  "4889fe" +
  "4c89d2" +
  "4829fa" +
  "48ffc2" +
  "bf01000000" +
  "b801000000" +
  "0f05" +
  "31ff" +
  "b8e7000000" +
  "0f05";

export const PIE_CET_ENVELOPE_SHA256: string =
  "sha256:6e2f047b0780dcbfce2bf120f7ed40868669f12d227ae0705ac934929d5c37fb";

/**
 * Pinned static PIE startup envelope with an x86-64-v3 CPUID/OSXSAVE/XGETBV feature gate
 * (`elf64-pie-avx2`, 237 bytes at `0x1000`). Exits with status 126 when any x86-64-v3
 * feature (AVX2, BMI1, BMI2, LZCNT, OSXSAVE+YMM) is missing, otherwise runs the standard
 * PIE read/call-`leaf_main`/decimal-write/exit sequence.
 */
export const PIE_AVX2_ENVELOPE_HEX: string =
  "31c00fa283f8077245" +
  "b8010000000fa281e10112d81881f90112d8187530" +
  "31c90f01d083e00683f8067523" +
  "b80700000031c90fa281e32801000081fb28010000750c" +
  "b8010000800fa2f6c120750c" +
  "bf7e000000b8e70000000f05" +
  "31c031ff488d359b0f0000ba001000000f054889c64885c0790231f6" +
  "488d3d830f0000e87e000000" +
  "4889c34531c04885db790948f7db41b801000000488d3d63270000" +
  "c6070a4989fa41b90a0000004889d831d249f7f1" +
  "80c23048ffcf88174889c34885db75e84585c07406" +
  "48ffcfc6072d4889fe4c89d24829fa48ffc2" +
  "bf01000000b8010000000f0531ffb8e70000000f05";

export const PIE_AVX2_ENVELOPE_SHA256: string =
  "sha256:5f12865f721c1ab4d8de60316b93debf43071090c1908966390e3ebd89073636";

/**
 * CET-hardened x86-64-v3 CPUID/OSXSAVE/XGETBV static PIE startup envelope
 * (`elf64-pie-avx2-cet`, 241 bytes at `0x2000`, leading `endbr64`).
 */
export const PIE_AVX2_CET_ENVELOPE_HEX: string =
  "f30f1efa" +
  "31c00fa283f8077245" +
  "b8010000000fa281e10112d81881f90112d8187530" +
  "31c90f01d083e00683f8067523" +
  "b80700000031c90fa281e32801000081fb28010000750c" +
  "b8010000800fa2f6c120750c" +
  "bf7e000000b8e70000000f05" +
  "31c031ff488d35971f0000ba001000000f054889c64885c0790231f6" +
  "488d3d7f1f0000e87a000000" +
  "4889c34531c04885db790948f7db41b801000000488d3d5f370000" +
  "c6070a4989fa41b90a0000004889d831d249f7f1" +
  "80c23048ffcf88174889c34885db75e84585c07406" +
  "48ffcfc6072d4889fe4c89d24829fa48ffc2" +
  "bf01000000b8010000000f0531ffb8e70000000f05";

export const PIE_AVX2_CET_ENVELOPE_SHA256: string =
  "sha256:acff70f6e9a21e73d56c8619d2ccc04c3a3553791b1ef8abc7aef4a92c51104f";

/**
 * Pinned static PIE startup envelope with an x86-64-v4 CPUID/OSXSAVE/XGETBV feature gate
 * (`elf64-pie-avx512`, 235 bytes at `0x1000`). Exits with status 126 when any x86-64-v4
 * feature (AVX512F/DQ/CD/BW/VL, AVX2, BMI1, BMI2, LZCNT, OSXSAVE+opmask+YMM+ZMM) is missing,
 * otherwise runs the standard PIE read/call-`leaf_main`/decimal-write/exit sequence.
 */
export const PIE_AVX512_ENVELOPE_HEX: string =
  "31c00fa283f8077243" +
  "b8010000000fa281e10112d81881f90112d818752e" +
  "31c90f01d024e63ce67523" +
  "b80700000031c90fa281e3280103d081fb280103d0750c" +
  "b8010000800fa2f6c120750c" +
  "bf7e000000b8e70000000f05" +
  "31c031ff488d359d0f0000ba001000000f054889c64885c0790231f6" +
  "488d3d850f0000e880000000" +
  "4889c34531c04885db790948f7db41b801000000488d3d65270000" +
  "c6070a4989fa41b90a0000004889d831d249f7f1" +
  "80c23048ffcf88174889c34885db75e84585c07406" +
  "48ffcfc6072d4889fe4c89d24829fa48ffc2" +
  "bf01000000b8010000000f0531ffb8e70000000f05";

export const PIE_AVX512_ENVELOPE_SHA256: string =
  "sha256:9af830d2d0b167ce4093330bd202f42fa480aa8f4c9aded0d940fabfe6ad1b9e";

/**
 * CET-hardened x86-64-v4 CPUID/OSXSAVE/XGETBV static PIE startup envelope
 * (`elf64-pie-avx512-cet`, 239 bytes at `0x2000`, leading `endbr64`).
 */
export const PIE_AVX512_CET_ENVELOPE_HEX: string =
  "f30f1efa" +
  "31c00fa283f8077243" +
  "b8010000000fa281e10112d81881f90112d818752e" +
  "31c90f01d024e63ce67523" +
  "b80700000031c90fa281e3280103d081fb280103d0750c" +
  "b8010000800fa2f6c120750c" +
  "bf7e000000b8e70000000f05" +
  "31c031ff488d35991f0000ba001000000f054889c64885c0790231f6" +
  "488d3d811f0000e87c000000" +
  "4889c34531c04885db790948f7db41b801000000488d3d61370000" +
  "c6070a4989fa41b90a0000004889d831d249f7f1" +
  "80c23048ffcf88174889c34885db75e84585c07406" +
  "48ffcfc6072d4889fe4c89d24829fa48ffc2" +
  "bf01000000b8010000000f0531ffb8e70000000f05";

export const PIE_AVX512_CET_ENVELOPE_SHA256: string =
  "sha256:fce1c1d372d48c978ba9ebbebbd70424dae3b004215ccdae378aeb764ffd7bfe";

/**
 * Pinned standalone ELF startup CPUID/OSXSAVE/XGETBV feature gates (`layout: "standalone"`).
 * When placed verbatim at `e_entry`, each gate checks all required ISA features and exits
 * via `exit_group(126)` if any feature is missing, jumping directly to `e_entry + gate.length`
 * when all checks succeed.
 */
export const STANDALONE_CPU_GATE_AVX2_HEX: string =
  "31c00fa283f8077245" +
  "b8010000000fa281e10112d81881f90112d8187530" +
  "31c90f01d083e00683f8067523" +
  "b80700000031c90fa281e32801000081fb28010000750c" +
  "b8010000800fa2f6c120750c" +
  "bf7e000000b8e70000000f05";

export const STANDALONE_CPU_GATE_AVX2_CET_HEX: string = "f30f1efa" + STANDALONE_CPU_GATE_AVX2_HEX;

export const STANDALONE_CPU_GATE_AVX512_HEX: string =
  "31c00fa283f8077243" +
  "b8010000000fa281e10112d81881f90112d818752e" +
  "31c90f01d024e63ce67523" +
  "b80700000031c90fa281e3280103d081fb280103d0750c" +
  "b8010000800fa2f6c120750c" +
  "bf7e000000b8e70000000f05";

export const STANDALONE_CPU_GATE_AVX512_CET_HEX: string = "f30f1efa" + STANDALONE_CPU_GATE_AVX512_HEX;

/**
 * Pinned standalone x86-64-v2 CPUID startup gate (76 bytes; 80 bytes with `endbr64`).
 * Checks CPUID(0) >= 1, CPUID(1).ECX (SSE3|SSSE3|CX16|SSE4.1|SSE4.2|POPCNT = 0x00982201),
 * CPUID(1).EDX (CMOV = 0x00008000), CPUID(0x80000000) >= 0x80000001, and
 * CPUID(0x80000001).ECX (LAHF_LM = 0x01). Exits 126 via `exit_group` on any mismatch.
 */
export const STANDALONE_CPU_GATE_V2_HEX: string =
  "31c00fa283f8017237" +
  "b8010000000fa281e10122980081f9012298007522" +
  "f7c200800000741a" +
  "b8000000800fa23d01000080720c" +
  "b8010000800fa2f6c101750c" +
  "bf7e000000b8e70000000f05";

export const STANDALONE_CPU_GATE_V2_CET_HEX: string = "f30f1efa" + STANDALONE_CPU_GATE_V2_HEX;

/**
 * Pinned standalone x86-64-v2 + AES-NI + PCLMULQDQ CPUID startup gate (76 bytes; 80 with `endbr64`).
 * Checks CPUID(1).ECX mask 0x02982203 (v2 | AES[25] | PCLMULQDQ[1]) plus CMOV and LAHF_LM.
 */
export const STANDALONE_CPU_GATE_AES_HEX: string =
  "31c00fa283f8017237" +
  "b8010000000fa281e10322980281f9032298027522" +
  "f7c200800000741a" +
  "b8000000800fa23d01000080720c" +
  "b8010000800fa2f6c101750c" +
  "bf7e000000b8e70000000f05";

export const STANDALONE_CPU_GATE_AES_CET_HEX: string = "f30f1efa" + STANDALONE_CPU_GATE_AES_HEX;

/**
 * Pinned standalone x86-64-v2 + SHA-NI CPUID startup gate (99 bytes; 103 with `endbr64`).
 * Checks CPUID(0) >= 7, v2 bits, CPUID(7,0).EBX[29] (SHA = 0x20000000), and LAHF_LM.
 */
export const STANDALONE_CPU_GATE_SHA_HEX: string =
  "31c00fa283f807724e" +
  "b8010000000fa281e10122980081f9012298007539" +
  "f7c2008000007431" +
  "b80700000031c90fa281e30000002081fb00000020751a" +
  "b8000000800fa23d01000080720c" +
  "b8010000800fa2f6c101750c" +
  "bf7e000000b8e70000000f05";

export const STANDALONE_CPU_GATE_SHA_CET_HEX: string = "f30f1efa" + STANDALONE_CPU_GATE_SHA_HEX;

/**
 * Pinned standalone x86-64-v2 + AES + PCLMUL + SHA + ADX CPUID startup gate (99 bytes; 103 with `endbr64`).
 * Checks CPUID(0) >= 7, CPUID(1).ECX 0x02982203, CMOV, CPUID(7,0).EBX 0x20080000 (SHA|ADX), and LAHF_LM.
 */
export const STANDALONE_CPU_GATE_CRYPTO_HEX: string =
  "31c00fa283f807724e" +
  "b8010000000fa281e10322980281f9032298027539" +
  "f7c2008000007431" +
  "b80700000031c90fa281e30000082081fb00000820751a" +
  "b8000000800fa23d01000080720c" +
  "b8010000800fa2f6c101750c" +
  "bf7e000000b8e70000000f05";

export const STANDALONE_CPU_GATE_CRYPTO_CET_HEX: string = "f30f1efa" + STANDALONE_CPU_GATE_CRYPTO_HEX;

/**
 * Common 56-byte Linux AArch64 `_start` `auxv` walker (`AT_HWCAP` -> `x12`, `AT_HWCAP2` -> `x13`),
 * preserving `sp` and all callee-saved registers. Shared prefix for standalone AArch64 CPU gates.
 */
const STANDALONE_ARM64_AUXV_PREFIX_HEX: string =
  "e90340f9ea6f298b4a4100914b8540f8ebffffb50c0080d20d0080d2" +
  "4e3dc1a8ce0000b4df4100f1ec018c9adf6900f1ed018d9afaffff17";

/** Common 24-byte AArch64 HWCAP check tail (`and x15, x12, x14; cmp x15, x14; b.eq +16; exit_group(126)`). */
const STANDALONE_ARM64_HWCAP_TAIL_HEX: string =
  "8f010e8aff010eeb80000054c00f80d2c80b80d2010000d4";

/** Pinned standalone AArch64 `HWCAP_CRC32` (1<<7) startup gate (84 bytes; 88 with `bti c`). */
export const STANDALONE_CPU_GATE_ARM64_CRC32_HEX: string =
  STANDALONE_ARM64_AUXV_PREFIX_HEX + "0e1080d2" + STANDALONE_ARM64_HWCAP_TAIL_HEX;
export const STANDALONE_CPU_GATE_ARM64_CRC32_BTI_HEX: string = "5f2403d5" + STANDALONE_CPU_GATE_ARM64_CRC32_HEX;

/** Pinned standalone AArch64 `HWCAP_ATOMICS` / LSE (1<<8) startup gate (84 bytes; 88 with `bti c`). */
export const STANDALONE_CPU_GATE_ARM64_LSE_HEX: string =
  STANDALONE_ARM64_AUXV_PREFIX_HEX + "0e2080d2" + STANDALONE_ARM64_HWCAP_TAIL_HEX;
export const STANDALONE_CPU_GATE_ARM64_LSE_BTI_HEX: string = "5f2403d5" + STANDALONE_CPU_GATE_ARM64_LSE_HEX;

/** Pinned standalone AArch64 `HWCAP_AES | HWCAP_PMULL` (0x0018) startup gate (84 bytes; 88 with `bti c`). */
export const STANDALONE_CPU_GATE_ARM64_AES_HEX: string =
  STANDALONE_ARM64_AUXV_PREFIX_HEX + "0e0380d2" + STANDALONE_ARM64_HWCAP_TAIL_HEX;
export const STANDALONE_CPU_GATE_ARM64_AES_BTI_HEX: string = "5f2403d5" + STANDALONE_CPU_GATE_ARM64_AES_HEX;

/** Pinned standalone AArch64 `HWCAP_SHA1 | HWCAP_SHA2` (0x0060) startup gate (84 bytes; 88 with `bti c`). */
export const STANDALONE_CPU_GATE_ARM64_SHA_HEX: string =
  STANDALONE_ARM64_AUXV_PREFIX_HEX + "0e0c80d2" + STANDALONE_ARM64_HWCAP_TAIL_HEX;
export const STANDALONE_CPU_GATE_ARM64_SHA_BTI_HEX: string = "5f2403d5" + STANDALONE_CPU_GATE_ARM64_SHA_HEX;

/** Pinned standalone AArch64 crypto+CRC32+LSE (`0x01f8`) startup gate (84 bytes; 88 with `bti c`). */
export const STANDALONE_CPU_GATE_ARM64_CRYPTO_HEX: string =
  STANDALONE_ARM64_AUXV_PREFIX_HEX + "0e3f80d2" + STANDALONE_ARM64_HWCAP_TAIL_HEX;
export const STANDALONE_CPU_GATE_ARM64_CRYPTO_BTI_HEX: string = "5f2403d5" + STANDALONE_CPU_GATE_ARM64_CRYPTO_HEX;

/** Pinned standalone AArch64 `HWCAP_ASIMDDP` / DotProd (1<<20) startup gate (84 bytes; 88 with `bti c`). */
export const STANDALONE_CPU_GATE_ARM64_DOTPROD_HEX: string =
  STANDALONE_ARM64_AUXV_PREFIX_HEX + "0e02a0d2" + STANDALONE_ARM64_HWCAP_TAIL_HEX;
export const STANDALONE_CPU_GATE_ARM64_DOTPROD_BTI_HEX: string = "5f2403d5" + STANDALONE_CPU_GATE_ARM64_DOTPROD_HEX;

/**
 * Virtual address of the pinned v1 Linux AArch64 static PIE startup envelope (`ET_DYN`).
 * The same position-independent 160-byte envelope also runs verbatim at `0x401000` in
 * `ET_EXEC` images, using only PC-relative `adr` and `bl` with zero relocations.
 */
export const ARM64_PIE_ENVELOPE_VA: number = 0x1000;
export const ARM64_PIE_ENVELOPE_HEX: string = AARCH64_ARCH.envelopeHex;
export const ARM64_PIE_ENVELOPE_SHA256: string = AARCH64_ARCH.envelopeSha256;

/**
 * Image-relative entry address of the BTI/PAC-hardened Linux AArch64 static PIE (`ET_DYN`)
 * startup envelope (164 bytes at `0x20000`, after a 64 KiB guard gap above the header segment).
 * Begins with `bti c` (`5f 24 03 d5`), reads stdin into `envelope + 0x20000` (`0x40000`, after
 * a 64 KiB guard gap above the code segment), calls `leaf_main` at `envelope + 0x100`
 * (`0x20100`), formats `x0` as signed decimal downward from `0x41800`, writes stdout, and
 * exits via `exit_group(0)`.
 */
export const ARM64_PIE_BTI_ENVELOPE_VA: number = 0x20000;
export const ARM64_PIE_BTI_LEAF_VA: number = 0x20100;
export const ARM64_PIE_BTI_ENVELOPE_HEX: string =
  "5f2403d5" +
  "000080d2" +
  "c1ff0f10" +
  "020082d2" +
  "e80780d2" +
  "010000d4" +
  "e10300aa" +
  "1f0000f1" +
  "4a000054" +
  "010080d2" +
  "c0fe0f10" +
  "35000094" +
  "f30300aa" +
  "140080d2" +
  "7f0200f1" +
  "6a000054" +
  "f30313cb" +
  "340080d2" +
  "d5bd1010" +
  "49018052" +
  "a9020039" +
  "f60315aa" +
  "4a0180d2" +
  "6b0aca9a" +
  "6ccd0a9b" +
  "8cc10011" +
  "acfe1f38" +
  "f3030baa" +
  "73ffffb5" +
  "740000b4" +
  "a9058052" +
  "a9fe1f38" +
  "200080d2" +
  "e10315aa" +
  "c20215cb" +
  "42040091" +
  "080880d2" +
  "010000d4" +
  "000080d2" +
  "c80b80d2" +
  "010000d4";
export const ARM64_PIE_BTI_ENVELOPE_SHA256: string =
  "sha256:f87b0eebc7fc56c338b3b10c9fddc2086b54fb5b426cbfca2ba47bdf571775d7";

/**
 * Virtual address of the 16-byte pinned read-only feature-gate descriptor in all four
 * table-driven gated PIE startup envelopes:
 *   - `+0x00` (u64 LE): `required_features_mask` (`X64_FEAT_*` or `ARM64_FEAT_*`)
 *   - `+0x08` (u64 LE): `proved_sve_vl_mask` on AArch64 (bit `k-1` => `VL = 128*k` bits); `0` on x86-64.
 */
export const GATED_ENVELOPE_DESCRIPTOR_VA: number = 0x0f00;

/**
 * Pinned table-driven static PIE startup envelope (`elf64-pie-gated`, 526 bytes at `0x1000`,
 * `leaf_main` at `0x1300`). Reads `required_features_mask` from `.rodata` at `0x0f00`,
 * checks every CPUID bit plus mandatory `XGETBV(0)` (`0x06` for AVX/v3, `0xe6` for AVX-512),
 * and exits `126` if any required feature is missing.
 */
export const PIE_GATED_ENVELOPE_HEX: string =
  "4c8b1df9feffff4531d24531ed31c00fa24189c44183fc010f8246010000" +
  "b8010000000fa24189c84189d1" +
  "410fbae00d73074181ca00080000410fbae01973044183ca10410fbae00173044183ca20" +
  "4489c025012298003d01229800750b410fbae10f73044183ca01" +
  "410fbae01b730831c90f01d04189c5" +
  "b8000000800fa23d010000804531c9720ab8010000800fa24189c9" +
  "41f6c10175044183e2fe" +
  "4183fc070f82bd000000b80700000031c90fa2" +
  "0fbae31373044183ca080fbae31d73044183ca400fbae30073074181ca00100000" +
  "41f6c20174324489e883e00683f80675274489c025001040383d001040387518" +
  "89d825280100003d28010000750a41f6c12074044183ca02" +
  "4489e825e60000003de6000000754c41f6c202741289d825000003d03d000003d075044183ca04" +
  "0fbae10b73074181ca800000000fbae10173074181ca00010000" +
  "0fbae10e73074181ca000200000fbae10c73074181ca00040000" +
  "4c89d84c21d04c39d8740cbf7e000000b8e70000000f05" +
  "31c031ff488d357a0e0000ba001000000f054889c64885c0790231f6" +
  "488d3d620e0000e85d010000" +
  "4889c34531c04885db790948f7db41b801000000488d3d42260000" +
  "c6070a4989fa41b90a0000004889d831d249f7f1" +
  "80c23048ffcf88174889c34885db75e84585c07406" +
  "48ffcfc6072d4889fe4c89d24829fa48ffc2" +
  "bf01000000b8010000000f0531ffb8e70000000f05";
export const PIE_GATED_ENVELOPE_SHA256: string =
  "sha256:b88143e5f59f879c0acce58ee8dbc42e46e88a7d2011874f37fa227d855c0da3";

/**
 * CET-hardened table-driven static PIE startup envelope (`elf64-pie-gated-cet`, 530 bytes
 * at `0x2000`, leading `endbr64`, `leaf_main` at `0x2300`, `.rodata` descriptor at `0x0f00`).
 */
export const PIE_GATED_CET_ENVELOPE_HEX: string =
  "f30f1efa" +
  "4c8b1df5eeffff4531d24531ed31c00fa24189c44183fc010f8246010000" +
  "b8010000000fa24189c84189d1" +
  "410fbae00d73074181ca00080000410fbae01973044183ca10410fbae00173044183ca20" +
  "4489c025012298003d01229800750b410fbae10f73044183ca01" +
  "410fbae01b730831c90f01d04189c5" +
  "b8000000800fa23d010000804531c9720ab8010000800fa24189c9" +
  "41f6c10175044183e2fe" +
  "4183fc070f82bd000000b80700000031c90fa2" +
  "0fbae31373044183ca080fbae31d73044183ca400fbae30073074181ca00100000" +
  "41f6c20174324489e883e00683f80675274489c025001040383d001040387518" +
  "89d825280100003d28010000750a41f6c12074044183ca02" +
  "4489e825e60000003de6000000754c41f6c202741289d825000003d03d000003d075044183ca04" +
  "0fbae10b73074181ca800000000fbae10173074181ca00010000" +
  "0fbae10e73074181ca000200000fbae10c73074181ca00040000" +
  "4c89d84c21d04c39d8740cbf7e000000b8e70000000f05" +
  "31c031ff488d35761e0000ba001000000f054889c64885c0790231f6" +
  "488d3d5e1e0000e859010000" +
  "4889c34531c04885db790948f7db41b801000000488d3d3e360000" +
  "c6070a4989fa41b90a0000004889d831d249f7f1" +
  "80c23048ffcf88174889c34885db75e84585c07406" +
  "48ffcfc6072d4889fe4c89d24829fa48ffc2" +
  "bf01000000b8010000000f0531ffb8e70000000f05";
export const PIE_GATED_CET_ENVELOPE_SHA256: string =
  "sha256:e049f6202dcb8bd47b258dc5cd7e37f7fe76c5a198fdc736c35b76c04a06aed8";

/**
 * Pinned table-driven Linux AArch64 static PIE startup envelope (`elf64-pie-gated-arm64`,
 * 400 bytes at `0x1000`, `leaf_main` at `0x1200`). Walks Linux `auxv` (`AT_HWCAP`/`AT_HWCAP2`),
 * checks pinned `.rodata` `required_features_mask` (`0x0f00`) and mandatory SVE `rdvl` against
 * `proved_sve_vl_mask` (`0x0f08`), and exits `126` on any mismatch.
 */
export const ARM64_PIE_GATED_ENVELOPE_HEX: string =
  "e90340f9ea63298b4a4100914b8540f8ebffffb50c0080d20d0080d2" +
  "4e3dc1a8ce0000b4df4100f1ec018c9adf6900f1ed018d9afaffff17" +
  "0e0080d2" +
  "4c000836ce0140b24c001836ce017fb24c002036ce017eb24c002836ce017db2" +
  "4c003036ce017cb24c003836ce017bb24c004036ce017ab24c005036ce0179b2" +
  "4c00a036ce0178b24c00b036ce0177b24d007036ce0176b24d006836ce0175b2" +
  "4d000836ce0174b2" +
  "e9fffff029013c912f4140a9c9010f8a3f010feb61010054" +
  "094082d2ff0109ea600100543150bf0431fe44d3310600d1290080d22921d19a1f0209ea81000054" +
  "c00f80d2c80b80d2010000d4" +
  "000080d261780010020082d2e80780d2010000d4e10300aa1f0000f14a000054010080d2" +
  "607700103a000094f30300aa140080d27f0200f16a000054f30313cb340080d275360110" +
  "49018052a9020039f60315aa4a0180d26b0aca9a6ccd0a9b8cc10011acfe1f38f3030baa" +
  "73ffffb5740000b4a9058052a9fe1f38200080d2e10315aac20215cb42040091080880d2" +
  "010000d4000080d2c80b80d2010000d4";
export const ARM64_PIE_GATED_ENVELOPE_SHA256: string =
  "sha256:830de246c939a0e35d19e8b8edf2ad3f7c11a9f06f95838838cde19043b861d2";

/**
 * BTI-hardened table-driven Linux AArch64 static PIE startup envelope
 * (`elf64-pie-bti-gated-arm64`, 404 bytes at `0x20000`, leading `bti c`,
 * `leaf_main` at `0x20200`, `.rodata` descriptor at `0x0f00`).
 */
export const ARM64_PIE_BTI_GATED_ENVELOPE_HEX: string =
  "5f2403d5" +
  "e90340f9ea63298b4a4100914b8540f8ebffffb50c0080d20d0080d2" +
  "4e3dc1a8ce0000b4df4100f1ec018c9adf6900f1ed018d9afaffff17" +
  "0e0080d2" +
  "4c000836ce0140b24c001836ce017fb24c002036ce017eb24c002836ce017db2" +
  "4c003036ce017cb24c003836ce017bb24c004036ce017ab24c005036ce0179b2" +
  "4c00a036ce0178b24c00b036ce0177b24d007036ce0176b24d006836ce0175b2" +
  "4d000836ce0174b2" +
  "09ffff9029013c912f4140a9c9010f8a3f010feb61010054" +
  "094082d2ff0109ea600100543150bf0431fe44d3310600d1290080d22921d19a1f0209ea81000054" +
  "c00f80d2c80b80d2010000d4" +
  "000080d241f80f10020082d2e80780d2010000d4e10300aa1f0000f14a000054010080d2" +
  "40f70f1039000094f30300aa140080d27f0200f16a000054f30313cb340080d255b61010" +
  "49018052a9020039f60315aa4a0180d26b0aca9a6ccd0a9b8cc10011acfe1f38f3030baa" +
  "73ffffb5740000b4a9058052a9fe1f38200080d2e10315aac20215cb42040091080880d2" +
  "010000d4000080d2c80b80d2010000d4";
export const ARM64_PIE_BTI_GATED_ENVELOPE_SHA256: string =
  "sha256:354e2d4e4b2c953b77780990f43ee7f4a2b6ca35484ed43379c91ea710704ce9";

/** Sentinel recorded on raw-range project receipts that carry no ELF64 startup envelope. */
export const NONE_ENVELOPE_DIGEST: string = "none:unpinned";

const NT_GNU_PROPERTY_TYPE_0: number = 5;
const GNU_PROPERTY_AARCH64_FEATURE_1_AND: number = 0xc0000000;
const GNU_PROPERTY_AARCH64_FEATURE_1_BTI: number = 0x1;
const GNU_PROPERTY_AARCH64_FEATURE_1_PAC: number = 0x2;
const GNU_PROPERTY_X86_FEATURE_1_AND: number = 0xc0000002;
const GNU_PROPERTY_X86_FEATURE_1_IBT: number = 0x1;
const GNU_PROPERTY_X86_FEATURE_1_SHSTK: number = 0x2;
const GNU_PROPERTY_X86_ISA_1_NEEDED: number = 0xc0008002;
const GNU_PROPERTY_X86_ISA_1_V2: number = 0x2;
const GNU_PROPERTY_X86_ISA_1_V3: number = 0x4;
const GNU_PROPERTY_X86_ISA_1_V4: number = 0x8;
const ARM64_GUARD_GAP_BYTES: number = 0x10000;

const ELF_HEADER_BYTES: number = 64;
const PROGRAM_HEADER_BYTES: number = 56;
const SECTION_HEADER_BYTES: number = 64;
const MAX_PROGRAM_HEADERS: number = 64;
export const MAX_SECTION_HEADERS: number = 4096;

const ET_EXEC: number = 2;
const ET_DYN: number = 3;

const PT_LOAD: number = 1;
const PT_DYNAMIC: number = 2;
const PT_INTERP: number = 3;
const PT_NOTE: number = 4;
const PT_PHDR: number = 6;
const PT_TLS: number = 7;
const PT_GNU_STACK: number = 0x6474e551;
const PT_GNU_RELRO: number = 0x6474e552;
const PT_GNU_PROPERTY: number = 0x6474e553;

const PF_X: number = 1;
const PF_W: number = 2;
const PF_R: number = 4;

const SHT_RELA: number = 4;
const SHT_DYNAMIC: number = 6;
const SHT_NOBITS: number = 8;
const SHT_REL: number = 9;

/** One model-authored range the project declares inside the executable segment. */
export type AuthoredRange = {
  range_id: string;
  file_offset: number;
  capacity: number;
  used_length: number;
  allowed_edges: readonly number[];
};

/** One catalog bundle placed into the executable segment. */
export type CatalogRange = {
  range_id: string;
  file_offset: number;
  capacity: number;
  used_length: number;
  /** The bundle contract's `verification_mode`. */
  verification_mode: string;
  /** The bundle contract's `memory.side_effect_class`. */
  side_effect_class: string;
};

/** One declared non-executable data range (ELF header, rodata, etc.) proven outside all PF_X segments. */
export type DataRange = {
  range_id: string;
  file_offset: number;
  capacity: number;
  used_length: number;
};

export type ElfLayout = "envelope" | "standalone" | "hardening";
export type ElfCetPolicy = "optional" | "required";

export type ElfVerifyOptions = {
  ranges?: readonly AuthoredRange[];
  catalog?: readonly CatalogRange[];
  /** Declared non-executable data ranges that must lie strictly outside every executable PT_LOAD page. */
  dataRanges?: readonly DataRange[];
  /**
   * `envelope` (default) requires the pinned v1 startup envelope (`ENVELOPE_VA` for `ET_EXEC`,
   * `PIE_ENVELOPE_VA` or `PIE_CET_ENVELOPE_VA` for static PIE `ET_DYN`) and `e_entry` at that
   * envelope. `standalone` allows whole programs without that envelope; `e_entry` must then
   * land at offset 0 of a declared authored or catalog range.
   */
  layout?: ElfLayout;
  /**
   * Optional syscall policy evaluator hook run across the verified executable spans. Defaults
   * to `syscallPolicy` so downstream policy layers (such as derived seccomp-bpf) can inspect
   * or tighten the same spans without duplicating ELF parsing.
   */
  syscallPolicy?: SyscallPolicyEvaluator;
  /** Target Linux architecture descriptor; defaults to `DEFAULT_ARCH` (`linux-x86_64`). */
  arch?: ArchDescriptor;
  /** Optional ISA profile enforced across authored and non-audited catalog spans. */
  profile?: LeafProfile;
  /**
   * Catalog range ids whose bytes the caller has checked against the bundle their placement
   * record names. Those bytes are the shipped, statically verified bundle's, not bytes a
   * project wrote, so the syscall policy trusts their stack discipline the way it trusts an
   * audited primitive's.
   */
  pinnedCatalog?: readonly string[];
  /** True when the ELF passes through a pinned CPUID-checking envelope for x86-64-v2/v3. */
  hasCpuGate?: boolean;
  /**
   * Maximum zero-filled BSS tail (`p_memsz - p_filesz`) allowed for a non-executable `PT_LOAD`
   * segment. Defaults to `MAX_IMAGE_BYTES` and is clamped at `MAX_BSS_BYTES`.
   */
  maxBssBytes?: number;
  /**
   * Maximum ELF64 image size in bytes (`[MAX_IMAGE_BYTES, MAX_HARDENING_IMAGE_BYTES]`).
   * Defaults to `MAX_IMAGE_BYTES` (1 MiB).
   */
  maxImageBytes?: number;
  /** When true, every pair of adjacent `PT_LOAD` segments must leave at least one unmapped guard page between them. */
  requireGuardGaps?: boolean;
  /**
   * `optional` (default) parses and validates `PT_GNU_PROPERTY` when present and records CET
   * facts. `required` refuses images lacking `IBT | SHSTK` properties, `endbr64` at `e_entry`
   * and all declared `indirectTargets`, or containing stray interior `endbr64` instructions.
   */
  cet?: ElfCetPolicy;
  /**
   * AArch64 BTI/PAC hardening policy (`optional` default). `required` refuses `EM_AARCH64` images
   * lacking `GNU_PROPERTY_AARCH64_FEATURE_1_AND` (`BTI | PAC`), lacking a valid call landing pad
   * (`bti c`/`bti jc`/`paciasp`/`pacibsp`) at `e_entry` and all `indirectTargets`, or containing
   * undeclared interior `bti` instructions.
   */
  btiPac?: ElfCetPolicy;
  /** Virtual addresses of declared indirect branch/call targets checked for `endbr64` (x86-64) or `bti` (AArch64). */
  indirectTargets?: readonly number[];
  /**
   * Optional per-project syscall allowlist declared in `project.json` (`allowed_syscalls`).
   * When non-empty, authored ranges may issue `syscall` / `svc #0` only when every site is
   * a decoded syscall instruction with a statically proved constant syscall number in this list.
   */
  allowedSyscalls?: readonly string[];
  /** Optional per-invocation immutable catalog snapshot registry. */
  catalogRegistry?: CatalogSnapshotRegistry;
  /** Optional lazy, digest-verified per-span decode memo shared with `verifyProject`. */
  decodeMemo?: SpanDecodeMemo;
  /**
   * Opt-in scoped mapping-liveness pass (`src/verify/alloc-liveness.ts`) for single-threaded
   * images using audited `catalog/sys/mmap*` and `catalog/sys/munmap` primitives.
   */
  checkAllocLiveness?: boolean;
  /**
   * Opt-in static `clone` / `spawn_worker` worker-entry and stack-bounds pass
   * (`src/verify/native-thread-entry.ts`). When omitted or `false`, default `syscallPolicy` stays
   * fail-closed on `syscall:clone` and any `clone` site surviving a custom policy or allowlist is
   * still refused unless covered by digest-audited `spawn_worker` verification.
   */
  checkNativeThreadEntry?: boolean;
  /**
   * Optional set of authored span IDs whose stack balance and return-slot disjointness were
   * already statically proved by `verifyLeaf`/`bounds.ts` with zero waivers and stack-disjoint
   * callers. Forwarded to `syscallPolicy` so returning spans writing to verified non-stack
   * buffers do not require re-proving region disjointness from unconstrained caller GPRs.
   */
  verifiedReturnSafeSpans?: ReadonlySet<string>;
};

export type SegmentFacts = {
  index: number;
  type: number;
  flags: number;
  perms: string;
  file_offset: number;
  vaddr: number;
  file_size: number;
  memory_size: number;
  align: number;
};

export type RegionFacts = {
  range_id: string;
  kind: ImageSpanKind;
  file_offset: number;
  vaddr: number;
  capacity: number;
  used_length: number;
  bytes: number;
  sha256: string;
  audited: boolean;
};

export type EnvelopeFacts = {
  vaddr: number;
  file_offset: number;
  bytes: number;
  sha256: string;
};

export type ElfHardeningFacts = {
  wx: boolean;
  nx_stack: boolean;
  guard_gaps: boolean;
  cet_ibt: boolean;
  cet_shstk: boolean;
  cet_marker_present: boolean;
  cet_runtime_enforced: "unverified";
  entry_endbr64: boolean;
  arm64_bti?: boolean;
  arm64_pac?: boolean;
  entry_bti?: boolean;
  pie?: boolean;
  relro?: "none" | "partial" | "full";
  relro_4k?: "none" | "partial" | "full";
  relro_64k?: "none" | "partial" | "full";
  has_interp?: boolean;
  interp?: string | null;
  has_dynamic?: boolean;
  has_tls?: boolean;
};

export type ElfFacts = {
  bytes: number;
  sha256: string;
  type: number;
  machine: number;
  entry: number;
  segments: SegmentFacts[];
  regions: RegionFacts[];
  envelope: EnvelopeFacts;
  hardening: ElfHardeningFacts;
};

export type ElfVerifyResult = {
  ok: boolean;
  code: string;
  message: string;
  /** File offset of the first refused byte, when the refusal names one. */
  offset: number | null;
  bytesHex: string | null;
  violatedInvariant: string | null;
  elf: ElfFacts;
  syscalls: SyscallSite[];
  whole_image_verified?: boolean;
};

function parseHexBytes(hex: string): number[] {
  const clean = hex.replace(/\s+/g, "");
  const out: number[] = [];
  for (let i = 0; i + 1 < clean.length; i += 2) {
    out.push(parseInt(clean.slice(i, i + 2), 16));
  }
  return out;
}

export const ENVELOPE_BYTES: readonly number[] = parseHexBytes(ENVELOPE_HEX);
export const PIE_ENVELOPE_BYTES: readonly number[] = parseHexBytes(PIE_ENVELOPE_HEX);
export const PIE_CET_ENVELOPE_BYTES: readonly number[] = [
  0xf3, 0x0f, 0x1e, 0xfa, 0x31, 0xc0, 0x31, 0xff, 0x48, 0x8d, 0x35, 0xf1, 0x1f, 0x00, 0x00, 0xba,
  0x00, 0x10, 0x00, 0x00, 0x0f, 0x05, 0x48, 0x89, 0xc6, 0x48, 0x85, 0xc0, 0x79, 0x02, 0x31, 0xf6,
  0x48, 0x8d, 0x3d, 0xd9, 0x1f, 0x00, 0x00, 0xe8, 0xd4, 0x00, 0x00, 0x00, 0x48, 0x89, 0xc3, 0x45,
  0x31, 0xc0, 0x48, 0x85, 0xdb, 0x79, 0x09, 0x48, 0xf7, 0xdb, 0x41, 0xb8, 0x01, 0x00, 0x00, 0x00,
  0x48, 0x8d, 0x3d, 0xb9, 0x37, 0x00, 0x00, 0xc6, 0x07, 0x0a, 0x49, 0x89, 0xfa, 0x41, 0xb9, 0x0a,
  0x00, 0x00, 0x00, 0x48, 0x89, 0xd8, 0x31, 0xd2, 0x49, 0xf7, 0xf1, 0x80, 0xc2, 0x30, 0x48, 0xff,
  0xcf, 0x88, 0x17, 0x48, 0x89, 0xc3, 0x48, 0x85, 0xdb, 0x75, 0xe8, 0x45, 0x85, 0xc0, 0x74, 0x06,
  0x48, 0xff, 0xcf, 0xc6, 0x07, 0x2d, 0x48, 0x89, 0xfe, 0x4c, 0x89, 0xd2, 0x48, 0x29, 0xfa, 0x48,
  0xff, 0xc2, 0xbf, 0x01, 0x00, 0x00, 0x00, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x31, 0xff,
  0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05,
];
export const PIE_AVX2_ENVELOPE_BYTES: readonly number[] = parseHexBytes(PIE_AVX2_ENVELOPE_HEX);
export const STANDALONE_CPU_GATE_AVX2_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_AVX2_HEX);
export const STANDALONE_CPU_GATE_AVX2_CET_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_AVX2_CET_HEX);
export const STANDALONE_CPU_GATE_AVX512_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_AVX512_HEX);
export const STANDALONE_CPU_GATE_AVX512_CET_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_AVX512_CET_HEX);
export const STANDALONE_CPU_GATE_V2_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_V2_HEX);
export const STANDALONE_CPU_GATE_V2_CET_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_V2_CET_HEX);
export const STANDALONE_CPU_GATE_AES_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_AES_HEX);
export const STANDALONE_CPU_GATE_AES_CET_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_AES_CET_HEX);
export const STANDALONE_CPU_GATE_SHA_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_SHA_HEX);
export const STANDALONE_CPU_GATE_SHA_CET_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_SHA_CET_HEX);
export const STANDALONE_CPU_GATE_CRYPTO_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_CRYPTO_HEX);
export const STANDALONE_CPU_GATE_CRYPTO_CET_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_CRYPTO_CET_HEX);
export const STANDALONE_CPU_GATE_ARM64_CRC32_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_ARM64_CRC32_HEX);
export const STANDALONE_CPU_GATE_ARM64_CRC32_BTI_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_ARM64_CRC32_BTI_HEX);
export const STANDALONE_CPU_GATE_ARM64_LSE_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_ARM64_LSE_HEX);
export const STANDALONE_CPU_GATE_ARM64_LSE_BTI_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_ARM64_LSE_BTI_HEX);
export const STANDALONE_CPU_GATE_ARM64_AES_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_ARM64_AES_HEX);
export const STANDALONE_CPU_GATE_ARM64_AES_BTI_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_ARM64_AES_BTI_HEX);
export const STANDALONE_CPU_GATE_ARM64_SHA_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_ARM64_SHA_HEX);
export const STANDALONE_CPU_GATE_ARM64_SHA_BTI_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_ARM64_SHA_BTI_HEX);
export const STANDALONE_CPU_GATE_ARM64_CRYPTO_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_ARM64_CRYPTO_HEX);
export const STANDALONE_CPU_GATE_ARM64_CRYPTO_BTI_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_ARM64_CRYPTO_BTI_HEX);
export const STANDALONE_CPU_GATE_ARM64_DOTPROD_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_ARM64_DOTPROD_HEX);
export const STANDALONE_CPU_GATE_ARM64_DOTPROD_BTI_BYTES: readonly number[] = parseHexBytes(STANDALONE_CPU_GATE_ARM64_DOTPROD_BTI_HEX);
export const PIE_AVX2_CET_ENVELOPE_BYTES: readonly number[] = parseHexBytes(PIE_AVX2_CET_ENVELOPE_HEX);
export const PIE_AVX512_ENVELOPE_BYTES: readonly number[] = parseHexBytes(PIE_AVX512_ENVELOPE_HEX);
export const PIE_AVX512_CET_ENVELOPE_BYTES: readonly number[] = parseHexBytes(PIE_AVX512_CET_ENVELOPE_HEX);
export const ARM64_PIE_ENVELOPE_BYTES: readonly number[] = parseHexBytes(ARM64_PIE_ENVELOPE_HEX);
export const ARM64_PIE_BTI_ENVELOPE_BYTES: readonly number[] = parseHexBytes(ARM64_PIE_BTI_ENVELOPE_HEX);
export const PIE_GATED_ENVELOPE_BYTES: readonly number[] = parseHexBytes(PIE_GATED_ENVELOPE_HEX);
export const PIE_GATED_CET_ENVELOPE_BYTES: readonly number[] = parseHexBytes(PIE_GATED_CET_ENVELOPE_HEX);
export const ARM64_PIE_GATED_ENVELOPE_BYTES: readonly number[] = parseHexBytes(ARM64_PIE_GATED_ENVELOPE_HEX);
export const ARM64_PIE_BTI_GATED_ENVELOPE_BYTES: readonly number[] = parseHexBytes(ARM64_PIE_BTI_GATED_ENVELOPE_HEX);

export function isPinnedEnvelopeDigest(value: string): boolean {
  return (
    value === ENVELOPE_SHA256 ||
    value === PIE_ENVELOPE_SHA256 ||
    value === PIE_CET_ENVELOPE_SHA256 ||
    value === PIE_AVX2_ENVELOPE_SHA256 ||
    value === PIE_AVX2_CET_ENVELOPE_SHA256 ||
    value === PIE_AVX512_ENVELOPE_SHA256 ||
    value === PIE_AVX512_CET_ENVELOPE_SHA256 ||
    value === PIE_GATED_ENVELOPE_SHA256 ||
    value === PIE_GATED_CET_ENVELOPE_SHA256 ||
    value === ARM64_PIE_ENVELOPE_SHA256 ||
    value === ARM64_PIE_BTI_ENVELOPE_SHA256 ||
    value === ARM64_PIE_GATED_ENVELOPE_SHA256 ||
    value === ARM64_PIE_BTI_GATED_ENVELOPE_SHA256
  );
}

export type ElfRangeVaResult =
  | { readonly ok: true; readonly vaddr: number }
  | { readonly ok: false; readonly code: string; readonly message: string };

/**
 * Resolves the runtime virtual address of `[fileOffset, fileOffset + length)` in `image`.
 * - For non-ELF raw images (`!hasElfMagic(image)`), file offset equals execution address.
 * - For ELF64 images, parses executable `PT_LOAD` (`p_type === 1 && (p_flags & PF_X)`) program
 *   headers, refuses malformed tables or overlapping executable file/virtual mappings, and maps
 *   the range uniquely via `p_vaddr + (fileOffset - p_offset)`. Fails closed if 0 or >1
 *   executable `PT_LOAD` segments cover the range.
 */
export function resolveProjectRangeVa(
  image: readonly number[],
  fileOffset: number,
  length: number,
): ElfRangeVaResult {
  if (!hasElfMagic(image)) {
    return { ok: true, vaddr: fileOffset };
  }
  if (image.length < ELF_HEADER_BYTES || image[4] !== 2 || image[5] !== 1) {
    return { ok: false, code: "elf-malformed", message: "invalid ELF64 header while resolving range virtual address" };
  }
  const phoff = readU64(image, 32);
  const ehsize = readU16(image, 52);
  const phentsize = readU16(image, 54);
  const phnum = readU16(image, 56);
  if (
    phoff === null ||
    ehsize !== ELF_HEADER_BYTES ||
    phentsize !== PROGRAM_HEADER_BYTES ||
    phnum < 1 ||
    phnum > MAX_PROGRAM_HEADERS ||
    phoff < ELF_HEADER_BYTES ||
    phoff + phnum * PROGRAM_HEADER_BYTES > image.length
  ) {
    return { ok: false, code: "elf-malformed", message: "invalid ELF64 program header table while resolving range virtual address" };
  }

  type ExecLoadSeg = {
    readonly index: number;
    readonly fileOffset: number;
    readonly fileSize: number;
    readonly vaddr: number;
    readonly memSize: number;
  };
  const execLoads: ExecLoadSeg[] = [];
  for (let i = 0; i < phnum; i++) {
    const at = phoff + i * PROGRAM_HEADER_BYTES;
    const pType = readU32(image, at);
    if (pType !== PT_LOAD) continue;
    const pFlags = readU32(image, at + 4);
    if ((pFlags & PF_X) === 0) continue;
    const pOffset = readU64(image, at + 8);
    const pVaddr = readU64(image, at + 16);
    const pFilesz = readU64(image, at + 32);
    const pMemsz = readU64(image, at + 40);
    if (
      pOffset === null ||
      pVaddr === null ||
      pFilesz === null ||
      pMemsz === null ||
      pFilesz === 0 ||
      pOffset + pFilesz > image.length
    ) {
      return {
        ok: false,
        code: "elf-malformed",
        message: "executable PT_LOAD segment " + String(i) + " has invalid bounds",
      };
    }
    execLoads.push({ index: i, fileOffset: pOffset, fileSize: pFilesz, vaddr: pVaddr, memSize: pMemsz });
  }

  for (let i = 0; i < execLoads.length; i++) {
    const a = execLoads[i]!;
    const aFileEnd = a.fileOffset + a.fileSize;
    const aVaEnd = a.vaddr + Math.max(a.fileSize, a.memSize);
    for (let j = i + 1; j < execLoads.length; j++) {
      const b = execLoads[j]!;
      const bFileEnd = b.fileOffset + b.fileSize;
      const bVaEnd = b.vaddr + Math.max(b.fileSize, b.memSize);
      if (a.fileOffset < bFileEnd && b.fileOffset < aFileEnd) {
        return {
          ok: false,
          code: "elf-range-ambiguous",
          message:
            "executable PT_LOAD segments " + String(a.index) + " and " + String(b.index) +
            " overlap in file offsets",
        };
      }
      if (a.vaddr < bVaEnd && b.vaddr < aVaEnd) {
        return {
          ok: false,
          code: "elf-range-ambiguous",
          message:
            "executable PT_LOAD segments " + String(a.index) + " and " + String(b.index) +
            " overlap in virtual addresses",
        };
      }
    }
  }

  const spanLen = length > 0 ? length : 1;
  const rangeEnd = fileOffset + spanLen;
  let matched: ExecLoadSeg | null = null;
  for (let i = 0; i < execLoads.length; i++) {
    const seg = execLoads[i]!;
    const segFileEnd = seg.fileOffset + seg.fileSize;
    if (fileOffset >= seg.fileOffset && rangeEnd <= segFileEnd) {
      if (matched !== null) {
        return {
          ok: false,
          code: "elf-range-ambiguous",
          message:
            "range [" + String(fileOffset) + ", " + String(rangeEnd) +
            ") maps ambiguously across multiple executable PT_LOAD segments",
        };
      }
      matched = seg;
    }
  }
  if (matched === null) {
    return {
      ok: false,
      code: "elf-range-unmapped",
      message:
        "range [" + String(fileOffset) + ", " + String(rangeEnd) +
        ") is not contained in any executable PT_LOAD segment",
    };
  }
  return { ok: true, vaddr: matched.vaddr + (fileOffset - matched.fileOffset) };
}

export type ElfRoDataSliceResult =
  | { readonly ok: true; readonly bytes: number[] }
  | { readonly ok: false; readonly code: string; readonly message: string };

/**
 * Resolves a fixed-VA read-only byte span `[targetVa, targetVa + byteLength)` inside `image`.
 * - For ELF64 images, requires the span to be uniquely covered by a readable, non-writable,
 *   non-executable (`PF_R && !PF_W && !PF_X`) `PT_LOAD` segment's file-backed bytes and
 *   disjoint from every writable or executable `PT_LOAD` segment.
 * - For non-ELF raw images, slices `[targetVa, targetVa + byteLength)` directly if in bounds.
 */
export function resolveProjectRoDataSlice(
  image: readonly number[],
  targetVa: number,
  byteLength: number,
): ElfRoDataSliceResult {
  if (byteLength <= 0) {
    return { ok: false, code: "catalog-rodata-mismatch", message: "rodata byteLength must be positive" };
  }
  if (!hasElfMagic(image)) {
    if (targetVa < 0 || targetVa + byteLength > image.length) {
      return {
        ok: false,
        code: "catalog-rodata-mismatch",
        message: `rodata span [0x${targetVa.toString(16)}, 0x${(targetVa + byteLength).toString(16)}) lies outside the ${String(image.length)}-byte raw image`,
      };
    }
    const out: number[] = [];
    for (let i = 0; i < byteLength; i++) {
      out.push(image[targetVa + i] as number);
    }
    return { ok: true, bytes: out };
  }
  if (image.length < ELF_HEADER_BYTES || image[4] !== 2 || image[5] !== 1) {
    return { ok: false, code: "elf-malformed", message: "invalid ELF64 header while resolving rodata virtual address" };
  }
  const phoff = readU64(image, 32);
  const ehsize = readU16(image, 52);
  const phentsize = readU16(image, 54);
  const phnum = readU16(image, 56);
  if (
    phoff === null ||
    ehsize !== ELF_HEADER_BYTES ||
    phentsize !== PROGRAM_HEADER_BYTES ||
    phnum < 1 ||
    phnum > MAX_PROGRAM_HEADERS ||
    phoff < ELF_HEADER_BYTES ||
    phoff + phnum * PROGRAM_HEADER_BYTES > image.length
  ) {
    return { ok: false, code: "elf-malformed", message: "invalid ELF64 program header table while resolving rodata" };
  }

  const targetEnd = targetVa + byteLength;
  let matchedOffset: number | null = null;
  for (let i = 0; i < phnum; i++) {
    const at = phoff + i * PROGRAM_HEADER_BYTES;
    const pType = readU32(image, at);
    if (pType !== PT_LOAD) continue;
    const pFlags = readU32(image, at + 4);
    const pOffset = readU64(image, at + 8);
    const pVaddr = readU64(image, at + 16);
    const pFilesz = readU64(image, at + 32);
    const pMemsz = readU64(image, at + 40);
    if (
      pOffset === null ||
      pVaddr === null ||
      pFilesz === null ||
      pMemsz === null ||
      pOffset + pFilesz > image.length
    ) {
      return { ok: false, code: "elf-malformed", message: `PT_LOAD segment ${String(i)} has invalid bounds` };
    }
    const segMemEnd = pVaddr + pMemsz;
    const overlaps = targetVa < segMemEnd && targetEnd > pVaddr;
    if (!overlaps) continue;
    const isStrictRo = (pFlags & PF_R) !== 0 && (pFlags & PF_W) === 0 && (pFlags & PF_X) === 0;
    if (!isStrictRo) {
      return {
        ok: false,
        code: "catalog-rodata-mismatch",
        message: `rodata span [0x${targetVa.toString(16)}, 0x${targetEnd.toString(16)}) overlaps non-read-only PT_LOAD segment ${String(i)} (flags 0x${pFlags.toString(16)})`,
      };
    }
    const segFileEnd = pVaddr + pFilesz;
    if (targetVa < pVaddr || targetEnd > segFileEnd) {
      return {
        ok: false,
        code: "catalog-rodata-mismatch",
        message: `rodata span [0x${targetVa.toString(16)}, 0x${targetEnd.toString(16)}) is not fully file-backed in read-only PT_LOAD segment ${String(i)}`,
      };
    }
    if (matchedOffset !== null) {
      return {
        ok: false,
        code: "elf-range-ambiguous",
        message: `rodata span [0x${targetVa.toString(16)}, 0x${targetEnd.toString(16)}) maps ambiguously across multiple read-only PT_LOAD segments`,
      };
    }
    matchedOffset = pOffset + (targetVa - pVaddr);
  }
  if (matchedOffset === null) {
    return {
      ok: false,
      code: "catalog-rodata-mismatch",
      message: `rodata span [0x${targetVa.toString(16)}, 0x${targetEnd.toString(16)}) is not contained in any read-only (PF_R, non-W, non-X) PT_LOAD segment`,
    };
  }
  const out: number[] = [];
  for (let i = 0; i < byteLength; i++) {
    out.push(image[matchedOffset + i] as number);
  }
  return { ok: true, bytes: out };
}

export function hasElfMagic(bytes: readonly number[]): boolean {
  return (
    bytes.length >= 4 &&
    (bytes[0] as number) === 0x7f &&
    (bytes[1] as number) === 0x45 &&
    (bytes[2] as number) === 0x4c &&
    (bytes[3] as number) === 0x46
  );
}

/** Result of inspecting an image's startup envelope bytes and SHA-256 digest. */
export type ImageEnvelopeCheck =
  | { kind: "raw"; ok: true; digest: string }
  | {
      kind: "pinned";
      ok: true;
      elfType: number;
      vaddr: number;
      fileOffset: number;
      bytes: number;
      digest: string;
    }
  | {
      kind: "invalid";
      ok: false;
      code: string;
      message: string;
      offset: number | null;
      actualDigest: string | null;
      expectedDigest: string | null;
    };

function readU16(bytes: readonly number[], at: number): number {
  return (bytes[at] as number) + (bytes[at + 1] as number) * 0x100;
}

function readU32(bytes: readonly number[], at: number): number {
  return (
    (bytes[at] as number) +
    (bytes[at + 1] as number) * 0x100 +
    (bytes[at + 2] as number) * 0x10000 +
    (bytes[at + 3] as number) * 0x1000000
  );
}

/**
 * Reads a 64-bit little-endian field as a number. A value above 2^53 cannot be used as a
 * byte offset without losing a byte, so it is refused as unreadable instead of rounded.
 */
function readU64(bytes: readonly number[], at: number): number | null {
  const low = readU32(bytes, at);
  const high = readU32(bytes, at + 4);
  if (high > 0x1fffff) {
    return null;
  }
  const value = high * 4294967296 + low;
  return Number.isSafeInteger(value) ? value : null;
}

function digest(bytes: readonly number[]): string {
  const buffer = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    buffer[i] = bytes[i] as number;
  }
  return "sha256:" + createHash("sha256").update(buffer).digest("hex");
}

function permsOf(flags: number): string {
  let out = "";
  if ((flags & PF_R) !== 0) out += "r";
  if ((flags & PF_W) !== 0) out += "w";
  if ((flags & PF_X) !== 0) out += "x";
  return out === "" ? "none" : out;
}

export function isAuditedSyscallBundle(mode: string, sideEffectClass: string): boolean {
  return mode === "audited_syscall_primitive" && sideEffectClass.startsWith("syscall:");
}

type EnvelopePin = {
  vaddr: number;
  scratchOffset: number;
  bytes: readonly number[];
  sha256: string;
  hasCpuGate?: boolean;
  cpuGateLevel?: "x86-64-v3" | "x86-64-v4";
  tableDrivenGate?: boolean;
};

function hasTableDrivenX64GatePrefix(image: readonly number[] | null, offset: number): boolean {
  if (image === null || offset < 0 || offset + 3 > image.length) return false;
  return image[offset] === 0x4c && image[offset + 1] === 0x8b && image[offset + 2] === 0x1d;
}

function hasTableDrivenArm64GatePrefix(image: readonly number[] | null, offset: number): boolean {
  if (image === null || offset < 0 || offset + 4 > image.length) return false;
  return (
    image[offset] === 0xe9 &&
    image[offset + 1] === 0x03 &&
    image[offset + 2] === 0x40 &&
    image[offset + 3] === 0xf9
  );
}

function hasCpuidGatePrefix(image: readonly number[] | null, offset: number): boolean {
  if (image === null || offset < 0 || offset + 4 > image.length) return false;
  return (
    image[offset] === 0x31 &&
    image[offset + 1] === 0xc0 &&
    image[offset + 2] === 0x0f &&
    image[offset + 3] === 0xa2
  );
}

function hasAvx512GatePrefix(image: readonly number[] | null, offset: number): boolean {
  if (!hasCpuidGatePrefix(image, offset) || image === null || offset + 0x25 > image.length) return false;
  return image[offset + 0x23] === 0x24 && image[offset + 0x24] === 0xe6;
}

export type StandaloneCpuGateMatch = {
  bytes: readonly number[];
  level: "x86-64-v2" | "x86-64-v3" | "x86-64-v4" | null;
  featureMask: number;
};

function bytesMatchAt(image: readonly number[], offset: number, expected: readonly number[]): boolean {
  if (offset < 0 || offset + expected.length > image.length) return false;
  for (let i = 0; i < expected.length; i++) {
    if (image[offset + i] !== expected[i]) return false;
  }
  return true;
}

/**
 * Recognizes an exact byte-for-byte pinned CPU feature startup gate at `e_entry`
 * for a standalone Linux x86-64 or AArch64 ELF image. Returns `null` on any mismatch (fail closed).
 */
export function matchStandaloneCpuGate(
  arch: ArchDescriptor,
  image: readonly number[],
  offset: number,
): StandaloneCpuGateMatch | null {
  if (arch.id === X86_64_ARCH.id) {
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_AVX512_CET_BYTES)) {
      return {
        bytes: STANDALONE_CPU_GATE_AVX512_CET_BYTES,
        level: "x86-64-v4",
        featureMask: X64_FEAT_V2 | X64_FEAT_V3 | X64_FEAT_V4,
      };
    }
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_AVX512_BYTES)) {
      return {
        bytes: STANDALONE_CPU_GATE_AVX512_BYTES,
        level: "x86-64-v4",
        featureMask: X64_FEAT_V2 | X64_FEAT_V3 | X64_FEAT_V4,
      };
    }
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_AVX2_CET_BYTES)) {
      return {
        bytes: STANDALONE_CPU_GATE_AVX2_CET_BYTES,
        level: "x86-64-v3",
        featureMask: X64_FEAT_V2 | X64_FEAT_V3,
      };
    }
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_AVX2_BYTES)) {
      return {
        bytes: STANDALONE_CPU_GATE_AVX2_BYTES,
        level: "x86-64-v3",
        featureMask: X64_FEAT_V2 | X64_FEAT_V3,
      };
    }
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_CRYPTO_CET_BYTES)) {
      return {
        bytes: STANDALONE_CPU_GATE_CRYPTO_CET_BYTES,
        level: "x86-64-v2",
        featureMask: X64_FEAT_V2 | X64_FEAT_CX16 | X64_FEAT_AES | X64_FEAT_PCLMUL | X64_FEAT_SHA | X64_FEAT_ADX,
      };
    }
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_CRYPTO_BYTES)) {
      return {
        bytes: STANDALONE_CPU_GATE_CRYPTO_BYTES,
        level: "x86-64-v2",
        featureMask: X64_FEAT_V2 | X64_FEAT_CX16 | X64_FEAT_AES | X64_FEAT_PCLMUL | X64_FEAT_SHA | X64_FEAT_ADX,
      };
    }
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_SHA_CET_BYTES)) {
      return {
        bytes: STANDALONE_CPU_GATE_SHA_CET_BYTES,
        level: "x86-64-v2",
        featureMask: X64_FEAT_V2 | X64_FEAT_CX16 | X64_FEAT_SHA,
      };
    }
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_SHA_BYTES)) {
      return {
        bytes: STANDALONE_CPU_GATE_SHA_BYTES,
        level: "x86-64-v2",
        featureMask: X64_FEAT_V2 | X64_FEAT_CX16 | X64_FEAT_SHA,
      };
    }
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_AES_CET_BYTES)) {
      return {
        bytes: STANDALONE_CPU_GATE_AES_CET_BYTES,
        level: "x86-64-v2",
        featureMask: X64_FEAT_V2 | X64_FEAT_CX16 | X64_FEAT_AES | X64_FEAT_PCLMUL,
      };
    }
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_AES_BYTES)) {
      return {
        bytes: STANDALONE_CPU_GATE_AES_BYTES,
        level: "x86-64-v2",
        featureMask: X64_FEAT_V2 | X64_FEAT_CX16 | X64_FEAT_AES | X64_FEAT_PCLMUL,
      };
    }
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_V2_CET_BYTES)) {
      return {
        bytes: STANDALONE_CPU_GATE_V2_CET_BYTES,
        level: "x86-64-v2",
        featureMask: X64_FEAT_V2 | X64_FEAT_CX16,
      };
    }
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_V2_BYTES)) {
      return {
        bytes: STANDALONE_CPU_GATE_V2_BYTES,
        level: "x86-64-v2",
        featureMask: X64_FEAT_V2 | X64_FEAT_CX16,
      };
    }
    return null;
  }
  if (arch.id === AARCH64_ARCH.id) {
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_ARM64_CRYPTO_BTI_BYTES)) {
      return {
        bytes: STANDALONE_CPU_GATE_ARM64_CRYPTO_BTI_BYTES,
        level: null,
        featureMask:
          ARM64_FEAT_AES | ARM64_FEAT_PMULL | ARM64_FEAT_SHA1 | ARM64_FEAT_SHA256 | ARM64_FEAT_CRC32 | ARM64_FEAT_LSE,
      };
    }
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_ARM64_CRYPTO_BYTES)) {
      return {
        bytes: STANDALONE_CPU_GATE_ARM64_CRYPTO_BYTES,
        level: null,
        featureMask:
          ARM64_FEAT_AES | ARM64_FEAT_PMULL | ARM64_FEAT_SHA1 | ARM64_FEAT_SHA256 | ARM64_FEAT_CRC32 | ARM64_FEAT_LSE,
      };
    }
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_ARM64_CRC32_BTI_BYTES)) {
      return { bytes: STANDALONE_CPU_GATE_ARM64_CRC32_BTI_BYTES, level: null, featureMask: ARM64_FEAT_CRC32 };
    }
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_ARM64_CRC32_BYTES)) {
      return { bytes: STANDALONE_CPU_GATE_ARM64_CRC32_BYTES, level: null, featureMask: ARM64_FEAT_CRC32 };
    }
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_ARM64_LSE_BTI_BYTES)) {
      return { bytes: STANDALONE_CPU_GATE_ARM64_LSE_BTI_BYTES, level: null, featureMask: ARM64_FEAT_LSE };
    }
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_ARM64_LSE_BYTES)) {
      return { bytes: STANDALONE_CPU_GATE_ARM64_LSE_BYTES, level: null, featureMask: ARM64_FEAT_LSE };
    }
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_ARM64_AES_BTI_BYTES)) {
      return {
        bytes: STANDALONE_CPU_GATE_ARM64_AES_BTI_BYTES,
        level: null,
        featureMask: ARM64_FEAT_AES | ARM64_FEAT_PMULL,
      };
    }
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_ARM64_AES_BYTES)) {
      return {
        bytes: STANDALONE_CPU_GATE_ARM64_AES_BYTES,
        level: null,
        featureMask: ARM64_FEAT_AES | ARM64_FEAT_PMULL,
      };
    }
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_ARM64_SHA_BTI_BYTES)) {
      return {
        bytes: STANDALONE_CPU_GATE_ARM64_SHA_BTI_BYTES,
        level: null,
        featureMask: ARM64_FEAT_SHA1 | ARM64_FEAT_SHA256,
      };
    }
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_ARM64_SHA_BYTES)) {
      return {
        bytes: STANDALONE_CPU_GATE_ARM64_SHA_BYTES,
        level: null,
        featureMask: ARM64_FEAT_SHA1 | ARM64_FEAT_SHA256,
      };
    }
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_ARM64_DOTPROD_BTI_BYTES)) {
      return { bytes: STANDALONE_CPU_GATE_ARM64_DOTPROD_BTI_BYTES, level: null, featureMask: ARM64_FEAT_DOTPROD };
    }
    if (bytesMatchAt(image, offset, STANDALONE_CPU_GATE_ARM64_DOTPROD_BYTES)) {
      return { bytes: STANDALONE_CPU_GATE_ARM64_DOTPROD_BYTES, level: null, featureMask: ARM64_FEAT_DOTPROD };
    }
    return null;
  }
  return null;
}

function envelopePinFor(
  arch: ArchDescriptor,
  elfType: number,
  entry: number | null = null,
  image: readonly number[] | null = null,
  envelopeFileOffset: number = -1,
): EnvelopePin | null {
  if (arch.id === X86_64_ARCH.id) {
    if (elfType === ET_EXEC) {
      return { vaddr: ENVELOPE_VA, scratchOffset: 0x1000, bytes: ENVELOPE_BYTES, sha256: ENVELOPE_SHA256 };
    }
    if (elfType === ET_DYN) {
      if (entry === PIE_CET_ENVELOPE_VA) {
        if (hasTableDrivenX64GatePrefix(image, envelopeFileOffset + 4)) {
          return {
            vaddr: PIE_CET_ENVELOPE_VA,
            scratchOffset: 0x2000,
            bytes: PIE_GATED_CET_ENVELOPE_BYTES,
            sha256: PIE_GATED_CET_ENVELOPE_SHA256,
            hasCpuGate: true,
            tableDrivenGate: true,
          };
        }
        if (hasAvx512GatePrefix(image, envelopeFileOffset + 4)) {
          return {
            vaddr: PIE_CET_ENVELOPE_VA,
            scratchOffset: 0x2000,
            bytes: PIE_AVX512_CET_ENVELOPE_BYTES,
            sha256: PIE_AVX512_CET_ENVELOPE_SHA256,
            hasCpuGate: true,
            cpuGateLevel: "x86-64-v4",
          };
        }
        if (hasCpuidGatePrefix(image, envelopeFileOffset + 4)) {
          return {
            vaddr: PIE_CET_ENVELOPE_VA,
            scratchOffset: 0x2000,
            bytes: PIE_AVX2_CET_ENVELOPE_BYTES,
            sha256: PIE_AVX2_CET_ENVELOPE_SHA256,
            hasCpuGate: true,
            cpuGateLevel: "x86-64-v3",
          };
        }
        return {
          vaddr: PIE_CET_ENVELOPE_VA,
          scratchOffset: 0x2000,
          bytes: PIE_CET_ENVELOPE_BYTES,
          sha256: PIE_CET_ENVELOPE_SHA256,
        };
      }
      if (hasTableDrivenX64GatePrefix(image, envelopeFileOffset)) {
        return {
          vaddr: PIE_ENVELOPE_VA,
          scratchOffset: 0x1000,
          bytes: PIE_GATED_ENVELOPE_BYTES,
          sha256: PIE_GATED_ENVELOPE_SHA256,
          hasCpuGate: true,
          tableDrivenGate: true,
        };
      }
      if (hasAvx512GatePrefix(image, envelopeFileOffset)) {
        return {
          vaddr: PIE_ENVELOPE_VA,
          scratchOffset: 0x1000,
          bytes: PIE_AVX512_ENVELOPE_BYTES,
          sha256: PIE_AVX512_ENVELOPE_SHA256,
          hasCpuGate: true,
          cpuGateLevel: "x86-64-v4",
        };
      }
      if (hasCpuidGatePrefix(image, envelopeFileOffset)) {
        return {
          vaddr: PIE_ENVELOPE_VA,
          scratchOffset: 0x1000,
          bytes: PIE_AVX2_ENVELOPE_BYTES,
          sha256: PIE_AVX2_ENVELOPE_SHA256,
          hasCpuGate: true,
          cpuGateLevel: "x86-64-v3",
        };
      }
      return { vaddr: PIE_ENVELOPE_VA, scratchOffset: 0x1000, bytes: PIE_ENVELOPE_BYTES, sha256: PIE_ENVELOPE_SHA256 };
    }
    return null;
  }
  if (arch.id === AARCH64_ARCH.id) {
    if (elfType === ET_EXEC) {
      return {
        vaddr: AARCH64_ARCH.envelopeVa,
        scratchOffset: 0x1000,
        bytes: ARM64_PIE_ENVELOPE_BYTES,
        sha256: ARM64_PIE_ENVELOPE_SHA256,
      };
    }
    if (elfType === ET_DYN) {
      if (entry === ARM64_PIE_BTI_ENVELOPE_VA) {
        if (hasTableDrivenArm64GatePrefix(image, envelopeFileOffset + 4)) {
          return {
            vaddr: ARM64_PIE_BTI_ENVELOPE_VA,
            scratchOffset: 0x20000,
            bytes: ARM64_PIE_BTI_GATED_ENVELOPE_BYTES,
            sha256: ARM64_PIE_BTI_GATED_ENVELOPE_SHA256,
            hasCpuGate: true,
            tableDrivenGate: true,
          };
        }
        return {
          vaddr: ARM64_PIE_BTI_ENVELOPE_VA,
          scratchOffset: 0x20000,
          bytes: ARM64_PIE_BTI_ENVELOPE_BYTES,
          sha256: ARM64_PIE_BTI_ENVELOPE_SHA256,
        };
      }
      if (hasTableDrivenArm64GatePrefix(image, envelopeFileOffset)) {
        return {
          vaddr: ARM64_PIE_ENVELOPE_VA,
          scratchOffset: 0x1000,
          bytes: ARM64_PIE_GATED_ENVELOPE_BYTES,
          sha256: ARM64_PIE_GATED_ENVELOPE_SHA256,
          hasCpuGate: true,
          tableDrivenGate: true,
        };
      }
      return {
        vaddr: ARM64_PIE_ENVELOPE_VA,
        scratchOffset: 0x1000,
        bytes: ARM64_PIE_ENVELOPE_BYTES,
        sha256: ARM64_PIE_ENVELOPE_SHA256,
      };
    }
    return null;
  }
  return null;
}

function envelopePinsConsistent(): boolean {
  return (
    digest(ENVELOPE_BYTES) === ENVELOPE_SHA256 &&
    digest(PIE_ENVELOPE_BYTES) === PIE_ENVELOPE_SHA256 &&
    digest(PIE_CET_ENVELOPE_BYTES) === PIE_CET_ENVELOPE_SHA256 &&
    digest(PIE_AVX2_ENVELOPE_BYTES) === PIE_AVX2_ENVELOPE_SHA256 &&
    digest(PIE_AVX2_CET_ENVELOPE_BYTES) === PIE_AVX2_CET_ENVELOPE_SHA256 &&
    digest(PIE_AVX512_ENVELOPE_BYTES) === PIE_AVX512_ENVELOPE_SHA256 &&
    digest(PIE_AVX512_CET_ENVELOPE_BYTES) === PIE_AVX512_CET_ENVELOPE_SHA256 &&
    digest(PIE_GATED_ENVELOPE_BYTES) === PIE_GATED_ENVELOPE_SHA256 &&
    digest(PIE_GATED_CET_ENVELOPE_BYTES) === PIE_GATED_CET_ENVELOPE_SHA256 &&
    digest(ARM64_PIE_ENVELOPE_BYTES) === ARM64_PIE_ENVELOPE_SHA256 &&
    digest(ARM64_PIE_BTI_ENVELOPE_BYTES) === ARM64_PIE_BTI_ENVELOPE_SHA256 &&
    digest(ARM64_PIE_GATED_ENVELOPE_BYTES) === ARM64_PIE_GATED_ENVELOPE_SHA256 &&
    digest(ARM64_PIE_BTI_GATED_ENVELOPE_BYTES) === ARM64_PIE_BTI_GATED_ENVELOPE_SHA256
  );
}

function hasEndbr64At(bytes: readonly number[], offset: number): boolean {
  return (
    offset >= 0 &&
    offset + 4 <= bytes.length &&
    (bytes[offset] as number) === 0xf3 &&
    (bytes[offset + 1] as number) === 0x0f &&
    (bytes[offset + 2] as number) === 0x1e &&
    (bytes[offset + 3] as number) === 0xfa
  );
}

export type GnuPropertyResult =
  | { ok: true; ibt: boolean; shstk: boolean; arm64Bti: boolean; arm64Pac: boolean; isa1Needed: number }
  | { ok: false; offset: number; message: string };

const ARM64_PAD_CALL = 1;
const ARM64_PAD_JUMP = 2;

/**
 * Classifies the 4-byte A64 word at `at` into `{ ARM64_PAD_CALL, ARM64_PAD_JUMP }` bits:
 * - `bti c` (`0xd503245f`), `paciasp` (`0xd503233f`), `pacibsp` (`0xd503237f`) -> `ARM64_PAD_CALL`
 * - `bti j` (`0xd503249f`) -> `ARM64_PAD_JUMP`
 * - `bti jc` (`0xd50324df`) -> `ARM64_PAD_CALL | ARM64_PAD_JUMP`
 * - bare `bti` (`0xd503241f`) or any other word -> `0`
 */
function arm64LandingPadKindAt(image: readonly number[], at: number): number {
  if (at < 0 || at + 4 > image.length) return 0;
  const word = readU32(image, at);
  if (word === 0xd503245f || word === 0xd503233f || word === 0xd503237f) return ARM64_PAD_CALL;
  if (word === 0xd503249f) return ARM64_PAD_JUMP;
  if (word === 0xd50324df) return ARM64_PAD_CALL | ARM64_PAD_JUMP;
  return 0;
}

/** True when the 4-byte A64 word at `at` is a valid BTI call landing pad (`bti c`/`bti jc`/`paciasp`/`pacibsp`). */
function hasArm64CallLandingAt(image: readonly number[], at: number): boolean {
  return (arm64LandingPadKindAt(image, at) & ARM64_PAD_CALL) !== 0;
}

/** True when the 4-byte A64 word at `at` is any BTI landing pad (`bti*` or implicit `paciasp`/`pacibsp`). */
function hasArm64LandingPadAt(image: readonly number[], at: number): boolean {
  if (at < 0 || at + 4 > image.length) return false;
  const word = readU32(image, at);
  return word === 0xd503241f || arm64LandingPadKindAt(image, at) !== 0;
}

/**
 * Parses an ELF64 `PT_GNU_PROPERTY` note section (`NT_GNU_PROPERTY_TYPE_0`, name `"GNU\\0"`)
 * and extracts x86-64 CET feature bits (`IBT` and `SHSTK`). Fails closed on truncation,
 * unaligned sizes, or malformed property headers.
 */
function parseGnuPropertyNote(
  image: readonly number[],
  start: number,
  size: number,
): GnuPropertyResult {
  const end = start + size;
  if (size < 16 || end > image.length || size % 8 !== 0) {
    return {
      ok: false,
      offset: start,
      message: "PT_GNU_PROPERTY note must be at least 16 bytes, 8-byte aligned, and inside the image",
    };
  }
  let pos = start;
  let foundPropertyNote = false;
  /* `GNU_PROPERTY_X86_FEATURE_1_AND` names what it does: a loader starts with every bit
     set and ANDs each note's entry into it, so a feature is on only when every note that
     declares the entry declares that bit. Reading one note's bits as the answer would
     accept an image whose notes disagree, and the loader would then run it without CET. */
  let feature1Seen = false;
  let feature1And = 0xffffffff;
  let isa1NeededOr = 0;
  let arm64Feature1Seen = false;
  let arm64Feature1And = 0xffffffff;
  while (pos < end) {
    if (pos + 12 > end) {
      return { ok: false, offset: pos, message: "truncated Elf64_Nhdr inside PT_GNU_PROPERTY" };
    }
    const namesz = readU32(image, pos);
    const descsz = readU32(image, pos + 4);
    const ntype = readU32(image, pos + 8);
    const namePos = pos + 12;
    const nameAligned = Math.ceil(namesz / 4) * 4;
    const descPos = namePos + nameAligned;
    if (descPos % 8 !== 0 || descPos > end || descPos + descsz > end) {
      return { ok: false, offset: pos, message: "malformed or out-of-bounds note entry inside PT_GNU_PROPERTY" };
    }
    const descAligned = Math.ceil(descsz / 8) * 8;
    const nextNote = descPos + descAligned;
    if (nextNote > end) {
      return { ok: false, offset: pos, message: "truncated note padding inside PT_GNU_PROPERTY" };
    }
    const isGnu =
      namesz === 4 &&
      (image[namePos] as number) === 0x47 &&
      (image[namePos + 1] as number) === 0x4e &&
      (image[namePos + 2] as number) === 0x55 &&
      (image[namePos + 3] as number) === 0x00;
    if (isGnu && ntype === NT_GNU_PROPERTY_TYPE_0) {
      foundPropertyNote = true;
      let p = descPos;
      const descEnd = descPos + descsz;
      while (p < descEnd) {
        if (p + 8 > descEnd) {
          return { ok: false, offset: p, message: "truncated GNU property header inside PT_GNU_PROPERTY" };
        }
        const prType = readU32(image, p);
        const prDatasz = readU32(image, p + 4);
        const dataPos = p + 8;
        if (dataPos + prDatasz > descEnd) {
          return { ok: false, offset: p, message: "GNU property data runs past note descriptor" };
        }
        const step = Math.ceil((8 + prDatasz) / 8) * 8;
        if (p + step > descEnd) {
          return { ok: false, offset: p, message: "GNU property padding runs past note descriptor" };
        }
        if (prType === GNU_PROPERTY_X86_FEATURE_1_AND) {
          if (prDatasz !== 4) {
            return { ok: false, offset: p, message: "GNU_PROPERTY_X86_FEATURE_1_AND must have 4-byte data" };
          }
          const mask = readU32(image, dataPos);
          feature1Seen = true;
          feature1And = feature1And & mask;
        } else if (prType === GNU_PROPERTY_X86_ISA_1_NEEDED) {
          if (prDatasz !== 4) {
            return { ok: false, offset: p, message: "GNU_PROPERTY_X86_ISA_1_NEEDED must have 4-byte data" };
          }
          const mask = readU32(image, dataPos);
          isa1NeededOr = (isa1NeededOr | mask) >>> 0;
        } else if (prType === GNU_PROPERTY_AARCH64_FEATURE_1_AND) {
          if (prDatasz !== 4) {
            return { ok: false, offset: p, message: "GNU_PROPERTY_AARCH64_FEATURE_1_AND must have 4-byte data" };
          }
          const mask = readU32(image, dataPos);
          arm64Feature1Seen = true;
          arm64Feature1And = arm64Feature1And & mask;
        }
        p += step;
      }
    }
    pos = nextNote;
  }
  if (!foundPropertyNote) {
    return {
      ok: false,
      offset: start,
      message: "PT_GNU_PROPERTY carries no NT_GNU_PROPERTY_TYPE_0 GNU note",
    };
  }
  return {
    ok: true,
    ibt: feature1Seen && (feature1And & GNU_PROPERTY_X86_FEATURE_1_IBT) !== 0,
    shstk: feature1Seen && (feature1And & GNU_PROPERTY_X86_FEATURE_1_SHSTK) !== 0,
    arm64Bti: arm64Feature1Seen && (arm64Feature1And & GNU_PROPERTY_AARCH64_FEATURE_1_BTI) !== 0,
    arm64Pac: arm64Feature1Seen && (arm64Feature1And & GNU_PROPERTY_AARCH64_FEATURE_1_PAC) !== 0,
    isa1Needed: isa1NeededOr,
  };
}

/**
 * Inspects an image's startup envelope and computes its real SHA-256 digest from the image
 * bytes. Raw-range images without ELF magic return `none:unpinned`. ELF64 images must carry
 * the pinned envelope for their ELF type (`ET_EXEC` or static PIE `ET_DYN`), and every byte
 * plus the SHA-256 digest must match the pin.
 */
export function inspectImageEnvelope(
  image: readonly number[],
  maxImageBytes?: number,
): ImageEnvelopeCheck {
  const effectiveMaxImageBytes = normalizeMaxImageBytes(maxImageBytes);
  if (envelopePinsConsistent() === false) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-envelope",
      message: "the pinned envelope bytes do not match the pinned digest",
      offset: null,
      actualDigest: null,
      expectedDigest: null,
    };
  }
  if (hasElfMagic(image) === false) {
    return { kind: "raw", ok: true, digest: NONE_ENVELOPE_DIGEST };
  }
  if (image.length < ELF_HEADER_BYTES || image.length > effectiveMaxImageBytes) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-malformed",
      message: "the ELF64 image length is out of bounds",
      offset: 0,
      actualDigest: null,
      expectedDigest: null,
    };
  }
  if (
    (image[4] as number) !== 2 ||
    (image[5] as number) !== 1 ||
    (image[6] as number) !== 1 ||
    ((image[7] as number) !== 0 && (image[7] as number) !== 3)
  ) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-malformed",
      message: "the ELF64 header identification is not Linux little-endian (EI_OSABI 0 or 3)",
      offset: 4,
      actualDigest: null,
      expectedDigest: null,
    };
  }
  const type = readU16(image, 16);
  const machine = readU16(image, 18);
  const version = readU32(image, 20);
  let arch: ArchDescriptor | null = null;
  if (machine === X86_64_ARCH.elfMachine) {
    arch = X86_64_ARCH;
  } else if (machine === AARCH64_ARCH.elfMachine) {
    arch = AARCH64_ARCH;
  }
  if (arch === null || version !== 1) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-malformed",
      message: "the ELF64 header is not a supported architecture (x86_64 or aarch64) version 1",
      offset: 18,
      actualDigest: null,
      expectedDigest: null,
    };
  }
  const entry = readU64(image, 24);
  const pin = envelopePinFor(arch, type, entry);
  if (pin === null) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-type",
      message: "e_type is " + String(type) + "; only ET_EXEC or static PIE ET_DYN carries a pinned envelope",
      offset: 16,
      actualDigest: null,
      expectedDigest: null,
    };
  }
  const phoff = readU64(image, 32);
  const ehsize = readU16(image, 52);
  const phentsize = readU16(image, 54);
  const phnum = readU16(image, 56);
  if (
    entry === null ||
    phoff === null ||
    ehsize !== ELF_HEADER_BYTES ||
    phentsize !== PROGRAM_HEADER_BYTES ||
    phnum < 1 ||
    phnum > MAX_PROGRAM_HEADERS ||
    phoff < ELF_HEADER_BYTES ||
    phoff + phnum * PROGRAM_HEADER_BYTES > image.length
  ) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-malformed",
      message: "the ELF64 program header table is malformed",
      offset: 32,
      actualDigest: null,
      expectedDigest: pin.sha256,
    };
  }

  let envelopeOffset: number | null = null;
  let envelopeFileSize = 0;
  let hasNonExecStack = false;
  for (let index = 0; index < phnum; index++) {
    const at = phoff + index * PROGRAM_HEADER_BYTES;
    const pType = readU32(image, at);
    const pFlags = readU32(image, at + 4);
    const pOffset = readU64(image, at + 8);
    const pVaddr = readU64(image, at + 16);
    const pFilesz = readU64(image, at + 32);
    const pMemsz = readU64(image, at + 40);
    if (pOffset === null || pVaddr === null || pFilesz === null || pMemsz === null) {
      return {
        kind: "invalid",
        ok: false,
        code: "elf-malformed",
        message: "program header " + String(index) + " holds a field past 2^53",
        offset: at,
        actualDigest: null,
        expectedDigest: pin.sha256,
      };
    }
    if (pType === PT_INTERP) {
      return {
        kind: "invalid",
        ok: false,
        code: "elf-interpreter",
        message: "the image requests a PT_INTERP interpreter",
        offset: at,
        actualDigest: null,
        expectedDigest: pin.sha256,
      };
    }
    if (pType === PT_DYNAMIC) {
      return {
        kind: "invalid",
        ok: false,
        code: "elf-dynamic",
        message: "the image carries a PT_DYNAMIC section",
        offset: at,
        actualDigest: null,
        expectedDigest: pin.sha256,
      };
    }
    if (pType === PT_GNU_STACK) {
      if ((pFlags & PF_X) !== 0) {
        return {
          kind: "invalid",
          ok: false,
          code: "elf-stack",
          message: "the image requests an executable stack",
          offset: at + 4,
          actualDigest: null,
          expectedDigest: pin.sha256,
        };
      }
      hasNonExecStack = true;
      continue;
    }
    if (pType === PT_LOAD && (pFlags & PF_X) !== 0) {
      if ((pFlags & PF_W) !== 0 || (pFlags & PF_R) === 0) {
        return {
          kind: "invalid",
          ok: false,
          code: "elf-wx",
          message: "executable segment " + String(index) + " violates W^X",
          offset: at + 4,
          actualDigest: null,
          expectedDigest: pin.sha256,
        };
      }
      if (pVaddr === pin.vaddr) {
        envelopeOffset = pOffset;
        envelopeFileSize = pFilesz;
      }
    }
  }
  if (hasNonExecStack === false) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-stack",
      message: "the image has no non-executable PT_GNU_STACK header",
      offset: phoff,
      actualDigest: null,
      expectedDigest: pin.sha256,
    };
  }
  if (envelopeOffset === null) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-envelope",
      message: "no executable segment starts at the pinned envelope address " + String(pin.vaddr),
      offset: null,
      actualDigest: null,
      expectedDigest: pin.sha256,
    };
  }
  const activePin = envelopePinFor(arch, type, entry, image, envelopeOffset) ?? pin;
  if (entry !== activePin.vaddr) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-entry",
      message: "e_entry is " + String(entry) + ", expected pinned envelope address " + String(activePin.vaddr),
      offset: 24,
      actualDigest: null,
      expectedDigest: activePin.sha256,
    };
  }
  if (envelopeFileSize < activePin.bytes.length || envelopeOffset + activePin.bytes.length > image.length) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-envelope",
      message: "the executable segment is shorter than the pinned envelope",
      offset: envelopeOffset,
      actualDigest: null,
      expectedDigest: activePin.sha256,
    };
  }
  const actualBytes: number[] = [];
  let mismatchAt: number | null = null;
  for (let i = 0; i < activePin.bytes.length; i++) {
    const b = image[envelopeOffset + i] as number;
    actualBytes.push(b);
    if (mismatchAt === null && b !== (activePin.bytes[i] as number)) {
      mismatchAt = i;
    }
  }
  const actualDigest = digest(actualBytes);
  if (mismatchAt !== null || actualDigest !== activePin.sha256) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-envelope",
      message:
        mismatchAt !== null
          ? "the envelope byte at offset " + String(mismatchAt) + " is not the pinned byte"
          : "the envelope digest " + actualDigest + " does not match pinned digest " + activePin.sha256,
      offset: mismatchAt !== null ? envelopeOffset + mismatchAt : envelopeOffset,
      actualDigest,
      expectedDigest: activePin.sha256,
    };
  }
  return {
    kind: "pinned",
    ok: true,
    elfType: type,
    vaddr: activePin.vaddr,
    fileOffset: envelopeOffset,
    bytes: activePin.bytes.length,
    digest: actualDigest,
  };
}

export function verifyElf(image: readonly number[], options: ElfVerifyOptions = {}): ElfVerifyResult {
  const arch: ArchDescriptor = options.arch ?? DEFAULT_ARCH;
  const envelopeBytes: readonly number[] =
    arch.id === X86_64_ARCH.id ? ENVELOPE_BYTES : parseHexBytes(arch.envelopeHex);
  const base: ElfVerifyResult = {
    ok: false,
    code: "rejected",
    message: "",
    offset: null,
    bytesHex: null,
    violatedInvariant: null,
    elf: {
      bytes: image.length,
      sha256: digest(image),
      type: 0,
      machine: 0,
      entry: 0,
      segments: [],
      regions: [],
      envelope: {
        vaddr: arch.envelopeVa,
        file_offset: 0,
        bytes: envelopeBytes.length,
        sha256: arch.envelopeSha256,
      },
      hardening: {
        wx: false,
        nx_stack: false,
        guard_gaps: false,
        cet_ibt: false,
        cet_shstk: false,
        cet_marker_present: false,
        cet_runtime_enforced: "unverified",
        entry_endbr64: false,
      },
    },
    syscalls: [],
  };

  /** A refusal at an image offset, with the byte there shown as hex. */
  function refuse(code: string, message: string, offset: number | null, invariant: string): ElfVerifyResult {
    return {
      ...base,
      code,
      message,
      offset,
      bytesHex: offset !== null && offset >= 0 && offset < image.length ? toHex([image[offset] as number]) : null,
      violatedInvariant: invariant,
    };
  }

  const layout: ElfLayout = options.layout ?? "envelope";

  // The pinned envelope is a constant of the verifier, so when the envelope layout is
  // requested it is checked before the image is read at all.
  if (layout === "envelope") {
    if (arch.envelopeHex === "" || arch.envelopeSha256 === "") {
      return refuse(
        "elf-envelope",
        "no pinned startup envelope is defined for " + arch.archName + "; pass --layout standalone",
        null,
        "envelope pin",
      );
    }
    if (digest(envelopeBytes) !== arch.envelopeSha256) {
      return refuse("elf-envelope", "the pinned envelope bytes do not match the pinned digest", null, "envelope pin");
    }
  }

  if (image.length < ELF_HEADER_BYTES) {
    return refuse(
      "elf-malformed",
      "the image is " + String(image.length) + " bytes; an ELF64 header is " + String(ELF_HEADER_BYTES),
      0,
      "ELF header",
    );
  }
  if (
    (image[0] as number) !== 0x7f ||
    (image[1] as number) !== 0x45 ||
    (image[2] as number) !== 0x4c ||
    (image[3] as number) !== 0x46
  ) {
    return refuse("elf-malformed", "the image does not start with the ELF magic", 0, "ELF header");
  }
  if ((image[4] as number) !== arch.elfClass) {
    return refuse("elf-malformed", "the image is not ELFCLASS64", 4, "ELF header");
  }
  if ((image[5] as number) !== arch.elfData) {
    return refuse("elf-malformed", "the image is not ELFDATA2LSB", 5, "ELF header");
  }
  if ((image[6] as number) !== 1) {
    return refuse("elf-malformed", "the image's ELF version is not EV_CURRENT", 6, "ELF header");
  }
  if ((image[7] as number) !== 0 && (image[7] as number) !== 3) {
    return refuse("elf-malformed", "the image names an OS ABI that this profile does not define", 7, "ELF header");
  }
  const maxImageBytes = normalizeMaxImageBytes(options.maxImageBytes);
  if (image.length > maxImageBytes) {
    return refuse(
      "elf-layout",
      "the image is " + String(image.length) + " bytes, past the " + String(maxImageBytes) + "-byte bound",
      null,
      "image bound",
    );
  }

  const type = readU16(image, 16);
  const machine = readU16(image, 18);
  const version = readU32(image, 20);
  base.elf.type = type;
  base.elf.machine = machine;

  if (machine !== arch.elfMachine) {
    return refuse("elf-machine", "e_machine is " + String(machine) + "; the target is " + arch.archName, 18, "ELF header");
  }
  if (version !== 1) {
    return refuse("elf-malformed", "e_version is not 1", 20, "ELF header");
  }
  if (type !== ET_EXEC && type !== ET_DYN) {
    return refuse(
      "elf-type",
      "e_type is " + String(type) + "; only ET_EXEC or static PIE ET_DYN is a whole program",
      16,
      "ELF header",
    );
  }

  const entry = readU64(image, 24);
  const phoff = readU64(image, 32);
  const shoff = readU64(image, 40);
  if (entry === null || phoff === null || shoff === null) {
    return refuse("elf-malformed", "an ELF header field is larger than a byte offset can be", 24, "ELF header");
  }
  const ehsize = readU16(image, 52);
  const phentsize = readU16(image, 54);
  const phnum = readU16(image, 56);
  const shentsize = readU16(image, 58);
  const shnum = readU16(image, 60);
  base.elf.entry = entry;

  if (ehsize !== ELF_HEADER_BYTES) {
    return refuse("elf-malformed", "e_ehsize is " + String(ehsize) + ", not 64", 52, "ELF header");
  }
  if (phentsize !== PROGRAM_HEADER_BYTES) {
    return refuse("elf-malformed", "e_phentsize is " + String(phentsize) + ", not 56", 54, "ELF header");
  }
  if (phnum < 1 || phnum > MAX_PROGRAM_HEADERS) {
    return refuse(
      "elf-malformed",
      "e_phnum is " + String(phnum) + "; a whole program has 1 to " + String(MAX_PROGRAM_HEADERS),
      56,
      "ELF header",
    );
  }
  if (phoff < ELF_HEADER_BYTES || phoff + phnum * PROGRAM_HEADER_BYTES > image.length) {
    return refuse("elf-malformed", "the program header table lies outside the image", 32, "program headers");
  }

  if (shnum > 0) {
    if (shoff === 0 || shentsize !== SECTION_HEADER_BYTES || shnum > MAX_SECTION_HEADERS) {
      return refuse("elf-malformed", "the section header table is malformed", 58, "section headers");
    }
    if (shoff + shnum * SECTION_HEADER_BYTES > image.length) {
      return refuse("elf-malformed", "the section header table lies outside the image", 40, "section headers");
    }
  } else if (shoff !== 0) {
    return refuse("elf-malformed", "e_shoff is set but e_shnum is 0", 60, "section headers");
  }

  type LoadSegment = {
    index: number;
    flags: number;
    fileOffset: number;
    vaddr: number;
    fileSize: number;
    memorySize: number;
    align: number;
  };
  const loads: LoadSegment[] = [];
  const segments: SegmentFacts[] = [];
  let stackHeader: { at: number; flags: number } | null = null;
  let ehFrameHeaderCount = 0;
  let propertyHeader: {
    at: number;
    flags: number;
    fileOffset: number;
    vaddr: number;
    fileSize: number;
    memorySize: number;
    align: number;
  } | null = null;

  for (let index = 0; index < phnum; index++) {
    const at = phoff + index * PROGRAM_HEADER_BYTES;
    const pType = readU32(image, at);
    const pFlags = readU32(image, at + 4);
    const pOffset = readU64(image, at + 8);
    const pVaddr = readU64(image, at + 16);
    const pFilesz = readU64(image, at + 32);
    const pMemsz = readU64(image, at + 40);
    const pAlign = readU64(image, at + 48);
    if (pOffset === null || pVaddr === null || pFilesz === null || pMemsz === null || pAlign === null) {
      return refuse("elf-malformed", "program header " + String(index) + " holds a field past 2^53", at, "program headers");
    }
    segments.push({
      index,
      type: pType,
      flags: pFlags,
      perms: permsOf(pFlags),
      file_offset: pOffset,
      vaddr: pVaddr,
      file_size: pFilesz,
      memory_size: pMemsz,
      align: pAlign,
    });

    if (pType === PT_INTERP) {
      return refuse("elf-interpreter", "the image requests a PT_INTERP interpreter", at, "program headers");
    }
    if (pType === PT_DYNAMIC) {
      return refuse("elf-dynamic", "the image carries a PT_DYNAMIC section", at, "program headers");
    }
    if (pType === PT_TLS) {
      return refuse("elf-layout", "the image carries thread-local storage, which needs a runtime", at, "program headers");
    }
    if (pType === PT_GNU_STACK) {
      if (stackHeader !== null) {
        return refuse("elf-program-header", "the image has more than one PT_GNU_STACK header", at, "program headers");
      }
      stackHeader = { at, flags: pFlags };
      continue;
    }
    if (pType === PT_LOAD) {
      loads.push({
        index,
        flags: pFlags,
        fileOffset: pOffset,
        vaddr: pVaddr,
        fileSize: pFilesz,
        memorySize: pMemsz,
        align: pAlign,
      });
      continue;
    }
    if (pType === PT_GNU_PROPERTY) {
      if (propertyHeader !== null) {
        return refuse("elf-cet", "the image has more than one PT_GNU_PROPERTY header", at, "CET properties");
      }
      propertyHeader = {
        at,
        flags: pFlags,
        fileOffset: pOffset,
        vaddr: pVaddr,
        fileSize: pFilesz,
        memorySize: pMemsz,
        align: pAlign,
      };
      continue;
    }
    if (pType === PT_GNU_EH_FRAME) {
      ehFrameHeaderCount += 1;
      if (ehFrameHeaderCount > 1) {
        return refuse("elf-program-header", "the image has more than one PT_GNU_EH_FRAME header", at, "program headers");
      }
      if (
        (pFlags & (PF_W | PF_X)) !== 0 ||
        pFilesz !== pMemsz ||
        pOffset > image.length ||
        pFilesz > image.length - pOffset
      ) {
        return refuse(
          "elf-program-header",
          "PT_GNU_EH_FRAME must be read-only, file-backed, and inside the image",
          at,
          "program headers",
        );
      }
      continue;
    }
    if (
      pType === PT_NOTE ||
      pType === PT_PHDR ||
      pType === PT_GNU_RELRO
    ) {
      continue;
    }
    return refuse("elf-program-header", "program header " + String(index) + " has type " + String(pType), at, "program headers");
  }
  base.elf.segments = segments;

  if (stackHeader === null) {
    return refuse(
      "elf-stack",
      "the image has no PT_GNU_STACK header, so its stack would be executable",
      phoff,
      "stack permissions",
    );
  }
  if ((stackHeader.flags & PF_X) !== 0) {
    return refuse("elf-stack", "the image requests an executable stack", stackHeader.at + 4, "stack permissions");
  }
  base.elf.hardening.nx_stack = true;

  if (loads.length === 0) {
    return refuse("elf-layout", "the image has no PT_LOAD segment", phoff, "segments");
  }

  const rawMaxBss = options.maxBssBytes === undefined ? MAX_IMAGE_BYTES : options.maxBssBytes;
  /* A bound that is not a finite number would compare false against every size and let any
     BSS through, so it falls back to the default bound instead of turning the check off. */
  const finiteMaxBss = Number.isFinite(rawMaxBss) ? rawMaxBss : MAX_IMAGE_BYTES;
  const maxBssBytes =
    finiteMaxBss < MAX_IMAGE_BYTES ? MAX_IMAGE_BYTES : finiteMaxBss > MAX_BSS_BYTES ? MAX_BSS_BYTES : finiteMaxBss;

  for (const load of loads) {
    // System V gABI Ch. 5: loadable segments must be page-congruent (p_offset % page == p_vaddr % page).
    // Disjointness of the rounded virtual pages is enforced below so no two segments share a mapped page.
    if ((load.fileOffset % arch.pageBytes) !== (load.vaddr % arch.pageBytes)) {
      return refuse(
        "elf-segment-unaligned",
        "segment " + String(load.index) + " is not page-congruent (offset " + String(load.fileOffset) +
          ", address " + String(load.vaddr) + ")",
        null,
        "segments",
      );
    }
    // A static PIE is placed by its loader relative to a base the kernel chooses, so its
    // first segment legitimately sits at image-relative address 0. Only an `ET_EXEC` image
    // names absolute addresses, and there a segment that maps the null page is refused.
    if (type === ET_EXEC && load.vaddr < arch.pageBytes) {
      return refuse("elf-layout", "segment " + String(load.index) + " maps the null page", null, "segments");
    }
    if (load.fileSize > 0 && load.fileOffset + load.fileSize > image.length) {
      return refuse(
        "elf-layout",
        "segment " + String(load.index) + " ends at file offset " + String(load.fileOffset + load.fileSize) +
          ", past the " + String(image.length) + "-byte image",
        null,
        "segments",
      );
    }
    if (load.fileOffset > image.length) {
      return refuse(
        "elf-layout",
        "segment " + String(load.index) + " names file offset " + String(load.fileOffset) +
          ", past the " + String(image.length) + "-byte image",
        null,
        "segments",
      );
    }
    if (load.vaddr > Number.MAX_SAFE_INTEGER - load.memorySize) {
      return refuse("elf-layout", "segment " + String(load.index) + " virtual address range overflows 2^53", null, "segments");
    }
    if (load.fileSize > load.memorySize) {
      return refuse("elf-layout", "segment " + String(load.index) + " has p_filesz larger than p_memsz", null, "segments");
    }
    // System V gABI Ch. 5: the zero-filled BSS tail is `(p_memsz - p_filesz)` on any non-executable
    // PT_LOAD segment (both BSS-only and combined `.data` + `.bss` RW segments). File-backed bytes
    // are already bounded by `image.length <= maxImageBytes`.
    const bssTail = load.memorySize - load.fileSize;
    if ((load.flags & PF_X) !== 0) {
      if (load.memorySize > maxImageBytes) {
        return refuse(
          "elf-layout",
          "segment " + String(load.index) + " maps " + String(load.memorySize) + " bytes, past the " +
            String(maxImageBytes) + "-byte image bound",
          null,
          "segments",
        );
      }
    } else if (bssTail > maxBssBytes) {
      return refuse(
        "elf-layout",
        load.fileSize === 0
          ? "segment " + String(load.index) + " maps " + String(bssTail) + " bytes, past the " +
              String(maxBssBytes) + "-byte image bound"
          : "segment " + String(load.index) + " maps " + String(bssTail) + " BSS bytes (p_memsz - p_filesz), past the " +
              String(maxBssBytes) + "-byte BSS bound",
        null,
        "segments",
      );
    }
    if ((load.flags & PF_R) === 0) {
      return refuse("elf-wx", "segment " + String(load.index) + " is not readable", null, "segment permissions");
    }
    if ((load.flags & PF_W) !== 0 && (load.flags & PF_X) !== 0) {
      return refuse("elf-wx", "segment " + String(load.index) + " is both writable and executable", null, "segment permissions");
    }
  }
  base.elf.hardening.wx = true;

  const byAddress = loads.slice();
  byAddress.sort((a, b) => a.vaddr - b.vaddr);
  let hasGuardGaps = true;
  for (let i = 1; i < byAddress.length; i++) {
    const previous = byAddress[i - 1] as LoadSegment;
    const current = byAddress[i] as LoadSegment;
    if (previous.vaddr + previous.memorySize > current.vaddr) {
      return refuse(
        "elf-segment-overlap",
        "segments " + String(previous.index) + " and " + String(current.index) + " overlap in memory",
        null,
        "segments",
      );
    }
    const prevMapPageEnd = Math.ceil((previous.vaddr + previous.memorySize) / arch.pageBytes) * arch.pageBytes;
    const curMapPageStart = Math.floor(current.vaddr / arch.pageBytes) * arch.pageBytes;
    if (curMapPageStart < prevMapPageEnd) {
      const wxConflict =
        ((previous.flags & PF_X) !== 0 && (current.flags & PF_W) !== 0) ||
        ((previous.flags & PF_W) !== 0 && (current.flags & PF_X) !== 0);
      return refuse(
        wxConflict ? "elf-wx" : "elf-segment-overlap",
        "segments " + String(previous.index) + " and " + String(current.index) +
          (wxConflict
            ? " share a mapped page with both writable and executable permissions"
            : " overlap once rounded to " + String(arch.pageBytes) + "-byte pages"),
        null,
        wxConflict ? "segment permissions" : "segments",
      );
    }
    const guardGapBytes = arch.id === AARCH64_ARCH.id ? ARM64_GUARD_GAP_BYTES : arch.pageBytes;
    const prevPageEnd = Math.ceil((previous.vaddr + previous.memorySize) / guardGapBytes) * guardGapBytes;
    const curPageStart = Math.floor(current.vaddr / guardGapBytes) * guardGapBytes;
    if (curPageStart < prevPageEnd + guardGapBytes) {
      hasGuardGaps = false;
      if (options.requireGuardGaps === true) {
        return refuse(
          "elf-guard-gap",
          "segments " + String(previous.index) + " and " + String(current.index) +
            " lack a " + String(guardGapBytes) + "-byte unmapped guard gap between them",
          null,
          "guard pages",
        );
      }
    }
  }
  base.elf.hardening.guard_gaps = hasGuardGaps;

  let isa1Needed = 0;
  if (propertyHeader !== null) {
    if (
      (propertyHeader.flags & PF_R) === 0 ||
      (propertyHeader.flags & (PF_W | PF_X)) !== 0 ||
      propertyHeader.fileSize !== propertyHeader.memorySize ||
      propertyHeader.align !== 8 ||
      propertyHeader.fileOffset + propertyHeader.fileSize > image.length
    ) {
      return refuse(
        "elf-cet",
        "PT_GNU_PROPERTY must be read-only, 8-byte aligned, file-backed, and inside the image",
        propertyHeader.at,
        "CET properties",
      );
    }
    let coveredByRoLoad = false;
    for (const load of loads) {
      if (
        (load.flags & PF_R) !== 0 &&
        (load.flags & (PF_W | PF_X)) === 0 &&
        propertyHeader.fileOffset >= load.fileOffset &&
        propertyHeader.fileOffset + propertyHeader.fileSize <= load.fileOffset + load.fileSize &&
        propertyHeader.vaddr === load.vaddr + (propertyHeader.fileOffset - load.fileOffset)
      ) {
        coveredByRoLoad = true;
        break;
      }
    }
    if (!coveredByRoLoad) {
      return refuse(
        "elf-cet",
        "PT_GNU_PROPERTY must lie inside a read-only PT_LOAD segment",
        propertyHeader.at,
        "CET properties",
      );
    }
    const parsedProp = parseGnuPropertyNote(image, propertyHeader.fileOffset, propertyHeader.fileSize);
    if (parsedProp.ok === false) {
      return refuse("elf-cet", parsedProp.message, parsedProp.offset, "CET properties");
    }
    isa1Needed = parsedProp.isa1Needed;
    base.elf.hardening.cet_ibt = parsedProp.ibt;
    base.elf.hardening.cet_shstk = parsedProp.shstk;
    base.elf.hardening.cet_marker_present = parsedProp.ibt && parsedProp.shstk;
    if (arch.id === AARCH64_ARCH.id) {
      base.elf.hardening.arm64_bti = parsedProp.arm64Bti;
      base.elf.hardening.arm64_pac = parsedProp.arm64Pac;
    }
  }
  const byOffset = loads.slice();
  byOffset.sort((a, b) => a.fileOffset - b.fileOffset);
  for (let i = 1; i < byOffset.length; i++) {
    const previous = byOffset[i - 1] as LoadSegment;
    const current = byOffset[i] as LoadSegment;
    if (previous.fileOffset + previous.fileSize > current.fileOffset) {
      return refuse(
        "elf-segment-overlap",
        "segments " + String(previous.index) + " and " + String(current.index) + " overlap in the file",
        null,
        "segments",
      );
    }
  }

  const executable = loads.filter((load) => (load.flags & PF_X) !== 0);
  if (executable.length === 0) {
    return refuse("elf-layout", "the image has no executable segment", phoff, "segments");
  }
  executable.sort((a, b) => a.fileOffset - b.fileOffset);
  for (const seg of executable) {
    if (seg.fileSize !== seg.memorySize) {
      return refuse("elf-layout", "the executable segment has a zero-filled tail", null, "segments");
    }
    if (arch.insnAlign > 1 && seg.fileSize % arch.insnAlign !== 0) {
      return refuse(
        "elf-layout",
        "executable segment " + String(seg.index) + " size " + String(seg.fileSize) +
          " is not a multiple of " + String(arch.insnAlign),
        null,
        "segments",
      );
    }
  }

  let envelopeSeg: LoadSegment | null = null;
  let envelopeLen = 0;
  let pinnedHasCpuGate = false;
  let pinnedCpuGateLevel: "x86-64-v2" | "x86-64-v3" | "x86-64-v4" | null = null;
  let pinnedTableDrivenGate = false;
  let pinnedGateFeatureMask = 0;
  let standaloneGateSpan: { seg: LoadSegment; offset: number; vaddr: number; len: number } | null = null;
  if (layout === "envelope") {
    const basePin = envelopePinFor(arch, type, entry);
    if (basePin === null) {
      return refuse(
        "elf-envelope",
        "no pinned startup envelope is defined for " + arch.archName + "; pass --layout standalone",
        null,
        "envelope pin",
      );
    }
    for (const seg of executable) {
      if (seg.vaddr === basePin.vaddr) {
        envelopeSeg = seg;
        break;
      }
    }
    if (envelopeSeg === null) {
      const firstCode = executable[0] as LoadSegment;
      return refuse(
        "elf-envelope",
        "the executable segment starts at " + String(firstCode.vaddr) + "; the pinned envelope starts at " + String(basePin.vaddr),
        null,
        "envelope pin",
      );
    }
    const pin = envelopePinFor(arch, type, entry, image, envelopeSeg.fileOffset) ?? basePin;
    pinnedHasCpuGate = pin.hasCpuGate === true;
    pinnedCpuGateLevel = pin.cpuGateLevel ?? null;
    pinnedTableDrivenGate = pin.tableDrivenGate === true;
    if (pinnedTableDrivenGate) {
      let descFileOff = -1;
      for (const seg of loads) {
        if (
          GATED_ENVELOPE_DESCRIPTOR_VA >= seg.vaddr &&
          GATED_ENVELOPE_DESCRIPTOR_VA + 16 <= seg.vaddr + seg.fileSize
        ) {
          if ((seg.flags & PF_R) === 0 || (seg.flags & PF_W) !== 0 || (seg.flags & PF_X) !== 0) {
            return refuse(
              "elf-missing-cpu-gate",
              "gated startup envelope feature descriptor at 0x0f00 must reside in a read-only non-executable PT_LOAD segment",
              null,
              "CPU feature gate",
            );
          }
          descFileOff = seg.fileOffset + (GATED_ENVELOPE_DESCRIPTOR_VA - seg.vaddr);
          break;
        }
      }
      if (descFileOff < 0 || descFileOff + 16 > image.length) {
        return refuse(
          "elf-missing-cpu-gate",
          "gated startup envelope is missing its 16-byte read-only feature descriptor at VA 0x0f00",
          null,
          "CPU feature gate",
        );
      }
      const reqLo = readU32(image, descFileOff);
      const sveVlLo = readU32(image, descFileOff + 8);
      const sveVlHi = readU32(image, descFileOff + 12);
      if (arch.id === X86_64_ARCH.id && (sveVlLo !== 0 || sveVlHi !== 0)) {
        return refuse(
          "elf-missing-cpu-gate",
          "x86-64 gated envelope reserved descriptor word at 0x0f08 must be zero",
          descFileOff + 8,
          "CPU feature gate",
        );
      }
      if (
        arch.id === AARCH64_ARCH.id &&
        (reqLo & (ARM64_FEAT_SVE | ARM64_FEAT_SVE2)) !== 0 &&
        ((sveVlLo & 0xffff) === 0 || (sveVlLo >>> 16) !== 0 || sveVlHi !== 0)
      ) {
        return refuse(
          "elf-missing-cpu-gate",
          "AArch64 SVE gated envelope must declare a valid non-empty 16-bit proved_sve_vl_mask at VA 0x0f08",
          descFileOff + 8,
          "CPU feature gate",
        );
      }
      pinnedGateFeatureMask = reqLo >>> 0;
    }
    base.elf.envelope = {
      vaddr: pin.vaddr,
      file_offset: envelopeSeg.fileOffset,
      bytes: pin.bytes.length,
      sha256: "",
    };
    if (envelopeSeg.fileSize < pin.bytes.length) {
      return refuse("elf-envelope", "the executable segment is shorter than the pinned envelope", null, "envelope pin");
    }
    if (entry !== pin.vaddr) {
      return refuse(
        "elf-entry",
        "e_entry is " + String(entry) + "; every image is entered at the pinned envelope, " + String(pin.vaddr),
        24,
        "entry point",
      );
    }
    const actualEnvelope: number[] = [];
    let mismatchAt: number | null = null;
    for (let i = 0; i < pin.bytes.length; i++) {
      const byte = image[envelopeSeg.fileOffset + i] as number;
      actualEnvelope.push(byte);
      if (mismatchAt === null && byte !== (pin.bytes[i] as number)) {
        mismatchAt = i;
      }
    }
    const actualDigest = digest(actualEnvelope);
    base.elf.envelope.sha256 = actualDigest;
    if (mismatchAt !== null) {
      return refuse(
        "elf-envelope",
        "the envelope byte at offset " + String(mismatchAt) + " is not the pinned byte",
        envelopeSeg.fileOffset + mismatchAt,
        "envelope pin",
      );
    }
    if (actualDigest !== pin.sha256) {
      return refuse(
        "elf-envelope",
        "the envelope digest " + actualDigest + " does not match the pinned digest " + pin.sha256,
        envelopeSeg.fileOffset,
        "envelope pin",
      );
    }
    // The pinned envelope reads stdin at envelope+scratchOffset and formats decimal digits
    // downward inside a 0x2000-byte writable scratch segment covering [rwStart, rwEnd).
    const rwStart = pin.vaddr + pin.scratchOffset;
    const rwEnd = rwStart + 0x2000;
    let hasEnvelopeScratch = false;
    for (const load of loads) {
      if (
        (load.flags & PF_W) !== 0 &&
        (load.flags & PF_X) === 0 &&
        load.vaddr <= rwStart &&
        load.vaddr + load.memorySize >= rwEnd
      ) {
        hasEnvelopeScratch = true;
        break;
      }
    }
    if (hasEnvelopeScratch === false) {
      return refuse(
        "elf-layout",
        "the image has no writable scratch segment covering " + String(rwStart) + ".." + String(rwEnd),
        null,
        "segments",
      );
    }
    envelopeLen = pin.bytes.length;
  } else {
    base.elf.envelope = {
      vaddr: 0,
      file_offset: 0,
      bytes: 0,
      sha256: "",
    };
    for (const seg of executable) {
      if (entry >= seg.vaddr && entry < seg.vaddr + seg.fileSize) {
        const entryFileOffset = seg.fileOffset + (entry - seg.vaddr);
        const gate = matchStandaloneCpuGate(arch, image, entryFileOffset);
        if (gate !== null && entryFileOffset + gate.bytes.length <= seg.fileOffset + seg.fileSize) {
          pinnedHasCpuGate = true;
          pinnedCpuGateLevel = gate.level;
          pinnedGateFeatureMask = gate.featureMask;
          standaloneGateSpan = {
            seg,
            offset: entryFileOffset,
            vaddr: entry,
            len: gate.bytes.length,
          };
        }
        break;
      }
    }
  }

  if (shnum > 0) {
    for (let index = 0; index < shnum; index++) {
      const at = shoff + index * SECTION_HEADER_BYTES;
      const shType = readU32(image, at + 4);
      if (shType === SHT_RELA || shType === SHT_REL) {
        return refuse("elf-relocation", "section " + String(index) + " holds relocations", at, "relocations");
      }
      if (shType === SHT_DYNAMIC) {
        return refuse("elf-dynamic", "section " + String(index) + " is a dynamic section", at, "dynamic linking");
      }
      const shOffset = readU64(image, at + 24);
      const shSize = readU64(image, at + 32);
      if (shOffset === null || shSize === null) {
        return refuse("elf-malformed", "section " + String(index) + " holds a field past 2^53", at, "section headers");
      }
      // A NOBITS section (bss) has no bytes in the file, so its offset may lie past EOF.
      if (shType !== SHT_NOBITS && shSize > 0 && shOffset + shSize > image.length) {
        return refuse("elf-layout", "section " + String(index) + " lies outside the image", at, "section headers");
      }
    }
  }

  const segmentFor = (fileOffset: number, capacity: number): LoadSegment | null => {
    for (const seg of executable) {
      if (fileOffset >= seg.fileOffset && fileOffset + capacity <= seg.fileOffset + seg.fileSize) {
        return seg;
      }
    }
    return null;
  };

  type Span = {
    id: string;
    kind: ImageSpanKind;
    offset: number;
    vaddr: number;
    capacity: number;
    used: number;
    audited: boolean;
    /** True when the caller checked a catalog placement's bytes against its named bundle. */
    pinned: boolean;
    sideEffectClass: string | null;
    seg: LoadSegment;
  };
  const spans: Span[] = [];
  const seenIds = new Set<string>();
  const pinnedCatalog = new Set<string>(options.pinnedCatalog ?? []);
  if (envelopeSeg !== null) {
    spans.push({
      id: "envelope",
      kind: "envelope",
      offset: envelopeSeg.fileOffset,
      vaddr: envelopeSeg.vaddr,
      capacity: envelopeLen,
      used: envelopeLen,
      audited: true,
      pinned: false,
      sideEffectClass: null,
      seg: envelopeSeg,
    });
    seenIds.add("envelope");
  } else if (standaloneGateSpan !== null) {
    spans.push({
      id: "cpu-gate",
      kind: "envelope",
      offset: standaloneGateSpan.offset,
      vaddr: standaloneGateSpan.vaddr,
      capacity: standaloneGateSpan.len,
      used: standaloneGateSpan.len,
      audited: true,
      pinned: false,
      sideEffectClass: null,
      seg: standaloneGateSpan.seg,
    });
    seenIds.add("cpu-gate");
  }

  const authored = options.ranges ?? [];
  const catalog = options.catalog ?? [];
  if (authored.length > MAX_ELF_RANGES || catalog.length > MAX_ELF_RANGES) {
    return refuse(
      "elf-region",
      "declared range count exceeds the " + String(MAX_ELF_RANGES) + "-range bound",
      null,
      "range layout",
    );
  }
  /* A range that holds a catalog placement is in the range table, because the receipt
   * records the pin there, and in the catalog list, because that list is what names the
   * contract. It is one range, verified once as the catalog span. The two records have to
   * describe the same slot, or one of them is describing an image the other does not have. */
  const placedIds = new Set<string>();
  const catalogById = new Map<string, CatalogRange>();
  for (const entry of catalog) {
    if (catalogById.has(entry.range_id)) {
      return refuse("elf-region", "range id " + entry.range_id + " is declared twice", null, "range layout");
    }
    catalogById.set(entry.range_id, entry);
  }
  /* Each range's allowed edges become a set once, before any instruction is decoded: a
   * membership test per decoded `endbr64` against the list itself costs one comparison per
   * entry, so a list padded with duplicates would multiply the whole decode sweep. An edge
   * is a byte offset inside its own range, and the ranges are disjoint slots in the image,
   * so the image's own byte count is the most entries every list together can add: a longer
   * list is refused rather than deduplicated, because the extra entries say nothing the
   * image has room for. */
  const allowedEdgesBySpan = new Map<string, ReadonlySet<number>>();
  let allowedEdgeEntries = 0;
  for (const range of authored) {
    if (seenIds.has(range.range_id)) {
      return refuse("elf-region", "range id " + range.range_id + " is declared twice", null, "range layout");
    }
    seenIds.add(range.range_id);
    if (range.capacity <= 0 || range.used_length < 0 || range.used_length > range.capacity) {
      return refuse(
        "elf-region",
        "range " + range.range_id + " has less capacity than used length",
        null,
        "range layout",
      );
    }
    if (
      arch.insnAlign > 1 &&
      (range.file_offset % arch.insnAlign !== 0 ||
        range.capacity % arch.insnAlign !== 0 ||
        range.used_length % arch.insnAlign !== 0)
    ) {
      return refuse(
        "elf-region",
        "range " + range.range_id + " offset, capacity, and used_length must be multiples of " + String(arch.insnAlign),
        null,
        "range layout",
      );
    }
    const seg = segmentFor(range.file_offset, range.capacity);
    if (seg === null) {
      return refuse(
        "elf-region",
        "range " + range.range_id + " lies outside the executable segment",
        null,
        "range layout",
      );
    }
    allowedEdgeEntries += range.allowed_edges.length;
    if (allowedEdgeEntries > image.length) {
      return refuse(
        "elf-region",
        "the ranges list more allowed edges than the image has bytes (" + String(image.length) + ")",
        null,
        "allowed edges",
      );
    }
    const spanEdges = new Set<number>();
    for (const edge of range.allowed_edges) {
      if (edge < 0 || edge >= range.used_length || (arch.insnAlign > 1 && edge % arch.insnAlign !== 0)) {
        return refuse(
          "edge-into-trap",
          "range " + range.range_id + " names invalid edge " + String(edge) + " for used length " + String(range.used_length),
          range.file_offset + Math.max(edge, 0),
          "allowed edges",
        );
      }
      spanEdges.add(edge);
    }
    allowedEdgesBySpan.set(range.range_id, spanEdges);
    const placement = catalogById.get(range.range_id);
    if (placement !== undefined) {
      if (
        placement.file_offset !== range.file_offset ||
        placement.capacity !== range.capacity ||
        placement.used_length !== range.used_length
      ) {
        return refuse(
          "elf-region",
          "range " + range.range_id + " is declared as a catalog range at offset " +
            String(placement.file_offset) + " and as an authored range at offset " +
            String(range.file_offset),
          null,
          "range layout",
        );
      }
      // Verified once, by the catalog pass below, which holds the facts the policy reads.
      placedIds.add(range.range_id);
      continue;
    }
    if (
      standaloneGateSpan !== null &&
      range.file_offset === standaloneGateSpan.offset &&
      range.used_length >= standaloneGateSpan.len
    ) {
      if (range.capacity === standaloneGateSpan.len) {
        continue;
      }
      const shiftedEdges = new Set<number>();
      for (const edge of spanEdges) {
        if (edge >= standaloneGateSpan.len) {
          shiftedEdges.add(edge - standaloneGateSpan.len);
        }
      }
      allowedEdgesBySpan.set(range.range_id, shiftedEdges);
      spans.push({
        id: range.range_id,
        kind: "authored",
        offset: range.file_offset + standaloneGateSpan.len,
        vaddr: seg.vaddr + (range.file_offset - seg.fileOffset) + standaloneGateSpan.len,
        capacity: range.capacity - standaloneGateSpan.len,
        used: range.used_length - standaloneGateSpan.len,
        audited: false,
        pinned: false,
        sideEffectClass: null,
        seg,
      });
      continue;
    }
    spans.push({
      id: range.range_id,
      kind: "authored",
      offset: range.file_offset,
      vaddr: seg.vaddr + (range.file_offset - seg.fileOffset),
      capacity: range.capacity,
      used: range.used_length,
      audited: false,
      pinned: false,
      sideEffectClass: null,
      seg,
    });
  }

  const pendingAuditedCatalog: { span: Span; range: CatalogRange }[] = [];
  for (const range of catalog) {
    if (range.capacity <= 0 || range.used_length <= 0 || range.used_length > range.capacity) {
      return refuse(
        "elf-region",
        "catalog range " + range.range_id + " has less capacity than used length",
        null,
        "range layout",
      );
    }
    if (
      arch.insnAlign > 1 &&
      (range.file_offset % arch.insnAlign !== 0 ||
        range.capacity % arch.insnAlign !== 0 ||
        range.used_length % arch.insnAlign !== 0)
    ) {
      return refuse(
        "elf-region",
        "catalog range " + range.range_id + " offset, capacity, and used_length must be multiples of " + String(arch.insnAlign),
        null,
        "range layout",
      );
    }
    const seg = segmentFor(range.file_offset, range.capacity);
    if (seg === null) {
      return refuse(
        "elf-region",
        "catalog range " + range.range_id + " lies outside the executable segment",
        null,
        "range layout",
      );
    }
    /* An id the range table also declared is the placement's own entry, which the authored
     * pass above matched and left for this one. Anything else that collides is a second
     * declaration of the same id. */
    if (seenIds.has(range.range_id) && !placedIds.has(range.range_id)) {
      return refuse("elf-region", "range id " + range.range_id + " is declared twice", null, "range layout");
    }
    seenIds.add(range.range_id);
    const span: Span = {
      id: range.range_id,
      kind: "catalog",
      offset: range.file_offset,
      vaddr: seg.vaddr + (range.file_offset - seg.fileOffset),
      capacity: range.capacity,
      used: range.used_length,
      audited: false,
      pinned: pinnedCatalog.has(range.range_id),
      sideEffectClass: range.side_effect_class,
      seg,
    };
    spans.push(span);
    if (isAuditedSyscallBundle(range.verification_mode, range.side_effect_class)) {
      pendingAuditedCatalog.push({ span, range });
    }
  }

  const declaredSpanCount = envelopeSeg !== null ? spans.length - 1 : spans.length;
  if (declaredSpanCount > MAX_ELF_RANGES) {
    return refuse(
      "elf-region",
      "declared range count exceeds the " + String(MAX_ELF_RANGES) + "-range bound",
      null,
      "range layout",
    );
  }

  const dataRanges = options.dataRanges ?? [];
  if (dataRanges.length > MAX_ELF_RANGES) {
    return refuse(
      "elf-region",
      "declared data range count exceeds the " + String(MAX_ELF_RANGES) + "-range bound",
      null,
      "range layout",
    );
  }
  for (const dr of dataRanges) {
    if (seenIds.has(dr.range_id)) {
      return refuse("elf-region", "range id " + dr.range_id + " is declared twice", null, "range layout");
    }
    seenIds.add(dr.range_id);
    if (dr.file_offset < 0 || dr.capacity <= 0 || dr.used_length < 0 || dr.used_length > dr.capacity) {
      return refuse("elf-region", "data range " + dr.range_id + " has invalid bounds", null, "range layout");
    }
    const drStart = dr.file_offset;
    const drEnd = dr.file_offset + dr.capacity;
    if (drEnd > image.length) {
      return refuse(
        "image-truncated",
        "data range " + dr.range_id + " ends at " + String(drEnd) + ", past the image's " + String(image.length) + " bytes",
        drStart,
        "range layout",
      );
    }
    for (const seg of executable) {
      const segPageStart = Math.floor(seg.fileOffset / arch.pageBytes) * arch.pageBytes;
      const segPageEnd = Math.ceil((seg.fileOffset + seg.fileSize) / arch.pageBytes) * arch.pageBytes;
      if (drStart < segPageEnd && segPageStart < drEnd) {
        return refuse(
          "data-range-executable",
          "data range " + dr.range_id + " [" + String(drStart) + ", " + String(drEnd) +
            ") overlaps executable PT_LOAD segment " + String(seg.index) +
            " page range [" + String(segPageStart) + ", " + String(segPageEnd) + ")",
          drStart,
          "data range non-executability",
        );
      }
    }
    // Data ranges must never overlap the ELF64 header, program headers, section headers, or
    // PT_GNU_PROPERTY note, otherwise data writes could alter segment load biases or hardening
    // metadata while per-range call verification still sees the pre-edit layout.
    if (drStart < ELF_HEADER_BYTES) {
      return refuse(
        "data-range-elf-header",
        "data range " + dr.range_id + " [" + String(drStart) + ", " + String(drEnd) +
          ") overlaps ELF64 header [0, " + String(ELF_HEADER_BYTES) + ")",
        drStart,
        "ELF header immutability",
      );
    }
    const phTableEnd = phoff + phnum * PROGRAM_HEADER_BYTES;
    if (drStart < phTableEnd && phoff < drEnd) {
      return refuse(
        "data-range-elf-header",
        "data range " + dr.range_id + " [" + String(drStart) + ", " + String(drEnd) +
          ") overlaps ELF64 program header table [" + String(phoff) + ", " + String(phTableEnd) + ")",
        drStart,
        "ELF header immutability",
      );
    }
    if (shnum > 0) {
      const shTableEnd = shoff + shnum * SECTION_HEADER_BYTES;
      if (drStart < shTableEnd && shoff < drEnd) {
        return refuse(
          "data-range-elf-header",
          "data range " + dr.range_id + " [" + String(drStart) + ", " + String(drEnd) +
            ") overlaps ELF64 section header table [" + String(shoff) + ", " + String(shTableEnd) + ")",
          drStart,
          "ELF header immutability",
        );
      }
    }
    if (propertyHeader !== null) {
      const propStart = propertyHeader.fileOffset;
      const propEnd = propertyHeader.fileOffset + propertyHeader.fileSize;
      if (drStart < propEnd && propStart < drEnd) {
        return refuse(
          "data-range-elf-header",
          "data range " + dr.range_id + " [" + String(drStart) + ", " + String(drEnd) +
            ") overlaps PT_GNU_PROPERTY note [" + String(propStart) + ", " + String(propEnd) + ")",
          drStart,
          "ELF header immutability",
        );
      }
    }
  }

  if (layout === "standalone") {
    if (arch.insnAlign > 1 && entry % arch.insnAlign !== 0) {
      return refuse(
        "elf-entry",
        "e_entry " + String(entry) + " is not aligned to " + String(arch.insnAlign) + " bytes",
        24,
        "entry point",
      );
    }
    let entryMatchesRange = false;
    for (const span of spans) {
      if (span.used > 0 && span.vaddr === entry) {
        entryMatchesRange = true;
        break;
      }
    }
    if (entryMatchesRange === false) {
      return refuse(
        "elf-entry",
        "e_entry " + String(entry) + " does not land at offset 0 of any declared non-empty range",
        24,
        "entry point",
      );
    }
  }

  const bySpanOffset = spans.slice();
  bySpanOffset.sort((a, b) => a.offset - b.offset);
  for (let i = 1; i < bySpanOffset.length; i++) {
    const previous = bySpanOffset[i - 1] as Span;
    const current = bySpanOffset[i] as Span;
    if (previous.offset + previous.capacity > current.offset) {
      return refuse(
        "elf-region",
        "ranges " + previous.id + " and " + current.id + " overlap",
        current.offset,
        "range layout",
      );
    }
  }

  // Only hash catalog spans AFTER all spans are proven disjoint, bounding total hashed bytes
  // to the executable image size and avoiding hashing non-audited catalog placements.
  if (pendingAuditedCatalog.length > 0) {
    const auditedPrimitives = auditedSyscallPrimitives(options.catalogRegistry);
    for (let i = 0; i < pendingAuditedCatalog.length; i++) {
      const item = pendingAuditedCatalog[i]!;
      const range = item.range;
      const rangeDigest = digest(image.slice(range.file_offset, range.file_offset + range.used_length));
      const verifiedPrimitive = auditedPrimitives.get(rangeDigest);
      const audited =
        verifiedPrimitive !== undefined &&
        verifiedPrimitive.target === arch.id &&
        verifiedPrimitive.code_bytes === range.used_length &&
        verifiedPrimitive.side_effect_class === range.side_effect_class;
      // A syscall exception is tied to a verified bundle, not to the label: the range's
      // bytes have to be the audited primitive's bytes, at the same length, under the same
      // side-effect class, or the span is not audited and the policy refuses a syscall.
      item.span.audited = audited;
      item.span.sideEffectClass = audited
        ? (verifiedPrimitive as AuditedSyscallEntry).side_effect_class
        : range.side_effect_class;
    }
  }

  // Check whether `e_entry` starts with `endbr64` (`f3 0f 1e fa`).
  let entryFileOffset: number | null = null;
  for (const seg of executable) {
    if (entry >= seg.vaddr && entry < seg.vaddr + seg.fileSize) {
      entryFileOffset = seg.fileOffset + (entry - seg.vaddr);
      break;
    }
  }
  if (entryFileOffset !== null) {
    base.elf.hardening.entry_endbr64 = hasEndbr64At(image, entryFileOffset);
    if (arch.id === AARCH64_ARCH.id) {
      base.elf.hardening.entry_bti = hasArm64CallLandingAt(image, entryFileOffset);
    }
  } else if (arch.id === AARCH64_ARCH.id) {
    base.elf.hardening.entry_bti = false;
  }

  const cetPolicy: ElfCetPolicy = options.cet ?? "optional";
  const btiPacPolicy: ElfCetPolicy = options.btiPac ?? "optional";
  const decodeMemo = options.decodeMemo ?? createSpanDecodeMemo();
  const activeProfile = options.profile ?? null;
  let elfRoRegions: RoDataRegion[] | null = null;
  const certifiedJumpTableSpans = new Set<string>();
  const certifiedIndirectJumpOffsets = new Set<number>();
  const certifiedIndirectJumpTargets = new Map<number, readonly number[]>();
  const certifiedJumpTableTargetVas = new Set<number>();
  const certifiedJumpsBySpan = new Map<string, readonly CertifiedNativeJumpTable[]>();

  /* Every declared indirect target is looked up per decoded `endbr64`, so the list is held
   * as a set, and a list longer than the image's byte count (the most distinct addresses an
   * image can hold) is refused before the lookup table is built. */
  const declaredTargets: readonly number[] = options.indirectTargets ?? [];
  if (declaredTargets.length > image.length) {
    return refuse(
      "elf-cet",
      "the declared indirect targets are more than the image has bytes (" + String(image.length) + ")",
      null,
      "CET indirect targets",
    );
  }
  const indirectTargets = new Set<number>(declaredTargets);

  // Collect every external interior entry (`rel > 0`) into each span — from cross-span direct
  // branches/calls, `e_entry`, declared `indirectTargets`, and `allowed_edges` — BEFORE jump-table
  // certification using O(log S) span lookup so no cross-span branch can bypass a span's bounds
  // guard, dispatch setup, AArch64 `adrp+add` pair, or syscall policy.
  const interiorEntriesBySpan = new Map<string, Set<number>>();
  const addInteriorEntry = (spanId: string, rel: number): void => {
    if (rel <= 0) return;
    let set = interiorEntriesBySpan.get(spanId);
    if (set === undefined) {
      set = new Set<number>();
      interiorEntriesBySpan.set(spanId, set);
    }
    set.add(rel);
  };
  const nonEmptySpansByVa = spans.filter((sp) => sp.used > 0).sort((a, b) => a.vaddr - b.vaddr);
  const findSpanContainingVa = (va: number): (typeof nonEmptySpansByVa)[number] | null => {
    let lo = 0;
    let hi = nonEmptySpansByVa.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      const cand = nonEmptySpansByVa[mid]!;
      if (va < cand.vaddr) {
        hi = mid - 1;
      } else if (va >= cand.vaddr + cand.used) {
        lo = mid + 1;
      } else {
        return cand;
      }
    }
    return null;
  };
  const entrySpan = findSpanContainingVa(entry);
  if (entrySpan !== null && entry > entrySpan.vaddr) {
    addInteriorEntry(entrySpan.id, entry - entrySpan.vaddr);
  }
  for (const target of indirectTargets) {
    const tSpan = findSpanContainingVa(target);
    if (tSpan !== null && target > tSpan.vaddr) {
      addInteriorEntry(tSpan.id, target - tSpan.vaddr);
    }
  }
  for (let si = 0; si < nonEmptySpansByVa.length; si++) {
    const span = nonEmptySpansByVa[si]!;
    const edges = allowedEdgesBySpan.get(span.id);
    if (edges !== undefined) {
      for (const edge of edges) {
        if (edge > 0 && edge < span.used) addInteriorEntry(span.id, edge);
      }
    }
  }
  for (let si = 0; si < nonEmptySpansByVa.length; si++) {
    const srcSpan = nonEmptySpansByVa[si]!;
    const srcBytes: number[] = [];
    for (let i = srcSpan.offset; i < srcSpan.offset + srcSpan.used; i++) {
      srcBytes.push(image[i] as number);
    }
    const srcDec = decodeSpanMemoized(decodeMemo, arch, srcSpan.offset, srcBytes);
    if (srcDec.ok === false) continue;
    for (let i = 0; i < srcDec.insns.length; i++) {
      const insn = srcDec.insns[i]!;
      if (insn.branchTarget === null) continue;
      const targetVa = srcSpan.vaddr + insn.branchTarget;
      // Refuse any direct branch/call landing in an executable segment's Linux page-rounded
      // prefix `[floor(p_vaddr, page), p_vaddr)` or suffix `[p_vaddr + p_filesz, ceil(..., page))`.
      for (let ei = 0; ei < executable.length; ei++) {
        const seg = executable[ei]!;
        const segPageVaStart = Math.floor(seg.vaddr / arch.pageBytes) * arch.pageBytes;
        const segPageVaEnd = Math.ceil((seg.vaddr + seg.fileSize) / arch.pageBytes) * arch.pageBytes;
        if (targetVa >= segPageVaStart && targetVa < seg.vaddr) {
          return refuse(
            "edge-into-trap",
            "range " + srcSpan.id + " at offset +" + String(insn.offset) +
              " branches to 0x" + targetVa.toString(16) +
              " inside executable segment " + String(seg.index) + " rounded-down page prefix [0x" +
              segPageVaStart.toString(16) + ", 0x" + seg.vaddr.toString(16) + ")",
            srcSpan.offset + insn.offset,
            "executable coverage",
          );
        }
        if (targetVa >= seg.vaddr + seg.fileSize && targetVa < segPageVaEnd) {
          return refuse(
            "edge-into-trap",
            "range " + srcSpan.id + " at offset +" + String(insn.offset) +
              " branches to 0x" + targetVa.toString(16) +
              " inside executable segment " + String(seg.index) + " rounded-up page tail [0x" +
              (seg.vaddr + seg.fileSize).toString(16) + ", 0x" + segPageVaEnd.toString(16) + ")",
            srcSpan.offset + insn.offset,
            "executable coverage",
          );
        }
      }
      const dstSpan = findSpanContainingVa(targetVa);
      if (dstSpan !== null && dstSpan.id !== srcSpan.id && targetVa > dstSpan.vaddr) {
        addInteriorEntry(dstSpan.id, targetVa - dstSpan.vaddr);
      }
    }
  }
  const extraEntriesForSpan = (spanId: string): number[] | null => {
    const set = interiorEntriesBySpan.get(spanId);
    if (set === undefined || set.size === 0) return null;
    return Array.from(set).sort((a, b) => a - b);
  };

  // Certify read-only constant jump tables BEFORE the CET and BTI landing-pad scans so
  // every certified jump-table target VA is registered as an authorized jump landing site
  // (requiring `endbr64` under CET or `bti j`/`bti jc` under BTI/PAC) while any uncertified
  // or stray landing pad still fails closed.
  if (activeProfile !== null && isProjectSupportedProfile(activeProfile.id)) {
    for (const span of spans) {
      if ((span.kind !== "authored" && span.kind !== "catalog") || span.used === 0) {
        continue;
      }
      const spanBytes: number[] = [];
      for (let i = span.offset; i < span.offset + span.used; i++) {
        spanBytes.push(image[i] as number);
      }
      const dec = decodeSpanMemoized(decodeMemo, arch, span.offset, spanBytes);
      if (dec.ok === false) continue;
      const indirectOffsets: number[] = [];
      for (let i = 0; i < dec.insns.length; i++) {
        const insn = dec.insns[i]!;
        if (insn.opClass === "jmp_indirect") {
          indirectOffsets.push(span.offset + insn.offset);
        }
      }
      if (indirectOffsets.length === 0) continue;
      if (elfRoRegions === null) {
        elfRoRegions = extractElfRoRegions(image, segments);
      }
      if (elfRoRegions.length === 0) continue;
      const jtCtx: JumpTableContext = {
        codeVa: span.vaddr,
        roRegions: elfRoRegions,
        isPie: type === ET_DYN,
      };
      const cert = certifyJumpTablesSelfContained(
        dec.insns,
        spanBytes.length,
        activeProfile,
        jtCtx,
        extraEntriesForSpan(span.id),
        options.allowedSyscalls !== undefined && options.allowedSyscalls.length > 0,
      );
      if (cert.ok && cert.jumpTables > 0) {
        certifiedJumpTableSpans.add(span.id);
        certifiedJumpsBySpan.set(span.id, cert.certifiedJumps);
        for (let k = 0; k < indirectOffsets.length; k++) {
          certifiedIndirectJumpOffsets.add(indirectOffsets[k] as number);
        }
        for (let t = 0; t < cert.certifiedJumps.length; t++) {
          const site = cert.certifiedJumps[t]!;
          certifiedIndirectJumpTargets.set(span.offset + site.jmpOffset, site.targetOffsets);
        }
        for (let t = 0; t < cert.jumpTableTargets.length; t++) {
          certifiedJumpTableTargetVas.add(span.vaddr + (cert.jumpTableTargets[t] as number));
        }
      }
    }
  }
  if (cetPolicy === "required") {
    if (base.elf.hardening.cet_ibt === false || base.elf.hardening.cet_shstk === false) {
      return refuse(
        "elf-cet",
        "CET required: image must carry a PT_GNU_PROPERTY note with both IBT and SHSTK bits set",
        propertyHeader === null ? phoff : propertyHeader.at,
        "CET properties",
      );
    }
    if (base.elf.hardening.entry_endbr64 === false) {
      return refuse(
        "elf-cet",
        "CET required: e_entry at 0x" + entry.toString(16) + " must start with endbr64 (f3 0f 1e fa)",
        entryFileOffset,
        "CET entry",
      );
    }
  }

  /* An `endbr64` is a landing pad wherever its four bytes sit, not only at an instruction
   * boundary the decoder reports: the pattern hides inside another instruction's immediate
   * or displacement, or it straddles the end of one range and the start of the next. So the
   * scan walks every executable byte offset, across range and padding boundaries inside one
   * segment, and refuses a pattern the project has not declared as a landing site. */
  if (cetPolicy === "required") {
    const declaredLanding = new Set<number>();
    declaredLanding.add(entry);
    for (const span of spans) {
      if (span.used === 0) {
        continue;
      }
      declaredLanding.add(span.vaddr);
      const spanEdges = allowedEdgesBySpan.get(span.id);
      if (spanEdges === undefined) {
        continue;
      }
      for (const edge of spanEdges) {
        declaredLanding.add(span.vaddr + edge);
      }
    }
    for (const target of indirectTargets) {
      declaredLanding.add(target);
    }
    for (const jtVa of certifiedJumpTableTargetVas) {
      declaredLanding.add(jtVa);
      let jtOff: number | null = null;
      for (const seg of executable) {
        if (jtVa >= seg.vaddr && jtVa + 4 <= seg.vaddr + seg.fileSize) {
          jtOff = seg.fileOffset + (jtVa - seg.vaddr);
          break;
        }
      }
      if (jtOff === null || !hasEndbr64At(image, jtOff)) {
        return refuse(
          "elf-cet",
          "CET required: certified jump-table target 0x" + jtVa.toString(16) + " lacks endbr64 landing pad (f3 0f 1e fa)",
          jtOff,
          "CET indirect targets",
        );
      }
    }
    const execByVa = executable.slice().sort((a, b) => a.vaddr - b.vaddr);
    const readExecByteAtVa = (va: number): { byte: number; fileOffset: number } | null => {
      for (let s = 0; s < execByVa.length; s++) {
        const seg = execByVa[s] as LoadSegment;
        const segPageFileStart = Math.floor(seg.fileOffset / arch.pageBytes) * arch.pageBytes;
        const segPageVaStart = Math.floor(seg.vaddr / arch.pageBytes) * arch.pageBytes;
        const segVaEnd = seg.vaddr + seg.fileSize;
        if (va >= segPageVaStart && va < segVaEnd) {
          const fileOffset = segPageFileStart + (va - segPageVaStart);
          return { byte: image[fileOffset] as number, fileOffset };
        }
      }
      return null;
    };
    for (let s = 0; s < execByVa.length; s++) {
      const seg = execByVa[s] as LoadSegment;
      const segStart = Math.floor(seg.fileOffset / arch.pageBytes) * arch.pageBytes;
      const segEnd = seg.fileOffset + seg.fileSize;
      const segVaStart = Math.floor(seg.vaddr / arch.pageBytes) * arch.pageBytes;
      for (let at = segStart; at + 4 <= segEnd; at++) {
        if (hasEndbr64At(image, at) === false) {
          continue;
        }
        const landingVa = segVaStart + (at - segStart);
        if (declaredLanding.has(landingVa)) {
          continue;
        }
        return refuse(
          "elf-cet",
          "CET required: undeclared endbr64 landing pad at image offset " + String(at) +
            " (address 0x" + landingVa.toString(16) + ")",
          at,
          "CET indirect targets",
        );
      }
      const segVaEnd = seg.vaddr + seg.fileSize;
      const tailStartVa = segVaEnd - 3 > segVaStart ? segVaEnd - 3 : segVaStart;
      for (let va = tailStartVa; va < segVaEnd; va++) {
        if (va + 4 <= segVaEnd) {
          continue;
        }
        const b0 = readExecByteAtVa(va);
        const b1 = readExecByteAtVa(va + 1);
        const b2 = readExecByteAtVa(va + 2);
        const b3 = readExecByteAtVa(va + 3);
        if (b0 === null || b1 === null || b2 === null || b3 === null) {
          continue;
        }
        if (b0.byte === 0xf3 && b1.byte === 0x0f && b2.byte === 0x1e && b3.byte === 0xfa) {
          if (declaredLanding.has(va)) {
            continue;
          }
          return refuse(
            "elf-cet",
            "CET required: undeclared endbr64 landing pad across adjacent executable segments at image offset " +
              String(b0.fileOffset) + " (address 0x" + va.toString(16) + ")",
            b0.fileOffset,
            "CET indirect targets",
          );
        }
      }
    }
  }

  if (arch.id === AARCH64_ARCH.id && btiPacPolicy === "required") {
    if (base.elf.hardening.arm64_bti !== true || base.elf.hardening.arm64_pac !== true) {
      return refuse(
        "elf-bti-pac",
        "BTI/PAC required: AArch64 image must carry a PT_GNU_PROPERTY note with GNU_PROPERTY_AARCH64_FEATURE_1_BTI and PAC bits set",
        propertyHeader === null ? phoff : propertyHeader.at,
        "AArch64 BTI/PAC properties",
      );
    }
    if (base.elf.hardening.entry_bti !== true) {
      return refuse(
        "elf-bti-pac",
        "BTI/PAC required: e_entry at 0x" + entry.toString(16) + " must start with bti c/jc or paciasp/pacibsp",
        entryFileOffset,
        "AArch64 BTI entry",
      );
    }
    const allowedPadMaskByVa = new Map<number, number>();
    const addAllowedPad = (va: number, bit: number): void => {
      allowedPadMaskByVa.set(va, (allowedPadMaskByVa.get(va) ?? 0) | bit);
    };
    addAllowedPad(entry, ARM64_PAD_CALL);
    for (const span of spans) {
      if (span.used === 0) continue;
      addAllowedPad(span.vaddr, ARM64_PAD_CALL);
      const spanEdges = allowedEdgesBySpan.get(span.id);
      if (spanEdges !== undefined) {
        for (const edge of spanEdges) addAllowedPad(span.vaddr + edge, ARM64_PAD_CALL);
      }
    }
    for (const target of indirectTargets) {
      addAllowedPad(target, ARM64_PAD_CALL);
      let targetOff: number | null = null;
      for (const seg of executable) {
        if (target >= seg.vaddr && target + 4 <= seg.vaddr + seg.fileSize) {
          targetOff = seg.fileOffset + (target - seg.vaddr);
          break;
        }
      }
      if (targetOff === null || !hasArm64CallLandingAt(image, targetOff)) {
        return refuse(
          "elf-bti-pac",
          "BTI/PAC required: declared indirect target 0x" + target.toString(16) + " lacks a valid BTI call landing pad",
          targetOff,
          "AArch64 BTI indirect targets",
        );
      }
    }
    for (const jtVa of certifiedJumpTableTargetVas) {
      addAllowedPad(jtVa, ARM64_PAD_JUMP);
      let jtOff: number | null = null;
      for (const seg of executable) {
        if (jtVa >= seg.vaddr && jtVa + 4 <= seg.vaddr + seg.fileSize) {
          jtOff = seg.fileOffset + (jtVa - seg.vaddr);
          break;
        }
      }
      if (jtOff === null || (arm64LandingPadKindAt(image, jtOff) & ARM64_PAD_JUMP) === 0) {
        return refuse(
          "elf-bti-pac",
          "BTI/PAC required: certified jump-table target 0x" + jtVa.toString(16) + " lacks a valid BTI jump landing pad (bti j/jc)",
          jtOff,
          "AArch64 BTI indirect targets",
        );
      }
    }
    for (const seg of executable) {
      const segStart = Math.floor(seg.fileOffset / arch.pageBytes) * arch.pageBytes;
      const segEnd = seg.fileOffset + seg.fileSize;
      const segVaStart = Math.floor(seg.vaddr / arch.pageBytes) * arch.pageBytes;
      for (let at = segStart; at + 4 <= segEnd; at += 4) {
        if (!hasArm64LandingPadAt(image, at)) continue;
        const landingVa = segVaStart + (at - segStart);
        const allowedMask = allowedPadMaskByVa.get(landingVa) ?? 0;
        if (allowedMask === 0) {
          return refuse(
            "elf-bti-pac",
            "BTI/PAC required: undeclared bti/pac landing pad at image offset " + String(at) +
              " (address 0x" + landingVa.toString(16) + ")",
            at,
            "AArch64 BTI indirect targets",
          );
        }
        const actualMask = arm64LandingPadKindAt(image, at);
        if (actualMask === 0 || (actualMask & ~allowedMask) !== 0) {
          return refuse(
            "elf-bti-pac",
            "BTI/PAC required: landing pad kind mismatch at image offset " + String(at) +
              " (address 0x" + landingVa.toString(16) + "): pad grants unexpected indirect target class",
            at,
            "AArch64 BTI indirect targets",
          );
        }
      }
    }
  }

  // An authored range holds instructions and then trap padding. Inline data would decode
  // as something, so the sweep has to end exactly at the declared used length.
  const decodedStartsByVa = new Map<number, string>();
  for (const span of spans) {
    if (span.kind !== "authored" || span.used === 0) {
      continue;
    }
    const bytes: number[] = [];
    for (let i = span.offset; i < span.offset + span.used; i++) {
      bytes.push(image[i] as number);
    }
    const decoded = decodeSpanMemoized(decodeMemo, arch, span.offset, bytes);
    if (decoded.ok === false) {
      return refuse(
        "elf-inline-data",
        "range " + span.id + " byte at offset " + String(decoded.offset) + " does not decode as an instruction: " +
          decoded.message,
        span.offset + decoded.offset,
        "inline data",
      );
    }
    const spanEdges = allowedEdgesBySpan.get(span.id) ?? new Set<number>();
    for (const insn of decoded.insns) {
      const va = span.vaddr + insn.offset;
      decodedStartsByVa.set(va, insn.opClass);
      if (cetPolicy === "required" && insn.opClass === "cet_endbr") {
        const isAllowedStart =
          insn.offset === 0 ||
          spanEdges.has(insn.offset) ||
          indirectTargets.has(va) ||
          certifiedJumpTableTargetVas.has(va);
        if (!isAllowedStart) {
          return refuse(
            "elf-cet",
            "CET required: stray endbr64 at interior offset +" + String(insn.offset) + " of range " + span.id,
            span.offset + insn.offset,
            "CET indirect targets",
          );
        }
      }
    }
  }

  if (cetPolicy === "required" && indirectTargets.size > 0) {
    for (const targetVa of indirectTargets) {
      let targetFileOff: number | null = null;
      for (const seg of executable) {
        if (targetVa >= seg.vaddr && targetVa + 4 <= seg.vaddr + seg.fileSize) {
          targetFileOff = seg.fileOffset + (targetVa - seg.vaddr);
          break;
        }
      }
      if (targetFileOff === null) {
        return refuse(
          "elf-cet",
          "CET required: indirect target 0x" + targetVa.toString(16) + " lies outside executable segments",
          null,
          "CET indirect targets",
        );
      }
      const opClass = decodedStartsByVa.get(targetVa);
      if (opClass !== undefined && opClass !== "cet_endbr") {
        return refuse(
          "elf-cet",
          "CET required: indirect target 0x" + targetVa.toString(16) + " does not decode as endbr64",
          targetFileOff,
          "CET indirect targets",
        );
      }
      if (!hasEndbr64At(image, targetFileOff)) {
        return refuse(
          "elf-cet",
          "CET required: indirect target 0x" + targetVa.toString(16) + " must start with endbr64 (f3 0f 1e fa)",
          targetFileOff,
          "CET indirect targets",
        );
      }
    }
  }

  for (const span of spans) {
    const badAt = firstNonTrapOffset(arch, image, span.offset + span.used, span.offset + span.capacity);
    if (badAt >= 0) {
      return refuse(
        "elf-padding",
        "range " + span.id + " has " + toHex([image[badAt] as number]) + " at offset " + String(badAt - span.offset) +
          ", past its used length " + String(span.used) + "; every byte up to capacity must be " + arch.trapPatternHex,
        badAt,
        "trap padding",
      );
    }
  }

  for (const seg of executable) {
    // Under Linux `load_elf_binary`, an executable PT_LOAD maps starting at
    // `floor(p_offset, page)` with `PROT_EXEC`. Enforce strict trap padding on any rounded-down
    // prefix `[segPageStart, seg.fileOffset)` so neither ELF headers nor hidden gadgets before
    // `p_offset` can ever become executable through page rounding.
    const segPageStart = Math.floor(seg.fileOffset / arch.pageBytes) * arch.pageBytes;
    const segStart = seg.fileOffset;
    const segEnd = seg.fileOffset + seg.fileSize;
    for (let off = segPageStart; off < segStart; off++) {
      if ((image[off] as number) !== trapByteAt(arch, off - segPageStart)) {
        return refuse(
          "elf-coverage",
          "executable mapped page prefix at image offset " + String(off) + " belongs to no envelope, range, or " +
            arch.trapPatternHex + " padding",
          off,
          "executable coverage",
        );
      }
    }
    const covered = new Uint8Array(seg.fileSize);
    for (const span of spans) {
      if (span.seg !== seg) {
        continue;
      }
      for (let i = span.offset; i < span.offset + span.capacity; i++) {
        covered[i - segStart] = 1;
      }
    }
    for (let i = 0; i < seg.fileSize; i++) {
      if (covered[i] === 1) {
        continue;
      }
      if ((image[segStart + i] as number) === trapByteAt(arch, (segStart - segPageStart) + i)) {
        continue;
      }
      return refuse(
        "elf-coverage",
        "executable byte at image offset " + String(segStart + i) + " belongs to no envelope, range, or " +
          arch.trapPatternHex + " padding",
        segStart + i,
        "executable coverage",
      );
    }
    void segEnd;
  }

  // Report the padding runs across every executable segment as regions of their own, so
  // every executable byte is accounted for in the result.
  const regions: RegionFacts[] = [];
  for (const span of spans) {
    const bytes: number[] = [];
    for (let i = span.offset; i < span.offset + span.used; i++) {
      bytes.push(image[i] as number);
    }
    regions.push({
      range_id: span.id,
      kind: span.kind,
      file_offset: span.offset,
      vaddr: span.vaddr,
      capacity: span.capacity,
      used_length: span.used,
      bytes: span.used,
      sha256: digest(bytes),
      audited: span.audited,
    });
  }
  let paddingIndex = 0;
  for (const seg of executable) {
    const segStart = seg.fileOffset;
    const segEnd = seg.fileOffset + seg.fileSize;
    // Merge covered intervals in ascending file-offset order (`bySpanOffset` is sorted).
    const mergedStarts: number[] = [];
    const mergedEnds: number[] = [];
    for (let i = 0; i < bySpanOffset.length; i++) {
      const span = bySpanOffset[i] as Span;
      if (span.seg !== seg) {
        continue;
      }
      const s = span.offset;
      const e = span.offset + span.capacity;
      if (mergedStarts.length === 0 || s > (mergedEnds[mergedEnds.length - 1] as number)) {
        mergedStarts.push(s);
        mergedEnds.push(e);
      } else if (e > (mergedEnds[mergedEnds.length - 1] as number)) {
        mergedEnds[mergedEnds.length - 1] = e;
      }
    }
    let cursor = segStart;
    for (let i = 0; i < mergedStarts.length; i++) {
      const start = mergedStarts[i] as number;
      const end = mergedEnds[i] as number;
      if (start > cursor) {
        const gapLen = start - cursor;
        const bytes: number[] = [];
        for (let j = cursor; j < start; j++) {
          bytes.push(image[j] as number);
        }
        regions.push({
          range_id: "padding_" + String(paddingIndex),
          kind: "padding",
          file_offset: cursor,
          vaddr: seg.vaddr + (cursor - segStart),
          capacity: gapLen,
          used_length: 0,
          bytes: gapLen,
          sha256: digest(bytes),
          audited: false,
        });
        paddingIndex++;
      }
      if (end > cursor) {
        cursor = end;
      }
    }
    if (cursor < segEnd) {
      const gapLen = segEnd - cursor;
      const bytes: number[] = [];
      for (let j = cursor; j < segEnd; j++) {
        bytes.push(image[j] as number);
      }
      regions.push({
        range_id: "padding_" + String(paddingIndex),
        kind: "padding",
        file_offset: cursor,
        vaddr: seg.vaddr + (cursor - segStart),
        capacity: gapLen,
        used_length: 0,
        bytes: gapLen,
        sha256: digest(bytes),
        audited: false,
      });
      paddingIndex++;
    }
  }
  regions.sort((a, b) => a.file_offset - b.file_offset);
  base.elf.regions = regions;

  const syscallSpans: SyscallSpan[] = [];
  for (const span of spans) {
    const bytes: number[] = [];
    for (let i = span.offset; i < span.offset + span.used; i++) {
      bytes.push(image[i] as number);
    }
    const edgeSet = allowedEdgesBySpan.get(span.id);
    const spanEdges: number[] = [];
    if (edgeSet !== undefined) {
      for (const edge of edgeSet) {
        spanEdges.push(edge);
      }
    }
    syscallSpans.push({
      span_id: span.id,
      kind: span.kind,
      file_offset: span.offset,
      vaddr: span.vaddr,
      bytes,
      audited: span.audited,
      pinned: span.pinned,
      side_effect_class: span.sideEffectClass,
      allowed_edges: spanEdges.length > 0 ? spanEdges : undefined,
    });
  }
  // Include any non-empty Linux page-rounded executable prefix as a padding span so raw
  // syscall-smuggling checks cover the entire rounded-down executable prefix and its boundary.
  for (let ei = 0; ei < executable.length; ei++) {
    const seg = executable[ei]!;
    const segPageStart = Math.floor(seg.fileOffset / arch.pageBytes) * arch.pageBytes;
    const segPageVaStart = Math.floor(seg.vaddr / arch.pageBytes) * arch.pageBytes;
    if (seg.fileOffset > segPageStart) {
      const prefixBytes: number[] = [];
      for (let off = segPageStart; off < seg.fileOffset; off++) {
        prefixBytes.push(image[off] as number);
      }
      syscallSpans.push({
        span_id: "page_prefix_" + String(seg.index),
        kind: "padding",
        file_offset: segPageStart,
        vaddr: segPageVaStart,
        bytes: prefixBytes,
        audited: false,
        pinned: false,
        side_effect_class: null,
      });
    }
  }
  // When opt-in `checkNativeThreadEntry: true` is set on an image linking audited `syscall:clone`
  // primitives, statically prove every non-clone executable span's worker entry VA and stack size
  // BEFORE `syscallPolicy` so verified clone spans have their controlled worker target proved
  // while default callers remain fail-closed (`FB2-04` / `P3.2`).
  let verifiedCloneCallSites = false;
  const spawnedWorkerVas = new Set<number>();
  const runCloneEntryCheck = (requireAudited: boolean): ElfVerifyResult | null => {
    if (arch.id !== "linux-x86_64" && arch.id !== "linux-aarch64") return null;
    const spawnWorkerEntryVas: number[] = [];
    const spawnWorkerRanges: NativeCloneSpanRange[] = [];
    const verifiedWorkerEntryVas: number[] = [];
    const nonCloneExecSpans: SyscallSpan[] = [];
    let allSpawnAudited = true;
    for (let i = 0; i < syscallSpans.length; i++) {
      const sp = syscallSpans[i]!;
      if (sp.kind === "padding" || sp.bytes.length === 0) continue;
      if (sp.kind === "catalog" && sp.side_effect_class === "syscall:clone") {
        spawnWorkerEntryVas.push(sp.vaddr);
        spawnWorkerRanges.push({ startVa: sp.vaddr, endVa: sp.vaddr + sp.bytes.length });
        if (sp.audited !== true) allSpawnAudited = false;
      } else {
        nonCloneExecSpans.push(sp);
        if (
          sp.kind === "authored" ||
          (sp.kind === "catalog" &&
            sp.pinned === true &&
            (sp.side_effect_class === undefined ||
              sp.side_effect_class === null ||
              !sp.side_effect_class.startsWith("syscall:")))
        ) {
          verifiedWorkerEntryVas.push(sp.vaddr);
        }
      }
    }
    if (spawnWorkerEntryVas.length === 0) return null;
    if (requireAudited && !allSpawnAudited) {
      return {
        ...base,
        code: "clone-unaudited-primitive",
        message: "checkNativeThreadEntry requires every syscall:clone catalog span to be digest-audited",
        offset: null,
        bytesHex: null,
        violatedInvariant: "native thread entry",
      };
    }

    // Refuse ELF e_entry or declared indirectTargets landing inside any syscall:clone span.
    for (let sr = 0; sr < spawnWorkerRanges.length; sr++) {
      const range = spawnWorkerRanges[sr]!;
      if (entry >= range.startVa && entry < range.endVa) {
        return {
          ...base,
          code: "clone-direct-entry-forbidden",
          message: `ELF entry 0x${entry.toString(16)} enters syscall:clone span [0x${range.startVa.toString(16)}, 0x${range.endVa.toString(16)}) directly without verified worker setup`,
          offset: null,
          bytesHex: null,
          violatedInvariant: "native thread entry",
        };
      }
      for (const indVa of indirectTargets) {
        if (indVa >= range.startVa && indVa < range.endVa) {
          return {
            ...base,
            code: "clone-indirect-transfer-forbidden",
            message: `declared indirect target 0x${indVa.toString(16)} enters syscall:clone span [0x${range.startVa.toString(16)}, 0x${range.endVa.toString(16)})`,
            offset: null,
            bytesHex: null,
            violatedInvariant: "native thread entry",
          };
        }
      }
      for (const jtVa of certifiedJumpTableTargetVas) {
        if (jtVa >= range.startVa && jtVa < range.endVa) {
          return {
            ...base,
            code: "clone-indirect-transfer-forbidden",
            message: `jump-table target 0x${jtVa.toString(16)} enters syscall:clone span [0x${range.startVa.toString(16)}, 0x${range.endVa.toString(16)})`,
            offset: null,
            bytesHex: null,
            violatedInvariant: "native thread entry",
          };
        }
      }
    }

    // Collect every external entry offset into each non-clone span — from `interiorEntriesBySpan`
    // (which includes `e_entry`, `indirectTargets`, `allowed_edges`, and cross-span branches) PLUS
    // direct cross-span targets — so no external entry can jump over worker/stack register setup.
    const externalEntriesBySpan = new Map<string, number[]>();
    const addExtEntry = (spanId: string, relOff: number): void => {
      let list = externalEntriesBySpan.get(spanId);
      if (list === undefined) {
        list = [];
        externalEntriesBySpan.set(spanId, list);
      }
      if (list.indexOf(relOff) < 0) list.push(relOff);
    };
    for (let i = 0; i < nonCloneExecSpans.length; i++) {
      const sp = nonCloneExecSpans[i]!;
      if (entry > sp.vaddr && entry < sp.vaddr + sp.bytes.length) {
        addExtEntry(sp.span_id, entry - sp.vaddr);
      }
      const existingInterior = interiorEntriesBySpan.get(sp.span_id);
      if (existingInterior !== undefined) {
        for (const relOff of existingInterior) {
          addExtEntry(sp.span_id, relOff);
        }
      }
      const ownJtTargetVas = new Set<number>();
      const ownJumps = certifiedJumpsBySpan.get(sp.span_id);
      if (ownJumps !== undefined) {
        for (let j = 0; j < ownJumps.length; j++) {
          const targets = ownJumps[j]!.targetOffsets;
          for (let t = 0; t < targets.length; t++) {
            ownJtTargetVas.add(sp.vaddr + targets[t]!);
          }
        }
      }
      for (const jtVa of certifiedJumpTableTargetVas) {
        if (jtVa > sp.vaddr && jtVa < sp.vaddr + sp.bytes.length && !ownJtTargetVas.has(jtVa)) {
          addExtEntry(sp.span_id, jtVa - sp.vaddr);
        }
      }
    }
    const spanSummaries: NativeCloneSpanSummaryInput[] = [];
    for (let i = 0; i < syscallSpans.length; i++) {
      const sp = syscallSpans[i]!;
      if (sp.kind === "padding" || sp.bytes.length === 0) continue;
      if (sp.kind === "catalog" && sp.side_effect_class === "syscall:clone") {
        const dec = decodeSpanMemoized(decodeMemo, arch, sp.file_offset, sp.bytes);
        if (dec.ok) {
          spanSummaries.push({
            vaddr: sp.vaddr,
            insns: dec.insns,
            byteLength: sp.bytes.length,
            auditedSyscallPrimitive: sp.audited === true,
            certifiedJumpTables: certifiedJumpsBySpan.get(sp.span_id),
          });
        }
      }
    }
    for (let i = 0; i < nonCloneExecSpans.length; i++) {
      const sp = nonCloneExecSpans[i]!;
      const dec = arch.id === "linux-x86_64" ? decodeLeaf(sp.bytes) : decodeArm64Leaf(sp.bytes);
      if (!dec.ok) {
        return {
          ...base,
          code: "clone-decode-failed",
          message: `${dec.code}: ${dec.message}`,
          offset: sp.file_offset + dec.offset,
          bytesHex: null,
          violatedInvariant: "native thread entry",
        };
      }
      spanSummaries.push({
        vaddr: sp.vaddr,
        insns: dec.insns,
        byteLength: sp.bytes.length,
        auditedSyscallPrimitive: sp.kind === "catalog" && sp.audited === true,
        certifiedJumpTables: certifiedJumpsBySpan.get(sp.span_id),
      });
      const spEndVa = sp.vaddr + sp.bytes.length;
      const last = dec.insns.length > 0 ? dec.insns[dec.insns.length - 1]! : null;
      const stopsFallthrough =
        last !== null &&
        (last.terminates ||
          last.branchKind === "jmp" ||
          last.opClass === "ret" ||
          (last.opClass === "jmp_indirect" && certifiedJumpTableSpans.has(sp.span_id)));
      if (!stopsFallthrough) {
        for (let sr = 0; sr < spawnWorkerRanges.length; sr++) {
          const range = spawnWorkerRanges[sr]!;
          if (spEndVa === range.startVa) {
            return {
              ...base,
              code: "clone-fallthrough-forbidden",
              message: `span '${sp.span_id}' falls through at 0x${spEndVa.toString(16)} directly into syscall:clone span without verified worker setup`,
              offset: sp.file_offset + (last !== null ? last.offset : 0),
              bytesHex: null,
              violatedInvariant: "native thread entry",
            };
          }
        }
      }
      for (let k = 0; k < dec.insns.length; k++) {
        const insn = dec.insns[k]!;
        if (
          (insn.branchKind === "call" || insn.branchKind === "jmp" || insn.branchKind === "jcc") &&
          insn.branchTarget !== null
        ) {
          const targetVa = sp.vaddr + insn.branchTarget;
          for (let d = 0; d < nonCloneExecSpans.length; d++) {
            const dst = nonCloneExecSpans[d]!;
            if (dst.span_id === sp.span_id) continue;
            if (targetVa >= dst.vaddr && targetVa < dst.vaddr + dst.bytes.length) {
              addExtEntry(dst.span_id, targetVa - dst.vaddr);
            }
          }
        }
      }
    }

    const calleePreservedRegsByVa = computeProvedCalleePreservedRegs(arch.id, spanSummaries);
    for (let i = 0; i < nonCloneExecSpans.length; i++) {
      const sp = nonCloneExecSpans[i]!;
      const cloneRes = verifyNativeCloneCallSites({
        arch: arch.id,
        bytes: sp.bytes,
        codeBaseVa: sp.vaddr,
        spawnWorkerEntryVas,
        verifiedWorkerEntryVas,
        spawnWorkerRanges,
        externalEntryOffsets: externalEntriesBySpan.get(sp.span_id),
        certifiedJumpTables: certifiedJumpsBySpan.get(sp.span_id),
        calleePreservedRegsByVa,
        requirePcRelativeWorkerVa: type === ET_DYN,
      });
      if (!cloneRes.ok) {
        return {
          ...base,
          code: cloneRes.code,
          message: cloneRes.message,
          offset: sp.file_offset + cloneRes.offset,
          bytesHex: null,
          violatedInvariant: "native thread entry",
        };
      }
      for (let cs = 0; cs < cloneRes.callSites.length; cs++) {
        spawnedWorkerVas.add(cloneRes.callSites[cs]!.workerEntryVa);
      }
    }
    if (allSpawnAudited) {
      verifiedCloneCallSites = true;
    }
    return null;
  };
  if (options.checkNativeThreadEntry === true) {
    const preCloneFail = runCloneEntryCheck(true);
    if (preCloneFail !== null) return preCloneFail;
  }

  // A caller may supply its own policy over the same verified spans, so a layer such as a
  // derived seccomp filter reads the spans without parsing the image again.
  if (elfRoRegions === null) {
    elfRoRegions = extractElfRoRegions(image, segments);
  }
  const customPolicy: SyscallPolicyEvaluator | undefined = options.syscallPolicy;
  const policy: SyscallPolicyResult =
    customPolicy === undefined
      ? syscallPolicy(
          syscallSpans,
          arch,
          options.allowedSyscalls,
          entry,
          certifiedIndirectJumpOffsets.size > 0 ? certifiedIndirectJumpOffsets : undefined,
          decodeMemo,
          layout === "standalone",
          verifiedCloneCallSites,
          spawnedWorkerVas.size > 0 ? spawnedWorkerVas : undefined,
          {
            certifiedIndirectJumpTargets:
              certifiedIndirectJumpTargets.size > 0 ? certifiedIndirectJumpTargets : undefined,
            roRegions: elfRoRegions.length > 0 ? elfRoRegions : undefined,
            profile: activeProfile ?? undefined,
            verifiedReturnSafeSpans: options.verifiedReturnSafeSpans,
          },
        )
      : customPolicy(syscallSpans);
  base.syscalls = policy.sites;
  if (policy.ok === false) {
    return {
      ...base,
      code: policy.code,
      message: policy.message,
      offset: policy.offset,
      bytesHex: policy.bytesHex,
      violatedInvariant: policy.violatedInvariant,
    };
  }

  let hasAllocSyscallSite = false;
  for (let i = 0; i < policy.sites.length; i++) {
    const sName = policy.sites[i]!.syscall_name ?? null;
    if (sName === "mmap" || sName === "munmap") {
      hasAllocSyscallSite = true;
      break;
    }
  }
  const runAllocLiveness =
    options.checkAllocLiveness === true ||
    (options.checkAllocLiveness !== false && hasAllocSyscallSite);
  if (runAllocLiveness) {
    const allocSpans: AllocLivenessSpan[] = [];
    for (let i = 0; i < syscallSpans.length; i++) {
      const sp = syscallSpans[i]!;
      if (sp.kind === "padding") continue;
      allocSpans.push({
        span_id: sp.span_id,
        kind: sp.kind,
        vaddr: sp.vaddr,
        file_offset: sp.file_offset,
        bytes: sp.bytes,
      });
    }
    const allocRes = verifyAllocLiveness(allocSpans, arch, policy.sites);
    if (allocRes.ok === false) {
      // When auto-triggered by a linked catalog mmap/munmap span that is unreachable from authored code,
      // only fail on `alloc-no-sites-resolved` when the caller explicitly requested checkAllocLiveness.
      if (options.checkAllocLiveness === true || allocRes.code !== "alloc-no-sites-resolved") {
        return {
          ...base,
          code: allocRes.code,
          message: allocRes.message,
          offset: allocRes.offset,
          bytesHex: allocRes.bytesHex,
          violatedInvariant: "alloc liveness",
        };
      }
    }
  }

  // Defense-in-depth (never fail-open): even when `checkNativeThreadEntry` wasn't opted in (e.g.,
  // when `allowedSyscalls` or a custom `syscallPolicy` permitted `clone`), require every `clone`
  // syscall site to belong to a digest-audited `syscall:clone` primitive with every non-clone
  // executable span verified by `runCloneEntryCheck(true)`.
  let hasCloneSyscallSite = false;
  for (let i = 0; i < policy.sites.length; i++) {
    if (policy.sites[i]!.syscall_name === "clone") {
      hasCloneSyscallSite = true;
      break;
    }
  }
  if (!verifiedCloneCallSites) {
    const postCloneFail = runCloneEntryCheck(true);
    if (postCloneFail !== null) return postCloneFail;
  }
  if (hasCloneSyscallSite) {
    for (let i = 0; i < policy.sites.length; i++) {
      const site = policy.sites[i]!;
      if (site.syscall_name !== "clone") continue;
      const siteSpan = syscallSpans.find((s) => s.span_id === site.span_id);
      if (
        !verifiedCloneCallSites ||
        site.span_kind !== "catalog" ||
        siteSpan === undefined ||
        siteSpan.audited !== true ||
        siteSpan.side_effect_class !== "syscall:clone"
      ) {
        return {
          ...base,
          code: "clone-unaudited-primitive",
          message: `clone syscall at offset ${String(site.file_offset)} in ${site.span_kind} '${site.span_id}' is not covered by verified audited spawn_worker checking`,
          offset: site.file_offset,
          bytesHex: site.bytes_hex,
          violatedInvariant: "native thread entry",
        };
      }
    }
  }

  // Whole-image ISA policy, CPU level, and final virtual-address alignment sweep across
  // all authored and catalog executable spans.
  if (activeProfile !== null && !isProjectSupportedProfile(activeProfile.id)) {
    return refuse(
      "profile-verify-only",
      "profile " + activeProfile.id + " is verify-only and is not supported for ELF verification",
      null,
      "ISA profile",
    );
  }
  let elfMaxCpuLevel: CpuLevel = arch.id === AARCH64_ARCH.id ? "armv8-a" : "x86-64-v1";
  let elfRequiredFeatureMask = 0;
  for (const span of spans) {
    if ((span.kind !== "authored" && span.kind !== "catalog") || span.used === 0) {
      continue;
    }
    const spanRawBytes = image.slice(span.offset, span.offset + span.used);
    if (arch.id === X86_64_ARCH.id) {
      const scanFeat = scanX64RequiredIsaBytes(spanRawBytes, false);
      if (scanFeat.ok) elfRequiredFeatureMask = (elfRequiredFeatureMask | scanFeat.featuresMask) >>> 0;
    } else if (arch.id === AARCH64_ARCH.id) {
      const scanFeat = scanArm64RequiredFeatures(spanRawBytes, false);
      if (scanFeat.ok) elfRequiredFeatureMask = (elfRequiredFeatureMask | scanFeat.featuresMask) >>> 0;
    }
    const bytes: number[] = [];
    for (let i = span.offset; i < span.offset + span.used; i++) {
      bytes.push(image[i] as number);
    }
    const decoded = decodeSpanMemoized(decodeMemo, arch, span.offset, bytes);
    if (decoded.ok === false) {
      return refuse(
        "elf-inline-data",
        "range " + span.id + " byte at offset " + String(decoded.offset) + " does not decode as an instruction: " +
          decoded.message,
        span.offset + decoded.offset,
        "inline data",
      );
    }
    let spanNeedsJumpTableCert = false;
    for (const insn of decoded.insns) {
      if (activeProfile !== null && insn.opClass !== "syscall") {
        const verdict = profileVerdictForArch(arch, activeProfile.id, insn);
        if (verdict.ok === false) {
          // Defer AArch64 `adr`/`adrp` and `br` to post-flow self-contained certification;
          // hardened images (`btiPac: "required"`) already enforced `{PAD_CALL, PAD_JUMP}`
          // landing pads on every certified jump-table target above.
          const deferArm64RoAdr =
            arch.id === AARCH64_ARCH.id &&
            insn.opClass === "adr" &&
            (insn.opName === "adr" || insn.opName === "adrp") &&
            insn.dstReg !== "x18";
          const deferArm64JumpTableBr =
            arch.id === AARCH64_ARCH.id &&
            insn.opClass === "jmp_indirect" &&
            insn.opName === "br" &&
            insn.srcReg !== "x18";
          if (deferArm64RoAdr || deferArm64JumpTableBr) {
            spanNeedsJumpTableCert = true;
          } else {
            return refuse(
              "elf-isa-profile-violation",
              "range " + span.id + " at offset +" + String(insn.offset) + ": " + verdict.message,
              span.offset + insn.offset,
              "ISA profile",
            );
          }
        } else if (insn.opClass === "jmp_indirect") {
          spanNeedsJumpTableCert = true;
        }
      }
      if (arch.id === X86_64_ARCH.id) {
        const formPolicy = lookupX64FormPolicy(insn);
        const opLower = insn.opName.toLowerCase();
        if (
          opLower === "vpmaskmovd" ||
          opLower === "vpmaskmovq" ||
          opLower.startsWith("vpgather")
        ) {
          return refuse(
            "elf-isa-profile-violation",
            "range " + span.id + " at offset +" + String(insn.offset) + ": " + insn.opName +
              " is not allowed in ELF images",
            span.offset + insn.offset,
            "ISA profile",
          );
        }
        if (formPolicy !== null) {
          elfMaxCpuLevel = maxCpuLevel(elfMaxCpuLevel, formPolicy.requiredCpuLevel);
        } else if (insn.opClass.startsWith("evex_") || insn.opClass === "kmask") {
          elfMaxCpuLevel = maxCpuLevel(elfMaxCpuLevel, "x86-64-v4");
        } else if (insn.opClass.startsWith("avx_") || insn.opClass === "bmi") {
          elfMaxCpuLevel = maxCpuLevel(elfMaxCpuLevel, "x86-64-v3");
        }
      }
      if (insn.opClass !== "lea" && insn.opClass !== "push" && insn.opClass !== "pop") {
        const seg = span.seg;
        for (let mi = 0; mi < insn.memAccess.length; mi++) {
          const access = insn.memAccess[mi]!;
          const req = access.requiredAlign ?? 1;
          if (req > 1 && access.ripRelative) {
            const targetVa = span.vaddr + insn.offset + insn.length + access.disp;
            if (
              (targetVa % req) !== 0 ||
              seg.align < req ||
              (seg.vaddr % seg.align) !== (seg.fileOffset % seg.align)
            ) {
              return refuse(
                "unaligned-memory-access",
                "range " + span.id + " at offset +" + String(insn.offset) + " requires " + String(req) +
                  "-byte alignment for RIP-relative access at vaddr 0x" + targetVa.toString(16) +
                  " (segment p_align " + String(seg.align) + ")",
                span.offset + insn.offset,
                "segment alignment",
              );
            }
          }
        }
      }
    }
    if (spanNeedsJumpTableCert && activeProfile !== null && !certifiedJumpTableSpans.has(span.id)) {
      if (elfRoRegions === null) {
        elfRoRegions = extractElfRoRegions(image, segments);
      }
      const jtCtx: JumpTableContext | null =
        elfRoRegions.length > 0
          ? { codeVa: span.vaddr, roRegions: elfRoRegions, isPie: type === ET_DYN }
          : null;
      const cert = certifyJumpTablesSelfContained(
        decoded.insns,
        bytes.length,
        activeProfile,
        jtCtx,
        extraEntriesForSpan(span.id),
        options.allowedSyscalls !== undefined && options.allowedSyscalls.length > 0,
      );
      if (cert.ok === false) {
        return refuse(
          cert.code,
          "range " + span.id + " at offset +" + String(cert.offset) + ": " + cert.message,
          span.offset + cert.offset,
          cert.violatedInvariant,
        );
      }
    }
  }
  if (arch.id === X86_64_ARCH.id) {
    elfRequiredFeatureMask = (elfRequiredFeatureMask | x64LevelToFeatureMask(elfMaxCpuLevel)) >>> 0;
  }
  const legacyGateMask =
    arch.id === X86_64_ARCH.id
      ? pinnedCpuGateLevel === "x86-64-v4"
        ? X64_FEAT_V2 | X64_FEAT_V3 | X64_FEAT_V4
        : pinnedCpuGateLevel === "x86-64-v3"
          ? X64_FEAT_V2 | X64_FEAT_V3
          : pinnedCpuGateLevel === "x86-64-v2"
            ? X64_FEAT_V2
            : pinnedHasCpuGate && !pinnedTableDrivenGate
              ? X64_FEAT_V2 | X64_FEAT_V3
              : 0
      : 0;
  const effectiveGateMask =
    pinnedTableDrivenGate || standaloneGateSpan !== null ? pinnedGateFeatureMask : legacyGateMask;

  if (
    arch.id === X86_64_ARCH.id &&
    (elfMaxCpuLevel === "x86-64-v2" || elfMaxCpuLevel === "x86-64-v3" || elfMaxCpuLevel === "x86-64-v4")
  ) {
    const neededBit =
      elfMaxCpuLevel === "x86-64-v4"
        ? GNU_PROPERTY_X86_ISA_1_V4
        : elfMaxCpuLevel === "x86-64-v3"
          ? GNU_PROPERTY_X86_ISA_1_V3
          : GNU_PROPERTY_X86_ISA_1_V2;
    if ((isa1Needed & neededBit) === 0) {
      return refuse(
        "elf-isa-note-missing",
        "ELF uses " + elfMaxCpuLevel + " instructions but lacks GNU_PROPERTY_X86_ISA_1_NEEDED bit 0x" +
          neededBit.toString(16),
        null,
        "ISA note",
      );
    }
    const gateSuffices =
      options.hasCpuGate === true ||
      (effectiveGateMask & x64LevelToFeatureMask(elfMaxCpuLevel)) === x64LevelToFeatureMask(elfMaxCpuLevel);
    if (!gateSuffices) {
      return refuse(
        "elf-missing-cpu-gate",
        "ELF uses " + elfMaxCpuLevel + " instructions without a matching pinned CPUID/XGETBV startup envelope",
        null,
        "CPU feature gate",
      );
    }
  }
  if (
    options.hasCpuGate !== true &&
    elfRequiredFeatureMask !== 0 &&
    (effectiveGateMask & elfRequiredFeatureMask) !== elfRequiredFeatureMask
  ) {
    const missingBits = (elfRequiredFeatureMask & ~effectiveGateMask) >>> 0;
    const archKey: "linux-x86_64" | "linux-aarch64" = arch.id === AARCH64_ARCH.id ? "linux-aarch64" : "linux-x86_64";
    const missingNames = formatFeatureMask(archKey, missingBits);
    return refuse(
      "elf-missing-cpu-gate",
      "ELF requires CPU features [" +
        (missingNames.length > 0 ? missingNames.join(", ") : "0x" + missingBits.toString(16)) +
        "] not covered by its pinned startup feature gate",
      null,
      "CPU feature gate",
    );
  }

  return {
    ...base,
    ok: true,
    code: "verified",
    message: "ELF64 image verified",
  };
}

const PT_GNU_EH_FRAME = 0x6474e550;
const DT_NULL = 0;
const DT_BIND_NOW = 24;
const DT_FLAGS = 30;
const DT_FLAGS_1 = 0x6ffffffb;
const DF_BIND_NOW = 0x8;
const DF_1_NOW = 0x1;
const MAX_HARDENING_PHNUM = 1024;
const MAX_HARDENING_INTERP_BYTES = 256;
const MAX_HARDENING_DYNAMIC_ENTRIES = 4096;
const MAX_HARDENING_NOTE_BYTES = 65536;

function u16Le(buf: Uint8Array, off: number): number {
  return (buf[off] as number) | ((buf[off + 1] as number) << 8);
}

function u32Le(buf: Uint8Array, off: number): number {
  return (
    ((buf[off] as number) |
      ((buf[off + 1] as number) << 8) |
      ((buf[off + 2] as number) << 16) |
      ((buf[off + 3] as number) << 24)) >>>
    0
  );
}

function u64LeSafe(buf: Uint8Array, off: number): number | null {
  const lo = u32Le(buf, off);
  const hi = u32Le(buf, off + 4);
  if (hi > 0x1fffff) return null;
  return hi * 4294967296 + lo;
}

export function parseGnuPropertyNoteBytes(
  image: Uint8Array,
  start: number,
  size: number,
): GnuPropertyResult {
  if (size > MAX_HARDENING_NOTE_BYTES) {
    return {
      ok: false,
      offset: start,
      message: `PT_GNU_PROPERTY note (${String(size)} bytes) exceeds ${String(MAX_HARDENING_NOTE_BYTES)}-byte bound`,
    };
  }
  const end = start + size;
  if (size < 16 || end > image.length || size % 8 !== 0) {
    return {
      ok: false,
      offset: start,
      message: "PT_GNU_PROPERTY note must be at least 16 bytes, 8-byte aligned, and inside the image",
    };
  }
  let pos = start;
  let foundPropertyNote = false;
  let feature1Seen = false;
  let feature1And = 0xffffffff;
  let isa1NeededOr = 0;
  let arm64Feature1Seen = false;
  let arm64Feature1And = 0xffffffff;
  while (pos < end) {
    if (pos + 12 > end) {
      return { ok: false, offset: pos, message: "truncated Elf64_Nhdr inside PT_GNU_PROPERTY" };
    }
    const namesz = u32Le(image, pos);
    const descsz = u32Le(image, pos + 4);
    const ntype = u32Le(image, pos + 8);
    const namePos = pos + 12;
    if (namesz > end - namePos) {
      return { ok: false, offset: pos, message: "malformed or out-of-bounds note name inside PT_GNU_PROPERTY" };
    }
    // ELF64 PT_GNU_PROPERTY aligns header+name to 8 bytes (matching Linux fs/binfmt_elf.c & glibc dl-prop.h).
    const headerAndNameAligned = Math.ceil((12 + namesz) / 8) * 8;
    if (headerAndNameAligned > end - pos) {
      return { ok: false, offset: pos, message: "malformed or out-of-bounds note entry inside PT_GNU_PROPERTY" };
    }
    const descPos = pos + headerAndNameAligned;
    if (descsz > end - descPos) {
      return { ok: false, offset: pos, message: "malformed or out-of-bounds note entry inside PT_GNU_PROPERTY" };
    }
    const descAligned = Math.ceil(descsz / 8) * 8;
    if (descAligned > end - descPos) {
      return { ok: false, offset: pos, message: "truncated note padding inside PT_GNU_PROPERTY" };
    }
    const nextNote = descPos + descAligned;
    const isGnu =
      namesz === 4 &&
      (image[namePos] as number) === 0x47 &&
      (image[namePos + 1] as number) === 0x4e &&
      (image[namePos + 2] as number) === 0x55 &&
      (image[namePos + 3] as number) === 0x00;
    if (isGnu && ntype === NT_GNU_PROPERTY_TYPE_0) {
      foundPropertyNote = true;
      let p = descPos;
      const descEnd = descPos + descsz;
      while (p < descEnd) {
        if (p + 8 > descEnd) {
          return { ok: false, offset: p, message: "truncated GNU property header inside PT_GNU_PROPERTY" };
        }
        const prType = u32Le(image, p);
        const prDatasz = u32Le(image, p + 4);
        const dataPos = p + 8;
        if (prDatasz > descEnd - dataPos) {
          return { ok: false, offset: p, message: "GNU property data runs past note descriptor" };
        }
        const step = Math.ceil((8 + prDatasz) / 8) * 8;
        if (step > descEnd - p) {
          return { ok: false, offset: p, message: "GNU property padding runs past note descriptor" };
        }
        if (prType === GNU_PROPERTY_X86_FEATURE_1_AND) {
          if (prDatasz !== 4) {
            return { ok: false, offset: p, message: "GNU_PROPERTY_X86_FEATURE_1_AND must have 4-byte payload" };
          }
          const bits = u32Le(image, dataPos);
          feature1Seen = true;
          feature1And = (feature1And & bits) >>> 0;
        } else if (prType === GNU_PROPERTY_X86_ISA_1_NEEDED) {
          if (prDatasz !== 4) {
            return { ok: false, offset: p, message: "GNU_PROPERTY_X86_ISA_1_NEEDED must have 4-byte payload" };
          }
          isa1NeededOr = (isa1NeededOr | u32Le(image, dataPos)) >>> 0;
        } else if (prType === GNU_PROPERTY_AARCH64_FEATURE_1_AND) {
          if (prDatasz !== 4) {
            return { ok: false, offset: p, message: "GNU_PROPERTY_AARCH64_FEATURE_1_AND must have 4-byte payload" };
          }
          const bits = u32Le(image, dataPos);
          arm64Feature1Seen = true;
          arm64Feature1And = (arm64Feature1And & bits) >>> 0;
        }
        p += step;
      }
    }
    pos = nextNote;
  }
  if (!foundPropertyNote) {
    return { ok: false, offset: start, message: "PT_GNU_PROPERTY contains no NT_GNU_PROPERTY_TYPE_0 note" };
  }
  const ibt = feature1Seen && (feature1And & GNU_PROPERTY_X86_FEATURE_1_IBT) !== 0;
  const shstk = feature1Seen && (feature1And & GNU_PROPERTY_X86_FEATURE_1_SHSTK) !== 0;
  const arm64Bti = arm64Feature1Seen && (arm64Feature1And & GNU_PROPERTY_AARCH64_FEATURE_1_BTI) !== 0;
  const arm64Pac = arm64Feature1Seen && (arm64Feature1And & GNU_PROPERTY_AARCH64_FEATURE_1_PAC) !== 0;
  return { ok: true, ibt, shstk, isa1Needed: isa1NeededOr, arm64Bti, arm64Pac };
}

/**
 * Audits ELF64 binary hardening invariants (`nx_stack`, `wx`, `guard_gaps`, `cet`/`bti-pac`,
 * `pie`, `relro`) on static or dynamically linked x86-64 and AArch64 ELF64 images up to
 * `MAX_HARDENING_IMAGE_BYTES` (64 MiB). Does not verify executable instructions
 * (`whole_image_verified: false`).
 */
export function verifyElfHardening(
  image: Uint8Array,
  options: {
    maxImageBytes?: number;
    expectedTarget?: string | null;
    cet?: ElfCetPolicy;
    btiPac?: ElfCetPolicy;
    requireGuardGaps?: boolean;
  } = {},
): ElfVerifyResult {
  const maxBytesRaw = options.maxImageBytes ?? MAX_HARDENING_IMAGE_BYTES;
  const maxBytes =
    Number.isFinite(maxBytesRaw) && maxBytesRaw >= MAX_IMAGE_BYTES && maxBytesRaw <= MAX_HARDENING_IMAGE_BYTES
      ? Math.floor(maxBytesRaw)
      : MAX_HARDENING_IMAGE_BYTES;
  const sha = "sha256:" + createHash("sha256").update(image).digest("hex");
  const base: ElfVerifyResult = {
    ok: false,
    code: "",
    message: "",
    offset: null,
    bytesHex: null,
    violatedInvariant: null,
    whole_image_verified: false,
    elf: {
      bytes: image.length,
      sha256: sha,
      type: 0,
      machine: 0,
      entry: 0,
      segments: [],
      regions: [],
      envelope: {
        vaddr: 0,
        file_offset: 0,
        bytes: 0,
        sha256: "",
      },
      hardening: {
        wx: false,
        nx_stack: false,
        guard_gaps: false,
        cet_ibt: false,
        cet_shstk: false,
        cet_marker_present: false,
        cet_runtime_enforced: "unverified",
        entry_endbr64: false,
        pie: false,
        relro: "none",
        relro_4k: "none",
        relro_64k: "none",
        has_interp: false,
        interp: null,
        has_dynamic: false,
        has_tls: false,
      },
    },
    syscalls: [],
  };

  const refuse = (code: string, message: string, offset: number | null, invariant: string): ElfVerifyResult => ({
    ...base,
    ok: false,
    code,
    message,
    offset,
    violatedInvariant: invariant,
  });

  if (image.length > maxBytes) {
    return refuse(
      "elf-layout",
      "the image is " + String(image.length) + " bytes, past the " + String(maxBytes) + "-byte bound",
      null,
      "image bound",
    );
  }
  if (image.length < ELF_HEADER_BYTES) {
    return refuse("elf-malformed", "the file is shorter than an ELF64 header", 0, "ELF header");
  }
  if (
    (image[0] as number) !== 0x7f ||
    (image[1] as number) !== 0x45 ||
    (image[2] as number) !== 0x4c ||
    (image[3] as number) !== 0x46
  ) {
    return refuse("elf-malformed", "the file does not begin with the ELF magic bytes", 0, "ELF header");
  }
  if ((image[4] as number) !== 2 || (image[5] as number) !== 1 || (image[6] as number) !== 1) {
    return refuse("elf-malformed", "only 64-bit little-endian version-1 ELF images are supported", 4, "ELF header");
  }

  const type = u16Le(image, 16);
  const machine = u16Le(image, 18);
  const version = u32Le(image, 20);
  const entry = u64LeSafe(image, 24);
  const phoff = u64LeSafe(image, 32);
  const ehsize = u16Le(image, 52);
  const phentsize = u16Le(image, 54);
  const phnum = u16Le(image, 56);
  base.elf.type = type;
  base.elf.machine = machine;
  base.elf.entry = entry ?? 0;
  base.elf.hardening.pie = type === ET_DYN;

  if (version !== 1 || ehsize !== ELF_HEADER_BYTES || entry === null || phoff === null) {
    return refuse("elf-malformed", "ELF64 header fields are inconsistent or exceed 2^53", 0, "ELF header");
  }
  if (type !== ET_EXEC && type !== ET_DYN) {
    return refuse("elf-type", "ELF type is " + String(type) + "; expected ET_EXEC (2) or ET_DYN (3)", 16, "ELF type");
  }
  const arch =
    machine === X86_64_ARCH.elfMachine
      ? X86_64_ARCH
      : machine === AARCH64_ARCH.elfMachine
        ? AARCH64_ARCH
        : null;
  if (arch === null) {
    return refuse(
      "elf-machine",
      "ELF machine is " + String(machine) + "; expected EM_X86_64 (62) or EM_AARCH64 (183)",
      18,
      "ELF machine",
    );
  }
  if (options.expectedTarget !== undefined && options.expectedTarget !== null && arch.id !== options.expectedTarget) {
    return refuse(
      "elf-machine",
      "ELF machine target " + arch.id + " does not match requested --target " + options.expectedTarget,
      18,
      "ELF target",
    );
  }
  if (phnum === 0 || phnum > MAX_HARDENING_PHNUM || phentsize !== PROGRAM_HEADER_BYTES) {
    return refuse(
      "elf-malformed",
      "ELF64 program header table has invalid entry size or count (" + String(phnum) + ")",
      54,
      "program headers",
    );
  }
  if (phoff > image.length || phnum * PROGRAM_HEADER_BYTES > image.length - phoff) {
    return refuse("elf-malformed", "program header table runs past the end of the file", phoff, "program headers");
  }

  type HardeningLoad = {
    index: number;
    flags: number;
    fileOffset: number;
    vaddr: number;
    fileSize: number;
    memorySize: number;
    align: number;
  };
  const segments: SegmentFacts[] = [];
  const loads: HardeningLoad[] = [];
  let stackHeader: { at: number; flags: number } | null = null;
  let propertyHeader: { at: number; flags: number; fileOffset: number; vaddr: number; fileSize: number; memorySize: number; align: number } | null = null;
  let relroHeader: { fileOffset: number; vaddr: number; fileSize: number; memorySize: number } | null = null;
  let dynamicHeader: { fileOffset: number; vaddr: number; fileSize: number; memorySize: number } | null = null;
  let hasRelro = false;

  for (let index = 0; index < phnum; index++) {
    const at = phoff + index * PROGRAM_HEADER_BYTES;
    const pType = u32Le(image, at);
    const pFlags = u32Le(image, at + 4);
    const pOffset = u64LeSafe(image, at + 8);
    const pVaddr = u64LeSafe(image, at + 16);
    const pFilesz = u64LeSafe(image, at + 32);
    const pMemsz = u64LeSafe(image, at + 40);
    const pAlign = u64LeSafe(image, at + 48);
    if (pOffset === null || pVaddr === null || pFilesz === null || pMemsz === null || pAlign === null) {
      return refuse("elf-malformed", "program header " + String(index) + " holds a field past 2^53", at, "program headers");
    }
    segments.push({
      index,
      type: pType,
      flags: pFlags,
      perms: permsOf(pFlags),
      file_offset: pOffset,
      vaddr: pVaddr,
      file_size: pFilesz,
      memory_size: pMemsz,
      align: pAlign,
    });

    if (pType === PT_INTERP) {
      if (base.elf.hardening.has_interp === true) {
        return refuse("elf-program-header", "the image has more than one PT_INTERP header", at, "program headers");
      }
      base.elf.hardening.has_interp = true;
      if (pFilesz > 0 && pOffset <= image.length && pFilesz <= image.length - pOffset) {
        const cap = pFilesz < MAX_HARDENING_INTERP_BYTES ? pFilesz : MAX_HARDENING_INTERP_BYTES;
        let interpStr = "";
        for (let k = 0; k < cap; k++) {
          const b = image[pOffset + k] as number;
          if (b === 0) break;
          interpStr += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : "?";
        }
        base.elf.hardening.interp = interpStr;
      }
      continue;
    }
    if (pType === PT_DYNAMIC) {
      if (dynamicHeader !== null) {
        return refuse("elf-program-header", "the image has more than one PT_DYNAMIC header", at, "program headers");
      }
      base.elf.hardening.has_dynamic = true;
      if (pOffset <= image.length && pFilesz <= image.length - pOffset && pFilesz <= pMemsz) {
        dynamicHeader = { fileOffset: pOffset, vaddr: pVaddr, fileSize: pFilesz, memorySize: pMemsz };
      }
      continue;
    }
    if (pType === PT_TLS) {
      base.elf.hardening.has_tls = true;
      continue;
    }
    if (pType === PT_GNU_RELRO) {
      if (relroHeader !== null) {
        return refuse("elf-program-header", "the image has more than one PT_GNU_RELRO header", at, "program headers");
      }
      relroHeader = { fileOffset: pOffset, vaddr: pVaddr, fileSize: pFilesz, memorySize: pMemsz };
      continue;
    }
    if (pType === PT_GNU_STACK) {
      if (stackHeader !== null) {
        return refuse("elf-program-header", "the image has more than one PT_GNU_STACK header", at, "program headers");
      }
      stackHeader = { at, flags: pFlags };
      continue;
    }
    if (pType === PT_LOAD) {
      loads.push({
        index,
        flags: pFlags,
        fileOffset: pOffset,
        vaddr: pVaddr,
        fileSize: pFilesz,
        memorySize: pMemsz,
        align: pAlign,
      });
      continue;
    }
    if (pType === PT_GNU_PROPERTY) {
      if (propertyHeader !== null) {
        return refuse("elf-cet", "the image has more than one PT_GNU_PROPERTY header", at, "CET properties");
      }
      propertyHeader = {
        at,
        flags: pFlags,
        fileOffset: pOffset,
        vaddr: pVaddr,
        fileSize: pFilesz,
        memorySize: pMemsz,
        align: pAlign,
      };
      continue;
    }
    if (
      pType === PT_NOTE ||
      pType === PT_PHDR ||
      pType === PT_GNU_EH_FRAME ||
      pType >= 0x60000000
    ) {
      continue;
    }
    return refuse("elf-program-header", "program header " + String(index) + " has unsupported type " + String(pType), at, "program headers");
  }
  base.elf.segments = segments;

  // RELRO + BIND_NOW detection from PT_GNU_RELRO + PT_DYNAMIC:
  // Require PT_GNU_RELRO to be non-empty, file-backed, and strictly contained inside a writable PT_LOAD
  // with matching VA/file-offset congruence; require PT_DYNAMIC to be strictly contained inside a
  // readable PT_LOAD with matching VA/file-offset congruence; and require DT_PLTGOT (when present)
  // to be covered by PT_GNU_RELRO plus BIND_NOW before reporting "full" RELRO.
  if (
    relroHeader !== null &&
    relroHeader.memorySize > 0 &&
    relroHeader.fileSize > 0 &&
    relroHeader.fileSize <= relroHeader.memorySize &&
    relroHeader.fileOffset <= image.length &&
    relroHeader.fileSize <= image.length - relroHeader.fileOffset &&
    relroHeader.vaddr <= Number.MAX_SAFE_INTEGER - relroHeader.memorySize
  ) {
    const relroStart = relroHeader.vaddr;
    const relroEnd = relroHeader.vaddr + relroHeader.memorySize;
    let containedInWritableLoad = false;
    for (let i = 0; i < loads.length; i++) {
      const load = loads[i]!;
      if ((load.flags & PF_W) === 0 || load.vaddr > Number.MAX_SAFE_INTEGER - load.memorySize) continue;
      if (
        relroStart >= load.vaddr &&
        relroEnd <= load.vaddr + load.memorySize &&
        relroHeader.fileOffset >= load.fileOffset &&
        relroHeader.fileSize <= (load.fileOffset + load.fileSize) - relroHeader.fileOffset &&
        relroHeader.vaddr - load.vaddr === relroHeader.fileOffset - load.fileOffset
      ) {
        containedInWritableLoad = true;
        break;
      }
    }
    let dynInLoad = false;
    if (dynamicHeader !== null && dynamicHeader.vaddr <= Number.MAX_SAFE_INTEGER - dynamicHeader.memorySize) {
      for (let i = 0; i < loads.length; i++) {
        const load = loads[i]!;
        if ((load.flags & PF_R) === 0 || load.vaddr > Number.MAX_SAFE_INTEGER - load.memorySize) continue;
        if (
          dynamicHeader.vaddr >= load.vaddr &&
          dynamicHeader.vaddr + dynamicHeader.memorySize <= load.vaddr + load.memorySize &&
          dynamicHeader.fileOffset >= load.fileOffset &&
          dynamicHeader.fileSize <= (load.fileOffset + load.fileSize) - dynamicHeader.fileOffset &&
          dynamicHeader.vaddr - load.vaddr === dynamicHeader.fileOffset - load.fileOffset
        ) {
          dynInLoad = true;
          break;
        }
      }
    }
    let bindNow = false;
    let pltGotVa: number | null = null;
    let jmpRelVa: number | null = null;
    let pltRelSz: number | null = null;
    let pltRelType: number | null = null;
    let relaVa: number | null = null;
    let relaSz: number | null = null;
    let relaEnt: number | null = null;
    let dynamicTruncated = false;
    if (dynamicHeader !== null && dynInLoad) {
      let sawDtNull = false;
      const entryCount = Math.min(Math.floor(dynamicHeader.fileSize / 16), MAX_HARDENING_DYNAMIC_ENTRIES);
      for (let i = 0; i < entryCount; i++) {
        const off = dynamicHeader.fileOffset + i * 16;
        const tag = u64LeSafe(image, off);
        const val = u64LeSafe(image, off + 8);
        if (tag === null) continue;
        if (tag === DT_NULL) {
          sawDtNull = true;
          break;
        }
        if (tag === 2 && val !== null) {
          // DT_PLTRELSZ
          pltRelSz = val;
        } else if (tag === 3 && val !== null) {
          // DT_PLTGOT
          pltGotVa = val;
        } else if (tag === 7 && val !== null) {
          // DT_RELA
          relaVa = val;
        } else if (tag === 8 && val !== null) {
          // DT_RELASZ
          relaSz = val;
        } else if (tag === 9 && val !== null) {
          // DT_RELAENT
          relaEnt = val;
        } else if (tag === 20 && val !== null) {
          // DT_PLTREL
          pltRelType = val;
        } else if (tag === 23 && val !== null) {
          // DT_JMPREL
          jmpRelVa = val;
        } else if (tag === DT_BIND_NOW) {
          bindNow = true;
        } else if (tag === DT_FLAGS && val !== null && (val & DF_BIND_NOW) !== 0) {
          bindNow = true;
        } else if (tag === DT_FLAGS_1 && val !== null && (val & DF_1_NOW) !== 0) {
          bindNow = true;
        }
      }
      if (!sawDtNull) {
        dynamicTruncated = true;
      }
    }
    // Compute glibc/musl loader-effective RELRO range for both 4 KiB and 64 KiB Linux runtime
    // page sizes. `_dl_protect_relro` calls
    // `mprotect(ALIGN_DOWN(start, page), ALIGN_DOWN(end, page) - ALIGN_DOWN(start, page), PROT_READ)`.
    // Any sub-page RELRO where `effRelroEnd <= effRelroStart` protects ZERO bytes at runtime.
    // `relro_4k` and `relro_64k` report exact 4 KiB and 64 KiB kernel protection, while `relro`
    // stays conservative (64 KiB on AArch64 so 4/16/64 KiB kernels are all covered; 4 KiB on x86-64).
    const resolveRelocTableOffset = (tableVa: number, tableSz: number): number | null => {
      if (tableSz <= 0 || tableVa > Number.MAX_SAFE_INTEGER - tableSz) return null;
      for (let i = 0; i < loads.length; i++) {
        const load = loads[i]!;
        if ((load.flags & PF_R) === 0 || load.vaddr > Number.MAX_SAFE_INTEGER - load.fileSize) continue;
        if (tableVa >= load.vaddr && tableVa + tableSz <= load.vaddr + load.fileSize) {
          const fOff = load.fileOffset + (tableVa - load.vaddr);
          if (fOff <= image.length && tableSz <= image.length - fOff) {
            return fOff;
          }
        }
      }
      return null;
    };

    const computeRelroForPageSize = (effectivePageBytes: number): "none" | "partial" | "full" => {
      const effRelroStart = Math.floor(relroStart / effectivePageBytes) * effectivePageBytes;
      const effRelroEnd = Math.floor(relroEnd / effectivePageBytes) * effectivePageBytes;
      const hasEffectiveRelro = effRelroEnd > effRelroStart;
      if (!containedInWritableLoad || !hasEffectiveRelro) {
        return "none";
      }
      const dynCovered =
        dynamicHeader === null ||
        (dynInLoad &&
          dynamicHeader.vaddr >= relroStart &&
          dynamicHeader.vaddr + dynamicHeader.memorySize <= effRelroEnd);

      const slotInRelro = (slotVa: number): boolean =>
        slotVa >= relroStart && slotVa <= Number.MAX_SAFE_INTEGER - 8 && slotVa + 8 <= effRelroEnd;

      let gotCovered = !dynamicTruncated;
      const hasJmpRel = jmpRelVa !== null || (pltRelSz !== null && pltRelSz > 0);
      if (pltGotVa !== null) {
        const headerBytes = hasJmpRel ? 24 : 8;
        if (
          pltGotVa < relroStart ||
          pltGotVa > Number.MAX_SAFE_INTEGER - headerBytes ||
          pltGotVa + headerBytes > effRelroEnd
        ) {
          gotCovered = false;
        }
      } else if (hasJmpRel) {
        gotCovered = false;
      }

      // Verify EVERY PLT function slot targeted by DT_JMPREL (R_*_JUMP_SLOT) lies inside [relroStart, effRelroEnd).
      if (gotCovered && hasJmpRel) {
        const entSize = pltRelType === 17 ? 16 : 24; // DT_REL (17) = 16 B, DT_RELA (7) = 24 B
        if (
          jmpRelVa === null ||
          pltRelSz === null ||
          pltRelSz <= 0 ||
          (pltRelType !== null && pltRelType !== 7 && pltRelType !== 17) ||
          pltRelSz % entSize !== 0
        ) {
          gotCovered = false;
        } else {
          const count = pltRelSz / entSize;
          const tableOff = count <= MAX_HARDENING_DYNAMIC_ENTRIES ? resolveRelocTableOffset(jmpRelVa, pltRelSz) : null;
          if (tableOff === null) {
            gotCovered = false;
          } else {
            for (let i = 0; i < count; i++) {
              const slotVa = u64LeSafe(image, tableOff + i * entSize);
              if (slotVa === null || !slotInRelro(slotVa)) {
                gotCovered = false;
                break;
              }
            }
          }
        }
      }

      // Verify every GLOB_DAT / JUMP_SLOT entry in DT_RELA also lies inside [relroStart, effRelroEnd).
      if (gotCovered && relaVa !== null && relaSz !== null && relaSz > 0) {
        const entSize = relaEnt ?? 24;
        if (entSize < 24 || relaSz % entSize !== 0) {
          gotCovered = false;
        } else {
          const count = relaSz / entSize;
          const tableOff = count <= MAX_HARDENING_DYNAMIC_ENTRIES ? resolveRelocTableOffset(relaVa, relaSz) : null;
          if (tableOff === null) {
            gotCovered = false;
          } else {
            const globDatType = arch.id === X86_64_ARCH.id ? 6 : 1025;
            const jumpSlotType = arch.id === X86_64_ARCH.id ? 7 : 1026;
            for (let i = 0; i < count; i++) {
              const recOff = tableOff + i * entSize;
              const slotVa = u64LeSafe(image, recOff);
              const rType = u32Le(image, recOff + 8);
              if (rType === globDatType || rType === jumpSlotType) {
                if (slotVa === null || !slotInRelro(slotVa)) {
                  gotCovered = false;
                  break;
                }
              }
            }
          }
        }
      }

      if (dynCovered && gotCovered) {
        return bindNow ? "full" : "partial";
      }
      return "partial";
    };

    const relro4k = computeRelroForPageSize(PAGE_BYTES);
    const relro64k = computeRelroForPageSize(ARM64_GUARD_GAP_BYTES);
    base.elf.hardening.relro_4k = relro4k;
    base.elf.hardening.relro_64k = relro64k;
    base.elf.hardening.relro = arch.id === AARCH64_ARCH.id ? relro64k : relro4k;
  }

  // 1. NX stack check.
  if (stackHeader === null) {
    return refuse(
      "elf-stack",
      "the image has no PT_GNU_STACK header, so its stack would be executable",
      phoff,
      "stack permissions",
    );
  }
  if ((stackHeader.flags & PF_X) !== 0) {
    return refuse("elf-stack", "the image requests an executable stack", stackHeader.at + 4, "stack permissions");
  }
  base.elf.hardening.nx_stack = true;

  if (loads.length === 0) {
    return refuse("elf-layout", "the image has no PT_LOAD segment", phoff, "segments");
  }

  // 2. W^X, readability, file bounds, and ELF congruence on all PT_LOAD segments.
  for (let i = 0; i < loads.length; i++) {
    const load = loads[i]!;
    if ((load.fileOffset % arch.pageBytes) !== (load.vaddr % arch.pageBytes)) {
      return refuse(
        "elf-segment-unaligned",
        "segment " + String(load.index) + " is not page-congruent (offset " + String(load.fileOffset) +
          ", address " + String(load.vaddr) + ")",
        null,
        "segments",
      );
    }
    if (type === ET_EXEC && load.vaddr < arch.pageBytes) {
      return refuse("elf-layout", "segment " + String(load.index) + " maps the null page", null, "segments");
    }
    if (load.fileOffset > image.length || load.fileSize > image.length - load.fileOffset) {
      return refuse(
        "elf-layout",
        "segment " + String(load.index) + " runs past the " + String(image.length) + "-byte image",
        null,
        "segments",
      );
    }
    if (load.vaddr > Number.MAX_SAFE_INTEGER - load.memorySize) {
      return refuse("elf-layout", "segment " + String(load.index) + " virtual address range overflows 2^53", null, "segments");
    }
    if (load.fileSize > load.memorySize) {
      return refuse("elf-layout", "segment " + String(load.index) + " has p_filesz larger than p_memsz", null, "segments");
    }
    if ((load.flags & PF_R) === 0) {
      return refuse("elf-wx", "segment " + String(load.index) + " is not readable", null, "segment permissions");
    }
    if ((load.flags & PF_W) !== 0 && (load.flags & PF_X) !== 0) {
      return refuse("elf-wx", "segment " + String(load.index) + " is both writable and executable", null, "segment permissions");
    }
    if ((load.flags & PF_X) !== 0 && load.memorySize > load.fileSize) {
      return refuse(
        "elf-wx",
        "executable segment " + String(load.index) + " has p_memsz larger than p_filesz (zero-filled tail in an executable segment)",
        null,
        "segment permissions",
      );
    }
  }
  base.elf.hardening.wx = true;

  // 3. Sorted memory range overlap & guard-gap audit.
  const byAddress = loads.slice();
  byAddress.sort((a, b) => a.vaddr - b.vaddr);
  let hasGuardGaps = true;
  const guardGapBytes = arch.id === AARCH64_ARCH.id ? ARM64_GUARD_GAP_BYTES : arch.pageBytes;
  for (let i = 1; i < byAddress.length; i++) {
    const previous = byAddress[i - 1]!;
    const current = byAddress[i]!;
    if (previous.vaddr + previous.memorySize > current.vaddr) {
      return refuse(
        "elf-segment-overlap",
        "segments " + String(previous.index) + " and " + String(current.index) + " overlap in memory",
        null,
        "segments",
      );
    }
    const prevMapPageEnd = Math.ceil((previous.vaddr + previous.memorySize) / guardGapBytes) * guardGapBytes;
    const curMapPageStart = Math.floor(current.vaddr / guardGapBytes) * guardGapBytes;
    if (curMapPageStart < prevMapPageEnd) {
      const wxConflict =
        ((previous.flags & PF_X) !== 0 && (current.flags & PF_W) !== 0) ||
        ((previous.flags & PF_W) !== 0 && (current.flags & PF_X) !== 0);
      return refuse(
        wxConflict ? "elf-wx" : "elf-segment-overlap",
        "segments " + String(previous.index) + " and " + String(current.index) +
          (wxConflict
            ? " share a mapped page with both writable and executable permissions"
            : " overlap once rounded to " + String(guardGapBytes) + "-byte pages"),
        null,
        wxConflict ? "segment permissions" : "segments",
      );
    }
    const prevPageEnd = Math.ceil((previous.vaddr + previous.memorySize) / guardGapBytes) * guardGapBytes;
    const curPageStart = Math.floor(current.vaddr / guardGapBytes) * guardGapBytes;
    if (curPageStart < prevPageEnd + guardGapBytes) {
      hasGuardGaps = false;
      if (options.requireGuardGaps === true) {
        return refuse(
          "elf-guard-gap",
          "segments " + String(previous.index) + " and " + String(current.index) +
            " lack a " + String(guardGapBytes) + "-byte unmapped guard gap between them",
          null,
          "guard pages",
        );
      }
    }
  }
  base.elf.hardening.guard_gaps = hasGuardGaps;

  // 4. CET / BTI-PAC GNU property note + entry landing pad audit.
  // Match Linux kernel & ld.so validation: PT_GNU_PROPERTY must be read-only, 8-byte aligned,
  // file-backed, non-empty (>= 16 B), and strictly contained inside a readable PT_LOAD segment.
  if (propertyHeader !== null) {
    let propInLoad = false;
    for (let i = 0; i < loads.length; i++) {
      const load = loads[i]!;
      if ((load.flags & PF_R) === 0 || (load.flags & PF_W) !== 0) continue;
      if (
        propertyHeader.fileOffset >= load.fileOffset &&
        propertyHeader.fileSize <= (load.fileOffset + load.fileSize) - propertyHeader.fileOffset &&
        propertyHeader.vaddr >= load.vaddr &&
        propertyHeader.memorySize <= (load.vaddr + load.memorySize) - propertyHeader.vaddr &&
        propertyHeader.vaddr - load.vaddr === propertyHeader.fileOffset - load.fileOffset
      ) {
        propInLoad = true;
        break;
      }
    }
    if (
      (propertyHeader.flags & PF_R) === 0 ||
      (propertyHeader.flags & (PF_W | PF_X)) !== 0 ||
      propertyHeader.fileSize < 16 ||
      propertyHeader.fileSize !== propertyHeader.memorySize ||
      propertyHeader.align !== 8 ||
      (propertyHeader.fileOffset % 8) !== 0 ||
      (propertyHeader.vaddr % 8) !== 0 ||
      propertyHeader.fileOffset > image.length ||
      propertyHeader.fileSize > image.length - propertyHeader.fileOffset ||
      !propInLoad
    ) {
      return refuse(
        "elf-cet",
        "PT_GNU_PROPERTY must be read-only, 8-byte aligned, file-backed, and contained inside a read-only PT_LOAD segment",
        propertyHeader.at,
        "CET properties",
      );
    }
    const parsedProp = parseGnuPropertyNoteBytes(image, propertyHeader.fileOffset, propertyHeader.fileSize);
    if (parsedProp.ok === false) {
      return refuse("elf-cet", parsedProp.message, parsedProp.offset, "CET properties");
    }
    base.elf.hardening.cet_ibt = parsedProp.ibt;
    base.elf.hardening.cet_shstk = parsedProp.shstk;
    base.elf.hardening.cet_marker_present = parsedProp.ibt && parsedProp.shstk;
    if (arch.id === AARCH64_ARCH.id) {
      base.elf.hardening.arm64_bti = parsedProp.arm64Bti;
      base.elf.hardening.arm64_pac = parsedProp.arm64Pac;
    }
  }

  // Locate entry point inside an executable PT_LOAD and inspect landing pad strictly within loaded p_filesz.
  let entryOffset: number | null = null;
  let entrySegFileEnd = 0;
  for (let i = 0; i < loads.length; i++) {
    const load = loads[i]!;
    if ((load.flags & PF_X) !== 0 && entry >= load.vaddr && entry < load.vaddr + load.fileSize) {
      entryOffset = load.fileOffset + (entry - load.vaddr);
      entrySegFileEnd = load.fileOffset + load.fileSize;
      break;
    }
  }
  if (entryOffset === null) {
    return refuse("elf-layout", "entry point 0x" + entry.toString(16) + " does not fall inside an executable PT_LOAD segment", 24, "entry point");
  }
  if (arch.id === X86_64_ARCH.id && entryOffset + 4 <= entrySegFileEnd && entryOffset + 4 <= image.length) {
    base.elf.hardening.entry_endbr64 =
      (image[entryOffset] as number) === 0xf3 &&
      (image[entryOffset + 1] as number) === 0x0f &&
      (image[entryOffset + 2] as number) === 0x1e &&
      (image[entryOffset + 3] as number) === 0xfa;
  } else if (arch.id === AARCH64_ARCH.id && entryOffset + 4 <= entrySegFileEnd && entryOffset + 4 <= image.length) {
    const w = u32Le(image, entryOffset);
    // AArch64 BTI c / j / jc / paciasp / pacibsp landing pads
    base.elf.hardening.entry_bti =
      w === 0xd503245f ||
      w === 0xd503249f ||
      w === 0xd50324df ||
      w === 0xd503233f ||
      w === 0xd503237f;
  }

  if (options.cet === "required") {
    if (arch.id !== X86_64_ARCH.id) {
      return refuse("elf-cet", "--cet required applies only to x86-64 ELF64 images", null, "CET properties");
    }
    if (!base.elf.hardening.cet_marker_present) {
      return refuse("elf-cet", "image lacks GNU_PROPERTY_X86_FEATURE_1_AND (IBT + SHSTK)", null, "CET properties");
    }
    if (!base.elf.hardening.entry_endbr64) {
      return refuse("elf-cet", "entry point does not begin with endbr64", entryOffset, "CET properties");
    }
  }
  if (options.btiPac === "required") {
    if (arch.id !== AARCH64_ARCH.id) {
      return refuse("elf-cet", "--bti-pac required applies only to AArch64 ELF64 images", null, "BTI/PAC properties");
    }
    if (base.elf.hardening.arm64_bti !== true || base.elf.hardening.arm64_pac !== true) {
      return refuse("elf-cet", "image lacks GNU_PROPERTY_AARCH64_FEATURE_1_AND (BTI + PAC)", null, "BTI/PAC properties");
    }
    if (base.elf.hardening.entry_bti !== true) {
      return refuse("elf-cet", "entry point does not begin with a BTI/PAC landing pad", entryOffset, "BTI/PAC properties");
    }
  }

  return {
    ...base,
    ok: true,
    code: "verified",
    message: "ELF64 hardening verified (whole_image_verified: false; executable code not statically verified)",
  };
}
