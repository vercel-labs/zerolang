/**
 * Named formal ISA reference coverage table & `isa_reference_sampled:<ext>` premise generator (`P2.1` / `FB2-14`, `A2-15`).
 *
 * Maps every architecture + ISA extension to its formal reference source, grade
 * (`specification_grade`, `sampled_preprint`, or `unmodeled`), and certification eligibility:
 *   - `specification_grade`: eligible for `mechanized_certified` without sampled-ISA premise.
 *   - `sampled_preprint`: emits `isa_reference_sampled:<ext>` and blocks `mechanized_certified`
 *     (e.g., `x86_64` `avx512` whose only broad coverage is `sail-x86` arXiv 2611.40606).
 *   - `unmodeled` (or unknown extension): fails closed, emits `isa_reference_unmodeled:<ext>`,
 *     and blocks both `mechanized_certified` and `kernel_checked`.
 */

export type IsaReferenceArch = "x86_64" | "aarch64" | "wasm32" | "wasm64";

export type IsaReferenceGrade = "specification_grade" | "sampled_preprint" | "unmodeled";

export type IsaExtensionReference = {
  readonly arch: IsaReferenceArch;
  readonly extension: string;
  readonly grade: IsaReferenceGrade;
  readonly reference_name: string;
  readonly reference_id: string;
  readonly license: string;
  readonly notes: string;
};

export type IsaReferenceEvaluation = {
  readonly arch: IsaReferenceArch;
  readonly extensions: readonly string[];
  readonly mechanized_certified_allowed: boolean;
  readonly kernel_checked_allowed: boolean;
  readonly premises: readonly string[];
  readonly blocking_reasons: readonly string[];
  readonly resolved: readonly IsaExtensionReference[];
};

export const ISA_REFERENCE_TABLE: readonly IsaExtensionReference[] = [
  {
    arch: "aarch64",
    extension: "base",
    grade: "specification_grade",
    reference_name: "Arm ASL A64 Formal Semantics",
    reference_id: "arm-asl-a64-2025-12",
    license: "Arm-Architectural-License",
    notes: "Covers scalar A64 decode fields and instruction semantics.",
  },
  {
    arch: "aarch64",
    extension: "neon",
    grade: "specification_grade",
    reference_name: "Arm ASL A64 Formal Semantics",
    reference_id: "arm-asl-a64-2025-12",
    license: "Arm-Architectural-License",
    notes: "Covers Advanced SIMD (NEON) decode fields and semantics.",
  },
  {
    arch: "aarch64",
    extension: "lse",
    grade: "specification_grade",
    reference_name: "Arm ASL A64 Formal Semantics",
    reference_id: "arm-asl-a64-2025-12",
    license: "Arm-Architectural-License",
    notes: "Covers LSE atomics and barriers.",
  },
  {
    arch: "aarch64",
    extension: "pauth_bti",
    grade: "specification_grade",
    reference_name: "Arm ASL A64 Formal Semantics",
    reference_id: "arm-asl-a64-2025-12",
    license: "Arm-Architectural-License",
    notes: "Covers PAC (`paciasp`/`autiasp`/`retaa`) and BTI hints.",
  },
  {
    arch: "aarch64",
    extension: "crc32",
    grade: "specification_grade",
    reference_name: "Arm ASL A64 Formal Semantics",
    reference_id: "arm-asl-a64-2025-12",
    license: "Arm-Architectural-License",
    notes: "Covers FEAT_CRC32 (`crc32{b,h,w,x}` and `crc32c{b,h,w,x}`) decode fields and semantics.",
  },
  {
    arch: "aarch64",
    extension: "aes",
    grade: "specification_grade",
    reference_name: "Arm ASL A64 Formal Semantics",
    reference_id: "arm-asl-a64-2025-12",
    license: "Arm-Architectural-License",
    notes: "Covers FEAT_AES (`aese`, `aesd`, `aesmc`, `aesimc`) decode fields and semantics.",
  },
  {
    arch: "aarch64",
    extension: "pmull",
    grade: "specification_grade",
    reference_name: "Arm ASL A64 Formal Semantics",
    reference_id: "arm-asl-a64-2025-12",
    license: "Arm-Architectural-License",
    notes: "Covers FEAT_PMULL (`pmull`, `pmull2` 64x64->128) decode fields and semantics.",
  },
  {
    arch: "aarch64",
    extension: "sha1",
    grade: "specification_grade",
    reference_name: "Arm ASL A64 Formal Semantics",
    reference_id: "arm-asl-a64-2025-12",
    license: "Arm-Architectural-License",
    notes: "Covers FEAT_SHA1 (`sha1c`, `sha1p`, `sha1m`, `sha1h`, `sha1su0`, `sha1su1`) decode fields and semantics.",
  },
  {
    arch: "aarch64",
    extension: "sha256",
    grade: "specification_grade",
    reference_name: "Arm ASL A64 Formal Semantics",
    reference_id: "arm-asl-a64-2025-12",
    license: "Arm-Architectural-License",
    notes: "Covers FEAT_SHA256 (`sha256h`, `sha256h2`, `sha256su0`, `sha256su1`) decode fields and semantics.",
  },
  {
    arch: "aarch64",
    extension: "dotprod",
    grade: "specification_grade",
    reference_name: "Arm ASL A64 Formal Semantics",
    reference_id: "arm-asl-a64-2025-12",
    license: "Arm-Architectural-License",
    notes: "Covers ARMv8.2-A FEAT_DotProd vector and indexed `sdot`/`udot`.",
  },
  {
    arch: "aarch64",
    extension: "fp16",
    grade: "specification_grade",
    reference_name: "Arm ASL A64 Formal Semantics",
    reference_id: "arm-asl-a64-2025-12",
    license: "Arm-Architectural-License",
    notes: "Covers ARMv8.2-A FEAT_FP16 scalar (`hwcap_fphp`) and vector (`hwcap_asimdhp`) half-precision FP.",
  },
  {
    arch: "aarch64",
    extension: "bf16",
    grade: "specification_grade",
    reference_name: "Arm ASL A64 Formal Semantics",
    reference_id: "arm-asl-a64-2025-12",
    license: "Arm-Architectural-License",
    notes: "Covers ARMv8.6-A FEAT_BF16 (`bfdot`/`bfmmla`/`bfmlalb`/`bfmlalt`/`bfcvt`/`bfcvtn`).",
  },
  {
    arch: "aarch64",
    extension: "i8mm",
    grade: "specification_grade",
    reference_name: "Arm ASL A64 Formal Semantics",
    reference_id: "arm-asl-a64-2025-12",
    license: "Arm-Architectural-License",
    notes: "Covers ARMv8.6-A FEAT_I8MM (`smmla`/`ummla`/`usmmla`/`usdot`/`sudot`).",
  },
  {
    arch: "wasm32",
    extension: "core",
    grade: "specification_grade",
    reference_name: "W3C WebAssembly 2.0 Formal Specification",
    reference_id: "w3c-wasm-core-2.0",
    license: "W3C-Software-Document",
    notes: "Formal small-step operational semantics and validation rules.",
  },
  {
    arch: "wasm32",
    extension: "simd128",
    grade: "specification_grade",
    reference_name: "W3C WebAssembly 2.0 Formal Specification",
    reference_id: "w3c-wasm-core-2.0",
    license: "W3C-Software-Document",
    notes: "Fixed-width 128-bit SIMD specification in Wasm 2.0.",
  },
  {
    arch: "wasm64",
    extension: "core",
    grade: "specification_grade",
    reference_name: "W3C WebAssembly 2.0 Formal Specification",
    reference_id: "w3c-wasm-core-2.0",
    license: "W3C-Software-Document",
    notes: "Formal small-step operational semantics and validation rules for wasm64.",
  },
  {
    arch: "wasm64",
    extension: "simd128",
    grade: "specification_grade",
    reference_name: "W3C WebAssembly 2.0 Formal Specification",
    reference_id: "w3c-wasm-core-2.0",
    license: "W3C-Software-Document",
    notes: "Fixed-width 128-bit SIMD specification in Wasm 2.0 for wasm64.",
  },
  {
    arch: "wasm64",
    extension: "memory64",
    grade: "specification_grade",
    reference_name: "W3C WebAssembly Memory64 Proposal Spec",
    reference_id: "w3c-wasm-memory64-2025",
    license: "W3C-Software-Document",
    notes: "64-bit linear memory addressing extension.",
  },
  {
    arch: "x86_64",
    extension: "base",
    grade: "specification_grade",
    reference_name: "K-Framework x86-64 Semantics (Dasgupta et al. PLDI '19) / ACL2 x86isa",
    reference_id: "k-x86-64-haswell-3155",
    license: "NCSA / BSD-3-Clause",
    notes: "Specification-grade scalar GPR semantics.",
  },
  {
    arch: "x86_64",
    extension: "sse2",
    grade: "specification_grade",
    reference_name: "K-Framework x86-64 Semantics (Dasgupta et al. PLDI '19)",
    reference_id: "k-x86-64-haswell-3155",
    license: "NCSA",
    notes: "Covers Haswell SSE/SSE2/SSSE3/SSE4.2 forms.",
  },
  {
    arch: "x86_64",
    extension: "bmi",
    grade: "specification_grade",
    reference_name: "K-Framework x86-64 Semantics (Dasgupta et al. PLDI '19)",
    reference_id: "k-x86-64-haswell-3155",
    license: "NCSA",
    notes: "Covers BMI1/BMI2 Haswell bit-manipulation instructions.",
  },
  {
    arch: "x86_64",
    extension: "avx2",
    grade: "specification_grade",
    reference_name: "K-Framework x86-64 Semantics (Dasgupta et al. PLDI '19)",
    reference_id: "k-x86-64-haswell-3155",
    license: "NCSA",
    notes: "Covers Haswell AVX/AVX2 forms; no binary decoder included.",
  },
  {
    arch: "x86_64",
    extension: "avx512",
    grade: "sampled_preprint",
    reference_name: "sail-x86 (arXiv 2611.40606)",
    reference_id: "arxiv-2611.40606-sail-x86",
    license: "BSD-2-Clause",
    notes: "LLM-assisted + silicon-sampled reference (4,043/4,218 forms); cannot claim mechanized_certified.",
  },
];

const TABLE_BY_KEY = new Map<string, IsaExtensionReference>();
for (let i = 0; i < ISA_REFERENCE_TABLE.length; i++) {
  const row = ISA_REFERENCE_TABLE[i]!;
  TABLE_BY_KEY.set(`${row.arch}:${row.extension}`, row);
}

export function lookupIsaExtensionReference(
  arch: IsaReferenceArch,
  extension: string,
): IsaExtensionReference {
  const norm = extension.trim().toLowerCase();
  const found = TABLE_BY_KEY.get(`${arch}:${norm}`);
  if (found !== undefined) return found;
  return {
    arch,
    extension: norm,
    grade: "unmodeled",
    reference_name: "none",
    reference_id: "unmodeled",
    license: "none",
    notes: "Extension has no pinned formal ISA reference in ISA_REFERENCE_TABLE.",
  };
}

export function evaluateIsaReferenceCoverage(
  arch: IsaReferenceArch,
  usedExtensions: readonly string[],
): IsaReferenceEvaluation {
  const uniqueNorm: string[] = [];
  const seen = new Set<string>();
  const blockingReasons: string[] = [];
  if (arch !== "x86_64" && arch !== "aarch64" && arch !== "wasm32" && arch !== "wasm64") {
    blockingReasons.push(`unsupported arch '${String(arch)}'`);
  }
  for (let i = 0; i < usedExtensions.length; i++) {
    const ext = usedExtensions[i]!.trim().toLowerCase();
    if (ext.length === 0) {
      blockingReasons.push(`empty extension name at index ${String(i)}`);
      continue;
    }
    if (!seen.has(ext)) {
      seen.add(ext);
      uniqueNorm.push(ext);
    }
  }
  uniqueNorm.sort();

  const premises: string[] = [];
  const resolved: IsaExtensionReference[] = [];

  if (uniqueNorm.length === 0 || blockingReasons.length > 0) {
    if (uniqueNorm.length === 0) blockingReasons.push("no-extensions-declared");
    return {
      arch,
      extensions: uniqueNorm,
      mechanized_certified_allowed: false,
      kernel_checked_allowed: false,
      premises,
      blocking_reasons: blockingReasons,
      resolved,
    };
  }

  let hasSampled = false;
  let hasUnmodeled = false;

  for (let i = 0; i < uniqueNorm.length; i++) {
    const ext = uniqueNorm[i]!;
    const ref = lookupIsaExtensionReference(arch, ext);
    resolved.push(ref);
    if (ref.grade === "sampled_preprint") {
      hasSampled = true;
      premises.push(`isa_reference_sampled:${ext}`);
      blockingReasons.push(`extension '${ext}' on ${arch} relies on sampled reference (${ref.reference_id})`);
    } else if (ref.grade === "unmodeled") {
      hasUnmodeled = true;
      premises.push(`isa_reference_unmodeled:${ext}`);
      blockingReasons.push(`extension '${ext}' on ${arch} has no formal ISA reference`);
    }
  }

  return {
    arch,
    extensions: uniqueNorm,
    mechanized_certified_allowed: !hasSampled && !hasUnmodeled,
    kernel_checked_allowed: !hasUnmodeled,
    premises,
    blocking_reasons: blockingReasons,
    resolved,
  };
}
