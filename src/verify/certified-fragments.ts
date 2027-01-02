/**
 * Whitelisted certified fragment registry (`x64-scalar-leaf-v1`/`v2`, `arm64-scalar-leaf-v1`/`v2`)
 * and catalog executable-byte coverage reporter (`FB2-03`, `A2-05`).
 *
 * Security & honesty invariants:
 * - Only routines whose EVERY decoded instruction falls strictly inside the whitelisted
 *   pure scalar integer register-only leaf subset AND whose CFG is closed (no mid-instruction
 *   or external branches/calls, no fallthrough past end of slice) are admitted.
 * - Any instruction outside the fragment returns `admitted: false, status: "unsupported"`
 *   fail-closed — never inherited certification.
 * - `-v1` fragment descriptors and their `theoryDigest` values are permanently frozen so
 *   existing pinned lockfiles remain bit-for-bit valid and cannot cross-certify `-v2` routines.
 * - Reports exact `% of catalog executable bytes` admitted to each fragment per architecture.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

import { asObj, asString, objGet, parseJson } from "../catalog/json.ts";
import { decodeArm64Leaf } from "./decode-arm64.ts";
import { decodeLeaf } from "./decode-x64.ts";
import { parseHexWithMap } from "./source-map.ts";

export const X64_SCALAR_LEAF_V1_ID = "x64-scalar-leaf-v1";
export const X64_SCALAR_LEAF_V2_ID = "x64-scalar-leaf-v2";
export const ARM64_SCALAR_LEAF_V1_ID = "arm64-scalar-leaf-v1";
export const ARM64_SCALAR_LEAF_V2_ID = "arm64-scalar-leaf-v2";

export type CertifiedFragmentSpec = {
  readonly id: string;
  readonly isa: "linux-x86_64" | "linux-aarch64";
  readonly machineModel: string;
  readonly propertyAxes: readonly string[];
  readonly specGrammar: string;
  readonly allowedOpClasses: readonly string[];
  readonly allowsMemoryAccess: boolean;
  readonly allowsCalls: boolean;
  readonly allowsSyscalls: boolean;
  readonly theoryDigest: string;
};

const SCALAR_LEAF_PROPERTY_AXES: readonly string[] = [
  "cf",
  "spatial",
  "temporal",
  "syscalls",
  "functional",
  "ct_timing",
];
const SCALAR_LEAF_SPEC_GRAMMAR = "zerolang-spec-scalar-bv-v1";

function computeSpecTheoryDigest(spec: {
  readonly id: string;
  readonly isa: "linux-x86_64" | "linux-aarch64";
  readonly machineModel: string;
  readonly propertyAxes: readonly string[];
  readonly specGrammar: string;
  readonly allowedOpClasses: readonly string[];
  readonly allowsMemoryAccess: boolean;
  readonly allowsCalls: boolean;
  readonly allowsSyscalls: boolean;
}): string {
  const payload = JSON.stringify({
    id: spec.id,
    isa: spec.isa,
    machineModel: spec.machineModel,
    propertyAxes: spec.propertyAxes,
    specGrammar: spec.specGrammar,
    allowedOpClasses: spec.allowedOpClasses,
    allowsMemoryAccess: spec.allowsMemoryAccess,
    allowsCalls: spec.allowsCalls,
    allowsSyscalls: spec.allowsSyscalls,
  });
  return "sha256:" + createHash("sha256").update(payload, "utf8").digest("hex");
}

function makeScalarLeafFragmentSpec(
  id: string,
  isa: "linux-x86_64" | "linux-aarch64",
  machineModel: string,
  allowedOpClasses: readonly string[],
): CertifiedFragmentSpec {
  const base = {
    id,
    isa,
    machineModel,
    propertyAxes: SCALAR_LEAF_PROPERTY_AXES,
    specGrammar: SCALAR_LEAF_SPEC_GRAMMAR,
    allowedOpClasses,
    allowsMemoryAccess: false,
    allowsCalls: false,
    allowsSyscalls: false,
  };
  return {
    ...base,
    theoryDigest: computeSpecTheoryDigest(base),
  };
}

const X64_SCALAR_LEAF_ALLOWED_CLASSES: readonly string[] = [
  "alu",
  "bitscan",
  "bittest",
  "bswap",
  "cdq",
  "cmovcc",
  "cmp",
  "div",
  "incdec",
  "jcc",
  "jmp",
  "lea",
  "mov",
  "movsx",
  "movzx",
  "mul",
  "nop",
  "popcnt",
  "ret",
  "rotate",
  "setcc",
  "shift",
  "test",
  "unary",
  "xchg",
];

/**
 * `x64-scalar-leaf-v2` extends `x64-scalar-leaf-v1` with pure scalar register/flag classes:
 * - `imul`, `idiv`: signed scalar integer multiply/divide (K-Framework x86-64, Dasgupta et al.
 *   PLDI '19; ACL2 x86isa; matching `mul`/`div` in v1; memory forms remain refused).
 * - `adc`, `sbb`: carry-chain integer arithmetic (K-Framework x86-64; Fiat Cryptography, Erbsen
 *   et al. IEEE S&P '19; memory and `LOCK`-prefixed forms remain refused).
 * - `cet_endbr`: Intel CET IBT `endbr64` landing pad (Intel SDM Vol. 1 Ch. 18; LLVM/GCC
 *   `-fcf-protection=branch`; architectural NOP on GPRs, flags, and memory).
 */
const X64_SCALAR_LEAF_V2_ALLOWED_CLASSES: readonly string[] = [
  "adc",
  "alu",
  "bitscan",
  "bittest",
  "bswap",
  "cdq",
  "cet_endbr",
  "cmovcc",
  "cmp",
  "div",
  "idiv",
  "imul",
  "incdec",
  "jcc",
  "jmp",
  "lea",
  "mov",
  "movsx",
  "movzx",
  "mul",
  "nop",
  "popcnt",
  "ret",
  "rotate",
  "sbb",
  "setcc",
  "shift",
  "test",
  "unary",
  "xchg",
];

const ALLOWED_CLASS_SET: ReadonlySet<string> = new Set(X64_SCALAR_LEAF_ALLOWED_CLASSES);
const X64_V2_ALLOWED_CLASS_SET: ReadonlySet<string> = new Set(X64_SCALAR_LEAF_V2_ALLOWED_CLASSES);

export const X64_SCALAR_LEAF_V1_FRAGMENT: CertifiedFragmentSpec = makeScalarLeafFragmentSpec(
  X64_SCALAR_LEAF_V1_ID,
  "linux-x86_64",
  "x86_64-regs-flags-scalar-v1",
  X64_SCALAR_LEAF_ALLOWED_CLASSES,
);

export const X64_SCALAR_LEAF_V2_FRAGMENT: CertifiedFragmentSpec = makeScalarLeafFragmentSpec(
  X64_SCALAR_LEAF_V2_ID,
  "linux-x86_64",
  "x86_64-regs-flags-scalar-v2",
  X64_SCALAR_LEAF_V2_ALLOWED_CLASSES,
);

const ARM64_SCALAR_LEAF_ALLOWED_CLASSES: readonly string[] = [
  "alu",
  "bitfield",
  "bitscan",
  "bswap",
  "cmovcc",
  "cmp",
  "div",
  "imul",
  "jcc",
  "jmp",
  "mov",
  "movsx",
  "movzx",
  "mul",
  "nop",
  "ret",
  "rotate",
  "shift",
  "test",
  "unary",
];

/**
 * `arm64-scalar-leaf-v2` extends `arm64-scalar-leaf-v1` with pure scalar register/flag classes:
 * - `idiv` (`sdiv`): signed scalar integer division (Arm ASL A64 Formal Semantics; W3C Wasm 2.0
 *   `i32.div_s`/`i64.div_s`; matching `udiv` and `imul` in v1).
 * - `bitops` (`rbit`): unary GPR bit-reversal (Arm ASL A64; LLVM `llvm.bitreverse.*`; Arm DDI 0601
 *   `FEAT_DIT` data-independent scalar set).
 * - `alu_carry` (`adc`/`adcs`/`sbc`/`sbcs`/`ngc`/`ngcs`): carry-chain scalar arithmetic (Arm ASL
 *   A64; Fiat Cryptography, Erbsen et al. IEEE S&P '19; CompCert).
 * - `bti` (`bti`, `bti c`, `bti j`, `bti jc`): ARMv8.5-A BTI landing-pad HINTs (Arm ARM DDI 0487
 *   `FEAT_BTI`; LLVM/GCC `-mbranch-protection=bti`; architectural NOPs on GPRs/flags/memory; PAC
 *   `paciasp`/`autiasp`/`retaa`/`retab` remain excluded).
 */
const ARM64_SCALAR_LEAF_V2_ALLOWED_CLASSES: readonly string[] = [
  "alu",
  "alu_carry",
  "bitfield",
  "bitops",
  "bitscan",
  "bswap",
  "bti",
  "cmovcc",
  "cmp",
  "div",
  "idiv",
  "imul",
  "jcc",
  "jmp",
  "mov",
  "movsx",
  "movzx",
  "mul",
  "nop",
  "ret",
  "rotate",
  "shift",
  "test",
  "unary",
];

const ARM64_ALLOWED_CLASS_SET: ReadonlySet<string> = new Set(ARM64_SCALAR_LEAF_ALLOWED_CLASSES);
const ARM64_V2_ALLOWED_CLASS_SET: ReadonlySet<string> = new Set(ARM64_SCALAR_LEAF_V2_ALLOWED_CLASSES);
const ARM64_FORBIDDEN_WRITE_REGS: ReadonlySet<string> = new Set(["x18", "w18", "x30", "w30", "lr", "sp", "wsp"]);

export const ARM64_SCALAR_LEAF_V1_FRAGMENT: CertifiedFragmentSpec = makeScalarLeafFragmentSpec(
  ARM64_SCALAR_LEAF_V1_ID,
  "linux-aarch64",
  "aarch64-regs-flags-scalar-v1",
  ARM64_SCALAR_LEAF_ALLOWED_CLASSES,
);

export const ARM64_SCALAR_LEAF_V2_FRAGMENT: CertifiedFragmentSpec = makeScalarLeafFragmentSpec(
  ARM64_SCALAR_LEAF_V2_ID,
  "linux-aarch64",
  "aarch64-regs-flags-scalar-v2",
  ARM64_SCALAR_LEAF_V2_ALLOWED_CLASSES,
);

export const CERTIFIED_FRAGMENTS: readonly CertifiedFragmentSpec[] = [
  X64_SCALAR_LEAF_V1_FRAGMENT,
  X64_SCALAR_LEAF_V2_FRAGMENT,
  ARM64_SCALAR_LEAF_V1_FRAGMENT,
  ARM64_SCALAR_LEAF_V2_FRAGMENT,
];

const FRAGMENT_BY_ID: ReadonlyMap<string, CertifiedFragmentSpec> = new Map<string, CertifiedFragmentSpec>([
  [X64_SCALAR_LEAF_V1_ID, X64_SCALAR_LEAF_V1_FRAGMENT],
  [X64_SCALAR_LEAF_V2_ID, X64_SCALAR_LEAF_V2_FRAGMENT],
  [ARM64_SCALAR_LEAF_V1_ID, ARM64_SCALAR_LEAF_V1_FRAGMENT],
  [ARM64_SCALAR_LEAF_V2_ID, ARM64_SCALAR_LEAF_V2_FRAGMENT],
]);

export function getCertifiedFragmentSpec(fragmentId: string): CertifiedFragmentSpec | null {
  const found = FRAGMENT_BY_ID.get(fragmentId);
  return found !== undefined ? found : null;
}

export type FragmentClassificationResult =
  | {
      readonly admitted: true;
      readonly fragmentId: string;
      readonly theoryDigest: string;
      readonly insnCount: number;
      readonly execBytes: number;
    }
  | {
      readonly admitted: false;
      readonly status: "unsupported";
      readonly code: string;
      readonly offset: number;
      readonly reason: string;
    };

function classifyX64FragmentWithSpec(
  spec: CertifiedFragmentSpec,
  allowedClasses: ReadonlySet<string>,
  bytes: readonly number[],
): FragmentClassificationResult {
  if (bytes.length === 0) {
    return {
      admitted: false,
      status: "unsupported",
      code: "fragment-empty-input",
      offset: 0,
      reason: `empty byte stream cannot be admitted to ${spec.id}`,
    };
  }
  const decoded = decodeLeaf(bytes);
  if (!decoded.ok) {
    return {
      admitted: false,
      status: "unsupported",
      code: "fragment-decode-failed",
      offset: decoded.offset,
      reason: `${decoded.code}: ${decoded.message}`,
    };
  }
  if (decoded.insns.length === 0) {
    return {
      admitted: false,
      status: "unsupported",
      code: "fragment-empty-input",
      offset: 0,
      reason: "decoded instruction stream is empty",
    };
  }
  const insnOffsets = new Set<number>();
  for (let i = 0; i < decoded.insns.length; i++) {
    insnOffsets.add(decoded.insns[i]!.offset);
  }
  for (let i = 0; i < decoded.insns.length; i++) {
    const insn = decoded.insns[i]!;
    if (!allowedClasses.has(insn.opClass)) {
      return {
        admitted: false,
        status: "unsupported",
        code: "fragment-disallowed-opclass",
        offset: insn.offset,
        reason: `opClass '${insn.opClass}' (${insn.opName}) is outside ${spec.id}`,
      };
    }
    if (insn.opClass === "lea") {
      if (insn.memAccess.some((m) => m.ripRelative)) {
        return {
          admitted: false,
          status: "unsupported",
          code: "fragment-memory-access-unsupported",
          offset: insn.offset,
          reason: `RIP-relative '${insn.opName}' computes an image address (outside scalar register-only fragment)`,
        };
      }
    } else if (insn.memAccess.length > 0) {
      return {
        admitted: false,
        status: "unsupported",
        code: "fragment-memory-access-unsupported",
        offset: insn.offset,
        reason: `instruction '${insn.opName}' accesses memory (outside scalar register-only fragment)`,
      };
    }
    if (insn.lockPrefix === true) {
      return {
        admitted: false,
        status: "unsupported",
        code: "fragment-disallowed-opclass",
        offset: insn.offset,
        reason: `LOCK-prefixed '${insn.opName}' is outside ${spec.id}`,
      };
    }
    if (insn.branchKind === "call") {
      return {
        admitted: false,
        status: "unsupported",
        code: "fragment-disallowed-control-transfer",
        offset: insn.offset,
        reason: `branchKind '${insn.branchKind}' is outside ${spec.id}`,
      };
    }
    if (insn.branchKind === "jmp" || insn.branchKind === "jcc") {
      if (insn.branchTarget === null || !insnOffsets.has(insn.branchTarget)) {
        return {
          admitted: false,
          status: "unsupported",
          code: "fragment-branch-out-of-bounds",
          offset: insn.offset,
          reason: `branch target ${String(insn.branchTarget)} is outside decoded instruction boundaries`,
        };
      }
    }
  }
  const last = decoded.insns[decoded.insns.length - 1]!;
  if (last.opClass !== "ret" && last.branchKind !== "jmp") {
    return {
      admitted: false,
      status: "unsupported",
      code: "fragment-unclosed-cfg",
      offset: last.offset,
      reason: `instruction '${last.opName}' falls through past end of slice`,
    };
  }
  return {
    admitted: true,
    fragmentId: spec.id,
    theoryDigest: spec.theoryDigest,
    insnCount: decoded.insns.length,
    execBytes: bytes.length,
  };
}

/**
 * Classifies an x86-64 machine-code byte sequence against `x64-scalar-leaf-v1`.
 * Fails closed (`status: "unsupported"`) on empty input, decode errors, memory
 * operands, calls, indirect jumps, syscalls, fallthrough past end, or any non-scalar opClass.
 */
export function classifyX64ScalarLeafFragment(bytes: readonly number[]): FragmentClassificationResult {
  return classifyX64FragmentWithSpec(X64_SCALAR_LEAF_V1_FRAGMENT, ALLOWED_CLASS_SET, bytes);
}

/**
 * Classifies an x86-64 machine-code byte sequence against `x64-scalar-leaf-v2`
 * (extending v1 with register-only `imul`, `idiv`, `adc`, `sbb`, and `cet_endbr`).
 * Fails closed on memory operands, `LOCK` prefixes, calls, indirect jumps, syscalls,
 * fallthrough past end, or any opClass outside `x64-scalar-leaf-v2`.
 */
export function classifyX64ScalarLeafV2Fragment(bytes: readonly number[]): FragmentClassificationResult {
  return classifyX64FragmentWithSpec(X64_SCALAR_LEAF_V2_FRAGMENT, X64_V2_ALLOWED_CLASS_SET, bytes);
}

export type CatalogFragmentCoverageReport = {
  readonly fragmentId: string;
  readonly theoryDigest: string;
  readonly totalBundles: number;
  readonly admittedBundles: number;
  readonly totalExecBytes: number;
  readonly admittedExecBytes: number;
  readonly admittedBytePct: number;
  readonly admittedBundleIds: readonly string[];
};

function findX64CodeHex(bundleDir: string): string | null {
  const direct = join(bundleDir, "x86_64", "code.hex");
  if (existsSync(direct)) return direct;
  const srcX64 = join(bundleDir, "src", "x86_64");
  if (existsSync(srcX64)) {
    const entries = readdirSync(srcX64).filter((f) => f.endsWith(".hex")).sort();
    if (entries.length > 0) return join(srcX64, entries[0]!);
  }
  return null;
}

function readV3ArchCodeMeta(
  bundleRoot: string,
  archKey: "x86_64" | "arm64",
): { readonly hexPath: string; readonly bundleId: string } | null {
  const mp = join(bundleRoot, "manifest.json");
  if (!existsSync(mp)) return null;
  const parsed = parseJson(readFileSync(mp, "utf8"));
  if (!parsed.ok) return null;
  const root = asObj(parsed.value);
  if (root === null || asString(objGet(root, "schema")) !== "zerolang-manifest-v3") return null;
  const version = asString(objGet(root, "version")) ?? "0.0.0";
  const arches = asObj(objGet(root, "arches"));
  const archEntry = arches !== null ? asObj(objGet(arches, archKey)) : null;
  if (archEntry === null) return null;
  const hexPath = join(bundleRoot, archKey, "code.hex");
  if (!existsSync(hexPath)) return null;
  const id = asString(objGet(archEntry, "id")) ?? `${archKey}`;
  return { hexPath, bundleId: `${id}@${version}` };
}

function measureCatalogFragmentCoverage(
  catalogRoot: string,
  spec: CertifiedFragmentSpec,
  archKey: "x86_64" | "arm64",
  findLegacyHex: (bundleDir: string) => string | null,
  classify: (bytes: readonly number[]) => FragmentClassificationResult,
): CatalogFragmentCoverageReport {
  let totalBundles = 0;
  let admittedBundles = 0;
  let totalExecBytes = 0;
  let admittedExecBytes = 0;
  const admittedBundleIds: string[] = [];

  const walk = (dir: string): void => {
    for (const ent of readdirSync(dir).sort()) {
      const full = join(dir, ent);
      const st = statSync(full);
      if (!st.isDirectory()) continue;
      const v3Meta = readV3ArchCodeMeta(full, archKey);
      if (v3Meta !== null) {
        const parsed = parseHexWithMap(readFileSync(v3Meta.hexPath, "utf8"), v3Meta.hexPath);
        if (!parsed.ok) {
          throw new Error(`failed to parse catalog hex '${v3Meta.hexPath}': ${parsed.error.message}`);
        }
        const bytes = parsed.map.bytes;
        totalBundles += 1;
        totalExecBytes += bytes.length;
        const cls = classify(bytes);
        if (cls.admitted) {
          admittedBundles += 1;
          admittedExecBytes += bytes.length;
          admittedBundleIds.push(v3Meta.bundleId);
        }
        continue;
      }
      if (existsSync(join(full, "manifest.json")) && !existsSync(join(full, "contract.json"))) {
        continue;
      }
      const contractPath = join(full, "contract.json");
      if (existsSync(contractPath)) {
        const hexPath = findLegacyHex(full);
        if (hexPath === null) continue;
        const parsed = parseHexWithMap(readFileSync(hexPath, "utf8"), hexPath);
        if (!parsed.ok) {
          throw new Error(`failed to parse catalog hex '${hexPath}': ${parsed.error.message}`);
        }
        const bytes = parsed.map.bytes;
        totalBundles += 1;
        totalExecBytes += bytes.length;
        const cls = classify(bytes);
        if (cls.admitted) {
          admittedBundles += 1;
          admittedExecBytes += bytes.length;
          const c = JSON.parse(readFileSync(contractPath, "utf8")) as { id?: string; version?: string };
          admittedBundleIds.push(`${c.id ?? ent}@${c.version ?? "0.0.0"}`);
        }
      } else {
        walk(full);
      }
    }
  };
  walk(catalogRoot);
  admittedBundleIds.sort();

  const admittedBytePct =
    totalExecBytes > 0 ? Math.round((admittedExecBytes / totalExecBytes) * 10000) / 100 : 0;

  return {
    fragmentId: spec.id,
    theoryDigest: spec.theoryDigest,
    totalBundles,
    admittedBundles,
    totalExecBytes,
    admittedExecBytes,
    admittedBytePct,
    admittedBundleIds,
  };
}

/**
 * Measures exact executable-byte coverage of `x64-scalar-leaf-v1` across all
 * `linux-x86_64` bundles under `catalogRoot`.
 */
export function measureX64CatalogFragmentCoverage(catalogRoot: string): CatalogFragmentCoverageReport {
  return measureCatalogFragmentCoverage(
    catalogRoot,
    X64_SCALAR_LEAF_V1_FRAGMENT,
    "x86_64",
    findX64CodeHex,
    classifyX64ScalarLeafFragment,
  );
}

/**
 * Measures exact executable-byte coverage of `x64-scalar-leaf-v2` across all
 * `linux-x86_64` bundles under `catalogRoot`.
 */
export function measureX64CatalogFragmentV2Coverage(catalogRoot: string): CatalogFragmentCoverageReport {
  return measureCatalogFragmentCoverage(
    catalogRoot,
    X64_SCALAR_LEAF_V2_FRAGMENT,
    "x86_64",
    findX64CodeHex,
    classifyX64ScalarLeafV2Fragment,
  );
}

function classifyArm64FragmentWithSpec(
  spec: CertifiedFragmentSpec,
  allowedClasses: ReadonlySet<string>,
  bytes: readonly number[],
): FragmentClassificationResult {
  if (bytes.length === 0) {
    return {
      admitted: false,
      status: "unsupported",
      code: "fragment-empty-input",
      offset: 0,
      reason: `empty byte stream cannot be admitted to ${spec.id}`,
    };
  }
  if ((bytes.length & 3) !== 0) {
    return {
      admitted: false,
      status: "unsupported",
      code: "fragment-unaligned-arm64",
      offset: bytes.length - (bytes.length & 3),
      reason: `AArch64 byte stream length ${String(bytes.length)} is not 4-byte aligned`,
    };
  }
  const decoded = decodeArm64Leaf(bytes);
  if (!decoded.ok) {
    return {
      admitted: false,
      status: "unsupported",
      code: "fragment-decode-failed",
      offset: decoded.offset,
      reason: `${decoded.code}: ${decoded.message}`,
    };
  }
  if (decoded.insns.length === 0) {
    return {
      admitted: false,
      status: "unsupported",
      code: "fragment-empty-input",
      offset: 0,
      reason: "decoded instruction stream is empty",
    };
  }
  const insnOffsets = new Set<number>();
  for (let i = 0; i < decoded.insns.length; i++) {
    insnOffsets.add(decoded.insns[i]!.offset);
  }
  for (let i = 0; i < decoded.insns.length; i++) {
    const insn = decoded.insns[i]!;
    if (!allowedClasses.has(insn.opClass)) {
      return {
        admitted: false,
        status: "unsupported",
        code: "fragment-disallowed-opclass",
        offset: insn.offset,
        reason: `opClass '${insn.opClass}' (${insn.opName}) is outside ${spec.id}`,
      };
    }
    if (insn.memAccess.length > 0) {
      return {
        admitted: false,
        status: "unsupported",
        code: "fragment-memory-access-unsupported",
        offset: insn.offset,
        reason: `instruction '${insn.opName}' accesses memory (outside scalar register-only fragment)`,
      };
    }
    if (insn.branchKind === "call") {
      return {
        admitted: false,
        status: "unsupported",
        code: "fragment-disallowed-control-transfer",
        offset: insn.offset,
        reason: `branchKind '${insn.branchKind}' is outside ${spec.id}`,
      };
    }
    if (insn.opClass === "ret" && (insn.opName !== "ret" || (insn.srcReg !== null && insn.srcReg !== "x30"))) {
      return {
        admitted: false,
        status: "unsupported",
        code: "fragment-disallowed-return",
        offset: insn.offset,
        reason: `return '${insn.opName}' (${String(insn.srcReg)}) is outside ${spec.id}`,
      };
    }
    for (let w = 0; w < insn.writesRegs.length; w++) {
      const reg = insn.writesRegs[w]!;
      if (ARM64_FORBIDDEN_WRITE_REGS.has(reg)) {
        return {
          admitted: false,
          status: "unsupported",
          code: "fragment-forbidden-reg-write",
          offset: insn.offset,
          reason: `write to '${reg}' is forbidden inside ${spec.id}`,
        };
      }
    }
    if (insn.branchKind === "jmp" || insn.branchKind === "jcc") {
      if (insn.branchTarget === null || !insnOffsets.has(insn.branchTarget)) {
        return {
          admitted: false,
          status: "unsupported",
          code: "fragment-branch-out-of-bounds",
          offset: insn.offset,
          reason: `branch target ${String(insn.branchTarget)} is outside decoded instruction boundaries`,
        };
      }
    }
  }
  const last = decoded.insns[decoded.insns.length - 1]!;
  if (last.opClass !== "ret" && last.branchKind !== "jmp") {
    return {
      admitted: false,
      status: "unsupported",
      code: "fragment-unclosed-cfg",
      offset: last.offset,
      reason: `instruction '${last.opName}' falls through past end of slice`,
    };
  }
  return {
    admitted: true,
    fragmentId: spec.id,
    theoryDigest: spec.theoryDigest,
    insnCount: decoded.insns.length,
    execBytes: bytes.length,
  };
}

/**
 * Classifies an AArch64 machine-code byte sequence against `arm64-scalar-leaf-v1`.
 * Fails closed (`status: "unsupported"`) on empty/unaligned input, decode errors,
 * memory operands, NEON/FP/SVE/sysreg/syscall/PAC/BTI instructions, calls, indirect
 * branches, writes to `x18`/`x30`/`sp`, non-`x30` returns, out-of-bounds branches,
 * or fallthrough past end.
 */
export function classifyArm64ScalarLeafFragment(bytes: readonly number[]): FragmentClassificationResult {
  return classifyArm64FragmentWithSpec(ARM64_SCALAR_LEAF_V1_FRAGMENT, ARM64_ALLOWED_CLASS_SET, bytes);
}

/**
 * Classifies an AArch64 machine-code byte sequence against `arm64-scalar-leaf-v2`
 * (extending v1 with `idiv` (`sdiv`), `bitops` (`rbit`), `alu_carry`, and `bti` hints).
 * Fails closed on memory operands, NEON/FP/SVE/sysreg/syscall/PAC instructions, calls,
 * indirect branches, writes to `x18`/`x30`/`sp`, non-`x30` returns, out-of-bounds
 * branches, or fallthrough past end.
 */
export function classifyArm64ScalarLeafV2Fragment(bytes: readonly number[]): FragmentClassificationResult {
  return classifyArm64FragmentWithSpec(ARM64_SCALAR_LEAF_V2_FRAGMENT, ARM64_V2_ALLOWED_CLASS_SET, bytes);
}

/**
 * Dispatches classification against a named whitelisted native certified fragment.
 * Unknown fragment IDs fail closed (`status: "unsupported"`, `code: "fragment-unknown-id"`).
 */
export function classifyCertifiedFragment(
  fragmentId: string,
  bytes: readonly number[],
): FragmentClassificationResult {
  if (fragmentId === X64_SCALAR_LEAF_V1_ID) {
    return classifyX64ScalarLeafFragment(bytes);
  }
  if (fragmentId === X64_SCALAR_LEAF_V2_ID) {
    return classifyX64ScalarLeafV2Fragment(bytes);
  }
  if (fragmentId === ARM64_SCALAR_LEAF_V1_ID) {
    return classifyArm64ScalarLeafFragment(bytes);
  }
  if (fragmentId === ARM64_SCALAR_LEAF_V2_ID) {
    return classifyArm64ScalarLeafV2Fragment(bytes);
  }
  return {
    admitted: false,
    status: "unsupported",
    code: "fragment-unknown-id",
    offset: 0,
    reason: `unknown certified fragment '${fragmentId}'`,
  };
}

function findArm64CodeHex(bundleDir: string): string | null {
  const direct = join(bundleDir, "aarch64", "code.hex");
  if (existsSync(direct)) return direct;
  const srcArm64 = join(bundleDir, "src", "aarch64");
  if (existsSync(srcArm64)) {
    const entries = readdirSync(srcArm64).filter((f) => f.endsWith(".hex")).sort();
    if (entries.length > 0) return join(srcArm64, entries[0]!);
  }
  return null;
}

/**
 * Measures exact executable-byte coverage of `arm64-scalar-leaf-v1` across all
 * `linux-aarch64` bundles under `catalogRoot`.
 */
export function measureArm64CatalogFragmentCoverage(catalogRoot: string): CatalogFragmentCoverageReport {
  return measureCatalogFragmentCoverage(
    catalogRoot,
    ARM64_SCALAR_LEAF_V1_FRAGMENT,
    "arm64",
    findArm64CodeHex,
    classifyArm64ScalarLeafFragment,
  );
}

/**
 * Measures exact executable-byte coverage of `arm64-scalar-leaf-v2` across all
 * `linux-aarch64` bundles under `catalogRoot`.
 */
export function measureArm64CatalogFragmentV2Coverage(catalogRoot: string): CatalogFragmentCoverageReport {
  return measureCatalogFragmentCoverage(
    catalogRoot,
    ARM64_SCALAR_LEAF_V2_FRAGMENT,
    "arm64",
    findArm64CodeHex,
    classifyArm64ScalarLeafV2Fragment,
  );
}
