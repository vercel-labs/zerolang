/**
 * Whitelisted certified fragment registry (`x64-scalar-leaf-v1`) and catalog executable-byte
 * coverage reporter (`FB2-03`, `A2-05`).
 *
 * Security & honesty invariants:
 * - Only routines whose EVERY decoded instruction falls strictly inside the whitelisted
 *   pure scalar integer register-only leaf subset AND whose CFG is closed (no mid-instruction
 *   or external branches/calls, no fallthrough past end of slice) are admitted.
 * - Any instruction outside the fragment returns `admitted: false, status: "unsupported"`
 *   fail-closed — never inherited certification.
 * - Reports exact `% of catalog executable bytes` admitted to the fragment per architecture.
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
export const ARM64_SCALAR_LEAF_V1_ID = "arm64-scalar-leaf-v1";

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

const ALLOWED_CLASS_SET: ReadonlySet<string> = new Set(X64_SCALAR_LEAF_ALLOWED_CLASSES);

function computeFragmentTheoryDigest(): string {
  const payload = JSON.stringify({
    id: X64_SCALAR_LEAF_V1_ID,
    isa: "linux-x86_64",
    machineModel: "x86_64-regs-flags-scalar-v1",
    propertyAxes: ["cf", "spatial", "temporal", "syscalls", "functional", "ct_timing"],
    specGrammar: "zerolang-spec-scalar-bv-v1",
    allowedOpClasses: X64_SCALAR_LEAF_ALLOWED_CLASSES,
    allowsMemoryAccess: false,
    allowsCalls: false,
    allowsSyscalls: false,
  });
  return "sha256:" + createHash("sha256").update(payload, "utf8").digest("hex");
}

export const X64_SCALAR_LEAF_V1_FRAGMENT: CertifiedFragmentSpec = {
  id: X64_SCALAR_LEAF_V1_ID,
  isa: "linux-x86_64",
  machineModel: "x86_64-regs-flags-scalar-v1",
  propertyAxes: ["cf", "spatial", "temporal", "syscalls", "functional", "ct_timing"],
  specGrammar: "zerolang-spec-scalar-bv-v1",
  allowedOpClasses: X64_SCALAR_LEAF_ALLOWED_CLASSES,
  allowsMemoryAccess: false,
  allowsCalls: false,
  allowsSyscalls: false,
  theoryDigest: computeFragmentTheoryDigest(),
};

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

const ARM64_ALLOWED_CLASS_SET: ReadonlySet<string> = new Set(ARM64_SCALAR_LEAF_ALLOWED_CLASSES);
const ARM64_FORBIDDEN_WRITE_REGS: ReadonlySet<string> = new Set(["x18", "w18", "x30", "w30", "lr", "sp", "wsp"]);

function computeArm64FragmentTheoryDigest(): string {
  const payload = JSON.stringify({
    id: ARM64_SCALAR_LEAF_V1_ID,
    isa: "linux-aarch64",
    machineModel: "aarch64-regs-flags-scalar-v1",
    propertyAxes: ["cf", "spatial", "temporal", "syscalls", "functional", "ct_timing"],
    specGrammar: "zerolang-spec-scalar-bv-v1",
    allowedOpClasses: ARM64_SCALAR_LEAF_ALLOWED_CLASSES,
    allowsMemoryAccess: false,
    allowsCalls: false,
    allowsSyscalls: false,
  });
  return "sha256:" + createHash("sha256").update(payload, "utf8").digest("hex");
}

export const ARM64_SCALAR_LEAF_V1_FRAGMENT: CertifiedFragmentSpec = {
  id: ARM64_SCALAR_LEAF_V1_ID,
  isa: "linux-aarch64",
  machineModel: "aarch64-regs-flags-scalar-v1",
  propertyAxes: ["cf", "spatial", "temporal", "syscalls", "functional", "ct_timing"],
  specGrammar: "zerolang-spec-scalar-bv-v1",
  allowedOpClasses: ARM64_SCALAR_LEAF_ALLOWED_CLASSES,
  allowsMemoryAccess: false,
  allowsCalls: false,
  allowsSyscalls: false,
  theoryDigest: computeArm64FragmentTheoryDigest(),
};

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

/**
 * Classifies an x86-64 machine-code byte sequence against `x64-scalar-leaf-v1`.
 * Fails closed (`status: "unsupported"`) on empty input, decode errors, memory
 * operands, calls, indirect jumps, syscalls, fallthrough past end, or any non-scalar opClass.
 */
export function classifyX64ScalarLeafFragment(bytes: readonly number[]): FragmentClassificationResult {
  if (bytes.length === 0) {
    return {
      admitted: false,
      status: "unsupported",
      code: "fragment-empty-input",
      offset: 0,
      reason: "empty byte stream cannot be admitted to x64-scalar-leaf-v1",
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
    if (!ALLOWED_CLASS_SET.has(insn.opClass)) {
      return {
        admitted: false,
        status: "unsupported",
        code: "fragment-disallowed-opclass",
        offset: insn.offset,
        reason: `opClass '${insn.opClass}' (${insn.opName}) is outside ${X64_SCALAR_LEAF_V1_ID}`,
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
    if (insn.branchKind === "call") {
      return {
        admitted: false,
        status: "unsupported",
        code: "fragment-disallowed-control-transfer",
        offset: insn.offset,
        reason: `branchKind '${insn.branchKind}' is outside ${X64_SCALAR_LEAF_V1_ID}`,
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
    fragmentId: X64_SCALAR_LEAF_V1_ID,
    theoryDigest: X64_SCALAR_LEAF_V1_FRAGMENT.theoryDigest,
    insnCount: decoded.insns.length,
    execBytes: bytes.length,
  };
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

/**
 * Measures exact executable-byte coverage of `x64-scalar-leaf-v1` across all
 * `linux-x86_64` bundles under `catalogRoot`.
 */
export function measureX64CatalogFragmentCoverage(catalogRoot: string): CatalogFragmentCoverageReport {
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
      const v3Meta = readV3ArchCodeMeta(full, "x86_64");
      if (v3Meta !== null) {
        const parsed = parseHexWithMap(readFileSync(v3Meta.hexPath, "utf8"), v3Meta.hexPath);
        if (!parsed.ok) {
          throw new Error(`failed to parse catalog hex '${v3Meta.hexPath}': ${parsed.error.message}`);
        }
        const bytes = parsed.map.bytes;
        totalBundles += 1;
        totalExecBytes += bytes.length;
        const cls = classifyX64ScalarLeafFragment(bytes);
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
        const hexPath = findX64CodeHex(full);
        if (hexPath === null) continue;
        const parsed = parseHexWithMap(readFileSync(hexPath, "utf8"), hexPath);
        if (!parsed.ok) {
          throw new Error(`failed to parse catalog hex '${hexPath}': ${parsed.error.message}`);
        }
        const bytes = parsed.map.bytes;
        totalBundles += 1;
        totalExecBytes += bytes.length;
        const cls = classifyX64ScalarLeafFragment(bytes);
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
    fragmentId: X64_SCALAR_LEAF_V1_ID,
    theoryDigest: X64_SCALAR_LEAF_V1_FRAGMENT.theoryDigest,
    totalBundles,
    admittedBundles,
    totalExecBytes,
    admittedExecBytes,
    admittedBytePct,
    admittedBundleIds,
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
  if (bytes.length === 0) {
    return {
      admitted: false,
      status: "unsupported",
      code: "fragment-empty-input",
      offset: 0,
      reason: "empty byte stream cannot be admitted to arm64-scalar-leaf-v1",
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
    if (!ARM64_ALLOWED_CLASS_SET.has(insn.opClass)) {
      return {
        admitted: false,
        status: "unsupported",
        code: "fragment-disallowed-opclass",
        offset: insn.offset,
        reason: `opClass '${insn.opClass}' (${insn.opName}) is outside ${ARM64_SCALAR_LEAF_V1_ID}`,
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
        reason: `branchKind '${insn.branchKind}' is outside ${ARM64_SCALAR_LEAF_V1_ID}`,
      };
    }
    if (insn.opClass === "ret" && (insn.opName !== "ret" || (insn.srcReg !== null && insn.srcReg !== "x30"))) {
      return {
        admitted: false,
        status: "unsupported",
        code: "fragment-disallowed-return",
        offset: insn.offset,
        reason: `return '${insn.opName}' (${String(insn.srcReg)}) is outside ${ARM64_SCALAR_LEAF_V1_ID}`,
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
          reason: `write to '${reg}' is forbidden inside ${ARM64_SCALAR_LEAF_V1_ID}`,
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
    fragmentId: ARM64_SCALAR_LEAF_V1_ID,
    theoryDigest: ARM64_SCALAR_LEAF_V1_FRAGMENT.theoryDigest,
    insnCount: decoded.insns.length,
    execBytes: bytes.length,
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
      const v3Meta = readV3ArchCodeMeta(full, "arm64");
      if (v3Meta !== null) {
        const parsed = parseHexWithMap(readFileSync(v3Meta.hexPath, "utf8"), v3Meta.hexPath);
        if (!parsed.ok) {
          throw new Error(`failed to parse catalog hex '${v3Meta.hexPath}': ${parsed.error.message}`);
        }
        const bytes = parsed.map.bytes;
        totalBundles += 1;
        totalExecBytes += bytes.length;
        const cls = classifyArm64ScalarLeafFragment(bytes);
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
        const hexPath = findArm64CodeHex(full);
        if (hexPath === null) continue;
        const parsed = parseHexWithMap(readFileSync(hexPath, "utf8"), hexPath);
        if (!parsed.ok) {
          throw new Error(`failed to parse catalog hex '${hexPath}': ${parsed.error.message}`);
        }
        const bytes = parsed.map.bytes;
        totalBundles += 1;
        totalExecBytes += bytes.length;
        const cls = classifyArm64ScalarLeafFragment(bytes);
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
    fragmentId: ARM64_SCALAR_LEAF_V1_ID,
    theoryDigest: ARM64_SCALAR_LEAF_V1_FRAGMENT.theoryDigest,
    totalBundles,
    admittedBundles,
    totalExecBytes,
    admittedExecBytes,
    admittedBytePct,
    admittedBundleIds,
  };
}
