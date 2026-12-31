/**
 * Static verifier tests for Linux AArch64 (`linux-aarch64`).
 *
 * Covers `verify-leaf` (decode, allowlist, cross-check, CFG, bounds proofs, loops, stack
 * discipline, callee-saved registers, direct calls, cross-range tail calls, and source
 * branch/call annotations) and `verify-elf` for static `EM_AARCH64` ELF64 images.
 *
 * Every positive fixture is paired with negative fixtures that violate one invariant.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";

import type { RoutineContract } from "../src/catalog/schema.ts";
import { crossCheckArm64 } from "../src/verify/cross-check-arm64.ts";
import { decodeArm64Leaf } from "../src/verify/decode-arm64.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { LEAF_ARM64_PROFILE, NEON_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import { decodeArm64WithOracle } from "../src/verify/oracle-arm64.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT, runCli, copyCatalogBundle } from "./harness.ts";
import { COUNT_NEWLINES_LEAF, LENGTH_LEAF, SPIN_LEAF, SVC_LEAF, WRITE_HELLO_LEAF } from "./emu/arm64-fixture.ts";

const scratchDirs: string[] = [];

function makeScratch(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  scratchDirs.push(dir);
  return dir;
}

after(() => {
  for (const dir of scratchDirs) {
    rmSync(dir, { recursive: true, force: true });
  }
});

type JsonRecord = Record<string, unknown>;

function parseJsonOut(stdout: string): JsonRecord {
  return JSON.parse(stdout) as JsonRecord;
}

function parseHexBytes(hex: string): number[] {
  const clean = hex.replace(/\s+/g, "");
  const out: number[] = [];
  for (let i = 0; i < clean.length; i += 2) {
    out.push(parseInt(clean.slice(i, i + 2), 16));
  }
  return out;
}

function write16(out: Uint8Array, at: number, value: number): void {
  out[at] = value & 0xff;
  out[at + 1] = (value >> 8) & 0xff;
}

function write32(out: Uint8Array, at: number, value: number): void {
  let v = value;
  for (let i = 0; i < 4; i++) {
    out[at + i] = v & 0xff;
    v = Math.floor(v / 256);
  }
}

function write64(out: Uint8Array, at: number, value: number): void {
  write32(out, at, value % 4294967296);
  write32(out, at + 4, Math.floor(value / 4294967296));
}

function writeProgramHeader(
  out: Uint8Array,
  index: number,
  type: number,
  flags: number,
  offset: number,
  vaddr: number,
  fileSize: number,
  memorySize: number,
  align: number,
): void {
  const at = 64 + index * 56;
  write32(out, at, type);
  write32(out, at + 4, flags);
  write64(out, at + 8, offset);
  write64(out, at + 16, vaddr);
  write64(out, at + 24, vaddr);
  write64(out, at + 32, fileSize);
  write64(out, at + 40, memorySize);
  write64(out, at + 48, align);
}

const BRK0: readonly number[] = [0x00, 0x00, 0x20, 0xd4];

function fillBrk(out: Uint8Array, start: number, end: number): void {
  for (let i = start; i < end; i++) {
    out[i] = BRK0[(i - start) % 4] as number;
  }
}

type StandaloneArm64ElfOptions = {
  codeHex: string;
  elfType?: number;
  machine?: number;
  entry?: number;
  codeOffset?: number;
  codeVa?: number;
  codeSize?: number;
  codeFlags?: number;
  includeStack?: boolean;
  stackFlags?: number;
  includeInterp?: boolean;
  includeDynamic?: boolean;
  tamperOffset?: number;
  tamperByte?: number;
};

/** Builds a standalone static EM_AARCH64 ELF64 image with brk #0 trap padding in RX slack. */
function buildStandaloneArm64Elf(options: StandaloneArm64ElfOptions): Uint8Array {
  const elfType = options.elfType ?? 2; // ET_EXEC
  const machine = options.machine ?? 183; // EM_AARCH64
  const codeOffset = options.codeOffset ?? 0x1000;
  const codeVa = options.codeVa ?? (elfType === 3 ? 0x1000 : 0x401000);
  const codeSize = options.codeSize ?? 0x100;
  const codeFlags = options.codeFlags ?? 5; // RX
  const includeStack = options.includeStack ?? true;
  const stackFlags = options.stackFlags ?? 6; // RW
  const entry = options.entry ?? codeVa;

  const phCount =
    2 +
    (includeStack ? 1 : 0) +
    (options.includeInterp === true ? 1 : 0) +
    (options.includeDynamic === true ? 1 : 0);

  const imageSize = codeOffset + codeSize;
  const out = new Uint8Array(imageSize);

  out[0] = 0x7f;
  out[1] = 0x45;
  out[2] = 0x4c;
  out[3] = 0x46;
  out[4] = 2; // ELFCLASS64
  out[5] = 1; // ELFDATA2LSB
  out[6] = 1; // EV_CURRENT
  out[7] = 0; // ELFOSABI_NONE
  write16(out, 16, elfType);
  write16(out, 18, machine);
  write32(out, 20, 1);
  write64(out, 24, entry);
  write64(out, 32, 64); // e_phoff
  write64(out, 40, 0); // e_shoff
  write32(out, 48, 0);
  write16(out, 52, 64);
  write16(out, 54, 56);
  write16(out, 56, phCount);
  write16(out, 58, 64);
  write16(out, 60, 0);
  write16(out, 62, 0);

  const headerEnd = 64 + phCount * 56;
  const baseVa = elfType === 3 ? 0 : 0x400000;
  let phIdx = 0;
  writeProgramHeader(out, phIdx++, 1, 4, 0, baseVa, headerEnd, headerEnd, 0x1000);
  writeProgramHeader(out, phIdx++, 1, codeFlags, codeOffset, codeVa, codeSize, codeSize, 0x1000);
  if (includeStack) {
    writeProgramHeader(out, phIdx++, 0x6474e551, stackFlags, 0, 0, 0, 0, 16);
  }
  if (options.includeInterp === true) {
    writeProgramHeader(out, phIdx++, 3, 4, 0, baseVa, 4, 4, 1);
  }
  if (options.includeDynamic === true) {
    writeProgramHeader(out, phIdx++, 2, 6, 0, baseVa, 0, 0, 8);
  }

  fillBrk(out, codeOffset, codeOffset + codeSize);
  const code = parseHexBytes(options.codeHex);
  for (let i = 0; i < code.length; i++) {
    out[codeOffset + i] = code[i] as number;
  }
  if (options.tamperOffset !== undefined && options.tamperByte !== undefined) {
    out[options.tamperOffset] = options.tamperByte;
  }
  return out;
}

/* ---- Hand-authored AArch64 hex sequences ---- */

const ARM64_ALL_REGS = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
  "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
  "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23",
  "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp", "flags",
];
const X64_ALL_REGS = [
  "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
  "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "flags",
];
function arm64PreservesExcept(clobbers: readonly string[]): string[] {
  return ARM64_ALL_REGS.filter((r) => clobbers.indexOf(r) < 0);
}
function x64PreservesExcept(clobbers: readonly string[]): string[] {
  return X64_ALL_REGS.filter((r) => clobbers.indexOf(r) < 0);
}
const ZERO_SHA256 = "sha256:" + "0".repeat(64);

const INDEXED_SUM_LEAF =
  "020080d2 030080d2 7f0001eb c2000054 04686338 4200048b 63040091 7f0001eb 83ffff54 e00302aa c0035fd6";

const CBNZ_LOOP_LEAF =
  "020080d2 c10000b4 03144038 4200038b 210400d1 a1ffffb5 e00302aa c0035fd6";

const NEON_STRIDE16_LEAF =
  "22ec7c92 030080d2 7f0002eb a2000054 0068e33c 63400091 7f0002eb a3ffff54 000080d2 c0035fd6";

const STP_LDP_FRAME_LEAF = "fd7bbfa9 000080d2 fd7bc1a8 c0035fd6";
const SUB_SP_FRAME_LEAF = "ff8300d1 f35300a9 fe0b00f9 200080d2 fe0b40f9 f35340a9 ff830091 c0035fd6";
const SPILL_PTR_OK_LEAF = "ff4300d1 e00300f9 810000b4 e20340f9 40004039 02000014 000080d2 ff430091 c0035fd6";

const UNALIGNED_SP_LEAF = "ff2300d1 e00340f9 ff230091 c0035fd6";
// The 32-bit spelling of the same frame: `sub wsp, wsp, #16` and `add wsp, wsp, #16`.
const WSP_SUB_ADD_LEAF = "ff430051 ff430011 c0035fd6";
const WSP_FRAME_STORE_LEAF = "ff430051 e00300f9 ff430011 c0035fd6";
const SP_FRAME_STORE_LEAF = "ff4300d1 e00300f9 ff430091 c0035fd6";
const CLOBBER_X19_LEAF = "330080d2 c0035fd6";
const CLOBBER_X30_LEAF = "fe0300aa c0035fd6";
const CLOBBER_V8_LEAF = "08d4214e c0035fd6";
const NEON_V0_OK_LEAF = "00d4214e c0035fd6";
const X18_FORBIDDEN_LEAF = "f20300aa c0035fd6";
const RET_X1_LEAF = "20005fd6";
const UNGUARDED_LOAD_LEAF = "00004039 c0035fd6";
const OFF_BY_ONE_HALF_LEAF = "3f0400f1 63000054 00004079 c0035fd6 000080d2 c0035fd6";
const WRITE_RO_BUF_LEAF = "01000039 c0035fd6";
const SHIFTED_CMP_TRAP_LEAF = "030080d2 7f0401eb 62000054 00686338 c0035fd6 000080d2 c0035fd6";
const SXTW_LOAD_LEAF = "00c86338 c0035fd6";
const CMN_TRAP_LEAF = "030080d2 7f0001ab 63000054 00686338 c0035fd6 000080d2 c0035fd6";
const TBZ_TRAP_LEAF = "3f0000f1 61000036 00004039 c0035fd6 000080d2 c0035fd6";
const REDZONE_ACCESS_LEAF = "e0835ff8 c0035fd6";
const CALLER_FRAME_LEAF = "ff4300d1 e00b40f9 ff430091 c0035fd6";
const OVER_FRAME_LEAF = "ff4301d1 ff430191 c0035fd6";
const CALL_SAVED_LR_LEAF = "fd7bbfa9 3f000094 fd7bc1a8 c0035fd6";
const CALL_UNSAVED_LR_LEAF = "40000094 c0035fd6";
const TAIL_CALL_B_LEAF = "40000014";
const ADR_X0_LEAF = "00000010 c0035fd6";
const BR_X0_LEAF = "00001fd6";
const FALLTHROUGH_LEAF = "000080d2";
const UNREACHABLE_LEAF = "c0035fd6 000080d2 c0035fd6";
const SVC_1_LEAF = "210000d4 c0035fd6";
const HVC_0_BYTES = "020000d4 c0035fd6";
const SMC_0_BYTES = "030000d4 c0035fd6";

/* ---- 1. Decode, allowlist, cross-check, and CLI target/profile validation ---- */

test("verify-leaf --target linux-aarch64 verifies valid scalar and NEON leaves and reports oracle", () => {
  const scalar = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", LENGTH_LEAF]);
  assert.equal(scalar.status, 0, scalar.stdout + scalar.stderr);
  const body = parseJsonOut(scalar.stdout);
  assert.equal(body.ok, true);
  assert.equal(body.code, "verified");
  const leaf = body.leaf as JsonRecord;
  assert.equal(leaf.profile, "zerolang-leaf-arm64-v1");
  assert.equal(leaf.bytes, 8);
  const oracle = body.oracle as JsonRecord;
  assert.equal(oracle.used, true);
  assert.equal(oracle.name, "builtin-arm64");
  assert.equal(oracle.checked, 2);

  const neon = runCli([
    "verify-leaf", "--target", "linux-aarch64", "--profile", "zerolang-neon-arm64-v1", "--hex", NEON_V0_OK_LEAF,
  ]);
  assert.equal(neon.status, 0, neon.stdout + neon.stderr);
  const neonBody = parseJsonOut(neon.stdout);
  assert.equal(neonBody.ok, true);
  assert.equal((neonBody.leaf as JsonRecord).profile, "zerolang-neon-arm64-v1");
});

test("verify-leaf --target linux-aarch64 refuses decode, allowlist, target-mismatch, and capacity violations", () => {
  const unaligned = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", "e0 03 01"]);
  assert.equal(unaligned.status, 1);
  assert.equal(parseJsonOut(unaligned.stdout).code, "undecodable");

  const udf = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", "00 00 00 00"]);
  assert.equal(udf.status, 1);
  assert.equal(parseJsonOut(udf.stdout).code, "opcode-not-allowed");

  const unallocated = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", "ff ff ff ff"]);
  assert.equal(unallocated.status, 1);
  assert.equal(parseJsonOut(unallocated.stdout).code, "undecodable");

  const brk = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", "00 00 20 d4"]);
  assert.equal(brk.status, 1);
  assert.equal(parseJsonOut(brk.stdout).code, "opcode-not-allowed");

  const svc = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", SVC_LEAF + " c0035fd6"]);
  assert.equal(svc.status, 1);
  assert.equal(parseJsonOut(svc.stdout).code, "opcode-not-allowed");

  const x18 = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", X18_FORBIDDEN_LEAF]);
  assert.equal(x18.status, 1);
  assert.equal(parseJsonOut(x18.stdout).code, "opcode-not-allowed");

  const retX1 = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", RET_X1_LEAF]);
  assert.equal(retX1.status, 1);
  assert.equal(parseJsonOut(retX1.stdout).code, "opcode-not-allowed");

  const adr = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", ADR_X0_LEAF]);
  assert.equal(adr.status, 1);
  assert.equal(parseJsonOut(adr.stdout).code, "opcode-not-allowed");

  const indirect = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", BR_X0_LEAF]);
  assert.equal(indirect.status, 1);
  assert.equal(parseJsonOut(indirect.stdout).code, "opcode-not-allowed");

  const neonInScalar = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", NEON_V0_OK_LEAF]);
  assert.equal(neonInScalar.status, 1);
  assert.equal(parseJsonOut(neonInScalar.stdout).code, "opcode-not-allowed");

  // Capacity overflow: 65 nops + ret = 264 bytes > 256-byte leaf limit.
  const oversizeHex = "1f2003d5 ".repeat(65) + "c0035fd6";
  const oversize = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", oversizeHex]);
  assert.equal(oversize.status, 1);
  assert.equal(parseJsonOut(oversize.stdout).code, "capacity-overflow");

  // Target and profile mismatches exit with usage error 2.
  const mismatch1 = runCli(["verify-leaf", "--target", "linux-aarch64", "--profile", "zerolang-leaf-v1", "--hex", LENGTH_LEAF]);
  assert.equal(mismatch1.status, 2);
  const mismatch2 = runCli(["verify-leaf", "--target", "linux-x86_64", "--profile", "zerolang-leaf-arm64-v1", "--hex", "31 c0 c3"]);
  assert.equal(mismatch2.status, 2);
});

/* ---- 2. CFG, bounds proofs, loops, and memory safety ---- */

test("verify-leaf --target linux-aarch64 proves bounded loops, post-index walks, and strided NEON scans", () => {
  const newlines = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", COUNT_NEWLINES_LEAF]);
  assert.equal(newlines.status, 0, newlines.stdout + newlines.stderr);
  const nlBody = parseJsonOut(newlines.stdout);
  assert.equal(nlBody.ok, true);
  assert.equal((nlBody.facts as JsonRecord).loops, 1);

  const indexed = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", INDEXED_SUM_LEAF]);
  assert.equal(indexed.status, 0, indexed.stdout + indexed.stderr);
  assert.equal((parseJsonOut(indexed.stdout).facts as JsonRecord).loops, 1);

  const cbnz = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", CBNZ_LOOP_LEAF]);
  assert.equal(cbnz.status, 0, cbnz.stdout + cbnz.stderr);
  assert.equal((parseJsonOut(cbnz.stdout).facts as JsonRecord).loops, 1);

  const stride16 = runCli([
    "verify-leaf", "--target", "linux-aarch64", "--profile", "zerolang-neon-arm64-v1", "--hex", NEON_STRIDE16_LEAF,
  ]);
  assert.equal(stride16.status, 0, stride16.stdout + stride16.stderr);
  assert.equal((parseJsonOut(stride16.stdout).facts as JsonRecord).loops, 1);
});

test("verify-leaf --target linux-aarch64 refuses CFG violations, unguarded loads, and unsound operand tricks", () => {
  const fall = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", FALLTHROUGH_LEAF]);
  assert.equal(fall.status, 1);
  assert.equal(parseJsonOut(fall.stdout).code, "edge-into-trap");

  const dead = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", UNREACHABLE_LEAF]);
  assert.equal(dead.status, 1);
  assert.equal(parseJsonOut(dead.stdout).code, "unreachable-instruction");

  const spin = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", SPIN_LEAF]);
  assert.equal(spin.status, 1);
  assert.equal(parseJsonOut(spin.stdout).code, "non-monotone-back-edge");

  const unguarded = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", UNGUARDED_LOAD_LEAF]);
  assert.equal(unguarded.status, 1);
  const unguardedBody = parseJsonOut(unguarded.stdout);
  assert.equal(unguardedBody.code, "illegal-memory-access");
  // The out-of-bounds report names the offending offset and the region's declared span so an
  // agent knows which guard is missing, instead of a generic "not proven" line.
  assert.equal(unguardedBody.offset, 0);
  assert.match(unguardedBody.message as string, /reaches byte 1 \(offset 0\+1\) of region/);

  const offByOne = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", OFF_BY_ONE_HALF_LEAF]);
  assert.equal(offByOne.status, 1);
  assert.equal(parseJsonOut(offByOne.stdout).code, "illegal-memory-access");

  const writeRo = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", WRITE_RO_BUF_LEAF]);
  assert.equal(writeRo.status, 1);
  assert.equal(parseJsonOut(writeRo.stdout).code, "illegal-memory-access");

  // Soundness traps: shifted cmp, cmn, tbz stale flags, and sxtw signed 32-bit index.
  const shiftedCmp = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", SHIFTED_CMP_TRAP_LEAF]);
  assert.equal(shiftedCmp.status, 1);
  assert.equal(parseJsonOut(shiftedCmp.stdout).code, "illegal-memory-access");

  const cmnTrap = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", CMN_TRAP_LEAF]);
  assert.equal(cmnTrap.status, 1);
  assert.equal(parseJsonOut(cmnTrap.stdout).code, "illegal-memory-access");

  const tbzTrap = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", TBZ_TRAP_LEAF]);
  assert.equal(tbzTrap.status, 1);
  assert.equal(parseJsonOut(tbzTrap.stdout).code, "illegal-memory-access");

  // Contract with unsigned 32-bit x3 up to 0xffffffff: sxtw can sign-extend bit 31 negative.
  const dir = makeScratch("zl-arm64-sxtw-");
  const sxtwContractPath = join(dir, "sxtw-contract.json");
  writeFileSync(
    sxtwContractPath,
    JSON.stringify({
      schema: "zerolang-contract-v1",
      id: "test/sxtw_neg",
      version: "0.0.0",
      target: "linux-aarch64",
      isa_profile: "zerolang-leaf-arm64-v1",
      verification_mode: "self_verified",
      code_sha256: ZERO_SHA256,
      code_bytes: 8,
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [
          { reg: "x0", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 4096 }, align: 1, nullable: false },
          { reg: "x3", name: "idx", kind: "int", width: 32, signed: false, min: 0, max: 0xffffffff },
        ],
        returns: [
          { reg: "x0", name: "val", kind: "int", width: 32, signed: false, min: 0, max: 255 },
        ],
        clobbers: ["x0"],
        preserves: arm64PreservesExcept(["x0"]),
        stack_bytes: 0,
        stack_align: 16,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    }),
  );
  const sxtwRes = runCli([
    "verify-leaf", "--target", "linux-aarch64", "--contract", sxtwContractPath, "--hex", SXTW_LOAD_LEAF,
  ]);
  assert.equal(sxtwRes.status, 1);
  assert.equal(parseJsonOut(sxtwRes.stdout).code, "illegal-memory-access");
});

/* ---- 3. Stack discipline and callee-saved registers ---- */

test("verify-leaf --target linux-aarch64 proves stp/ldp frames, sub/add sp frames, and pointer spills", () => {
  const stpLdp = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", STP_LDP_FRAME_LEAF]);
  assert.equal(stpLdp.status, 0, stpLdp.stdout + stpLdp.stderr);
  assert.equal((parseJsonOut(stpLdp.stdout).facts as JsonRecord).stackBytes, 16);

  const subSp = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", SUB_SP_FRAME_LEAF]);
  assert.equal(subSp.status, 0, subSp.stdout + subSp.stderr);
  assert.equal((parseJsonOut(subSp.stdout).facts as JsonRecord).stackBytes, 32);

  const spillPtr = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", SPILL_PTR_OK_LEAF]);
  assert.equal(spillPtr.status, 0, spillPtr.stdout + spillPtr.stderr);
  assert.equal((parseJsonOut(spillPtr.stdout).facts as JsonRecord).stackBytes, 16);
});

test("verify-leaf --target linux-aarch64 refuses unaligned sp, callee-saved clobbers, red-zone reads, and overflows", () => {
  const unaligned = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", UNALIGNED_SP_LEAF]);
  assert.equal(unaligned.status, 1);
  assert.equal(parseJsonOut(unaligned.stdout).code, "stack-imbalance");

  const x19 = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", CLOBBER_X19_LEAF]);
  assert.equal(x19.status, 1);
  assert.equal(parseJsonOut(x19.stdout).code, "stack-imbalance");

  const x30 = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", CLOBBER_X30_LEAF]);
  assert.equal(x30.status, 1);
  assert.equal(parseJsonOut(x30.stdout).code, "stack-imbalance");

  const v8 = runCli([
    "verify-leaf", "--target", "linux-aarch64", "--profile", "zerolang-neon-arm64-v1", "--hex", CLOBBER_V8_LEAF,
  ]);
  assert.equal(v8.status, 1);
  assert.equal(parseJsonOut(v8.stdout).code, "stack-imbalance");

  const redzone = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", REDZONE_ACCESS_LEAF]);
  assert.equal(redzone.status, 1);
  assert.equal(parseJsonOut(redzone.stdout).code, "illegal-memory-access");

  const callerFrame = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", CALLER_FRAME_LEAF]);
  assert.equal(callerFrame.status, 1);
  assert.equal(parseJsonOut(callerFrame.stdout).code, "illegal-memory-access");

  const overFrame = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", OVER_FRAME_LEAF]);
  assert.equal(overFrame.status, 1);
  assert.equal(parseJsonOut(overFrame.stdout).code, "stack-imbalance");
});

test("verify-leaf --target linux-aarch64 refuses stack arithmetic through the 32-bit wsp spelling", () => {
  // A caller's stack pointer is an address far above 4 GiB, so arithmetic through `wsp`
  // keeps only its low 32 bits: the frame would be placed at the truncated address while
  // the depth the analysis tracks stays balanced.
  const subAdd = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", WSP_SUB_ADD_LEAF]);
  assert.equal(subAdd.status, 1);
  assert.equal(parseJsonOut(subAdd.stdout).code, "stack-imbalance");
  assert.match(String(parseJsonOut(subAdd.stdout).message), /32 bits|narrow/);

  const frameStore = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", WSP_FRAME_STORE_LEAF]);
  assert.equal(frameStore.status, 1);
  assert.equal(parseJsonOut(frameStore.stdout).code, "stack-imbalance");

  // The same fixture written at 64 bits is the positive pair.
  const fullWidth = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", SP_FRAME_STORE_LEAF]);
  assert.equal(fullWidth.status, 0, fullWidth.stdout + fullWidth.stderr);
  assert.equal((parseJsonOut(fullWidth.stdout).facts as JsonRecord).stackBytes, 16);
});

/* ---- 4. Direct calls (bl), tail calls (b), and contracts ---- */

test("verify-leaf --target linux-aarch64 checks direct bl calls, x30 preservation, tail calls, and writable contracts", () => {
  const dir = makeScratch("zl-arm64-calls-");
  const callsPath = join(dir, "calls.json");
  const helperContract = {
    schema: "zerolang-contract-v1",
    id: "core/len_arm64",
    version: "0.0.0",
    target: "linux-aarch64",
    isa_profile: "zerolang-leaf-arm64-v1",
    verification_mode: "self_verified",
    code_sha256: ZERO_SHA256,
    code_bytes: 8,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        { reg: "x0", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "x1" }, align: 1, nullable: false },
        { reg: "x1", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      ],
      returns: [
        { reg: "x0", name: "result", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      ],
      clobbers: ["x0"],
      preserves: arm64PreservesExcept(["x0"]),
      stack_bytes: 0,
      stack_align: 16,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
  writeFileSync(
    callsPath,
    JSON.stringify({
      caller_range_id: "caller",
      caller_va: 0x401000,
      targets: [
        { range_id: "helper", entry_va: 0x401100, contract: helperContract, callees: [] },
      ],
    }),
  );

  // Positive: direct bl with saved/restored x29, x30 and 16-byte aligned sp.
  const okCall = runCli([
    "verify-leaf", "--target", "linux-aarch64", "--calls", callsPath, "--hex", CALL_SAVED_LR_LEAF,
  ]);
  assert.equal(okCall.status, 0, okCall.stdout + okCall.stderr);
  assert.equal((parseJsonOut(okCall.stdout).facts as JsonRecord).calls, 1);

  // Positive: annotated direct bl to caller VA target passes source-target check.
  const annotatedCall = [
    "0000: fd 7b bf a9  ; stp x29, x30, [sp, #-16]!",
    "0004: 3f 00 00 94  ; bl 0x401100",
    "0008: fd 7b c1 a8  ; ldp x29, x30, [sp], #16",
    "000c: c0 03 5f d6  ; ret",
  ].join("\n");
  const okAnnCall = runCli([
    "verify-leaf", "--target", "linux-aarch64", "--calls", callsPath, "--hex", annotatedCall,
  ]);
  assert.equal(okAnnCall.status, 0, okAnnCall.stdout + okAnnCall.stderr);
  assert.equal((parseJsonOut(okAnnCall.stdout).sourceTargets as JsonRecord).checked, 1);

  // Negative: annotated direct bl naming wrong VA fails with branch-target-mismatch.
  const badAnnCall = runCli([
    "verify-leaf", "--target", "linux-aarch64", "--calls", callsPath,
    "--hex", annotatedCall.replace("bl 0x401100", "bl 0x401104"),
  ]);
  assert.equal(badAnnCall.status, 1);
  assert.equal(parseJsonOut(badAnnCall.stdout).code, "branch-target-mismatch");

  // Negative: direct bl without saving x30 fails because bl overwrites x30.
  const unsavedLr = runCli([
    "verify-leaf", "--target", "linux-aarch64", "--calls", callsPath, "--hex", CALL_UNSAVED_LR_LEAF,
  ]);
  assert.equal(unsavedLr.status, 1);
  assert.equal(parseJsonOut(unsavedLr.stdout).code, "stack-imbalance");

  // Negative: direct bl with no call table is refused.
  const noTable = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", CALL_SAVED_LR_LEAF]);
  assert.equal(noTable.status, 1);
  assert.equal(parseJsonOut(noTable.stdout).code, "edge-out-of-range");

  // Negative: direct bl into interior (offset +4, disallowed) is refused.
  const interiorCallsPath = join(dir, "interior-calls.json");
  writeFileSync(
    interiorCallsPath,
    JSON.stringify({
      caller_range_id: "caller",
      caller_va: 0x401000,
      targets: [
        { range_id: "helper", entry_va: 0x4010fc, contract: helperContract, callees: [] },
      ],
    }),
  );
  const interiorCall = runCli([
    "verify-leaf", "--target", "linux-aarch64", "--calls", interiorCallsPath, "--hex", CALL_SAVED_LR_LEAF,
  ]);
  assert.equal(interiorCall.status, 1);
  assert.equal(parseJsonOut(interiorCall.stdout).code, "entry-into-interior");

  // Negative: call graph cycle (helper calls caller) is refused.
  const cycleCallsPath = join(dir, "cycle-calls.json");
  writeFileSync(
    cycleCallsPath,
    JSON.stringify({
      caller_range_id: "caller",
      caller_va: 0x401000,
      targets: [
        { range_id: "helper", entry_va: 0x401100, contract: helperContract, callees: ["caller"] },
      ],
    }),
  );
  const cycleCall = runCli([
    "verify-leaf", "--target", "linux-aarch64", "--calls", cycleCallsPath, "--hex", CALL_SAVED_LR_LEAF,
  ]);
  assert.equal(cycleCall.status, 1);
  assert.equal(parseJsonOut(cycleCall.stdout).code, "call-cycle");

  // Negative: x86-64 callee contract on an arm64 caller is refused.
  const x64CallsPath = join(dir, "x64-calls.json");
  writeFileSync(
    x64CallsPath,
    JSON.stringify({
      caller_range_id: "caller",
      caller_va: 0x401000,
      targets: [
        {
          range_id: "helper",
          entry_va: 0x401100,
          contract: {
            ...helperContract,
            target: "linux-x86_64",
            isa_profile: "zerolang-leaf-v1",
            abi: {
              ...helperContract.abi,
              params: [
                { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "rsi" }, align: 1, nullable: false },
                { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
              ],
              returns: [{ reg: "rax", name: "result", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
              clobbers: ["rax"],
              preserves: x64PreservesExcept(["rax"]),
            },
          },
          callees: [],
        },
      ],
    }),
  );
  const crossArchCall = runCli([
    "verify-leaf", "--target", "linux-aarch64", "--calls", x64CallsPath, "--hex", CALL_SAVED_LR_LEAF,
  ]);
  assert.equal(crossArchCall.status, 1);
  assert.equal(parseJsonOut(crossArchCall.stdout).code, "contract-violation");

  // Positive: cross-range tail call `b helper` with balanced stack.
  const okTail = runCli([
    "verify-leaf", "--target", "linux-aarch64", "--calls", callsPath, "--hex", TAIL_CALL_B_LEAF,
  ]);
  assert.equal(okTail.status, 0, okTail.stdout + okTail.stderr);
  assert.equal((parseJsonOut(okTail.stdout).facts as JsonRecord).calls, 1);

  // Positive: WRITE_HELLO_LEAF verified under a writable scratch contract.
  const writeContractPath = join(dir, "write-contract.json");
  writeFileSync(
    writeContractPath,
    JSON.stringify({
      schema: "zerolang-contract-v1",
      id: "test/write_hello",
      version: "0.0.0",
      target: "linux-aarch64",
      isa_profile: "zerolang-neon-arm64-v1",
      verification_mode: "self_verified",
      code_sha256: ZERO_SHA256,
      code_bytes: 28,
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [
          { reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 5 }, align: 1, nullable: false },
        ],
        returns: [
          { reg: "x0", name: "written", kind: "int", width: 64, signed: false, min: 5, max: 5 },
        ],
        clobbers: ["x0", "x3", "x4"],
        preserves: arm64PreservesExcept(["x0", "x3", "x4"]),
        stack_bytes: 0,
        stack_align: 16,
      },
      memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    }),
  );
  const okWrite = runCli([
    "verify-leaf", "--target", "linux-aarch64", "--profile", "zerolang-neon-arm64-v1",
    "--contract", writeContractPath, "--hex", WRITE_HELLO_LEAF,
  ]);
  assert.equal(okWrite.status, 0, okWrite.stdout + okWrite.stderr);
  assert.equal(parseJsonOut(okWrite.stdout).ok, true);
});

/* ---- 5. Call and branch source annotation checks ---- */

test("verify-leaf --target linux-aarch64 checks branch and call annotations (cbz, b.cond, b, bl)", () => {
  const goodSource = [
    "0000: 02 00 80 d2  ; movz x2, #0",
    "0004: e1 00 00 b4  ; cbz x1, done",
    "0008: 03 14 40 38  ; loop: ldrb w3, [x0], #1",
    "000c: 7f 28 00 71  ; cmp w3, #0x0a",
    "0010: 41 00 00 54  ; b.ne skip",
    "0014: 42 04 00 91  ; add x2, x2, #1",
    "0018: 21 04 00 f1  ; skip: subs x1, x1, #1",
    "001c: 61 ff ff 54  ; b.ne loop",
    "0020: e0 03 02 aa  ; done: mov x0, x2",
    "0024: c0 03 5f d6  ; ret",
  ].join("\n");

  const ok = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", goodSource]);
  assert.equal(ok.status, 0, ok.stdout + ok.stderr);
  const okBody = parseJsonOut(ok.stdout);
  assert.equal(okBody.ok, true);
  const targets = okBody.sourceTargets as JsonRecord;
  assert.equal(targets.labels, 3);
  assert.equal(targets.checked, 3);

  // Negative: cbz annotation names wrong label (skip instead of done).
  const wrongTarget = goodSource.replace("cbz x1, done", "cbz x1, skip");
  const badTarget = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", wrongTarget]);
  assert.equal(badTarget.status, 1);
  assert.equal(parseJsonOut(badTarget.stdout).code, "branch-target-mismatch");

  // Negative: unknown label in b.ne annotation.
  const unknownLabel = goodSource.replace("b.ne loop", "b.ne missing_label");
  const badLabel = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", unknownLabel]);
  assert.equal(badLabel.status, 1);
  assert.equal(parseJsonOut(badLabel.stdout).code, "label-unknown");

  // Negative: branch kind mismatch (`b done` on a `cbz` instruction).
  const wrongKind = goodSource.replace("cbz x1, done", "b done");
  const badKind = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", wrongKind]);
  assert.equal(badKind.status, 1);
  assert.equal(parseJsonOut(badKind.stdout).code, "branch-kind-mismatch");
});

/* ---- 6. Whole-image ELF64 verification (verify-elf for EM_AARCH64) ---- */

test("verify-elf verifies standalone static EM_AARCH64 ET_EXEC and static PIE ET_DYN images", () => {
  const dir = makeScratch("zl-arm64-elf-ok-");
  const codeBytes = parseHexBytes(COUNT_NEWLINES_LEAF);

  const projectJson = {
    schema: "zerolang-project-v1",
    target: "linux-aarch64",
    abi: "zerolang-leaf-arm64-v1",
    ranges: [
      {
        range_id: "leaf_main",
        file_offset: 0x1000,
        capacity: 0x100,
        used_length: codeBytes.length,
        allowed_edges: [0],
      },
    ],
  };
  writeFileSync(join(dir, "project.json"), JSON.stringify(projectJson, null, 2));
  writeFileSync(join(dir, "intent.md"), "# Intent\n");
  mkdirSync(join(dir, "tests"), { recursive: true });
  writeFileSync(join(dir, "tests", "public.json"), '{"cases":[]}\n');

  const execImage = buildStandaloneArm64Elf({ codeHex: COUNT_NEWLINES_LEAF, elfType: 2 });
  const execPath = join(dir, "exec.elf");
  writeFileSync(execPath, execImage);
  writeFileSync(join(dir, "app"), execImage);

  const execRes = runCli(["verify-elf", "--elf", execPath, "--project", dir, "--layout", "standalone"]);
  assert.equal(execRes.status, 0, execRes.stdout + execRes.stderr);
  const execBody = parseJsonOut(execRes.stdout);
  assert.equal(execBody.ok, true);
  assert.equal(execBody.code, "verified");
  assert.equal((execBody.elf as JsonRecord).machine, 183);

  const pieImage = buildStandaloneArm64Elf({ codeHex: COUNT_NEWLINES_LEAF, elfType: 3 });
  const piePath = join(dir, "pie.elf");
  writeFileSync(piePath, pieImage);
  const pieRes = runCli(["verify-elf", "--elf", piePath, "--project", dir, "--layout", "standalone"]);
  assert.equal(pieRes.status, 0, pieRes.stdout + pieRes.stderr);
  assert.equal(parseJsonOut(pieRes.stdout).ok, true);
});

test("verify-elf refuses EM_AARCH64 machine mismatch, envelope default, W^X, bad padding, inline data, and svc/hvc/smc", () => {
  const dir = makeScratch("zl-arm64-elf-bad-");
  const leafBytes = parseHexBytes(LENGTH_LEAF);

  const writeProject = (usedLength: number, fileOffset = 0x1000, capacity = 0x100, target = "linux-aarch64") => {
    const abi = target === "linux-aarch64" ? "zerolang-leaf-arm64-v1" : "zerolang-leaf-v1";
    writeFileSync(
      join(dir, "project.json"),
      JSON.stringify({
        schema: "zerolang-project-v1",
        target,
        abi,
        ranges: [{ range_id: "leaf_main", file_offset: fileOffset, capacity, used_length: usedLength, allowed_edges: [0] }],
      }),
    );
    writeFileSync(join(dir, "intent.md"), "# Intent\n");
    mkdirSync(join(dir, "tests"), { recursive: true });
    writeFileSync(join(dir, "tests", "public.json"), '{"cases":[]}\n');
  };

  const checkElf = (image: Uint8Array, layout: string = "standalone") => {
    const p = join(dir, "test.elf");
    writeFileSync(p, image);
    writeFileSync(join(dir, "app"), image);
    return runCli(["verify-elf", "--elf", p, "--project", dir, "--layout", layout]);
  };

  writeProject(leafBytes.length);

  // Default envelope layout fails closed for arm64 (no pinned envelope).
  const envRes = checkElf(buildStandaloneArm64Elf({ codeHex: LENGTH_LEAF }), "envelope");
  assert.equal(envRes.status, 1);
  assert.equal(parseJsonOut(envRes.stdout).code, "elf-envelope");

  // Wrong e_machine (x86_64 = 62 in linux-aarch64 project).
  const wrongMach = checkElf(buildStandaloneArm64Elf({ codeHex: LENGTH_LEAF, machine: 62 }));
  assert.equal(wrongMach.status, 1);
  assert.equal(parseJsonOut(wrongMach.stdout).code, "elf-machine");

  // W^X violation (RWX code segment).
  const wxRes = checkElf(buildStandaloneArm64Elf({ codeHex: LENGTH_LEAF, codeFlags: 7 }));
  assert.equal(wxRes.status, 1);
  assert.equal(parseJsonOut(wxRes.stdout).code, "elf-wx");

  // Missing PT_GNU_STACK.
  const noStack = checkElf(buildStandaloneArm64Elf({ codeHex: LENGTH_LEAF, includeStack: false }));
  assert.equal(noStack.status, 1);
  assert.equal(parseJsonOut(noStack.stdout).code, "elf-stack");

  // PT_INTERP refused.
  const interp = checkElf(buildStandaloneArm64Elf({ codeHex: LENGTH_LEAF, includeInterp: true }));
  assert.equal(interp.status, 1);
  assert.equal(parseJsonOut(interp.stdout).code, "elf-interpreter");

  // Non-brk #0 trap padding (0xcc in slack).
  const badPad = checkElf(buildStandaloneArm64Elf({ codeHex: LENGTH_LEAF, tamperOffset: 0x1008, tamperByte: 0xcc }));
  assert.equal(badPad.status, 1);
  assert.equal(parseJsonOut(badPad.stdout).code, "elf-padding");

  // Inline data (undecodable word) inside authored range.
  const inlineData = checkElf(buildStandaloneArm64Elf({ codeHex: "00000000 c0035fd6" }));
  assert.equal(inlineData.status, 1);
  assert.equal(parseJsonOut(inlineData.stdout).code, "elf-inline-data");

  // Raw svc #0 and svc #1 (non-zero imm16) inside authored range refused by syscall policy.
  const svc0 = checkElf(buildStandaloneArm64Elf({ codeHex: SVC_LEAF + " c0035fd6" }));
  assert.equal(svc0.status, 1);
  assert.equal(parseJsonOut(svc0.stdout).code, "elf-syscall");

  const svc1 = checkElf(buildStandaloneArm64Elf({ codeHex: SVC_1_LEAF }));
  assert.equal(svc1.status, 1);
  assert.equal(parseJsonOut(svc1.stdout).code, "elf-syscall");

  // Raw hvc #0 and smc #0 refused (decoder or syscall policy).
  const hvc0 = checkElf(buildStandaloneArm64Elf({ codeHex: HVC_0_BYTES }));
  assert.equal(hvc0.status, 1);
  const smc0 = checkElf(buildStandaloneArm64Elf({ codeHex: SMC_0_BYTES }));
  assert.equal(smc0.status, 1);

  // Unaligned range used_length (not multiple of 4).
  writeProject(6);
  const unalignedRange = checkElf(buildStandaloneArm64Elf({ codeHex: LENGTH_LEAF }));
  assert.equal(unalignedRange.status, 1);
  assert.equal(parseJsonOut(unalignedRange.stdout).code, "elf-region");
});

/* ---- 7. Project create, observe --flow, write, and receipt for linux-aarch64 ---- */

test("zero create, observe --flow, write, and receipt work end to end for linux-aarch64", () => {
  const dir = join(makeScratch("zl-arm64-proj-"), "proj");
  const created = runCli([
    "create", dir, "--target", "linux-aarch64", "--range", "leaf_main:0:128", "--leaf", LENGTH_LEAF,
  ]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  assert.equal(parseJsonOut(created.stdout).ok, true);

  const observed = runCli(["observe", "--project", dir, "--range", "leaf_main", "--flow"]);
  assert.equal(observed.status, 0, observed.stdout + observed.stderr);
  assert.equal(parseJsonOut(observed.stdout).ok, true);

  const written = runCli(["write", "--project", dir, "--range", "leaf_main", "--leaf-hex", COUNT_NEWLINES_LEAF]);
  assert.equal(written.status, 0, written.stdout + written.stderr);
  assert.equal(parseJsonOut(written.stdout).ok, true);

  const receipt = runCli(["receipt", "--project", dir]);
  assert.equal(receipt.status, 0, receipt.stdout + receipt.stderr);
  assert.equal(parseJsonOut(receipt.stdout).ok, true);
});

/* ---- 8. Audited linux-aarch64 syscall primitive catalog bundles & standalone verify-elf ---- */

const ARM64_SYSCALL_BUNDLES: readonly { id: string; dir: string; sideEffect: string }[] = [
  { id: "sys-arm64/exit", dir: "catalog/sys/exit@0.0.0/arm64", sideEffect: "syscall:exit" },
  { id: "sys-arm64/read", dir: "catalog/sys/read@0.0.0/arm64", sideEffect: "syscall:read" },
  { id: "sys-arm64/write", dir: "catalog/sys/write@0.0.0/arm64", sideEffect: "syscall:write" },
  { id: "sys-arm64/write_all", dir: "catalog/sys/write_all@0.0.0/arm64", sideEffect: "syscall:write" },
  { id: "sys-arm64/openat", dir: "catalog/sys/openat@0.0.0/arm64", sideEffect: "syscall:write" },
  { id: "sys-arm64/close", dir: "catalog/sys/close@0.0.0/arm64", sideEffect: "syscall:write" },
  { id: "sys-arm64/fstat", dir: "catalog/sys/fstat@0.0.0/arm64", sideEffect: "syscall:read" },
  { id: "sys-arm64/newfstatat", dir: "catalog/sys/newfstatat@0.0.0/arm64", sideEffect: "syscall:read" },
  { id: "sys-arm64/getcwd", dir: "catalog/sys/getcwd@0.0.0/arm64", sideEffect: "syscall:read" },
  { id: "sys-arm64/getdents64", dir: "catalog/sys/getdents64@0.0.0/arm64", sideEffect: "syscall:read" },
  { id: "sys-arm64/mmap", dir: "catalog/sys/mmap@0.0.0/arm64", sideEffect: "syscall:mmap_rw" },
  { id: "sys-arm64/mmap_guarded", dir: "catalog/sys/mmap_guarded@0.0.0/arm64", sideEffect: "syscall:mmap_rw" },
  { id: "sys-arm64/mprotect_guarded", dir: "catalog/sys/mprotect_guarded@0.0.0/arm64", sideEffect: "syscall:mprotect" },
  { id: "sys-arm64/munmap", dir: "catalog/sys/munmap@0.0.0/arm64", sideEffect: "syscall:mmap_rw" },
  { id: "sys-arm64/futex_wait", dir: "catalog/sys/futex_wait@0.0.0/arm64", sideEffect: "syscall:futex" },
  { id: "sys-arm64/futex_wake", dir: "catalog/sys/futex_wake@0.0.0/arm64", sideEffect: "syscall:futex" },
  { id: "sys-arm64/seccomp_install", dir: "catalog/sys/seccomp_install@0.0.0/arm64", sideEffect: "syscall:seccomp" },
  { id: "sys-arm64/spawn_worker", dir: "catalog/sys/spawn_worker@0.0.0/arm64", sideEffect: "syscall:clone" },
];

test("all linux-aarch64 audited syscall primitive catalog bundles validate, verify, and fail closed on tampering", () => {
  for (const spec of ARM64_SYSCALL_BUNDLES) {
    const dir = join(ROOT, spec.dir);
    const val = runCli(["catalog", "validate", "--dir", dir, "--json"]);
    assert.equal(val.status, 0, `${spec.id} validate: ${val.stdout}${val.stderr}`);
    const valJson = parseJsonOut(val.stdout);
    assert.equal(valJson.ok, true);
    assert.equal(valJson.id, spec.id);

    const ver = runCli(["catalog", "verify", "--dir", dir, "--json"]);
    assert.equal(ver.status, 0, `${spec.id} verify: ${ver.stdout}${ver.stderr}`);
    const verJson = parseJsonOut(ver.stdout);
    assert.equal(verJson.ok, true);
    assert.equal(verJson.code, "audited-syscall-verified");

    const hexPath = join(dir, "code.hex");
    const fmt = runCli(["fmt", "--target", "linux-aarch64", "--file", hexPath, "--check"]);
    assert.equal(fmt.status, 0, `${spec.id} fmt: ${fmt.stdout}${fmt.stderr}`);
    const lint = runCli(["lint", "--target", "linux-aarch64", "--file", hexPath]);
    assert.equal(lint.status, 0, `${spec.id} lint: ${lint.stdout}${lint.stderr}`);
  }

  // Negative: tampering a byte in aarch64/code.hex fails closed with catalog-digest-mismatch.
  const scratch = makeScratch("zl-arm64-cat-tamper-");
  const copy = join(scratch, "exit@0.0.0");
  copyCatalogBundle(join(ROOT, "catalog/sys/exit@0.0.0/arm64"), copy);
  const hexFilePath = join(copy, "src/aarch64/exit.hex");
  const raw = readFileSync(hexFilePath, "utf8");
  writeFileSync(hexFilePath, raw + "\n; tampered\n", "utf8");
  const bad = runCli(["catalog", "validate", "--dir", copy, "--json"]);
  assert.equal(bad.status, 1);
  assert.equal(parseJsonOut(bad.stdout).code, "catalog-digest-mismatch");
});

test("verify-elf --layout standalone accepts svc #0 only inside audited linux-aarch64 catalog ranges", () => {
  const dir = makeScratch("zl-arm64-elf-syscall-");
  // entry_main at 0x1000 (8 B): movz x0, #0 ; b +4 (-> 0x1008)
  const ENTRY_HEX = "000080d2 01000014";
  // catalog/sys/exit@0.0.0/arm64 at 0x1008 (12 B): movz w8, #0x5e ; svc #0 ; b -8
  const EXIT_HEX = "c80b8052 010000d4 feffff17";

  const writeProject = (catalogRanges: unknown[], ranges: unknown[]) => {
    writeFileSync(
      join(dir, "project.json"),
      JSON.stringify(
        {
          schema: "zerolang-project-v1",
          target: "linux-aarch64",
          abi: "zerolang-leaf-arm64-v1",
          ranges,
          catalog_ranges: catalogRanges,
        },
        null,
        2,
      ),
    );
    writeFileSync(join(dir, "intent.md"), "# Intent\n");
    mkdirSync(join(dir, "tests"), { recursive: true });
    writeFileSync(join(dir, "tests", "public.json"), '{"cases":[]}\n');
  };

  // Positive: static PIE EM_AARCH64 with svc #0 only in catalog/sys/exit@0.0.0./arm64
  writeProject(
    [
      {
        range_id: "catalog/sys/exit@0.0.0/arm64",
        file_offset: 0x1008,
        capacity: 12,
        used_length: 12,
        verification_mode: "audited_syscall_primitive",
        side_effect_class: "syscall:exit",
      },
    ],
    [
      { range_id: "entry_main", file_offset: 0x1000, capacity: 8, used_length: 8, allowed_edges: [0] },
    ],
  );
  const okImage = buildStandaloneArm64Elf({ codeHex: ENTRY_HEX + " " + EXIT_HEX, elfType: 3 });
  const okPath = join(dir, "exit0.elf");
  writeFileSync(okPath, okImage);
  const okRes = runCli(["verify-elf", "--elf", okPath, "--project", dir, "--layout", "standalone"]);
  assert.equal(okRes.status, 0, okRes.stdout + okRes.stderr);
  const okJson = parseJsonOut(okRes.stdout);
  assert.equal(okJson.ok, true);
  const sites = okJson.syscalls as { encoding: string; allowed: boolean; side_effect_class: string }[];
  assert.equal(sites.length, 1);
  assert.equal(sites[0]?.encoding, "svc");
  assert.equal(sites[0]?.allowed, true);
  assert.equal(sites[0]?.side_effect_class, "syscall:exit");

  if (process.platform === "linux" && process.arch === "arm64") {
    chmodSync(okPath, 0o755);
    const run = spawnSync(okPath, [], { timeout: 3000 });
    assert.equal(run.status, 0, `native exit0.elf failed: signal=${String(run.signal)}`);
  }

  // Negative 1: same bytes declared as an authored range instead of catalog -> elf-syscall.
  writeProject(
    [],
    [{ range_id: "entry_main", file_offset: 0x1000, capacity: 20, used_length: 20, allowed_edges: [0] }],
  );
  const authoredRes = runCli(["verify-elf", "--elf", okPath, "--project", dir, "--layout", "standalone"]);
  assert.equal(authoredRes.status, 1);
  assert.equal(parseJsonOut(authoredRes.stdout).code, "elf-syscall");

  // Negative 2: tampered catalog bytes (movz w8, #93 instead of #94) -> digest not in audited catalog -> elf-syscall.
  writeProject(
    [
      {
        range_id: "catalog/sys/exit@0.0.0/arm64",
        file_offset: 0x1008,
        capacity: 12,
        used_length: 12,
        verification_mode: "audited_syscall_primitive",
        side_effect_class: "syscall:exit",
      },
    ],
    [{ range_id: "entry_main", file_offset: 0x1000, capacity: 8, used_length: 8, allowed_edges: [0] }],
  );
  const tamperedImage = buildStandaloneArm64Elf({ codeHex: ENTRY_HEX + " a80b8052 010000d4 feffff17", elfType: 3 });
  const tamperedPath = join(dir, "tampered.elf");
  writeFileSync(tamperedPath, tamperedImage);
  const tamperedRes = runCli(["verify-elf", "--elf", tamperedPath, "--project", dir, "--layout", "standalone"]);
  assert.equal(tamperedRes.status, 1);
  assert.equal(parseJsonOut(tamperedRes.stdout).code, "elf-syscall");

  // Negative 3: wrong side_effect_class declared on the catalog range -> elf-syscall.
  writeProject(
    [
      {
        range_id: "catalog/sys/exit@0.0.0/arm64",
        file_offset: 0x1008,
        capacity: 12,
        used_length: 12,
        verification_mode: "audited_syscall_primitive",
        side_effect_class: "syscall:read",
      },
    ],
    [{ range_id: "entry_main", file_offset: 0x1000, capacity: 8, used_length: 8, allowed_edges: [0] }],
  );
  const wrongClassRes = runCli(["verify-elf", "--elf", okPath, "--project", dir, "--layout", "standalone"]);
  assert.equal(wrongClassRes.status, 1);
  assert.equal(parseJsonOut(wrongClassRes.stdout).code, "elf-syscall");

  // Negative 3b: placing audited `sys-arm64/spawn_worker@0.0.0` (which writes x30 and returns to a
  // caller-supplied child entry) in an ELF with no `allowed_syscalls` must fail closed as an
  // uncontrolled return, while a return-preserving audited primitive (`sys-arm64/write@0.0.0`) passes.
  const spawnHexBytes = parseHexInput(
    readFileSync(join(ROOT, "catalog/sys/spawn_worker@0.0.0/arm64/code.hex"), "utf8"),
  );
  assert.equal(spawnHexBytes.ok, true);
  if (spawnHexBytes.ok) {
    const spawnHex = spawnHexBytes.bytes.map((b) => b.toString(16).padStart(2, "0")).join(" ");
    // entry_main (12 B at 0x1000): bl +0x0c (0x100c: spawn_worker) ; movz x0, #0 ; b +0xd4 (exit)
    const callSpawnEntry = "03000094 000080d2 36000014";
    const spawnLen = spawnHexBytes.bytes.length;
    const exitOff = 0x100c + spawnLen;
    writeProject(
      [
        {
          range_id: "catalog/sys/spawn_worker@0.0.0/arm64",
          file_offset: 0x100c,
          capacity: spawnLen,
          used_length: spawnLen,
          verification_mode: "audited_syscall_primitive",
          side_effect_class: "syscall:clone",
        },
        {
          range_id: "catalog/sys/exit@0.0.0/arm64",
          file_offset: exitOff,
          capacity: 12,
          used_length: 12,
          verification_mode: "audited_syscall_primitive",
          side_effect_class: "syscall:exit",
        },
      ],
      [{ range_id: "entry_main", file_offset: 0x1000, capacity: 12, used_length: 12, allowed_edges: [0] }],
    );
    const spawnElfPath = join(dir, "spawn-uncontrolled-ret.elf");
    writeFileSync(spawnElfPath, buildStandaloneArm64Elf({ codeHex: callSpawnEntry + " " + spawnHex + " " + EXIT_HEX, elfType: 3 }));
    const spawnRes = runCli(["verify-elf", "--elf", spawnElfPath, "--project", dir, "--layout", "standalone"]);
    assert.equal(spawnRes.status, 1, `spawn_worker in ELF must fail closed: ${spawnRes.stdout}${spawnRes.stderr}`);
    const spawnJson = parseJsonOut(spawnRes.stdout);
    assert.equal(spawnJson.code, "elf-syscall");
    assert.match(String(spawnJson.message), /uncontrolled return/);

    // Verify spawn_worker's clone failure path branches to munmap (0xd7) before returning.
    const decSpawn = decodeArm64Leaf(spawnHexBytes.bytes);
    assert.equal(decSpawn.ok, true);
    if (decSpawn.ok) {
      const cloneSvcIdx = decSpawn.insns.findIndex(
        (ins, idx) =>
          ins.opClass === "syscall" &&
          idx > 0 &&
          decSpawn.insns[idx - 1]?.opName === "movz" &&
          decSpawn.insns[idx - 1]?.immediate === 0xdc,
      );
      assert.ok(cloneSvcIdx > 0, "spawn_worker must contain clone (0xdc) svc");
      const errBr = decSpawn.insns[cloneSvcIdx + 2];
      assert.equal(errBr?.opName, "tbnz", "clone failure must branch on negative return");
      assert.ok(errBr?.branchTarget !== null && errBr.branchTarget !== undefined);
      const cleanupInsns = decSpawn.insns.filter((ins) => ins.offset >= (errBr.branchTarget as number));
      assert.ok(
        cleanupInsns.some((ins) => ins.opName === "movz" && ins.immediate === 0xd7),
        "clone failure branch must invoke munmap (0xd7) to free the guarded stack",
      );
    }
  }

  // Positive control: return-preserving audited `sys-arm64/write@0.0.0` called via `bl` still verifies.
  const writeHexBytes = parseHexInput(
    readFileSync(join(ROOT, "catalog/sys/write@0.0.0/arm64/code.hex"), "utf8"),
  );
  assert.equal(writeHexBytes.ok, true);
  if (writeHexBytes.ok) {
    const writeHex = writeHexBytes.bytes.map((b) => b.toString(16).padStart(2, "0")).join(" ");
    const writeLen = writeHexBytes.bytes.length;
    const callWriteEntry = "03000094 000080d2 04000014"; // 0x1000: bl +0xc (write); movz x0,#0; b +0x10 (exit)
    writeProject(
      [
        {
          range_id: "catalog/sys/write@0.0.0/arm64",
          file_offset: 0x100c,
          capacity: writeLen,
          used_length: writeLen,
          verification_mode: "audited_syscall_primitive",
          side_effect_class: "syscall:write",
        },
        {
          range_id: "catalog/sys/exit@0.0.0/arm64",
          file_offset: 0x100c + writeLen,
          capacity: 12,
          used_length: 12,
          verification_mode: "audited_syscall_primitive",
          side_effect_class: "syscall:exit",
        },
      ],
      [{ range_id: "entry_main", file_offset: 0x1000, capacity: 12, used_length: 12, allowed_edges: [0] }],
    );
    const writeElfPath = join(dir, "write-ok.elf");
    writeFileSync(writeElfPath, buildStandaloneArm64Elf({ codeHex: callWriteEntry + " " + writeHex + " " + EXIT_HEX, elfType: 3 }));
    const writeRes = runCli(["verify-elf", "--elf", writeElfPath, "--project", dir, "--layout", "standalone"]);
    assert.equal(writeRes.status, 0, writeRes.stdout + writeRes.stderr);
  }

  // Negative 4: verify-leaf (both leaf and NEON profiles) refuses decode-only arm64 instructions fail-closed.
  const decodeOnlyWords = [
    "bf3f03d5 c0035fd6", // dmb sy; ret
    "9f3b03d5 c0035fd6", // dsb ish; ret
    "df3f03d5 c0035fd6", // isb; ret
    "3f2003d5 c0035fd6", // yield; ret
    "40d03bd5 c0035fd6", // mrs x0, tpidr_el0; ret
    "20fc5fc8 c0035fd6", // ldaxr x0, [x1]; ret
    "20fc02c8 c0035fd6", // stlxr w2, x0, [x1]; ret
    "20fcdfc8 c0035fd6", // ldar x0, [x1]; ret
    "20fc9fc8 c0035fd6", // stlr x0, [x1]; ret
    "41fce0c8 c0035fd6", // casal x0, x1, [x2]; ret
    "4100e0f8 c0035fd6", // ldaddal x0, x1, [x2]; ret
  ];
  for (const hex of decodeOnlyWords) {
    for (const profile of ["zerolang-leaf-arm64-v1", "zerolang-neon-arm64-v1"]) {
      const res = runCli(["verify-leaf", "--target", "linux-aarch64", "--profile", profile, "--hex", hex]);
      assert.equal(res.status, 1, `expected ${profile} to refuse ${hex}`);
      assert.equal(parseJsonOut(res.stdout).code, "opcode-not-allowed", `${profile} ${hex}`);
    }
  }
  // Narrowing and pairwise NEON forms (`shrn`, `addp`, `xtn`, `sli`, `sri`, `usra`, `ssra`) are refused in leaf-arm64-v1 and admitted in neon-arm64-v1.
  const neonOnlyWords = [
    "20840c0f c0035fd6", // shrn v0.8b, v1.8h, #4; ret
    "20bc224e c0035fd6", // addp v0.16b, v1.16b, v2.16b; ret
    "20b8f15e c0035fd6", // addp d0, v1.2d; ret
    "2028200e c0035fd6", // saddlp v0.4h, v1.8b; ret
    "2028a06e c0035fd6", // uaddlp v0.2d, v1.4s; ret
    "2068600e c0035fd6", // sadalp v0.2s, v1.4h; ret
    "2068a06e c0035fd6", // uadalp v0.2d, v1.4s; ret
    "2228202e 4068602e 2068a00e c0035fd6", // uaddlp v2.4h, v1.8b; uadalp v0.2s, v2.4h; sadalp v0.1d, v1.2s; ret
    "20a4082f c0035fd6", // uxtl v0.8h, v1.8b (ushll #0); ret
    "20a4086f c0035fd6", // uxtl2 v0.8h, v1.16b; ret
    "20a4100f c0035fd6", // sxtl v0.4s, v1.4h; ret
    "20a4204f c0035fd6", // sxtl2 v0.2d, v1.4s; ret
    "20a40b2f c0035fd6", // ushll v0.8h, v1.8b, #3; ret
    "20a4156f c0035fd6", // ushll2 v0.4s, v1.8h, #5; ret
    "20a4190f c0035fd6", // sshll v0.4s, v1.4h, #9; ret
    "20a43f4f c0035fd6", // sshll2 v0.2d, v1.4s, #31; ret
    "2038212e c0035fd6", // shll v0.8h, v1.8b, #8; ret
    "2038a16e c0035fd6", // shll2 v0.2d, v1.4s, #32; ret
    "2000220e c0035fd6", // saddl v0.8h, v1.8b, v2.8b; ret
    "2000624e c0035fd6", // saddl2 v0.4s, v1.8h, v2.8h; ret
    "2000a22e c0035fd6", // uaddl v0.2d, v1.2s, v2.2s; ret
    "2000a26e c0035fd6", // uaddl2 v0.2d, v1.4s, v2.4s; ret
    "2010220e c0035fd6", // saddw v0.8h, v1.8h, v2.8b; ret
    "2010624e c0035fd6", // saddw2 v0.4s, v1.4s, v2.8h; ret
    "2010a22e c0035fd6", // uaddw v0.2d, v1.2d, v2.2s; ret
    "2010a26e c0035fd6", // uaddw2 v0.2d, v1.2d, v2.4s; ret
    "20c0220e c0035fd6", // smull v0.8h, v1.8b, v2.8b; ret
    "20c0624e c0035fd6", // smull2 v0.4s, v1.8h, v2.8h; ret
    "20c0a22e c0035fd6", // umull v0.2d, v1.2s, v2.2s; ret
    "20c0a26e c0035fd6", // umull2 v0.2d, v1.4s, v2.4s; ret
    "2080220e c0035fd6", // smlal v0.8h, v1.8b, v2.8b; ret
    "2080624e c0035fd6", // smlal2 v0.4s, v1.8h, v2.8h; ret
    "2080a22e c0035fd6", // umlal v0.2d, v1.2s, v2.2s; ret
    "2080a26e c0035fd6", // umlal2 v0.2d, v1.4s, v2.4s; ret
    "20a0220e c0035fd6", // smlsl v0.8h, v1.8b, v2.8b; ret
    "20a0624e c0035fd6", // smlsl2 v0.4s, v1.8h, v2.8h; ret
    "20a0a22e c0035fd6", // umlsl v0.2d, v1.2s, v2.2s; ret
    "20a0a26e c0035fd6", // umlsl2 v0.2d, v1.4s, v2.4s; ret
  ];
  for (const hex of neonOnlyWords) {
    const leafRes = runCli(["verify-leaf", "--target", "linux-aarch64", "--profile", "zerolang-leaf-arm64-v1", "--hex", hex]);
    assert.equal(leafRes.status, 1, `expected leaf-arm64-v1 to refuse ${hex}`);
    assert.equal(parseJsonOut(leafRes.stdout).code, "opcode-not-allowed", `leaf-arm64-v1 ${hex}`);
    const neonRes = runCli(["verify-leaf", "--target", "linux-aarch64", "--profile", "zerolang-neon-arm64-v1", "--hex", hex]);
    assert.equal(neonRes.status, 0, `expected neon-arm64-v1 to accept ${hex}: ${neonRes.stdout}`);
  }

  // ARMv8.2-A DotProd (`sdot`/`udot`) requires `+dotprod` and fails closed on plain `zerolang-neon-arm64-v1` and `zerolang-leaf-arm64-v1`.
  const dotprodWords: readonly string[] = [
    "2094820e c0035fd6", // sdot v0.2s, v1.8b, v2.8b; ret
    "2094824e c0035fd6", // sdot v0.4s, v1.16b, v2.16b; ret
    "2094822e c0035fd6", // udot v0.2s, v1.8b, v2.8b; ret
    "2094826e c0035fd6", // udot v0.4s, v1.16b, v2.16b; ret
  ];
  for (const hex of dotprodWords) {
    const leafRes = runCli(["verify-leaf", "--target", "linux-aarch64", "--profile", "zerolang-leaf-arm64-v1", "--hex", hex]);
    assert.equal(leafRes.status, 1, `expected leaf-arm64-v1 to refuse ${hex}`);
    assert.equal(parseJsonOut(leafRes.stdout).code, "opcode-not-allowed", `leaf-arm64-v1 ${hex}`);
    const leafDpRes = runCli(["verify-leaf", "--target", "linux-aarch64", "--profile", "zerolang-leaf-arm64-v1+dotprod", "--hex", hex]);
    assert.equal(leafDpRes.status, 1, `expected leaf-arm64-v1+dotprod to refuse ${hex}`);
    const leafDpJson = parseJsonOut(leafDpRes.stdout);
    assert.equal(leafDpJson.code, "opcode-not-allowed", `leaf-arm64-v1+dotprod ${hex}`);
    assert.equal(leafDpJson.requiredProfile, "zerolang-neon-arm64-v1+dotprod", `leaf-arm64-v1+dotprod requiredProfile for ${hex}`);
    const neonRes = runCli(["verify-leaf", "--target", "linux-aarch64", "--profile", "zerolang-neon-arm64-v1", "--hex", hex]);
    assert.equal(neonRes.status, 1, `expected plain neon-arm64-v1 to refuse ${hex}`);
    const neonJson = parseJsonOut(neonRes.stdout);
    assert.equal(neonJson.code, "opcode-not-allowed", `plain neon-arm64-v1 ${hex}`);
    assert.equal(neonJson.requiredProfile, "zerolang-neon-arm64-v1+dotprod", `requiredProfile for ${hex}`);
    const dpRes = runCli(["verify-leaf", "--target", "linux-aarch64", "--profile", "zerolang-neon-arm64-v1+dotprod", "--hex", hex]);
    assert.equal(dpRes.status, 0, `expected neon-arm64-v1+dotprod to accept ${hex}: ${dpRes.stdout}`);
  }

  // Issue #1294: movz x2, #0, lsl #48 seeds counter loop identically to mov x2, #0; nonzero shift-48 immediates stay unknown.
  const movZeroLoop = "02 00 80 d2 81 00 00 b4 42 04 00 91 5f 00 01 eb c3 ff ff 54 c0 03 5f d6";
  const movz48ZeroLoop = "02 00 e0 d2 81 00 00 b4 42 04 00 91 5f 00 01 eb c3 ff ff 54 c0 03 5f d6";
  const movz48OneLoop = "22 00 e0 d2 81 00 00 b4 42 04 00 91 5f 00 01 eb c3 ff ff 54 c0 03 5f d6";
  const movz48MaxLoop = "e2 ff ff d2 81 00 00 b4 42 04 00 91 5f 00 01 eb c3 ff ff 54 c0 03 5f d6";
  const movk48ZeroLoop = "02 00 80 d2 02 00 e0 f2 81 00 00 b4 42 04 00 91 5f 00 01 eb c3 ff ff 54 c0 03 5f d6";
  const movk48OneLoop = "02 00 80 d2 22 00 e0 f2 81 00 00 b4 42 04 00 91 5f 00 01 eb c3 ff ff 54 c0 03 5f d6";
  for (const hex of [movZeroLoop, movz48ZeroLoop, movk48ZeroLoop]) {
    const res = runCli(["verify-leaf", "--target", "linux-aarch64", "--profile", "zerolang-neon-arm64-v1", "--hex", hex]);
    assert.equal(res.status, 0, `expected verified for ${hex}: ${res.stdout}`);
    assert.equal(parseJsonOut(res.stdout).code, "verified");
  }
  for (const hex of [movz48OneLoop, movz48MaxLoop, movk48OneLoop]) {
    const res = runCli(["verify-leaf", "--target", "linux-aarch64", "--profile", "zerolang-neon-arm64-v1", "--hex", hex]);
    assert.equal(res.status, 1, `expected failure for nonzero shift-48 counter seed ${hex}: ${res.stdout}`);
  }
});

/* ---- 7. Strict AArch64 NEON loop-bound and memory-bound proofs ---- */

function wordsToBytes(words: readonly number[]): number[] {
  const out: number[] = [];
  for (const w of words) {
    const u = w >>> 0;
    out.push(u & 0xff, (u >>> 8) & 0xff, (u >>> 16) & 0xff, (u >>> 24) & 0xff);
  }
  return out;
}

const NEON_CLOBBERS: readonly string[] = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17",
  "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23",
  "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31", "flags",
];
const NEON_PRESERVES: readonly string[] = [
  "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30",
  "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15",
];

function neonContract(
  id: string,
  bytes: readonly number[],
  params: RoutineContract["abi"]["params"],
): RoutineContract {
  return {
    schema: "zerolang-contract-v2",
    id,
    version: "0.0.0",
    target: "linux-aarch64",
    isa_profile: "zerolang-neon-arm64-v1",
    verification_mode: "self_verified",
    code_bytes: bytes.length,
    code_sha256: "sha256:" + "0".repeat(64),
    rodata: null,
    abi: {
      params,
      returns: [],
      clobbers: NEON_CLOBBERS.slice(),
      preserves: NEON_PRESERVES.slice(),
      stack_bytes: 0,
      stack_align: 16,
    },
    memory: {
      side_effect_class: "mem_write",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: { kind: "bounded_loop", max_iterations: { op: "const", value: 131072 } },
    allowed_entry_offsets: [0],
  };
}

test("strict arm64 NEON proves affine strided walks, scaled spans, sequential loops, and refuses OOB/widening traps", () => {
  // Positive 1: constant-count strided NEON loop + exact post-loop wraparound store.
  // movz w3, #15; loop: str q0, [x0], #16; subs w3, w3, #1; b.ne loop; str s0, [x0]; ret
  const constWalk = wordsToBytes([0x528001e3, 0x3c810400, 0x71000463, 0x54ffffc1, 0xbd000000, 0xd65f03c0]);
  const cOk = neonContract("const_walk_ok", constWalk, [
    { reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 244 }, align: 1, nullable: false },
  ]);
  const rOk = verifyLeaf(constWalk, NEON_ARM64_PROFILE, null, cOk);
  assert.equal(rOk.ok, true, rOk.code + ": " + rOk.message);

  // Negative 1: post-loop store reaches 240..244 inside a 240-byte buffer -> refused.
  const cShort = neonContract("const_walk_short", constWalk, [
    { reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 240 }, align: 1, nullable: false },
  ]);
  const rShort = verifyLeaf(constWalk, NEON_ARM64_PROFILE, null, cShort);
  assert.equal(rShort.ok, false);
  assert.equal(rShort.code, "illegal-memory-access");

  // Positive 2: two sequential loops advancing x0 (15*16 + 6*16 = 336 B).
  // movz w3, #15; l1: str q0, [x0], #16; subs w3, w3, #1; b.ne l1;
  // movz w3, #6;  l2: str q0, [x0], #16; subs w3, w3, #1; b.ne l2; ret
  const seqWalk = wordsToBytes([
    0x528001e3, 0x3c810400, 0x71000463, 0x54ffffc1,
    0x528000c3, 0x3c810400, 0x71000463, 0x54ffffc1,
    0xd65f03c0,
  ]);
  const rSeqOk = verifyLeaf(seqWalk, NEON_ARM64_PROFILE, null, neonContract("seq_ok", seqWalk, [
    { reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 336 }, align: 1, nullable: false },
  ]));
  assert.equal(rSeqOk.ok, true, rSeqOk.code + ": " + rSeqOk.message);
  const rSeqBad = verifyLeaf(seqWalk, NEON_ARM64_PROFILE, null, neonContract("seq_bad", seqWalk, [
    { reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 335 }, align: 1, nullable: false },
  ]));
  assert.equal(rSeqBad.ok, false);
  assert.equal(rSeqBad.code, "illegal-memory-access");

  // Positive 3: parameter-count scaled span (x1 * 8) guarded by 32-bit cbz w1.
  // cbz w1, done; loop: str d0, [x0], #8; subs w1, w1, #1; b.ne loop; done: ret
  const scaledGuarded = wordsToBytes([0x34000081, 0xfc008400, 0x71000421, 0x54ffffc1, 0xd65f03c0]);
  const scaledParams: RoutineContract["abi"]["params"] = [
    {
      reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"],
      span_bytes: { op: "mul", a: { op: "param", reg: "x1" }, b: { op: "const", value: 8 } },
      align: 1, nullable: false,
    },
    { reg: "x1", name: "count", kind: "int", width: 32, signed: false, min: 0, max: 4096 },
  ];
  const rScaledOk = verifyLeaf(scaledGuarded, NEON_ARM64_PROFILE, null, neonContract("scaled_ok", scaledGuarded, scaledParams));
  assert.equal(rScaledOk.ok, true, rScaledOk.code + ": " + rScaledOk.message);

  // Negative 3a: without cbz guard, min=0 underflows subs w1, w1, #1 -> refused.
  const scaledUnguarded = wordsToBytes([0xfc008400, 0x71000421, 0x54ffffc1, 0xd65f03c0]);
  const rScaledUnderflow = verifyLeaf(scaledUnguarded, NEON_ARM64_PROFILE, null, neonContract("scaled_u", scaledUnguarded, scaledParams));
  assert.equal(rScaledUnderflow.ok, false);
  assert.equal(rScaledUnderflow.code, "non-monotone-back-edge");

  // Negative 3b: stride 16 in a span of 8 * x1 -> refused.
  const wrongStride = wordsToBytes([0x34000081, 0xfc010400, 0x71000421, 0x54ffffc1, 0xd65f03c0]);
  const rWrongStride = verifyLeaf(wrongStride, NEON_ARM64_PROFILE, null, neonContract("stride_bad", wrongStride, scaledParams));
  assert.equal(rWrongStride.ok, false);
  assert.equal(rWrongStride.code, "illegal-memory-access");

  // Positive 4: count-up loop `cmp w1, #256; b.ne` advancing x0 by 4 + post-loop store at 1024..1028.
  // movz w1, #0; loop: str s0, [x0], #4; add w1, w1, #1; cmp w1, #256; b.ne loop; str s0, [x0]; ret
  const countUp = wordsToBytes([0x52800001, 0xbc004400, 0x11000421, 0x7104003f, 0x54ffffa1, 0xbd000000, 0xd65f03c0]);
  const rUpOk = verifyLeaf(countUp, NEON_ARM64_PROFILE, null, neonContract("up_ok", countUp, [
    { reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 1028 }, align: 1, nullable: false },
  ]));
  assert.equal(rUpOk.ok, true, rUpOk.code + ": " + rUpOk.message);
  const rUpBad = verifyLeaf(countUp, NEON_ARM64_PROFILE, null, neonContract("up_bad", countUp, [
    { reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 1024 }, align: 1, nullable: false },
  ]));
  assert.equal(rUpBad.ok, false);
  assert.equal(rUpBad.code, "illegal-memory-access");

  // Negative 5: pointer widening soundness trap in a region larger than widenCap (262144 > 131072).
  // 20000 * 16 = 320000 > 262144 must be refused; 320000 passes.
  const largeWalk = wordsToBytes([0x5289c401, 0xbc010400, 0x71000421, 0x54ffffc1, 0xd65f03c0]);
  const rTrap = verifyLeaf(largeWalk, NEON_ARM64_PROFILE, null, neonContract("trap", largeWalk, [
    { reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 262144 }, align: 1, nullable: false },
  ]));
  assert.equal(rTrap.ok, false);
  assert.equal(rTrap.code, "illegal-memory-access");
  const rTrapOk = verifyLeaf(largeWalk, NEON_ARM64_PROFILE, null, neonContract("trap_ok", largeWalk, [
    { reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 320000 }, align: 1, nullable: false },
  ]));
  assert.equal(rTrapOk.ok, true, rTrapOk.code + ": " + rTrapOk.message);

  // Negative 6: unwalked pointer with unknown stride in a large region (262144 B) must widen to top and fail closed.
  const unwalked = wordsToBytes([0x52807d01, 0xbd000000, 0x8b020000, 0x71000421, 0x54ffffa1, 0xd65f03c0]);
  const rUnwalked = verifyLeaf(unwalked, NEON_ARM64_PROFILE, null, neonContract("unwalked", unwalked, [
    { reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 262144 }, align: 1, nullable: false },
    { reg: "x2", name: "stride", kind: "int", width: 32, signed: false, min: 0, max: 512 },
  ]));
  assert.equal(rUnwalked.ok, false);
  assert.equal(rUnwalked.code, "illegal-memory-access");
});

test("strict arm64 proves shift-step, register-step, and state-transition loops and refuses non-monotone variants", () => {
  // Positive 1: halving lsr loop with 32-bit cbnz.
  // movz w1, #8192; loop: lsr w1, w1, #1; cbnz w1, loop; ret
  const lsrOk = wordsToBytes([0x52840001, 0x53017c21, 0x35ffffe1, 0xd65f03c0]);
  assert.equal(verifyLeaf(lsrOk, NEON_ARM64_PROFILE).ok, true);

  // Negative 1a: lsr starting at 0 looping while eq 0 -> infinite loop, ret unreachable -> refused.
  const lsrZero = wordsToBytes([0x52800001, 0x53017c21, 0x7100003f, 0x54ffffc0, 0xd65f03c0]);
  assert.equal(verifyLeaf(lsrZero, NEON_ARM64_PROFILE).ok, false);
  // Negative 1b: lsr with w1 in 0..100 looping while <= 25 (ret reachable for w1>50, infinite loop at 0) -> non-monotone-back-edge.
  const lsrMayBeZero = wordsToBytes([0x53017c21, 0x7100643f, 0x54ffffc9, 0xd65f03c0]);
  assert.equal(verifyLeaf(lsrMayBeZero, NEON_ARM64_PROFILE, null, neonContract("lsr_zero", lsrMayBeZero, [
    { reg: "x1", name: "n", kind: "int", width: 32, signed: false, min: 0, max: 100 },
  ])).code, "non-monotone-back-edge");

  // Positive 2: doubling lsl loop with upper guard.
  // movz w1, #1; loop: lsl w1, w1, #1; cmp w1, #256; b.lt loop; ret
  const lslOk = wordsToBytes([0x52800021, 0x531f7821, 0x7104003f, 0x54ffffcb, 0xd65f03c0]);
  assert.equal(verifyLeaf(lslOk, NEON_ARM64_PROFILE).ok, true);

  // Negative 2a: lsl starting at 0 -> infinite loop -> refused.
  const lslZero = wordsToBytes([0x52800001, 0x531f7821, 0x7104003f, 0x54ffffc3, 0xd65f03c0]);
  assert.equal(verifyLeaf(lslZero, NEON_ARM64_PROFILE).ok, false);

  // Negative 2b: lsl without upper guard -> wraps 32-bit, refused.
  const lslNoGuard = wordsToBytes([0x52800021, 0x531f7821, 0x35ffffe1, 0xd65f03c0]);
  assert.equal(verifyLeaf(lslNoGuard, NEON_ARM64_PROFILE).code, "non-monotone-back-edge");

  // Positive 3: register-step shifted add loop (`add w1, w1, w2, lsl #1; cmp w1, #256; b.lo`) with w2 >= 1.
  const regStep = wordsToBytes([0x52800001, 0x0b020421, 0x7104003f, 0x54ffffc3, 0xd65f03c0]);
  const rRegStepOk = verifyLeaf(regStep, NEON_ARM64_PROFILE, null, neonContract("reg_step_ok", regStep, [
    { reg: "x2", name: "step", kind: "int", width: 32, signed: false, min: 1, max: 16 },
  ]));
  assert.equal(rRegStepOk.ok, true, rRegStepOk.code + ": " + rRegStepOk.message);

  // Negative 3: same loop when step may be 0 -> refused.
  const rRegStepZero = verifyLeaf(regStep, NEON_ARM64_PROFILE, null, neonContract("reg_step_zero", regStep, [
    { reg: "x2", name: "step", kind: "int", width: 32, signed: false, min: 0, max: 16 },
  ]));
  assert.equal(rRegStepZero.ok, false);
  assert.equal(rRegStepZero.code, "non-monotone-back-edge");

  // Positive 4: two-pass constant-state-transition loop (w3: 0 -> 1 -> exit via cbnz).
  // movz w3, #0; loop: cbnz w3, done; movz w3, #1; b loop; done: ret
  const twoPass = wordsToBytes([0x52800003, 0x35000063, 0x52800023, 0x17fffffe, 0xd65f03c0]);
  assert.equal(verifyLeaf(twoPass, NEON_ARM64_PROFILE).ok, true);

  // Negative 4: constant state transition when w3 can already equal 1 -> refused.
  const selfLoop = wordsToBytes([0x52800023, 0x52800023, 0x35ffffe3, 0xd65f03c0]);
  assert.equal(verifyLeaf(selfLoop, NEON_ARM64_PROFILE).ok, false);

  // Positive 5 & Negative 5: step +2 hitting even #256 vs skipping odd #255.
  const step2Even = wordsToBytes([0x52800001, 0x11000821, 0x7104003f, 0x54ffffc1, 0xd65f03c0]);
  assert.equal(verifyLeaf(step2Even, NEON_ARM64_PROFILE).ok, true);
  const step2Odd = wordsToBytes([0x52800001, 0x11000821, 0x7103fc3f, 0x54ffffc1, 0xd65f03c0]);
  assert.equal(verifyLeaf(step2Odd, NEON_ARM64_PROFILE).code, "non-monotone-back-edge");

  // Positive 6 & Negative 6: step -4 from aligned 256 vs misaligned 255.
  const sub4Aligned = wordsToBytes([0x52802001, 0x71001021, 0x54ffffe1, 0xd65f03c0]);
  assert.equal(verifyLeaf(sub4Aligned, NEON_ARM64_PROFILE).ok, true);
  const sub4Misaligned = wordsToBytes([0x52801fe1, 0x71001021, 0x54ffffe1, 0xd65f03c0]);
  assert.equal(verifyLeaf(sub4Misaligned, NEON_ARM64_PROFILE).code, "non-monotone-back-edge");

  // Negative 7: single-hop copy with 64->32 truncation is refused.
  const truncCopy = wordsToBytes([0xd2800021, 0x91000422, 0x2a0203e1, 0x7100283f, 0x54ffffa3, 0xd65f03c0]);
  assert.equal(verifyLeaf(truncCopy, NEON_ARM64_PROFILE).code, "non-monotone-back-edge");

  // Negative 8: LEAF_ARM64_PROFILE keeps its 8192 widenCap.
  const overLeafCap = wordsToBytes([0x52840041, 0x71000421, 0x54ffffe1, 0xd65f03c0]);
  assert.equal(verifyLeaf(overLeafCap, LEAF_ARM64_PROFILE).code, "non-monotone-back-edge");
});

test("strict arm64 bounds shifted-reg ALU, ubfx, and-on-top, bitwise eor, madd, and flag-refined csel clamps", () => {
  // Positive 1: 2D wrapped index via uxtb + shifted add (`add w8, w8, w8, lsl #8; add x11, x0, x8, lsl #4`).
  // uxtb w7, w7; uxtb w8, w8; add w8, w8, w8, lsl #8; add w8, w8, w7; add x11, x0, x8, lsl #4; ldr s0, [x11]; ret
  // max offset = (255 * 257 + 255) * 16 + 4 = 1,052,644 B.
  const grid2d = wordsToBytes([0x53001ce7, 0x53001d08, 0x0b082108, 0x0b070108, 0x8b08100b, 0xbd400160, 0xd65f03c0]);
  const rGridOk = verifyLeaf(grid2d, NEON_ARM64_PROFILE, null, neonContract("grid_ok", grid2d, [
    { reg: "x0", name: "grid", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 1052644 }, align: 1, nullable: false },
  ]));
  assert.equal(rGridOk.ok, true, rGridOk.code + ": " + rGridOk.message);
  const rGridShort = verifyLeaf(grid2d, NEON_ARM64_PROFILE, null, neonContract("grid_short", grid2d, [
    { reg: "x0", name: "grid", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 1052643 }, align: 1, nullable: false },
  ]));
  assert.equal(rGridShort.ok, false);
  assert.equal(rGridShort.code, "illegal-memory-access");

  // Positive 2 & Negative 2: ubfx w2, w2, #4, #6 (0..63) indexing 64B vs 63B buffer.
  const ubfxIdx = wordsToBytes([0x53042442, 0x38226803, 0xd65f03c0]);
  assert.equal(verifyLeaf(ubfxIdx, NEON_ARM64_PROFILE, null, neonContract("ubfx_ok", ubfxIdx, [
    { reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 64 }, align: 1, nullable: false },
  ])).ok, true);
  assert.equal(verifyLeaf(ubfxIdx, NEON_ARM64_PROFILE, null, neonContract("ubfx_bad", ubfxIdx, [
    { reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 63 }, align: 1, nullable: false },
  ])).code, "illegal-memory-access");

  // Positive 3 & Negative 3: `and w2, w2, #255` on top indexing 256B vs 255B buffer.
  const andTop = wordsToBytes([0x12001c42, 0x38226803, 0xd65f03c0]);
  assert.equal(verifyLeaf(andTop, NEON_ARM64_PROFILE, null, neonContract("and_ok", andTop, [
    { reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 256 }, align: 1, nullable: false },
  ])).ok, true);
  assert.equal(verifyLeaf(andTop, NEON_ARM64_PROFILE, null, neonContract("and_bad", andTop, [
    { reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 255 }, align: 1, nullable: false },
  ])).code, "illegal-memory-access");

  // Positive 4 & Negative 4: flag-refined csel clamp (`cmp w2, #10; movz w3, #10; csel w2, w2, w3, lo`) vs inverted `csel hi`.
  const cselClamp = wordsToBytes([0x7100285f, 0x52800143, 0x1a833042, 0x38226804, 0xd65f03c0]);
  assert.equal(verifyLeaf(cselClamp, NEON_ARM64_PROFILE, null, neonContract("csel_ok", cselClamp, [
    { reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 11 }, align: 1, nullable: false },
    { reg: "x2", name: "idx", kind: "int", width: 32, signed: false, min: 0, max: 100 },
  ])).ok, true);
  const cselInverted = wordsToBytes([0x7100285f, 0x52800143, 0x1a838042, 0x38226804, 0xd65f03c0]);
  assert.equal(verifyLeaf(cselInverted, NEON_ARM64_PROFILE, null, neonContract("csel_bad", cselInverted, [
    { reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 11 }, align: 1, nullable: false },
    { reg: "x2", name: "idx", kind: "int", width: 32, signed: false, min: 0, max: 100 },
  ])).code, "illegal-memory-access");

  // Negative 5: shifted eor (`eor w2, w2, w2, lsl #1`) must NOT be treated as self-zeroing.
  const shiftedEor = wordsToBytes([0x4a020442, 0x38226803, 0xd65f03c0]);
  assert.equal(verifyLeaf(shiftedEor, NEON_ARM64_PROFILE, null, neonContract("seor_bad", shiftedEor, [
    { reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 16 }, align: 1, nullable: false },
    { reg: "x2", name: "idx", kind: "int", width: 32, signed: false, min: 0, max: 10 },
  ])).code, "illegal-memory-access");

  // Negative 6: sxtw #2 on an integer that may have bit 31 set (> 0x7fffffff) is refused.
  const badSxtw = wordsToBytes([0x8b22c800, 0xb9000003, 0xd65f03c0]);
  assert.equal(verifyLeaf(badSxtw, NEON_ARM64_PROFILE, null, neonContract("sxtw_bad", badSxtw, [
    { reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 100000 }, align: 1, nullable: false },
    { reg: "x2", name: "idx", kind: "int", width: 32, signed: false, min: 0, max: 0x80000000 },
  ])).code, "illegal-memory-access");
});

test("strict arm64 hardening: duplicate-operand madd, overflow bounds, scaled call returns, and threshold cap", () => {
  // Positive & Negative 1: madd with duplicate operands (rn === rm: madd w2, w1, w1, w3 = w1*w1 + w3).
  // w1 in 0..10, w3 in 0..5 -> max = 105 -> 106B buffer passes, 105B buffer fails.
  // madd w2, w1, w1, w3 = 0x1b010c22; strb w4, [x0, x2] = 0x38226804; ret = 0xd65f03c0
  const maddDup = wordsToBytes([0x1b010c22, 0x38226804, 0xd65f03c0]);
  assert.equal(verifyLeaf(maddDup, NEON_ARM64_PROFILE, null, neonContract("madd_ok", maddDup, [
    { reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 106 }, align: 1, nullable: false },
    { reg: "x1", name: "a", kind: "int", width: 32, signed: false, min: 0, max: 10 },
    { reg: "x3", name: "c", kind: "int", width: 32, signed: false, min: 0, max: 5 },
  ])).ok, true);
  assert.equal(verifyLeaf(maddDup, NEON_ARM64_PROFILE, null, neonContract("madd_short", maddDup, [
    { reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 105 }, align: 1, nullable: false },
    { reg: "x1", name: "a", kind: "int", width: 32, signed: false, min: 0, max: 10 },
    { reg: "x3", name: "c", kind: "int", width: 32, signed: false, min: 0, max: 5 },
  ])).code, "illegal-memory-access");
  // Overflowing madd (w1 up to 0x10000 -> w1*w1 = 0x100000000 wraps 32-bit) must fail closed.
  assert.equal(verifyLeaf(maddDup, NEON_ARM64_PROFILE, null, neonContract("madd_ovf", maddDup, [
    { reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 100000 }, align: 1, nullable: false },
    { reg: "x1", name: "a", kind: "int", width: 32, signed: false, min: 0, max: 0x10000 },
    { reg: "x3", name: "c", kind: "int", width: 32, signed: false, min: 0, max: 5 },
  ])).code, "illegal-memory-access");

  // Negative 2: huge linear span scale (> MAX_WALK_COEFF) fails closed rather than risking float64 overflow.
  // cbz w1, done; str s0, [x0]; done: ret
  const hugeScale = wordsToBytes([0x34000041, 0xbd000000, 0xd65f03c0]);
  assert.equal(verifyLeaf(hugeScale, NEON_ARM64_PROFILE, null, neonContract("huge_scale", hugeScale, [
    {
      reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"],
      span_bytes: { op: "mul", a: { op: "param", reg: "x1" }, b: { op: "const", value: 100000000 } },
      align: 1, nullable: false,
    },
    { reg: "x1", name: "n", kind: "int", width: 32, signed: false, min: 0, max: 10 },
  ])).code, "illegal-memory-access");

  // Negative 3: pointer returned from a callee over a scaled (8*L) and unit (1*L) region must NOT
  // carry a bogus 1*L relative offset bound onto the unscaled candidate base.
  // stp x29, x30, [sp, #-16]!; bl +0x100; ldr w4, [x0]; ldp x29, x30, [sp], #16; ret
  const scaledCall = wordsToBytes([0xa9bf7bfd, 0x94000040, 0xb9400004, 0xa8c17bfd, 0xd65f03c0]);
  const callerC = neonContract("scaled_caller", scaledCall, [
    { reg: "x0", name: "a", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "x1" }, align: 1, nullable: false },
    { reg: "x1", name: "n", kind: "int", width: 32, signed: false, min: 4, max: 100 },
    {
      reg: "x2", name: "b", kind: "ptr", access: "read", regions: ["buf"],
      span_bytes: { op: "mul", a: { op: "param", reg: "x1" }, b: { op: "const", value: 8 } },
      align: 1, nullable: false,
    },
  ]);
  callerC.abi.stack_bytes = 16;
  const calleeC: RoutineContract = {
    schema: "zerolang-contract-v2",
    id: "test/pick_ptr",
    version: "0.0.0",
    target: "linux-aarch64",
    isa_profile: "zerolang-neon-arm64-v1",
    verification_mode: "self_verified",
    code_bytes: 4,
    code_sha256: "sha256:" + "0".repeat(64),
    rodata: null,
    abi: {
      params: [
        { reg: "x0", name: "a", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 4 }, align: 1, nullable: false },
        { reg: "x2", name: "b", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 4 }, align: 1, nullable: false },
      ],
      returns: [
        { reg: "x0", name: "out", kind: "ptr", region: "buf", span_bytes: { op: "const", value: 4 }, nullable: false },
      ],
      clobbers: ["x0"],
      preserves: NEON_PRESERVES.slice(),
      stack_bytes: 0,
      stack_align: 16,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
    allowed_entry_offsets: [0],
  };
  const rScaledCall = verifyLeaf(
    scaledCall,
    NEON_ARM64_PROFILE,
    {
      callerRangeId: "caller",
      callerVa: 0x401000,
      targets: [{ rangeId: "callee", entryVa: 0x401104, allowedOffsets: [0], contract: calleeC, callees: [] }],
    },
    callerC,
  );
  // x0 may originate from b (lenHi=800) with offHi = 100 - 4 = 96; checking against a (lenLo=4) fails
  // because retUnitScale is false when any candidate source has scale != 1.
  assert.equal(rScaledCall.ok, false);
  assert.equal(rScaledCall.code, "illegal-memory-access");

  // Positive 4: crafted loop with 200 distinct cmp instructions converges quickly because thresholds
  // per register are capped at MAX_THRESHOLDS_PER_REG.
  const manyCmps: number[] = [0x52800001]; // movz w1, #0
  for (let i = 1; i <= 200; i++) {
    manyCmps.push((0x7100001f | (((i * 4) & 0xfff) << 10) | (1 << 5)) >>> 0); // cmp w1, #(i*4)
  }
  manyCmps.push(0x11000421); // add w1, w1, #1
  manyCmps.push((0x7100001f | ((2000 & 0xfff) << 10) | (1 << 5)) >>> 0); // cmp w1, #2000
  manyCmps.push((0x54000000 | (((-202) & 0x7ffff) << 5) | 3) >>> 0); // b.lo back
  manyCmps.push(0xd65f03c0); // ret
  const manyCmpBytes = wordsToBytes(manyCmps);
  const rMany = verifyLeaf(manyCmpBytes, NEON_ARM64_PROFILE);
  assert.equal(rMany.ok, true, rMany.code + ": " + rMany.message);
});

test("strict arm64 return bounds measure the length variable the span analysis chose", () => {
  // Two lengths that measure different regions: the first pointer's span is the scaled
  // `8 * w2`, which makes w2 the length the entry state measures against, and the second
  // pointer's span names w3. A return may only claim `<= w3` when the proof bounds it by
  // w3, never when the bound it proved is w2's.
  // mov w0, w2; ret
  const bytes = wordsToBytes([0x2a0203e0, 0xd65f03c0]);
  const contract = neonContract("two_lengths", bytes, [
    {
      reg: "x0", name: "dst", kind: "ptr", access: "write", regions: ["scratch"],
      span_bytes: { op: "mul", a: { op: "param", reg: "x2" }, b: { op: "const", value: 8 } },
      align: 1, nullable: false,
    },
    {
      reg: "x1", name: "src", kind: "ptr", access: "read", regions: ["buf"],
      span_bytes: { op: "param", reg: "x3" },
      align: 1, nullable: false,
    },
    { reg: "x2", name: "wide", kind: "int", width: 32, signed: false, min: 0, max: 100 },
    { reg: "x3", name: "narrow", kind: "int", width: 32, signed: false, min: 0, max: 4 },
  ]);
  contract.abi.returns = [
    { reg: "x0", name: "out", kind: "int", width: 32, signed: false, min: 0, max: 100, max_param: "x3" },
  ];
  const result = verifyLeaf(bytes, NEON_ARM64_PROFILE, null, contract);
  assert.equal(result.code, "return-range-violation");
  assert.equal(result.ok, false);

  // The same routine bounded by the parameter it actually returns verifies.
  const bounded = neonContract("two_lengths_bounded", bytes, contract.abi.params);
  bounded.abi.returns = [
    { reg: "x0", name: "out", kind: "int", width: 32, signed: false, min: 0, max: 100, max_param: "x2" },
  ];
  const verified = verifyLeaf(bytes, NEON_ARM64_PROFILE, null, bounded);
  assert.equal(verified.ok, true, verified.code + ": " + verified.message);
});

test("arm64 primary and oracle decoders refuse CONSTRAINED UNPREDICTABLE exclusive stores and accept valid forms", () => {
  const stxr = (size: number, o0: number, rs: number, rt: number, rn: number): number =>
    (((size & 3) << 30) | 0x08007c00 | ((rs & 31) << 16) | ((o0 & 1) << 15) | ((rn & 31) << 5) | (rt & 31)) >>> 0;
  const stxp = (size: number, o0: number, rs: number, rt: number, rt2: number, rn: number): number =>
    (((size & 3) << 30) | 0x08200000 | ((rs & 31) << 16) | ((o0 & 1) << 15) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0;

  // Positive cases: disjoint registers, `Rs === 31` (`wzr`) exemptions, `Rn === 31` (`sp`), and `stxp` with `Rt === Rt2`.
  const validCases: readonly { label: string; word: number; op: string }[] = [
    { label: "stxr w0, x1, [x2]", word: stxr(3, 0, 0, 1, 2), op: "stxr" },
    { label: "stlxr w0, w1, [x2]", word: stxr(2, 1, 0, 1, 2), op: "stlxr" },
    { label: "stxrb w0, w1, [x2]", word: stxr(0, 0, 0, 1, 2), op: "stxrb" },
    { label: "stlxrb w0, w1, [x2]", word: stxr(0, 1, 0, 1, 2), op: "stlxrb" },
    { label: "stxrh w0, w1, [x2]", word: stxr(1, 0, 0, 1, 2), op: "stxrh" },
    { label: "stlxrh w0, w1, [x2]", word: stxr(1, 1, 0, 1, 2), op: "stlxrh" },
    { label: "stxr wzr, xzr, [x2] (Rs=31 legal)", word: stxr(3, 0, 31, 31, 2), op: "stxr" },
    { label: "stxr wzr, x1, [sp] (Rs=31, Rn=sp legal)", word: stxr(3, 0, 31, 1, 31), op: "stxr" },
    { label: "stxr w0, x1, [sp] (Rn=sp legal)", word: stxr(3, 0, 0, 1, 31), op: "stxr" },
    { label: "stxp w0, x1, x2, [x3]", word: stxp(3, 0, 0, 1, 2, 3), op: "stxp" },
    { label: "stlxp w0, w1, w2, [x3]", word: stxp(2, 1, 0, 1, 2, 3), op: "stlxp" },
    { label: "stxp w0, x1, x1, [x3] (Rt==Rt2 legal)", word: stxp(3, 0, 0, 1, 1, 3), op: "stxp" },
    { label: "stxp wzr, xzr, xzr, [sp] (Rs=31 legal)", word: stxp(3, 0, 31, 31, 31, 31), op: "stxp" },
  ];
  for (const vc of validCases) {
    const bytes = wordsToBytes([vc.word]);
    const dec = decodeArm64Leaf(bytes);
    assert.equal(dec.ok, true, `${vc.label}: primary decoder must accept`);
    if (dec.ok) {
      assert.equal(dec.insns[0]!.opName, vc.op);
      const cc = crossCheckArm64(bytes, dec.insns);
      assert.equal(cc.ok, true, `${vc.label}: cross-check must agree: ${cc.ok ? "" : cc.message}`);
    }
    const ora = decodeArm64WithOracle(bytes);
    assert.equal(ora.ok, true, `${vc.label}: oracle decoder must accept`);
  }

  // Negative cases: CONSTRAINED UNPREDICTABLE when Rs !== 31 and Rs overlaps Rt, Rt2, or Rn.
  const invalidCases: readonly { label: string; word: number }[] = [
    { label: "stxr w0, x0, [x2] (Rs==Rt)", word: stxr(3, 0, 0, 0, 2) },
    { label: "stxr w0, x1, [x0] (Rs==Rn)", word: stxr(3, 0, 0, 1, 0) },
    { label: "stlxr w2, w2, [x1] (Rs==Rt, 32-bit)", word: stxr(2, 1, 2, 2, 1) },
    { label: "stlxr w2, w0, [x2] (Rs==Rn, 32-bit)", word: stxr(2, 1, 2, 0, 2) },
    { label: "stxrb w3, w3, [x1] (Rs==Rt, byte)", word: stxr(0, 0, 3, 3, 1) },
    { label: "stlxrb w3, w0, [x3] (Rs==Rn, byte)", word: stxr(0, 1, 3, 0, 3) },
    { label: "stxrh w4, w4, [x1] (Rs==Rt, half)", word: stxr(1, 0, 4, 4, 1) },
    { label: "stlxrh w4, w0, [x4] (Rs==Rn, half)", word: stxr(1, 1, 4, 0, 4) },
    { label: "stxp w0, x0, x2, [x3] (Rs==Rt)", word: stxp(3, 0, 0, 0, 2, 3) },
    { label: "stxp w0, x1, x0, [x3] (Rs==Rt2)", word: stxp(3, 0, 0, 1, 0, 3) },
    { label: "stxp w0, x1, x2, [x0] (Rs==Rn)", word: stxp(3, 0, 0, 1, 2, 0) },
    { label: "stlxp w5, w5, w2, [x3] (Rs==Rt, 32-bit)", word: stxp(2, 1, 5, 5, 2, 3) },
    { label: "stlxp w5, w1, w5, [x3] (Rs==Rt2, 32-bit)", word: stxp(2, 1, 5, 1, 5, 3) },
    { label: "stlxp w5, w1, w2, [x5] (Rs==Rn, 32-bit)", word: stxp(2, 1, 5, 1, 2, 5) },
  ];
  for (const ic of invalidCases) {
    const bytes = wordsToBytes([ic.word]);
    const dec = decodeArm64Leaf(bytes);
    assert.equal(dec.ok, false, `${ic.label}: primary decoder must refuse`);
    const ora = decodeArm64WithOracle(bytes);
    assert.equal(ora.ok, false, `${ic.label}: oracle decoder must refuse`);
  }
});
