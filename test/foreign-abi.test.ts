/**
 * Toolchain-free static verification and live Z3/Bitwuzla proof tests for PR 6
 * (`src/foreign/abi.ts`, opt-in `--abi`, `--signature`, `--caller-stack-bytes`,
 * typed caller-stack slot enforcement, and `stack_u64:+<disp>` prover bindings).
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { verifyLeaf, LEAF_PROFILE, FUNC_V2_PROFILE, SIMD_PROFILE, profileById } from "../src/verify/index.ts";
import { LEAF_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import { defaultForeignProveBindings, resolveForeignAbiContext } from "../src/foreign/abi.ts";
import {
  emitArm64ProofVcs,
  emitX64ProofVcs,
  parseAndValidateSpec,
  parseProofHints,
} from "../src/experimental/prove/index.ts";
import { resolveSolver, solveVcBatchWithEvidence } from "../src/experimental/prove/solver.ts";

const CLI_PATH = fileURLToPath(new URL("../src/cli.ts", import.meta.url));

function hexBytes(hex: string): number[] {
  const cleaned = hex.replace(/\s+/g, "");
  assert.equal(cleaned.length % 2, 0, "hex string must have even length");
  const out: number[] = [];
  for (let i = 0; i < cleaned.length; i += 2) {
    out.push(Number.parseInt(cleaned.slice(i, i + 2), 16));
  }
  return out;
}

function arm64Words(words: readonly number[]): number[] {
  const out: number[] = [];
  for (const w of words) {
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

function runCli(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], { encoding: "utf8" });
  return { status: res.status ?? -1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

function withTempDir<T>(fn: (dir: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), "zero-foreign-abi-"));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Builds a minimal valid ELF64 ET_DYN binary containing one STT_FUNC symbol at VA 0x1000. */
function buildMinimalElf64(codeBytes: readonly number[], symbolName: string, machine: "x64" | "arm64"): Uint8Array {
  const eMachine = machine === "x64" ? 62 : 183;
  const codeOff = 0x1000;
  const codeVa = 0x1000;
  const symtabOff = 0x2000;
  const strtabOff = 0x2100;
  const shstrtabOff = 0x2200;
  const shdrOff = 0x2300;
  const totalSize = 0x2600;
  const buf = new Uint8Array(totalSize);
  const dv = new DataView(buf.buffer);

  // ELF header
  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  dv.setUint16(16, 3, true); // ET_DYN
  dv.setUint16(18, eMachine, true);
  dv.setUint32(20, 1, true);
  dv.setBigUint64(24, BigInt(codeVa), true);
  dv.setBigUint64(32, 64n, true); // e_phoff
  dv.setBigUint64(40, BigInt(shdrOff), true); // e_shoff
  dv.setUint16(52, 64, true); // e_ehsize
  dv.setUint16(54, 56, true); // e_phentsize
  dv.setUint16(56, 1, true); // e_phnum
  dv.setUint16(58, 64, true); // e_shentsize
  dv.setUint16(60, 5, true); // e_shnum: null, .text, .symtab, .strtab, .shstrtab
  dv.setUint16(62, 4, true); // e_shstrndx

  // Program header 0: PT_LOAD RX
  const ph = 64;
  dv.setUint32(ph + 0, 1, true); // PT_LOAD
  dv.setUint32(ph + 4, 5, true); // PF_R | PF_X
  dv.setBigUint64(ph + 8, BigInt(codeOff), true);
  dv.setBigUint64(ph + 16, BigInt(codeVa), true);
  dv.setBigUint64(ph + 24, BigInt(codeVa), true);
  dv.setBigUint64(ph + 32, BigInt(Math.max(codeBytes.length, 16)), true);
  dv.setBigUint64(ph + 40, BigInt(Math.max(codeBytes.length, 16)), true);
  dv.setBigUint64(ph + 48, 0x1000n, true);

  // Code bytes
  buf.set(codeBytes, codeOff);

  // .strtab
  const nameBytes = Buffer.from(symbolName + "\0", "utf8");
  buf.set(nameBytes, strtabOff + 1);

  // .symtab (2 entries: STN_UNDEF + symbol)
  const sym1 = symtabOff + 24;
  dv.setUint32(sym1 + 0, 1, true); // st_name
  buf[sym1 + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
  dv.setUint16(sym1 + 6, 1, true); // st_shndx = .text
  dv.setBigUint64(sym1 + 8, BigInt(codeVa), true);
  dv.setBigUint64(sym1 + 16, BigInt(codeBytes.length), true);

  // .shstrtab
  const shNames = "\0.text\0.symtab\0.strtab\0.shstrtab\0";
  buf.set(Buffer.from(shNames, "utf8"), shstrtabOff);

  const writeShdr = (
    idx: number,
    nameOff: number,
    type: number,
    flags: bigint,
    addr: bigint,
    off: bigint,
    size: bigint,
    link: number,
    info: number,
    entsize: bigint,
  ) => {
    const base = shdrOff + idx * 64;
    dv.setUint32(base + 0, nameOff, true);
    dv.setUint32(base + 4, type, true);
    dv.setBigUint64(base + 8, flags, true);
    dv.setBigUint64(base + 16, addr, true);
    dv.setBigUint64(base + 24, off, true);
    dv.setBigUint64(base + 32, size, true);
    dv.setUint32(base + 40, link, true);
    dv.setUint32(base + 44, info, true);
    dv.setBigUint64(base + 48, 8n, true);
    dv.setBigUint64(base + 56, entsize, true);
  };
  writeShdr(1, 1, 1, 6n, BigInt(codeVa), BigInt(codeOff), BigInt(codeBytes.length), 0, 0, 0n);
  writeShdr(2, 7, 2, 0n, 0n, BigInt(symtabOff), 48n, 3, 1, 24n);
  writeShdr(3, 15, 3, 0n, 0n, BigInt(strtabOff), BigInt(nameBytes.length + 2), 0, 0, 0n);
  writeShdr(4, 23, 3, 0n, 0n, BigInt(shstrtabOff), BigInt(shNames.length), 0, 0, 0n);
  return buf;
}

// Go ABIInternal x86-64 `bytes-slice-to-u64` (`rax = buf`, `rbx = len`, `rcx = cap`, returns `rax`):
// Spills `rax` and `rbx` into caller-owned `[rsp + 8]` / `[rsp + 16]`, reloads them into `rdi`/`rsi`,
// clobbers Go caller-saved `rbx` and `r12`, sums bytes in a bounded loop, returns sum in `rax`.
// 0x00: 48 89 44 24 08   mov [rsp+8], rax
// 0x05: 48 89 5c 24 10   mov [rsp+16], rbx
// 0x0a: 48 8b 7c 24 08   mov rdi, [rsp+8]
// 0x0f: 48 8b 74 24 10   mov rsi, [rsp+16]
// 0x14: 31 c0            xor eax, eax
// 0x16: 31 db            xor ebx, ebx       (clobbers rbx: allowed in go-internal!)
// 0x18: 45 31 e4         xor r12d, r12d     (clobbers r12: allowed in go-internal!)
// 0x1b: 48 39 f3         cmp rbx, rsi       (loop header @ 0x1b)
// 0x1e: 73 0d            jae +13            (-> 0x2d)
// 0x20: 0f b6 14 1f      movzx edx, byte ptr [rdi + rbx]
// 0x24: 48 01 d0         add rax, rdx
// 0x27: 48 83 c3 01      add rbx, 1
// 0x2b: eb ee            jmp -18            (-> 0x1b)
// 0x2d: c3               ret
const GO_INTERNAL_X64_BYTES_SUM = hexBytes(
  "48 89 44 24 08 48 89 5c 24 10 48 8b 7c 24 08 48 8b 74 24 10 " +
  "31 c0 31 db 45 31 e4 48 39 f3 73 0d 0f b6 14 1f 48 01 d0 48 83 c3 01 eb ee c3",
);

// Go ABI0 x86-64 `buf-len-to-u64` (`[rsp+8] = buf`, `[rsp+16] = len`, `[rsp+24] = return u64`):
// Also clobbers `r14` (undefined / not preserved in ABI0!).
// 0x00: 48 8b 7c 24 08   mov rdi, [rsp+8]
// 0x05: 48 8b 74 24 10   mov rsi, [rsp+16]
// 0x0a: 45 31 f6         xor r14d, r14d     (clobbers r14: allowed in go-abi0!)
// 0x0d: 31 c0            xor eax, eax
// 0x0f: 31 c9            xor ecx, ecx
// 0x11: 48 39 f1         cmp rcx, rsi       (loop header @ 0x11)
// 0x14: 73 0d            jae +13            (-> 0x23)
// 0x16: 0f b6 14 0f      movzx edx, byte ptr [rdi + rcx]
// 0x1a: 48 01 d0         add rax, rdx
// 0x1d: 48 83 c1 01      add rcx, 1
// 0x21: eb ee            jmp -18            (-> 0x11)
// 0x23: 48 89 44 24 18   mov [rsp+24], rax
// 0x28: c3               ret
const GO_ABI0_X64_BYTES_SUM = hexBytes(
  "48 8b 7c 24 08 48 8b 74 24 10 45 31 f6 31 c0 31 c9 " +
  "48 39 f1 73 0d 0f b6 14 0f 48 01 d0 48 83 c1 01 eb ee 48 89 44 24 18 c3",
);

// Go ABIInternal AArch64 `bytes-slice-to-u64` (`x0 = buf`, `x1 = len`, `x2 = cap`, returns `x0`):
// Spills `x0`/`x1` into `[sp, #8]`/`[sp, #16]`, reloads into `x3`/`x4`, sums bytes, returns in `x0`.
const GO_INTERNAL_ARM64_BYTES_SUM = arm64Words([
  0xf90007e0, // 0x00: str x0, [sp, #8]
  0xf9000be1, // 0x04: str x1, [sp, #16]
  0xf94007e3, // 0x08: ldr x3, [sp, #8]
  0xf9400be4, // 0x0c: ldr x4, [sp, #16]
  0xd2800000, // 0x10: mov x0, #0
  0xd2800005, // 0x14: mov x5, #0
  0xeb0400bf, // 0x18: cmp x5, x4           (loop header @ 0x18)
  0x540000a2, // 0x1c: b.cs +20             (-> 0x30)
  0x38656866, // 0x20: ldrb w6, [x3, x5]
  0x8b060000, // 0x24: add x0, x0, x6
  0x910004a5, // 0x28: add x5, x5, #1
  0x17fffffb, // 0x2c: b -20                (-> 0x18)
  0xd65f03c0, // 0x30: ret
]);

test("foreign ABI: target compatibility and signature validation fail closed", () => {
  const badSysv = resolveForeignAbiContext({
    abi: "sysv",
    target: "linux-aarch64",
    signature: "buf-len-to-u64",
    callerStackBytes: 0,
    profile: LEAF_ARM64_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(badSysv.ok, false);
  assert.equal(badSysv.code, "unsupported-foreign-abi");

  const badAapcs = resolveForeignAbiContext({
    abi: "aapcs64",
    target: "linux-x86_64",
    signature: "buf-len-to-u64",
    callerStackBytes: 0,
    profile: LEAF_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(badAapcs.ok, false);
  assert.equal(badAapcs.code, "unsupported-foreign-abi");

  const badSig = resolveForeignAbiContext({
    abi: "go-internal",
    target: "linux-x86_64",
    signature: "arbitrary-struct-return",
    callerStackBytes: 16,
    profile: LEAF_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(badSig.ok, false);
  assert.equal(badSig.code, "unsupported-foreign-signature");

  const badAlign = resolveForeignAbiContext({
    abi: "go-internal",
    target: "linux-x86_64",
    signature: "u64-to-u64",
    callerStackBytes: 12,
    profile: LEAF_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(badAlign.ok, false);
  assert.equal(badAlign.code, "invalid-caller-stack-bytes");

  const shortAbi0 = resolveForeignAbiContext({
    abi: "go-abi0",
    target: "linux-x86_64",
    signature: "bytes-slice-to-u64",
    callerStackBytes: 16,
    profile: LEAF_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(shortAbi0.ok, false);
  assert.equal(shortAbi0.code, "caller-stack-oob");
});

test("foreign ABI: Go ABIInternal x86-64 verifies spills/clobbers and refuses r14, xmm15, and default .hex", () => {
  const abiRes = resolveForeignAbiContext({
    abi: "go-internal",
    target: "linux-x86_64",
    signature: "bytes-slice-to-u64",
    callerStackBytes: 32,
    profile: LEAF_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(abiRes.ok, true);
  if (!abiRes.ok) return;

  // Positive: Go ABIInternal byte-sum with caller-stack spills and rbx/r12 clobbers passes.
  const okRes = verifyLeaf(GO_INTERNAL_X64_BYTES_SUM, LEAF_PROFILE, null, null, null, "bytes", null, null, abiRes.verifyCtx);
  assert.equal(okRes.ok, true, okRes.message);

  // Default `.hex` behavior is untouched: verifying the same bytes without `--abi` refuses them.
  const defaultRes = verifyLeaf(GO_INTERNAL_X64_BYTES_SUM, LEAF_PROFILE);
  assert.equal(defaultRes.ok, false);

  // Negative: clobbering Go `g` register (`r14`) fails closed.
  const clobberR14 = hexBytes("45 31 f6 c3"); // xor r14d, r14d; ret
  const badR14 = verifyLeaf(clobberR14, LEAF_PROFILE, null, null, null, "bytes", null, null, abiRes.verifyCtx);
  assert.equal(badR14.ok, false);
  assert.equal(badR14.code, "stack-imbalance");

  // Negative: dirtying `xmm15` without self-zeroing fails closed under go-internal (`abi-violation`).
  const abiSimd = resolveForeignAbiContext({
    abi: "go-internal",
    target: "linux-x86_64",
    signature: "u64-to-u64",
    callerStackBytes: 0,
    profile: SIMD_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(abiSimd.ok, true);
  if (!abiSimd.ok) return;

  const dirtyXmm15 = hexBytes("f2 44 0f 10 f8 c3"); // movsd xmm15, xmm0; ret
  const badXmm15 = verifyLeaf(dirtyXmm15, SIMD_PROFILE, null, null, null, "bytes", null, null, abiSimd.verifyCtx);
  assert.equal(badXmm15.ok, false);
  assert.equal(badXmm15.code, "abi-violation");

  // Positive: dirtying `xmm15` then self-zeroing with `xorpd xmm15, xmm15` passes.
  const cleanXmm15 = hexBytes("f2 44 0f 10 f8 66 45 0f 57 ff c3"); // movsd xmm15, xmm0; xorpd xmm15, xmm15; ret
  const okXmm15 = verifyLeaf(cleanXmm15, SIMD_PROFILE, null, null, null, "bytes", null, null, abiSimd.verifyCtx);
  assert.equal(okXmm15.ok, true, okXmm15.message);

  // Negative: unresolved call (e.g. `runtime.morestack_noctxt` stack-growth check) fails closed.
  const morestackCall = hexBytes("e8 10 00 00 00 c3"); // call +16; ret
  const badCall = verifyLeaf(morestackCall, LEAF_PROFILE, null, null, null, "bytes", null, null, abiRes.verifyCtx);
  assert.equal(badCall.ok, false);
});

test("foreign ABI: caller-stack soundness codes (return-address-overlap, caller-stack-oob, uninitialized-caller-slot, ro_init)", () => {
  const goAbi = resolveForeignAbiContext({
    abi: "go-internal",
    target: "linux-x86_64",
    signature: "u64-to-u64",
    callerStackBytes: 16, // [8, 24)
    profile: LEAF_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(goAbi.ok, true);
  if (!goAbi.ok) return;

  // 1. Return address overlap at [rsp + 0] (unwaivable even with waiver window!)
  const touchRetAddr = hexBytes("48 89 04 24 c3"); // mov [rsp], rax; ret
  const rRet = verifyLeaf(
    touchRetAddr,
    LEAF_PROFILE,
    null,
    null,
    null,
    "bytes",
    [{ start: 0, end: 4, exceptionId: "waiver-test" }],
    null,
    goAbi.verifyCtx,
  );
  assert.equal(rRet.ok, false);
  assert.equal(rRet.code, "return-address-overlap");

  // 2. Straddling local frame into [entry_sp + 0..3] (`sub rsp, 16; mov [rsp + 12], rax; add rsp, 16; ret`)
  const goAbiV2 = resolveForeignAbiContext({
    abi: "go-internal",
    target: "linux-x86_64",
    signature: "u64-to-u64",
    callerStackBytes: 16,
    profile: FUNC_V2_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(goAbiV2.ok, true);
  if (!goAbiV2.ok) return;
  const straddleRet = hexBytes("48 83 ec 10 48 89 44 24 0c 48 83 c4 10 c3");
  const rStraddle = verifyLeaf(straddleRet, FUNC_V2_PROFILE, null, null, null, "bytes", null, null, goAbiV2.verifyCtx);
  assert.equal(rStraddle.ok, false);
  assert.equal(rStraddle.code, "return-address-overlap");

  // 3. Out-of-bounds caller stack `[rsp + 24]` beyond 16-byte window [8, 24)
  const oobWrite = hexBytes("48 89 44 24 18 c3"); // mov [rsp+24], rax; ret
  const rOob = verifyLeaf(oobWrite, LEAF_PROFILE, null, null, null, "bytes", null, null, goAbi.verifyCtx);
  assert.equal(rOob.ok, false);
  assert.equal(rOob.code, "caller-stack-oob");

  // 4. Uninitialized read of `rw_uninit` caller spill slot before write
  const uninitRead = hexBytes("48 8b 44 24 08 c3"); // mov rax, [rsp+8]; ret
  const rUninit = verifyLeaf(uninitRead, LEAF_PROFILE, null, null, null, "bytes", null, null, goAbi.verifyCtx);
  assert.equal(rUninit.ok, false);
  assert.equal(rUninit.code, "uninitialized-caller-slot");

  // 5. Conditional write on only ONE branch then read at join point (must-init join!)
  // 0x00: test rax, rax; jz +5 (skip mov [rsp+8], rax); mov [rsp+8], rax; mov rax, [rsp+8]; ret
  const branchUninit = hexBytes("48 85 c0 74 05 48 89 44 24 08 48 8b 44 24 08 c3");
  const rBranch = verifyLeaf(branchUninit, LEAF_PROFILE, null, null, null, "bytes", null, null, goAbi.verifyCtx);
  assert.equal(rBranch.ok, false);
  assert.equal(rBranch.code, "uninitialized-caller-slot");

  // 6. SysV `ro_init` caller stack arg: read allowed, write refused
  const sysvAbi = resolveForeignAbiContext({
    abi: "sysv",
    target: "linux-x86_64",
    signature: "u64-to-u64",
    callerStackBytes: 16,
    profile: LEAF_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(sysvAbi.ok, true);
  if (!sysvAbi.ok) return;

  const sysvReadOk = verifyLeaf(hexBytes("48 8b 44 24 08 c3"), LEAF_PROFILE, null, null, null, "bytes", null, null, sysvAbi.verifyCtx);
  assert.equal(sysvReadOk.ok, true, sysvReadOk.message);
  const sysvWriteBad = verifyLeaf(hexBytes("48 89 44 24 08 c3"), LEAF_PROFILE, null, null, null, "bytes", null, null, sysvAbi.verifyCtx);
  assert.equal(sysvWriteBad.ok, false);
  assert.equal(sysvWriteBad.code, "illegal-memory-access");
});

test("foreign ABI: Go ABI0 x86-64 and AArch64 (aapcs64 + go-internal) verify cleanly", () => {
  // Go ABI0 x86-64
  const abi0 = resolveForeignAbiContext({
    abi: "go-abi0",
    target: "linux-x86_64",
    signature: "buf-len-to-u64",
    callerStackBytes: 24, // [8,16)=buf ro, [16,24)=len ro, [24,32)=ret rw_uninit
    profile: LEAF_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(abi0.ok, true);
  if (!abi0.ok) return;

  const okAbi0 = verifyLeaf(GO_ABI0_X64_BYTES_SUM, LEAF_PROFILE, null, null, null, "bytes", null, null, abi0.verifyCtx);
  assert.equal(okAbi0.ok, true, okAbi0.message);

  // Negative: Go ABI0 writing into read-only arg slot [rsp+8]
  const badAbi0Write = verifyLeaf(hexBytes("48 89 44 24 08 c3"), LEAF_PROFILE, null, null, null, "bytes", null, null, abi0.verifyCtx);
  assert.equal(badAbi0Write.ok, false);
  assert.equal(badAbi0Write.code, "illegal-memory-access");

  // AArch64 `aapcs64` (`forbiddenPrefixBytes = 0`): reading `[sp, #0]` allowed, writing refused, `[sp, #16]` OOB
  const aapcs = resolveForeignAbiContext({
    abi: "aapcs64",
    target: "linux-aarch64",
    signature: "u64-to-u64",
    callerStackBytes: 16,
    profile: LEAF_ARM64_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(aapcs.ok, true);
  if (!aapcs.ok) return;

  const armReadSp0 = arm64Words([0xf94003e0, 0xd65f03c0]); // ldr x0, [sp, #0]; ret
  const armWriteSp0 = arm64Words([0xf90003e0, 0xd65f03c0]); // str x0, [sp, #0]; ret
  const armReadSp16 = arm64Words([0xf9400be0, 0xd65f03c0]); // ldr x0, [sp, #16]; ret
  assert.equal(verifyLeaf(armReadSp0, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, null, aapcs.verifyCtx).ok, true);
  assert.equal(verifyLeaf(armWriteSp0, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, null, aapcs.verifyCtx).code, "illegal-memory-access");
  assert.equal(verifyLeaf(armReadSp16, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, null, aapcs.verifyCtx).code, "caller-stack-oob");

  // AArch64 `go-internal` (`forbiddenPrefixBytes = 8`, preserved `x18, x28, x29`)
  const goArm = resolveForeignAbiContext({
    abi: "go-internal",
    target: "linux-aarch64",
    signature: "bytes-slice-to-u64",
    callerStackBytes: 24,
    profile: LEAF_ARM64_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(goArm.ok, true);
  if (!goArm.ok) return;

  const okGoArm = verifyLeaf(GO_INTERNAL_ARM64_BYTES_SUM, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, null, goArm.verifyCtx);
  assert.equal(okGoArm.ok, true, okGoArm.message);

  // Negative: touching `[sp, #0]` (saved caller LR) under Go arm64 refuses with `return-address-overlap`
  const badGoArmLr = verifyLeaf(armWriteSp0, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, null, goArm.verifyCtx);
  assert.equal(badGoArmLr.ok, false);
  assert.equal(badGoArmLr.code, "return-address-overlap");

  // Negative: clobbering `x28` (`g` register) under Go arm64 refuses with `stack-imbalance`
  const clobberX28 = arm64Words([0xd280001c, 0xd65f03c0]); // mov x28, #0; ret
  const badX28 = verifyLeaf(clobberX28, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, null, goArm.verifyCtx);
  assert.equal(badX28.ok, false);
  assert.equal(badX28.code, "stack-imbalance");
});

test("foreign ABI: live Z3/Bitwuzla proofs for Go ABIInternal (x86-64 + AArch64), Go ABI0, and CLI subject digest", () => {
  const z3Info = resolveSolver("z3");
  const bwInfo = resolveSolver("bitwuzla");
  if (process.env.ZERO_REQUIRE_Z3 === "1") {
    assert.equal(z3Info.ok, true, "ZERO_REQUIRE_Z3=1 requires z3 on PATH");
  }
  if (!z3Info.ok && !bwInfo.ok) {
    return;
  }
  const solver = z3Info.ok ? "z3" : "bitwuzla";

  const bytesSumSpecText = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [
      { name: "buf", kind: "ptr", access: "read", span_param: "len" },
      { name: "len", kind: "int", sort: "u64" },
      { name: "cap", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "r", sort: "u64" }],
    folds: [
      {
        name: "sum_b",
        elem: "u8",
        ptr: "buf",
        count: "len",
        init: { op: "lit", sort: "u64", v: "0" },
        step: { op: "add", a: { op: "acc" }, b: { op: "zext", target: "u64", x: { op: "elem" } } },
      },
    ],
    requires: [{ op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: "65536" } }],
    ensures: [
      {
        op: "eq",
        a: { op: "result", name: "r" },
        b: { op: "fold_at", name: "sum_b", index: { op: "param", name: "len" } },
      },
    ],
  });

  // 1. CLI end-to-end: `verify-leaf` + `--experimental=prove prove` over ELF with Go ABIInternal x86-64
  withTempDir((dir) => {
    const elfPath = join(dir, "go-internal-x64.elf");
    const elfNoSpillPath = join(dir, "go-internal-x64-nospill.elf");
    const specPath = join(dir, "sum.spec.json");
    const hintsPath = join(dir, "sum.proof.json");
    const hintsNoSpillPath = join(dir, "sum-nospill.proof.json");
    const goInternalX64NoSpill = hexBytes(
      "48 89 c7 48 89 de 31 c0 31 db 45 31 e4 48 39 f3 73 0d 0f b6 14 1f 48 01 d0 48 83 c3 01 eb ee c3",
    );
    writeFileSync(elfPath, buildMinimalElf64(GO_INTERNAL_X64_BYTES_SUM, "pkg.SumBytes", "x64"));
    writeFileSync(elfNoSpillPath, buildMinimalElf64(goInternalX64NoSpill, "pkg.SumBytes", "x64"));
    writeFileSync(specPath, bytesSumSpecText);
    writeFileSync(
      hintsPath,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { buf: "rax", len: "rbx", cap: "rcx" },
        ret_bindings: { r: "rax" },
        invariants: [
          {
            offset: 0x1b,
            expr: {
              op: "and",
              args: [
                { op: "mem_unchanged_all" },
                { op: "eq", a: { op: "reg", name: "rdi" }, b: { op: "param", name: "buf" } },
                { op: "eq", a: { op: "reg", name: "rsi" }, b: { op: "param", name: "len" } },
                { op: "ule", a: { op: "reg", name: "rbx" }, b: { op: "param", name: "len" } },
                { op: "eq", a: { op: "reg", name: "rax" }, b: { op: "fold_at", name: "sum_b", index: { op: "reg", name: "rbx" } } },
              ],
            },
            ranking: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "rbx" } },
          },
        ],
      }),
    );
    writeFileSync(
      hintsNoSpillPath,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        auto_frame: true,
        reg_bindings: { buf: "rax", len: "rbx", cap: "rcx" },
        ret_bindings: { r: "rax" },
        invariants: [
          {
            offset: 0x0d,
            expr: {
              op: "and",
              args: [
                { op: "mem_unchanged_all" },
                { op: "eq", a: { op: "reg", name: "rdi" }, b: { op: "param", name: "buf" } },
                { op: "eq", a: { op: "reg", name: "rsi" }, b: { op: "param", name: "len" } },
                { op: "ule", a: { op: "reg", name: "rbx" }, b: { op: "param", name: "len" } },
                { op: "eq", a: { op: "reg", name: "rax" }, b: { op: "fold_at", name: "sum_b", index: { op: "reg", name: "rbx" } } },
              ],
            },
            ranking: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "rbx" } },
          },
        ],
      }),
    );

    const v1 = runCli([
      "verify-leaf",
      "--elf", elfPath,
      "--symbol", "pkg.SumBytes",
      "--abi", "go-internal",
      "--signature", "bytes-slice-to-u64",
      "--caller-stack-bytes", "32",
    ]);
    assert.equal(v1.status, 0, v1.stderr || v1.stdout);
    const v1Json = JSON.parse(v1.stdout);
    assert.equal(v1Json.ok, true);
    assert.equal(v1Json.elf_symbol.abi_id, "go-internal");
    assert.equal(v1Json.elf_symbol.signature_id, "bytes-slice-to-u64");
    assert.equal(v1Json.elf_symbol.caller_stack_bytes, 32);

    // Changing `--caller-stack-bytes` MUST change `verification_subject_digest`.
    const v2 = runCli([
      "verify-leaf",
      "--elf", elfPath,
      "--symbol", "pkg.SumBytes",
      "--abi", "go-internal",
      "--signature", "bytes-slice-to-u64",
      "--caller-stack-bytes", "64",
    ]);
    assert.equal(v2.status, 0, v2.stderr || v2.stdout);
    const v2Json = JSON.parse(v2.stdout);
    assert.notEqual(v1Json.elf_symbol.verification_subject_digest, v2Json.elf_symbol.verification_subject_digest);

    // Spilling into the caller stack window before reading `buf` must REFUTE without a disjointness precondition
    // (because `buf` may alias `[rsp+8, rsp+40)` in the shared memory model).
    const aliasRefuted = runCli([
      "--experimental=prove",
      "prove",
      "--elf", elfPath,
      "--symbol", "pkg.SumBytes",
      "--abi", "go-internal",
      "--signature", "bytes-slice-to-u64",
      "--caller-stack-bytes", "32",
      "--spec", specPath,
      "--hints", hintsPath,
      "--no-cache",
      "--solver", solver,
    ]);
    assert.equal(aliasRefuted.status, 1, aliasRefuted.stderr || aliasRefuted.stdout);
    assert.equal(JSON.parse(aliasRefuted.stdout).verdict, "REFUTED");

    // Live proof via CLI on non-aliasing Go ABIInternal byte-sum (clobbers rbx/r12)
    const proveRes = runCli([
      "--experimental=prove",
      "prove",
      "--elf", elfNoSpillPath,
      "--symbol", "pkg.SumBytes",
      "--abi", "go-internal",
      "--signature", "bytes-slice-to-u64",
      "--caller-stack-bytes", "32",
      "--spec", specPath,
      "--hints", hintsNoSpillPath,
      "--solver", solver,
    ]);
    assert.equal(proveRes.status, 0, proveRes.stderr || proveRes.stdout);
    const proveJson = JSON.parse(proveRes.stdout);
    assert.equal(proveJson.ok, true);
    assert.equal(proveJson.verdict, "PROVED");
    assert.equal(proveJson.elf_symbol.abi_id, "go-internal");
    assert.equal(proveJson.elf_symbol.caller_stack_bytes, 32);
  });

  // 2. Live proof of Go ABI0 x86-64 using `stack_u64:+8`, `stack_u64:+16`, and return `stack_u64:+24`
  const abi0SpecText = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [
      { name: "buf", kind: "ptr", access: "read", span_param: "len" },
      { name: "len", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "r", sort: "u64" }],
    folds: [
      {
        name: "sum_b",
        elem: "u8",
        ptr: "buf",
        count: "len",
        init: { op: "lit", sort: "u64", v: "0" },
        step: { op: "add", a: { op: "acc" }, b: { op: "zext", target: "u64", x: { op: "elem" } } },
      },
    ],
    requires: [{ op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: "65536" } }],
    ensures: [
      {
        op: "eq",
        a: { op: "result", name: "r" },
        b: { op: "fold_at", name: "sum_b", index: { op: "param", name: "len" } },
      },
    ],
  });
  const abi0Spec = parseAndValidateSpec(abi0SpecText, null);
  assert.equal(abi0Spec.ok, true);
  if (!abi0Spec.ok) return;
  const abi0Hints = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      auto_frame: true,
      reg_bindings: { buf: "stack_u64:+8", len: "stack_u64:+16" },
      ret_bindings: { r: "stack_u64:+24" },
      invariants: [
        {
          offset: 0x11,
          expr: {
            op: "and",
            args: [
              { op: "mem_unchanged_all" },
              { op: "eq", a: { op: "reg", name: "rdi" }, b: { op: "param", name: "buf" } },
              { op: "eq", a: { op: "reg", name: "rsi" }, b: { op: "param", name: "len" } },
              { op: "ule", a: { op: "reg", name: "rcx" }, b: { op: "param", name: "len" } },
              { op: "eq", a: { op: "reg", name: "rax" }, b: { op: "fold_at", name: "sum_b", index: { op: "reg", name: "rcx" } } },
            ],
          },
          ranking: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "rcx" } },
        },
      ],
    }),
    abi0Spec.spec,
  );
  assert.equal(abi0Hints.ok, true);
  if (!abi0Hints.ok) return;

  const abi0Vcs = emitX64ProofVcs(
    GO_ABI0_X64_BYTES_SUM,
    abi0Spec.spec,
    abi0Hints.hints,
    false,
    false,
    [],
    { forbiddenPrefixBytes: 8, windowBytes: 24, writable: true },
  );
  assert.equal(abi0Vcs.ok, true, abi0Vcs.ok ? "" : abi0Vcs.message);
  if (!abi0Vcs.ok) return;
  const abi0Solved = solveVcBatchWithEvidence({ vcs: abi0Vcs.vcs, solver, timeoutMs: 15000, evidenceSink: [] });
  assert.equal(abi0Solved.verdict, "PROVED");

  // 3. Live proof of Go ABIInternal AArch64 (`x0 = buf`, `x1 = len`, `x2 = cap`):
  //    Spilling into `[sp, #8]`/`[sp, #16]` before summing `buf` refutes when `buf` may alias the
  //    caller window, while the register-only Go ABIInternal byte-sum proves cleanly.
  const armSpec = parseAndValidateSpec(bytesSumSpecText, null);
  assert.equal(armSpec.ok, true);
  if (!armSpec.ok) return;
  const armSpillHints = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-aarch64",
      reg_bindings: { buf: "x0", len: "x1", cap: "x2" },
      ret_bindings: { r: "x0" },
      invariants: [
        {
          offset: 0x18,
          expr: {
            op: "and",
            args: [
              { op: "mem_unchanged_all" },
              { op: "eq", a: { op: "reg", name: "x3" }, b: { op: "param", name: "buf" } },
              { op: "eq", a: { op: "reg", name: "x4" }, b: { op: "param", name: "len" } },
              { op: "ule", a: { op: "reg", name: "x5" }, b: { op: "param", name: "len" } },
              { op: "eq", a: { op: "reg", name: "x0" }, b: { op: "fold_at", name: "sum_b", index: { op: "reg", name: "x5" } } },
            ],
          },
          ranking: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "x5" } },
        },
      ],
    }),
    armSpec.spec,
  );
  assert.equal(armSpillHints.ok, true);
  if (!armSpillHints.ok) return;
  const armSpillVcs = emitArm64ProofVcs(
    GO_INTERNAL_ARM64_BYTES_SUM,
    armSpec.spec,
    armSpillHints.hints,
    false,
    false,
    [],
    { forbiddenPrefixBytes: 8, windowBytes: 24, writable: true },
  );
  assert.equal(armSpillVcs.ok, true, armSpillVcs.ok ? "" : armSpillVcs.message);
  if (!armSpillVcs.ok) return;
  const armSpillSolved = solveVcBatchWithEvidence({ vcs: armSpillVcs.vcs, solver, timeoutMs: 15000, evidenceSink: [] });
  assert.equal(armSpillSolved.verdict, "REFUTED");

  const goInternalArm64NoSpill = arm64Words([
    0xaa0003e3, // 0x00: mov x3, x0
    0xaa0103e4, // 0x04: mov x4, x1
    0xd2800000, // 0x08: mov x0, #0
    0xd2800005, // 0x0c: mov x5, #0
    0xeb0400bf, // 0x10: cmp x5, x4
    0x540000a2, // 0x14: b.cs +20 (-> 0x28)
    0x38656866, // 0x18: ldrb w6, [x3, x5]
    0x8b060000, // 0x1c: add x0, x0, x6
    0x910004a5, // 0x20: add x5, x5, #1
    0x17fffffb, // 0x24: b -20 (-> 0x10)
    0xd65f03c0, // 0x28: ret
  ]);
  const armHints = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-aarch64",
      auto_frame: true,
      reg_bindings: { buf: "x0", len: "x1", cap: "x2" },
      ret_bindings: { r: "x0" },
      invariants: [
        {
          offset: 0x10,
          expr: {
            op: "and",
            args: [
              { op: "mem_unchanged_all" },
              { op: "eq", a: { op: "reg", name: "x3" }, b: { op: "param", name: "buf" } },
              { op: "eq", a: { op: "reg", name: "x4" }, b: { op: "param", name: "len" } },
              { op: "ule", a: { op: "reg", name: "x5" }, b: { op: "param", name: "len" } },
              { op: "eq", a: { op: "reg", name: "x0" }, b: { op: "fold_at", name: "sum_b", index: { op: "reg", name: "x5" } } },
            ],
          },
          ranking: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "x5" } },
        },
      ],
    }),
    armSpec.spec,
  );
  assert.equal(armHints.ok, true);
  if (!armHints.ok) return;

  const armVcs = emitArm64ProofVcs(
    goInternalArm64NoSpill,
    armSpec.spec,
    armHints.hints,
    false,
    false,
    [],
    { forbiddenPrefixBytes: 8, windowBytes: 24, writable: true },
  );
  assert.equal(armVcs.ok, true, armVcs.ok ? "" : armVcs.message);
  if (!armVcs.ok) return;
  const armSolved = solveVcBatchWithEvidence({ vcs: armVcs.vcs, solver, timeoutMs: 15000, evidenceSink: [] });
  assert.equal(armSolved.verdict, "PROVED");

  // 4. Negative mutation check: corrupting `add rax, rdx` -> `sub rax, rdx` (48 29 d0) fails proof
  const mutated = GO_ABI0_X64_BYTES_SUM.slice();
  mutated[0x1b] = 0x29; // sub rax, rdx
  const mutVcs = emitX64ProofVcs(
    mutated,
    abi0Spec.spec,
    abi0Hints.hints,
    false,
    false,
    [],
    { forbiddenPrefixBytes: 8, windowBytes: 24, writable: true },
  );
  assert.equal(mutVcs.ok, true);
  if (!mutVcs.ok) return;
  const mutSolved = solveVcBatchWithEvidence({ vcs: mutVcs.vcs, solver, timeoutMs: 15000, evidenceSink: [] });
  assert.notEqual(mutSolved.verdict, "PROVED");
});

test("foreign ABI security regressions: caller-slot walk sync, loop widening xmm15 preservation, and ymm15/zmm15 aliases", () => {
  // 1. Stale pointer affine walk across caller-stack spill + counter mutation must fail closed.
  //    `cmp rbx, 1; jb ret; mov [rsp+8], rax; mov rbx, 256; mov rdi, [rsp+8]; movzx eax, byte ptr [rdi+0x7f]; ret`
  //    Without syncing walks inside `frame.callerSlots`, `rdi` keeps stale `off + rbx == L` and
  //    falsely proves `[rdi + 0x7f]` in-bounds on a 1-byte buffer.
  const goSliceAbi = resolveForeignAbiContext({
    abi: "go-internal",
    target: "linux-x86_64",
    signature: "bytes-slice-to-u64",
    callerStackBytes: 16,
    profile: LEAF_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(goSliceAbi.ok, true);
  if (!goSliceAbi.ok) return;
  const staleWalkBytes = hexBytes(
    "48 83 fb 01 72 15 48 89 44 24 08 48 c7 c3 00 01 00 00 48 8b 7c 24 08 0f b6 47 7f c3",
  );
  const rStale = verifyLeaf(
    staleWalkBytes,
    LEAF_PROFILE,
    null,
    null,
    null,
    "bytes",
    null,
    null,
    goSliceAbi.verifyCtx,
  );
  assert.equal(rStale.ok, false);
  assert.equal(rStale.code, "illegal-memory-access");

  // 2. Loop widening must carry `xmm15Dirty` and fail closed when `xmm15` is dirtied inside a loop.
  //    `xor ecx, ecx; loop: add rcx, 1; cmp rcx, 5; jae exit; movsd xmm15, xmm0; jmp loop; exit: ret`
  const goSimdAbi = resolveForeignAbiContext({
    abi: "go-internal",
    target: "linux-x86_64",
    signature: "bytes-slice-to-u64",
    callerStackBytes: 0,
    profile: SIMD_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(goSimdAbi.ok, true);
  if (!goSimdAbi.ok) return;
  const widenDirtyXmm15 = hexBytes("31 c9 48 83 c1 01 48 83 f9 05 73 07 f2 44 0f 10 f8 eb ef c3");
  const rWiden = verifyLeaf(
    widenDirtyXmm15,
    SIMD_PROFILE,
    null,
    null,
    null,
    "bytes",
    null,
    null,
    goSimdAbi.verifyCtx,
  );
  assert.equal(rWiden.ok, false);
  assert.equal(rWiden.code, "abi-violation");

  // Positive control: loop that never dirties `xmm15` still passes after widening.
  const widenCleanXmm15 = hexBytes("31 c9 48 83 c1 01 48 83 f9 05 73 02 eb f4 c3");
  const rWidenOk = verifyLeaf(
    widenCleanXmm15,
    SIMD_PROFILE,
    null,
    null,
    null,
    "bytes",
    null,
    null,
    goSimdAbi.verifyCtx,
  );
  assert.equal(rWidenOk.ok, true, rWidenOk.message);

  // 3. VEX/EVEX writes to `ymm15` and `zmm15` alias `xmm15` and must fail closed unless zeroed before return.
  const avx2 = profileById("zerolang-avx2-v1");
  const avx512 = profileById("zerolang-avx512-v1");
  assert.ok(avx2 !== null && avx512 !== null);

  const goAvx2 = resolveForeignAbiContext({
    abi: "go-internal",
    target: "linux-x86_64",
    signature: "u64-to-u64",
    callerStackBytes: 0,
    profile: avx2,
    hasExplicitContract: false,
  });
  assert.equal(goAvx2.ok, true);
  if (!goAvx2.ok) return;

  // `vpaddb ymm15, ymm0, ymm1; ret`
  const dirtyYmm15 = hexBytes("c5 7d fc f9 c3");
  const rYmm15 = verifyLeaf(dirtyYmm15, avx2, null, null, null, "bytes", null, null, goAvx2.verifyCtx);
  assert.equal(rYmm15.ok, false);
  assert.equal(rYmm15.code, "abi-violation");

  // Positive control: `vpaddb ymm15, ymm0, ymm1; vpxor xmm15, xmm15, xmm15; ret` re-zeroes xmm15 cleanly.
  const cleanYmm15 = hexBytes("c5 7d fc f9 c4 41 01 ef ff c3");
  const rYmm15Clean = verifyLeaf(cleanYmm15, avx2, null, null, null, "bytes", null, null, goAvx2.verifyCtx);
  assert.equal(rYmm15Clean.ok, true, rYmm15Clean.message);

  const goAvx512 = resolveForeignAbiContext({
    abi: "go-internal",
    target: "linux-x86_64",
    signature: "u64-to-u64",
    callerStackBytes: 0,
    profile: avx512,
    hasExplicitContract: false,
  });
  assert.equal(goAvx512.ok, true);
  if (!goAvx512.ok) return;

  // `vpaddb zmm15, zmm0, zmm1; ret`
  const dirtyZmm15 = hexBytes("62 71 7d 48 fc f9 c3");
  const rZmm15 = verifyLeaf(dirtyZmm15, avx512, null, null, null, "bytes", null, null, goAvx512.verifyCtx);
  assert.equal(rZmm15.ok, false);
  assert.equal(rZmm15.code, "abi-violation");
});

test("foreign ABI security regression: AArch64 x30/LR preservation always applies across all foreign ABIs", () => {
  // `mov x30, x0; ret` — clobbers link register without restoring it, allowing return outside the verified CFG.
  const clobberX30 = arm64Words([0xaa0003fe, 0xd65f03c0]);

  for (const cfg of [
    { abi: "zerolang-leaf-v1", callerStackBytes: 0 },
    { abi: "aapcs64", callerStackBytes: 0 },
    { abi: "go-internal", callerStackBytes: 0 },
    { abi: "go-abi0", callerStackBytes: 16 },
  ]) {
    const res = resolveForeignAbiContext({
      abi: cfg.abi,
      target: "linux-aarch64",
      signature: "u64-to-u64",
      callerStackBytes: cfg.callerStackBytes,
      profile: LEAF_ARM64_PROFILE,
      hasExplicitContract: false,
    });
    assert.equal(res.ok, true, `expected ${cfg.abi} to resolve`);
    if (!res.ok) continue;
    assert.ok(
      res.spec.preservedRegs.includes("x30"),
      `foreign ABI ${cfg.abi} on linux-aarch64 must preserve x30`,
    );
    const v = verifyLeaf(clobberX30, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, null, res.verifyCtx);
    assert.equal(v.ok, false, `clobbering x30 under ${cfg.abi} must fail closed`);
    assert.equal(v.code, "stack-imbalance");
  }

  // Defense-in-depth: even a synthetic ForeignAbiVerifyContext omitting x30 must merge default LR preservation.
  const syntheticCtx = {
    abiId: "aapcs64",
    target: "linux-aarch64" as const,
    signatureId: "u64-to-u64",
    preservedRegs: ["x29"],
    entryStackResidue: "mod16_0" as const,
    requireXmm15ZeroAtRet: false,
    callerStack: null,
  };
  const vSynth = verifyLeaf(clobberX30, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, null, syntheticCtx);
  assert.equal(vSynth.ok, false, "synthetic abiCtx omitting x30 must still enforce x30 preservation");
  assert.equal(vSynth.code, "stack-imbalance");

  // Positive control: saving x30 to the local frame, modifying it, and restoring it before ret still verifies.
  // `sub sp, sp, #16; str x30, [sp]; mov x30, x0; ldr x30, [sp]; add sp, sp, #16; ret`
  const saveRestoreX30 = arm64Words([
    0xd10043ff,
    0xf90003fe,
    0xaa0003fe,
    0xf94003fe,
    0x910043ff,
    0xd65f03c0,
  ]);
  for (const abi of ["aapcs64", "go-internal"] as const) {
    const res = resolveForeignAbiContext({
      abi,
      target: "linux-aarch64",
      signature: "u64-to-u64",
      callerStackBytes: 0,
      profile: LEAF_ARM64_PROFILE,
      hasExplicitContract: false,
    });
    assert.equal(res.ok, true);
    if (!res.ok) continue;
    const vOk = verifyLeaf(saveRestoreX30, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, null, res.verifyCtx);
    assert.equal(vOk.ok, true, `${abi} save/restore of x30 failed: ${vOk.ok ? "" : vOk.message}`);
  }
});

test("foreign ABI security regression: proof defaults bind by position and never silently fall back to System V on renamed params", () => {
  const z3Info = resolveSolver("z3");
  const bwInfo = resolveSolver("bitwuzla");
  if (process.env.ZERO_REQUIRE_Z3 === "1") {
    assert.equal(z3Info.ok, true, "ZERO_REQUIRE_Z3=1 requires z3 on PATH");
  }
  if (!z3Info.ok && !bwInfo.ok) {
    return;
  }
  const solver = z3Info.ok ? "z3" : "bitwuzla";

  // Go ABIInternal x86-64 u64-to-u64: arg 0 is `rax`, return is `rax`.
  // `add rax, 1; ret`
  const goAddOne = hexBytes("48 83 c0 01 c3");
  // Wrong (SysV) routine: reads `rdi` instead of Go ABIInternal `rax`.
  // `mov rax, rdi; add rax, 1; ret`
  const sysvAddOne = hexBytes("48 89 f8 48 83 c0 01 c3");

  // Spec uses renamed parameter `n` (not `x`) and renamed return `out`.
  const renamedSpecText = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [{ name: "n", kind: "int", sort: "u64" }],
    returns: [{ name: "out", sort: "u64" }],
    requires: [],
    ensures: [
      {
        op: "eq",
        a: { op: "result", name: "out" },
        b: { op: "add", a: { op: "param", name: "n" }, b: { op: "lit", sort: "u64", v: "1" } },
      },
    ],
  });

  // Spec with an extra unbound parameter beyond `u64-to-u64` (1 positional input).
  const extraParamSpecText = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [
      { name: "n", kind: "int", sort: "u64" },
      { name: "extra", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "out", sort: "u64" }],
    requires: [],
    ensures: [
      {
        op: "eq",
        a: { op: "result", name: "out" },
        b: { op: "add", a: { op: "param", name: "n" }, b: { op: "lit", sort: "u64", v: "1" } },
      },
    ],
  });

  withTempDir((dir) => {
    const goElf = join(dir, "go-add1.elf");
    const sysvElf = join(dir, "sysv-add1.elf");
    const renamedSpecPath = join(dir, "renamed.spec.json");
    const extraSpecPath = join(dir, "extra.spec.json");
    writeFileSync(goElf, buildMinimalElf64(goAddOne, "pkg.AddOne", "x64"));
    writeFileSync(sysvElf, buildMinimalElf64(sysvAddOne, "pkg.SysvAddOne", "x64"));
    writeFileSync(renamedSpecPath, renamedSpecText);
    writeFileSync(extraSpecPath, extraParamSpecText);

    // 1. Valid Go ABIInternal routine MUST prove with renamed param `n` (no --hints).
    const okRes = runCli([
      "--experimental=prove",
      "prove",
      "--elf", goElf,
      "--symbol", "pkg.AddOne",
      "--abi", "go-internal",
      "--signature", "u64-to-u64",
      "--spec", renamedSpecPath,
      "--solver", solver,
    ]);
    assert.equal(okRes.status, 0, okRes.stderr || okRes.stdout);
    const okJson = JSON.parse(okRes.stdout);
    assert.equal(okJson.ok, true);
    assert.equal(okJson.verdict, "PROVED");

    // 2. SysV routine (`rdi + 1`) MUST NOT prove under `--abi go-internal` when param is renamed to `n`.
    const badRes = runCli([
      "--experimental=prove",
      "prove",
      "--elf", sysvElf,
      "--symbol", "pkg.SysvAddOne",
      "--abi", "go-internal",
      "--signature", "u64-to-u64",
      "--spec", renamedSpecPath,
      "--solver", solver,
    ]);
    assert.notEqual(badRes.status, 0, "SysV routine must not verify as Go ABIInternal on renamed param");
    const badJson = JSON.parse(badRes.stdout);
    assert.notEqual(badJson.verdict, "PROVED");

    // 3. Extra unbound parameter beyond signature arity MUST refuse rather than fall back to System V `rsi`.
    const extraRes = runCli([
      "--experimental=prove",
      "prove",
      "--elf", goElf,
      "--symbol", "pkg.AddOne",
      "--abi", "go-internal",
      "--signature", "u64-to-u64",
      "--spec", extraSpecPath,
      "--solver", solver,
    ]);
    assert.notEqual(extraRes.status, 0, "extra unbound param must refuse under foreign ABI");
    const extraJson = JSON.parse(extraRes.stdout);
    assert.equal(extraJson.ok, false);
    assert.equal(extraJson.code, "prove-foreign-abi-unbound");
  });
});

test("foreign ABI security regression: Go ABI0 proof defaults bind result to stack slot rather than register", () => {
  for (const target of ["linux-x86_64", "linux-aarch64"] as const) {
    assert.equal(defaultForeignProveBindings("go-abi0", target, "u64-to-u64").retReg, "stack_u64:+16");
    assert.equal(defaultForeignProveBindings("go-abi0", target, "buf-len-to-u64").retReg, "stack_u64:+24");
    assert.equal(defaultForeignProveBindings("go-abi0", target, "string-to-u64").retReg, "stack_u64:+24");
    assert.equal(defaultForeignProveBindings("go-abi0", target, "bytes-slice-to-u64").retReg, "stack_u64:+32");
  }

  const z3Info = resolveSolver("z3");
  const bwInfo = resolveSolver("bitwuzla");
  if (process.env.ZERO_REQUIRE_Z3 === "1") {
    assert.equal(z3Info.ok, true, "ZERO_REQUIRE_Z3=1 requires z3 on PATH");
  }
  if (!z3Info.ok && !bwInfo.ok) {
    return;
  }
  const solver = z3Info.ok ? "z3" : "bitwuzla";

  // Broken x86-64 Go ABI0 routine: returns `x + 1` in `rax` without writing stack result slot `[rsp+16]`.
  // `mov rax, [rsp+8]; add rax, 1; ret`
  const brokenX64Abi0 = hexBytes("48 8b 44 24 08 48 83 c0 01 c3");
  // Valid x86-64 Go ABI0 routine: writes `x + 1` to `[rsp+16]` and clears `rax`.
  // `mov rcx, [rsp+8]; add rcx, 1; mov [rsp+16], rcx; xor eax, eax; ret`
  const validX64Abi0 = hexBytes("48 8b 4c 24 08 48 83 c1 01 48 89 4c 24 10 31 c0 c3");

  // Broken AArch64 Go ABI0 routine: writes result to `x0` instead of `[sp, #16]`.
  // `ldr x0, [sp, #8]; add x0, x0, #1; ret`
  const brokenArm64Abi0 = arm64Words([0xf94007e0, 0x91000400, 0xd65f03c0]);
  // Valid AArch64 Go ABI0 routine: writes `x + 1` to `[sp, #16]` and zeroes `x0`.
  // `ldr x1, [sp, #8]; add x1, x1, #1; str x1, [sp, #16]; mov x0, #0; ret`
  const validArm64Abi0 = arm64Words([0xf94007e1, 0x91000421, 0xf9000be1, 0xd2800000, 0xd65f03c0]);

  const addOneSpecText = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u64" }],
    returns: [{ name: "r", sort: "u64" }],
    requires: [],
    ensures: [
      {
        op: "eq",
        a: { op: "result", name: "r" },
        b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: "1" } },
      },
    ],
  });

  const twoRetSpecText = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u64" }],
    returns: [
      { name: "r0", sort: "u64" },
      { name: "r1", sort: "u64" },
    ],
    requires: [],
    ensures: [
      {
        op: "eq",
        a: { op: "result", name: "r0" },
        b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: "1" } },
      },
    ],
  });

  withTempDir((dir) => {
    const brokenX64Elf = join(dir, "broken-abi0-x64.elf");
    const validX64Elf = join(dir, "valid-abi0-x64.elf");
    const brokenArmElf = join(dir, "broken-abi0-arm64.elf");
    const validArmElf = join(dir, "valid-abi0-arm64.elf");
    const specPath = join(dir, "add1.spec.json");
    const twoRetSpecPath = join(dir, "two-ret.spec.json");

    writeFileSync(brokenX64Elf, buildMinimalElf64(brokenX64Abi0, "pkg.BrokenAbi0", "x64"));
    writeFileSync(validX64Elf, buildMinimalElf64(validX64Abi0, "pkg.ValidAbi0", "x64"));
    writeFileSync(brokenArmElf, buildMinimalElf64(brokenArm64Abi0, "pkg.BrokenAbi0", "arm64"));
    writeFileSync(validArmElf, buildMinimalElf64(validArm64Abi0, "pkg.ValidAbi0", "arm64"));
    writeFileSync(specPath, addOneSpecText);
    writeFileSync(twoRetSpecPath, twoRetSpecText);

    // 1. x86-64: broken routine that only sets `rax` MUST NOT prove under `--abi go-abi0`.
    const brokenX64Res = runCli([
      "--experimental=prove",
      "prove",
      "--elf", brokenX64Elf,
      "--symbol", "pkg.BrokenAbi0",
      "--abi", "go-abi0",
      "--signature", "u64-to-u64",
      "--caller-stack-bytes", "16",
      "--spec", specPath,
      "--solver", solver,
    ]);
    assert.notEqual(brokenX64Res.status, 0, "ABI0 routine returning only in rax must not prove");
    assert.notEqual(JSON.parse(brokenX64Res.stdout).verdict, "PROVED");

    // 2. x86-64: valid routine writing `[rsp+16]` (while zeroing `rax`) MUST prove without explicit ret_bindings.
    const validX64Res = runCli([
      "--experimental=prove",
      "prove",
      "--elf", validX64Elf,
      "--symbol", "pkg.ValidAbi0",
      "--abi", "go-abi0",
      "--signature", "u64-to-u64",
      "--caller-stack-bytes", "16",
      "--spec", specPath,
      "--solver", solver,
    ]);
    assert.equal(validX64Res.status, 0, validX64Res.stderr || validX64Res.stdout);
    const validX64Json = JSON.parse(validX64Res.stdout);
    assert.equal(validX64Json.ok, true);
    assert.equal(validX64Json.verdict, "PROVED");

    // 3. AArch64: broken routine that only sets `x0` MUST NOT prove under `--abi go-abi0`.
    const brokenArmRes = runCli([
      "--experimental=prove",
      "prove",
      "--target", "linux-aarch64",
      "--elf", brokenArmElf,
      "--symbol", "pkg.BrokenAbi0",
      "--abi", "go-abi0",
      "--signature", "u64-to-u64",
      "--caller-stack-bytes", "16",
      "--spec", specPath,
      "--solver", solver,
    ]);
    assert.notEqual(brokenArmRes.status, 0, "AArch64 ABI0 routine returning only in x0 must not prove");
    assert.notEqual(JSON.parse(brokenArmRes.stdout).verdict, "PROVED");

    // 4. AArch64: valid routine writing `[sp, #16]` (while zeroing `x0`) MUST prove without explicit ret_bindings.
    const validArmRes = runCli([
      "--experimental=prove",
      "prove",
      "--target", "linux-aarch64",
      "--elf", validArmElf,
      "--symbol", "pkg.ValidAbi0",
      "--abi", "go-abi0",
      "--signature", "u64-to-u64",
      "--caller-stack-bytes", "16",
      "--spec", specPath,
      "--solver", solver,
    ]);
    assert.equal(validArmRes.status, 0, validArmRes.stderr || validArmRes.stdout);
    const validArmJson = JSON.parse(validArmRes.stdout);
    assert.equal(validArmJson.ok, true);
    assert.equal(validArmJson.verdict, "PROVED");

    // 5. Extra unbound return value under `--abi go-abi0` MUST refuse rather than fall back to `rdx`.
    const twoRetRes = runCli([
      "--experimental=prove",
      "prove",
      "--elf", validX64Elf,
      "--symbol", "pkg.ValidAbi0",
      "--abi", "go-abi0",
      "--signature", "u64-to-u64",
      "--caller-stack-bytes", "16",
      "--spec", twoRetSpecPath,
      "--solver", solver,
    ]);
    assert.notEqual(twoRetRes.status, 0);
    const twoRetJson = JSON.parse(twoRetRes.stdout);
    assert.equal(twoRetJson.ok, false);
    assert.equal(twoRetJson.code, "prove-foreign-abi-unbound");
  });
});
