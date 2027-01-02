/**
 * Phase 2 (PR 2.1) tests for non-platform-ABI empirical patch contracts, `vzeroupper` CFG
 * hygiene, return ABI parity, memory-write subset enforcement, explicit `clobber_assumption`
 * validation, `--struct-bounds`, and the `assumptions` ledger.
 *
 * Runs under both Node 24 (`src/cli.ts`) and `scriptc --strict` (`ZERO_BIN=dist/zero`).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  NATIVE_PATCH_MANIFEST_SCHEMA,
  bytesToHexLower,
  computeExpectedOutputDigest,
  type NativePatchManifest,
} from "../../src/foreign/native-patch-manifest.ts";

const ZERO_BIN = process.env.ZERO_BIN;

function runCli(args: readonly string[]): { status: number | null; stdout: string; stderr: string } {
  if (ZERO_BIN !== undefined && ZERO_BIN.length > 0) {
    const res = spawnSync(ZERO_BIN, args, { encoding: "utf8" });
    return { status: res.status, stdout: res.stdout, stderr: res.stderr };
  }
  const res = spawnSync(process.execPath, ["src/cli.ts", ...args], { encoding: "utf8" });
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
}

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zero-native-patch-p2-"));
}

function w16(buf: Uint8Array, off: number, val: number): void {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
}

function w32(buf: Uint8Array, off: number, val: number): void {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
  buf[off + 2] = (val >>> 16) & 0xff;
  buf[off + 3] = (val >>> 24) & 0xff;
}

function w64(buf: Uint8Array, off: number, val: number): void {
  const lo = val >>> 0;
  const hi = Math.floor(val / 4294967296) >>> 0;
  w32(buf, off, lo);
  w32(buf, off + 4, hi);
}

function sha256Of(buf: Uint8Array): string {
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

function padBytes(raw: readonly number[], targetLen: number, arch: "x64" | "arm64"): number[] {
  const out = raw.slice();
  if (arch === "arm64") {
    const brk = [0x00, 0x00, 0x20, 0xd4];
    while (out.length < targetLen) out.push(brk[out.length % 4]!);
  } else {
    while (out.length < targetLen) out.push(0xcc);
  }
  return out;
}

function buildElfWithSymbol(opts: {
  machine: 62 | 183;
  name: string;
  binding: "global" | "local" | "weak";
  bytes: readonly number[];
}): Uint8Array {
  const codeBaseVa = 0x1000;
  const codeFileOff = 0x1000;
  const codeLen = Math.max(opts.bytes.length, 32);

  const strtab: number[] = [0];
  const nameOff = strtab.length;
  for (let i = 0; i < opts.name.length; i++) strtab.push(opts.name.charCodeAt(i));
  strtab.push(0);

  const shstrtab: number[] = [0];
  const addSh = (s: string): number => {
    const o = shstrtab.length;
    for (let i = 0; i < s.length; i++) shstrtab.push(s.charCodeAt(i));
    shstrtab.push(0);
    return o;
  };
  const shText = addSh(".text");
  const shSym = addSh(".symtab");
  const shStr = addSh(".strtab");
  const shShstr = addSh(".shstrtab");

  const symtabOff = codeFileOff + ((codeLen + 0xfff) & ~0xfff);
  const symtabSize = 2 * 24;
  const strtabOff = symtabOff + 64;
  const shstrOff = strtabOff + ((strtab.length + 15) & ~15);
  const shdrOff = shstrOff + ((shstrtab.length + 15) & ~15);
  const shnum = 5;
  const buf = new Uint8Array(shdrOff + shnum * 64);

  // ELF64 header (ET_DYN PIE)
  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1;
  w16(buf, 16, 3);
  w16(buf, 18, opts.machine);
  w32(buf, 20, 1);
  w64(buf, 24, codeBaseVa);
  w64(buf, 32, 64);
  w64(buf, 40, shdrOff);
  w16(buf, 52, 64);
  w16(buf, 54, 56);
  w16(buf, 56, 2); // PT_LOAD RX + PT_GNU_STACK RW
  w16(buf, 58, 64);
  w16(buf, 60, shnum);
  w16(buf, 62, 4);

  // PT_LOAD #0: RX
  w32(buf, 64 + 0, 1); w32(buf, 64 + 4, 5);
  w64(buf, 64 + 8, codeFileOff); w64(buf, 64 + 16, codeBaseVa); w64(buf, 64 + 24, codeBaseVa);
  w64(buf, 64 + 32, codeLen); w64(buf, 64 + 40, codeLen); w64(buf, 64 + 48, 0x1000);
  // PT_GNU_STACK: RW (NX)
  w32(buf, 120 + 0, 0x6474e551); w32(buf, 120 + 4, 6); w64(buf, 120 + 48, 0x10);

  for (let i = 0; i < opts.bytes.length; i++) buf[codeFileOff + i] = opts.bytes[i]!;

  // .symtab entry 1
  const bindVal = opts.binding === "local" ? 0 : opts.binding === "weak" ? 2 : 1;
  const sOff = symtabOff + 24;
  w32(buf, sOff + 0, nameOff);
  buf[sOff + 4] = (bindVal << 4) | 2; // STT_FUNC
  w16(buf, sOff + 6, 1);
  w64(buf, sOff + 8, codeBaseVa);
  w64(buf, sOff + 16, opts.bytes.length);

  for (let i = 0; i < strtab.length; i++) buf[strtabOff + i] = strtab[i]!;
  for (let i = 0; i < shstrtab.length; i++) buf[shstrOff + i] = shstrtab[i]!;

  const writeSh = (
    idx: number, name: number, type: number, flags: number,
    addr: number, off: number, size: number, link: number, info: number, align: number, entsize: number,
  ): void => {
    const p = shdrOff + idx * 64;
    w32(buf, p + 0, name); w32(buf, p + 4, type); w64(buf, p + 8, flags);
    w64(buf, p + 16, addr); w64(buf, p + 24, off); w64(buf, p + 32, size);
    w32(buf, p + 40, link); w32(buf, p + 44, info); w64(buf, p + 48, align); w64(buf, p + 56, entsize);
  };
  writeSh(1, shText, 1, 6, codeBaseVa, codeFileOff, codeLen, 0, 0, 16, 0);
  writeSh(2, shSym, 2, 0, 0, symtabOff, symtabSize, 3, bindVal === 0 ? 2 : 1, 8, 24);
  writeSh(3, shStr, 3, 0, 0, strtabOff, strtab.length, 0, 0, 1, 0);
  writeSh(4, shShstr, 3, 0, 0, shstrOff, shstrtab.length, 0, 0, 1, 0);

  return buf;
}

function makeManualManifest(opts: {
  elfBytes: Uint8Array;
  target: "linux-x86_64" | "linux-aarch64";
  symbol: string;
  origBytes: readonly number[];
  newBytes: readonly number[];
  profile?: string;
  clobber_assumption?: NativePatchManifest["clobber_assumption"];
  struct_bounds?: NativePatchManifest["struct_bounds"];
}): NativePatchManifest {
  const padded = padBytes(opts.newBytes, opts.origBytes.length, opts.target === "linux-aarch64" ? "arm64" : "x64");
  const splices = [
    {
      label: "code",
      kind: "code" as const,
      file_offset: 0x1000,
      vaddr: "0x1000",
      length: opts.origBytes.length,
      expected_hex: bytesToHexLower(opts.origBytes),
      new_hex: bytesToHexLower(padded),
    },
  ];
  const outDigest = computeExpectedOutputDigest(opts.elfBytes, splices);
  assert.equal(outDigest.ok, true);
  const m: NativePatchManifest = {
    schema: NATIVE_PATCH_MANIFEST_SCHEMA,
    target: opts.target,
    container: "elf64",
    placement: "in-place",
    target_symbol: opts.symbol,
    target_vaddr: "0x1000",
    profile: opts.profile ?? (opts.target === "linux-aarch64" ? "zerolang-leaf-arm64-v1" : "zerolang-leaf-v1"),
    abi: opts.target === "linux-aarch64" ? "aapcs64" : "sysv",
    arg_contract: { kind: "opaque-ints" },
    assurance_tier: "safety-only",
    input_binary_sha256: sha256Of(opts.elfBytes),
    input_binary_bytes: opts.elfBytes.length,
    expected_output_sha256: outDigest.ok ? outDigest.sha256 : "",
    expected_output_bytes: opts.elfBytes.length,
    splices,
  };
  if (opts.clobber_assumption !== undefined) m.clobber_assumption = opts.clobber_assumption;
  if (opts.struct_bounds !== undefined) m.struct_bounds = opts.struct_bounds;
  return m;
}

// x86-64: push rbp; mov rbp, rsp; lea rax, [rdi + rdi*2]; nop; nop; nop; nop; nop; nop; nop; nop; pop rbp; ret (19 B)
// Observed clobbers: ["rax"] only (rbp saved/restored, flags untouched, zero memory writes).
const X64_ORIG_RAX_ONLY = [
  0x55, 0x48, 0x89, 0xe5,
  0x48, 0x8d, 0x04, 0x7f,
  0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
  0x5d, 0xc3,
];

// x86-64 replacement clobbering r11 (caller-saved in SysV, ILLEGAL under -fipa-ra):
// mov r11, rdi (49 89 fb); lea rax, [r11 + r11*2] (4b 8d 04 5b); ret (c3)
const X64_CLOBBER_R11 = [0x49, 0x89, 0xfb, 0x4b, 0x8d, 0x04, 0x5b, 0xc3];

// x86-64 replacement clobbering rflags without extra GPRs: xor eax, eax; ret (31 c0 c3)
const X64_CLOBBER_FLAGS = [0x31, 0xc0, 0xc3];

// AArch64: add x0, x0, x0; add x0, x0, x0; ret (12 B) — clobbers x0 only
const ARM64_ORIG_X0_ONLY = [
  0x00, 0x00, 0x00, 0x8b,
  0x00, 0x00, 0x00, 0x8b,
  0xc0, 0x03, 0x5f, 0xd6,
];
// AArch64 replacement clobbering x9: mov x9, x0 (e9 03 00 aa); lsl x0, x9, #2 (20 f5 7e d3); ret (c0 03 5f d6)
const ARM64_CLOBBER_X9 = [
  0xe9, 0x03, 0x00, 0xaa,
  0x20, 0xf5, 0x7e, 0xd3,
  0xc0, 0x03, 0x5f, 0xd6,
];

test("Phase 2.1: -fipa-ra extra register clobber refused by default in check & apply; explicit justified STB_GLOBAL clobber_assumption passes", () => {
  const dir = fresh();
  try {
    const globalElf = buildElfWithSymbol({ machine: 62, name: "hot_global", binding: "global", bytes: X64_ORIG_RAX_ONLY });
    const localElf = buildElfWithSymbol({ machine: 62, name: "hot_local", binding: "local", bytes: X64_ORIG_RAX_ONLY });
    const globalPath = join(dir, "global.elf");
    const localPath = join(dir, "local.elf");
    const noOut = join(dir, "no-out.elf");
    writeFileSync(globalPath, globalElf);
    writeFileSync(localPath, localElf);

    // 1. Default check refuses r11 clobber (zero platform-ABI assumptions)
    const rChk = runCli(["native-patch-check", "--elf", globalPath, "--symbol", "hot_global", "--hex", bytesToHexLower(X64_CLOBBER_R11)]);
    assert.equal(rChk.status, 1);
    assert.equal((JSON.parse(rChk.stdout) as { code: string }).code, "patch-extra-clobber");

    // 2. Hand-written apply manifest without clobber_assumption is ALSO refused
    const badManPath = join(dir, "bad-r11.json");
    writeFileSync(badManPath, JSON.stringify(makeManualManifest({
      elfBytes: globalElf,
      target: "linux-x86_64",
      symbol: "hot_global",
      origBytes: X64_ORIG_RAX_ONLY,
      newBytes: X64_CLOBBER_R11,
    })));
    const rAppBad = runCli(["native-patch-apply", "--elf", globalPath, "--manifest", badManPath, "--out", noOut]);
    assert.equal(rAppBad.status, 1);
    assert.equal((JSON.parse(rAppBad.stdout) as { code: string }).code, "patch-extra-clobber");
    assert.equal(existsSync(noOut), false);

    // 3. Positive: STB_GLOBAL with explicit justified stb-global-sysv-c-abi clobber_assumption passes check -> apply -> revert
    const rChkOk = runCli([
      "native-patch-check", "--elf", globalPath, "--symbol", "hot_global",
      "--hex", bytesToHexLower(X64_CLOBBER_R11),
      "--clobber-basis", "stb-global-sysv-c-abi",
      "--extra-clobbers", "r11",
      "--clobber-justification", "STB_GLOBAL C API entrypoint; callers obey SysV C ABI",
    ]);
    assert.equal(rChkOk.status, 0, rChkOk.stdout + rChkOk.stderr);
    const chkObj = JSON.parse(rChkOk.stdout) as {
      empirical_contract: { orig_clobbers: string[]; new_clobbers: string[]; extra_clobbers_used: string[] };
      assumptions: string[];
      proposed_manifest: NativePatchManifest;
      verification_subject_digest: string;
    };
    assert.deepEqual(chkObj.empirical_contract.orig_clobbers, ["rax"]);
    assert.deepEqual(chkObj.empirical_contract.extra_clobbers_used, ["r11"]);
    assert.ok(chkObj.assumptions.some((a) => a.startsWith("clobber_assumption:stb-global-sysv-c-abi")));
    assert.deepEqual(chkObj.proposed_manifest.clobber_assumption?.extra_clobbers, ["r11"]);

    const okManPath = join(dir, "ok-r11.json");
    const patchedPath = join(dir, "patched-r11.elf");
    writeFileSync(okManPath, JSON.stringify(chkObj.proposed_manifest, null, 2));
    const rAppOk = runCli(["native-patch-apply", "--elf", globalPath, "--manifest", okManPath, "--out", patchedPath]);
    assert.equal(rAppOk.status, 0, rAppOk.stdout + rAppOk.stderr);
    const appObj = JSON.parse(rAppOk.stdout) as {
      receipt: {
        empirical_contract: { extra_clobbers_used: string[] };
        assumptions: string[];
        verification_subject_digest: string;
      };
    };
    assert.deepEqual(appObj.receipt.empirical_contract.extra_clobbers_used, ["r11"]);
    assert.equal(appObj.receipt.verification_subject_digest, chkObj.verification_subject_digest);
    assert.ok(appObj.receipt.assumptions.some((a) => a.startsWith("clobber_assumption:stb-global-sysv-c-abi")));

    // 4. Negative: stb-global-sysv-c-abi on STB_LOCAL symbol refused in BOTH check & apply
    const rLocalChk = runCli([
      "native-patch-check", "--elf", localPath, "--symbol", "hot_local",
      "--hex", bytesToHexLower(X64_CLOBBER_R11),
      "--clobber-basis", "stb-global-sysv-c-abi",
      "--extra-clobbers", "r11",
      "--clobber-justification", "claiming SysV C ABI on local symbol must fail",
    ]);
    assert.equal(rLocalChk.status, 1);
    assert.equal((JSON.parse(rLocalChk.stdout) as { code: string }).code, "clobber-assumption-not-global");

    const localManPath = join(dir, "local-r11.json");
    writeFileSync(localManPath, JSON.stringify(makeManualManifest({
      elfBytes: localElf,
      target: "linux-x86_64",
      symbol: "hot_local",
      origBytes: X64_ORIG_RAX_ONLY,
      newBytes: X64_CLOBBER_R11,
      clobber_assumption: {
        basis: "stb-global-sysv-c-abi",
        extra_clobbers: ["r11"],
        justification: "hand-written claim on local symbol must be rejected",
      },
    })));
    const rLocalApp = runCli(["native-patch-apply", "--elf", localPath, "--manifest", localManPath, "--out", noOut]);
    assert.equal(rLocalApp.status, 1);
    assert.equal((JSON.parse(rLocalApp.stdout) as { code: string }).code, "clobber-assumption-not-global");

    // 5. Negative: callee-saved register in extra_clobbers refused
    const rCallee = runCli([
      "native-patch-check", "--elf", globalPath, "--symbol", "hot_global",
      "--hex", bytesToHexLower(X64_CLOBBER_R11),
      "--clobber-basis", "stb-global-sysv-c-abi",
      "--extra-clobbers", "rbx",
      "--clobber-justification", "attempting to authorize callee-saved rbx",
    ]);
    assert.equal(rCallee.status, 1);
    assert.equal((JSON.parse(rCallee.stdout) as { code: string }).code, "clobber-assumption-callee-saved");

    // 6. Negative: short justification refused
    const rShortJust = runCli([
      "native-patch-check", "--elf", globalPath, "--symbol", "hot_global",
      "--hex", bytesToHexLower(X64_CLOBBER_R11),
      "--clobber-basis", "stb-global-sysv-c-abi",
      "--extra-clobbers", "r11",
      "--clobber-justification", "short",
    ]);
    assert.equal(rShortJust.status, 1);
    assert.equal((JSON.parse(rShortJust.stdout) as { code: string }).code, "clobber-assumption-justification-required");

    // 7. AArch64 parity: extra x9 clobber refused by default, allowed with stb-global-aapcs64-c-abi on STB_GLOBAL
    const armElf = buildElfWithSymbol({ machine: 183, name: "arm_leaf", binding: "global", bytes: ARM64_ORIG_X0_ONLY });
    const armPath = join(dir, "arm.elf");
    writeFileSync(armPath, armElf);
    const rArmRefuse = runCli(["native-patch-check", "--elf", armPath, "--symbol", "arm_leaf", "--hex", bytesToHexLower(ARM64_CLOBBER_X9)]);
    assert.equal(rArmRefuse.status, 1);
    assert.equal((JSON.parse(rArmRefuse.stdout) as { code: string }).code, "patch-extra-clobber");

    const rArmOk = runCli([
      "native-patch-check", "--elf", armPath, "--symbol", "arm_leaf",
      "--hex", bytesToHexLower(ARM64_CLOBBER_X9),
      "--clobber-basis", "stb-global-aapcs64-c-abi",
      "--extra-clobbers", "x9",
      "--clobber-justification", "STB_GLOBAL AAPCS64 C API entrypoint",
    ]);
    assert.equal(rArmOk.status, 0, rArmOk.stdout + rArmOk.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 2.1: extra rflags clobber refused unless explicitly authorized", () => {
  const dir = fresh();
  try {
    const elf = buildElfWithSymbol({ machine: 62, name: "flag_clean", binding: "global", bytes: X64_ORIG_RAX_ONLY });
    const elfPath = join(dir, "flags.elf");
    writeFileSync(elfPath, elf);

    const rRefuse = runCli(["native-patch-check", "--elf", elfPath, "--symbol", "flag_clean", "--hex", bytesToHexLower(X64_CLOBBER_FLAGS)]);
    assert.equal(rRefuse.status, 1);
    assert.equal((JSON.parse(rRefuse.stdout) as { code: string }).code, "patch-extra-flag-clobber");

    const rOk = runCli([
      "native-patch-check", "--elf", elfPath, "--symbol", "flag_clean",
      "--hex", bytesToHexLower(X64_CLOBBER_FLAGS),
      "--clobber-basis", "stb-global-sysv-c-abi",
      "--extra-clobbers", "rflags",
      "--clobber-justification", "STB_GLOBAL SysV callers do not expect flags preserved",
    ]);
    assert.equal(rOk.status, 0, rOk.stdout + rOk.stderr);

    // Per-flag check (Security Review on 1307f6b): memory `inc qword ptr [rdi]; ret` (preserves CF!)
    // vs `add qword ptr [rdi], 1; ret` (clobbers CF!). Must FAIL without CF clobber assumption in
    // BOTH check and apply, and PASS when `cf` is explicitly authorized!
    const incMemOrig = [0x48, 0xff, 0x07, 0x90, 0x90, 0x90, 0x90, 0xc3]; // inc qword ptr [rdi]; nop*4; ret
    const addMemNew = [0x48, 0x83, 0x07, 0x01, 0xc3]; // add qword ptr [rdi], 1; ret
    const incMemNew = [0x48, 0xff, 0x07, 0xc3]; // inc qword ptr [rdi]; ret (preserves CF)
    const incElf = buildElfWithSymbol({ machine: 62, name: "inc_counter", binding: "global", bytes: incMemOrig });
    const incPath = join(dir, "inc-mem.elf");
    const sbPath = join(dir, "inc-sb.json");
    const noOut = join(dir, "inc-no-out.elf");
    writeFileSync(incPath, incElf);
    writeFileSync(sbPath, JSON.stringify({
      params: [{ reg: "rdi", size: 8, access: "read_write", align: 8 }],
      justification: "rdi points to 8-byte mutable counter",
    }));

    // 1. INC -> INC passes without any flag clobber assumption (both preserve CF)
    const rIncSame = runCli([
      "native-patch-check", "--elf", incPath, "--symbol", "inc_counter",
      "--hex", bytesToHexLower(incMemNew),
      "--struct-bounds", sbPath,
    ]);
    assert.equal(rIncSame.status, 0, rIncSame.stdout + rIncSame.stderr);

    // 2. INC -> ADD 1 WITHOUT CF clobber assumption -> REFUSED in check & apply!
    const rIncToAddRefuse = runCli([
      "native-patch-check", "--elf", incPath, "--symbol", "inc_counter",
      "--hex", bytesToHexLower(addMemNew),
      "--struct-bounds", sbPath,
    ]);
    assert.equal(rIncToAddRefuse.status, 1);
    const incRefObj = JSON.parse(rIncToAddRefuse.stdout) as { code: string; message: string };
    assert.equal(incRefObj.code, "patch-extra-flag-clobber");
    assert.ok(incRefObj.message.includes("cf"), incRefObj.message);

    const badIncManPath = join(dir, "inc-to-add-bad.json");
    writeFileSync(badIncManPath, JSON.stringify(makeManualManifest({
      elfBytes: incElf,
      target: "linux-x86_64",
      symbol: "inc_counter",
      origBytes: incMemOrig,
      newBytes: addMemNew,
      struct_bounds: {
        params: [{ reg: "rdi", size: 8, access: "read_write", align: 8 }],
        justification: "rdi points to 8-byte mutable counter",
      },
    })));
    const rIncToAddAppRefuse = runCli(["native-patch-apply", "--elf", incPath, "--manifest", badIncManPath, "--out", noOut]);
    assert.equal(rIncToAddAppRefuse.status, 1);
    assert.equal((JSON.parse(rIncToAddAppRefuse.stdout) as { code: string }).code, "patch-extra-flag-clobber");
    assert.equal(existsSync(noOut), false);

    // 3. INC -> ADD 1 WITH explicit `cf` clobber assumption -> PASSES check & apply!
    const rIncToAddOk = runCli([
      "native-patch-check", "--elf", incPath, "--symbol", "inc_counter",
      "--hex", bytesToHexLower(addMemNew),
      "--struct-bounds", sbPath,
      "--clobber-basis", "stb-global-sysv-c-abi",
      "--extra-clobbers", "cf",
      "--clobber-justification", "STB_GLOBAL SysV callers do not preserve carry flag CF",
    ]);
    assert.equal(rIncToAddOk.status, 0, rIncToAddOk.stdout + rIncToAddOk.stderr);
    const incOkObj = JSON.parse(rIncToAddOk.stdout) as {
      empirical_contract: {
        orig_flags_modified: string[];
        new_flags_modified: string[];
        extra_clobbers_used: string[];
      };
      proposed_manifest: NativePatchManifest;
    };
    assert.equal(incOkObj.empirical_contract.orig_flags_modified.includes("cf"), false);
    assert.equal(incOkObj.empirical_contract.new_flags_modified.includes("cf"), true);
    assert.deepEqual(incOkObj.empirical_contract.extra_clobbers_used, ["cf"]);

    const okIncManPath = join(dir, "inc-to-add-ok.json");
    const okIncOut = join(dir, "inc-to-add-ok.elf");
    writeFileSync(okIncManPath, JSON.stringify(incOkObj.proposed_manifest, null, 2));
    const rIncToAddAppOk = runCli(["native-patch-apply", "--elf", incPath, "--manifest", okIncManPath, "--out", okIncOut]);
    assert.equal(rIncToAddAppOk.status, 0, rIncToAddAppOk.stdout + rIncToAddAppOk.stderr);

    // 4. AArch64 per-flag NZCV check: `add x0, x0, x0; ret` (no flags) -> `adds x0, x0, x0; ret` (modifies n,z,c,v)
    //    Partial assumption `n,z` still refused (missing c,v); full `c,n,v,z` passes!
    const armNoFlagsOrig = [0x00, 0x00, 0x00, 0x8b, 0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6];
    const armAddsNew = [0x00, 0x00, 0x00, 0xab, 0xc0, 0x03, 0x5f, 0xd6]; // adds x0, x0, x0; ret
    const armFlagElf = buildElfWithSymbol({ machine: 183, name: "arm_flag_fn", binding: "global", bytes: armNoFlagsOrig });
    const armFlagPath = join(dir, "arm-flags.elf");
    writeFileSync(armFlagPath, armFlagElf);

    const rArmPartial = runCli([
      "native-patch-check", "--elf", armFlagPath, "--symbol", "arm_flag_fn",
      "--hex", bytesToHexLower(armAddsNew),
      "--clobber-basis", "stb-global-aapcs64-c-abi",
      "--extra-clobbers", "n,z",
      "--clobber-justification", "partial flags n,z must still refuse c,v",
    ]);
    assert.equal(rArmPartial.status, 1);
    assert.equal((JSON.parse(rArmPartial.stdout) as { code: string }).code, "patch-extra-flag-clobber");

    const rArmFull = runCli([
      "native-patch-check", "--elf", armFlagPath, "--symbol", "arm_flag_fn",
      "--hex", bytesToHexLower(armAddsNew),
      "--clobber-basis", "stb-global-aapcs64-c-abi",
      "--extra-clobbers", "c,n,v,z",
      "--clobber-justification", "STB_GLOBAL AAPCS64 callers do not preserve NZCV",
    ]);
    assert.equal(rArmFull.status, 0, rArmFull.stdout + rArmFull.stderr);

    // 5. Security Review on 857004ce (1): shifts/rotates whose immediate count masks to 0
    //    (count & 31 == 0 for 32-bit, count & 63 == 0 for 64-bit) modify ZERO flags on hardware
    //    and MUST NOT authorize implicit flag clobbers in check or apply!
    const zeroShiftCases: readonly { label: string; orig: readonly number[] }[] = [
      // shl eax, 32 (c1 e0 20); mov eax, edi (89 f8); nop*2; ret (32 & 31 == 0 -> NO flags!)
      { label: "shl_eax_32", orig: [0xc1, 0xe0, 0x20, 0x89, 0xf8, 0x90, 0x90, 0xc3] },
      // shl rax, 64 (48 c1 e0 40); mov rax, rdi (48 89 f8); nop; ret (64 & 63 == 0 -> NO flags!)
      { label: "shl_rax_64", orig: [0x48, 0xc1, 0xe0, 0x40, 0x48, 0x89, 0xf8, 0x90, 0xc3] },
      // ror eax, 0 (c1 c8 00); mov eax, edi (89 f8); nop*2; ret (0 & 31 == 0 -> NO flags!)
      { label: "ror_eax_0", orig: [0xc1, 0xc8, 0x00, 0x89, 0xf8, 0x90, 0x90, 0xc3] },
    ];
    for (let i = 0; i < zeroShiftCases.length; i++) {
      const tc = zeroShiftCases[i]!;
      const zElf = buildElfWithSymbol({ machine: 62, name: tc.label, binding: "global", bytes: tc.orig });
      const zPath = join(dir, `${tc.label}.elf`);
      const zManPath = join(dir, `${tc.label}.json`);
      writeFileSync(zPath, zElf);

      const rZChk = runCli(["native-patch-check", "--elf", zPath, "--symbol", tc.label, "--hex", bytesToHexLower(X64_CLOBBER_FLAGS)]);
      assert.equal(rZChk.status, 1, `expected check reject for ${tc.label}`);
      assert.equal((JSON.parse(rZChk.stdout) as { code: string }).code, "patch-extra-flag-clobber");

      writeFileSync(zManPath, JSON.stringify(makeManualManifest({
        elfBytes: zElf,
        target: "linux-x86_64",
        symbol: tc.label,
        origBytes: tc.orig,
        newBytes: X64_CLOBBER_FLAGS,
      })));
      const rZApp = runCli(["native-patch-apply", "--elf", zPath, "--manifest", zManPath, "--out", noOut]);
      assert.equal(rZApp.status, 1, `expected apply reject for ${tc.label}`);
      assert.equal((JSON.parse(rZApp.stdout) as { code: string }).code, "patch-extra-flag-clobber");
      assert.equal(existsSync(noOut), false);
    }

    // 5b. Nonzero masked shift (`shl rax, 32`, 32 & 63 == 32 != 0) DOES modify all 6 flags ->
    //     replacement modifying flags passes without extra assumption!
    const shlRax32Orig = [0x48, 0x89, 0xf8, 0x48, 0xc1, 0xe0, 0x20, 0xc3]; // mov rax, rdi; shl rax, 32; ret
    const shlRax32Elf = buildElfWithSymbol({ machine: 62, name: "shl_rax_32", binding: "global", bytes: shlRax32Orig });
    const shlRax32Path = join(dir, "shl_rax_32.elf");
    writeFileSync(shlRax32Path, shlRax32Elf);
    const rShlNonZero = runCli(["native-patch-check", "--elf", shlRax32Path, "--symbol", "shl_rax_32", "--hex", bytesToHexLower(X64_CLOBBER_FLAGS)]);
    assert.equal(rShlNonZero.status, 0, rShlNonZero.stdout + rShlNonZero.stderr);

    // 5c. Replacement using nonzero shift (`mov rax, rdi; shl rax, 1; ret`) on flag-preserving orig ->
    //     REFUSED with patch-extra-flag-clobber!
    const shl1New = [0x48, 0x89, 0xf8, 0x48, 0xd1, 0xe0, 0xc3];
    const rShlNewRefuse = runCli(["native-patch-check", "--elf", elfPath, "--symbol", "flag_clean", "--hex", bytesToHexLower(shl1New)]);
    assert.equal(rShlNewRefuse.status, 1);
    assert.equal((JSON.parse(rShlNewRefuse.stdout) as { code: string }).code, "patch-extra-flag-clobber");

    // 6. Security Review on 857004ce (2): original wrapping arithmetic in `pushfq ... popfq`
    //    preserves all incoming flags for callers; a replacement that drops the wrapper and
    //    modifies flags MUST be refused in BOTH check & apply unless explicitly authorized!
    const pushfqOrig = [
      0x9c,                   // pushfq
      0x48, 0x89, 0xf8,       // mov rax, rdi
      0x48, 0x01, 0xf8,       // add rax, rdi
      0x48, 0x01, 0xf8,       // add rax, rdi
      0x9d,                   // popfq
      0xc3,                   // ret
    ];
    const addClobberNew = [
      0x48, 0x89, 0xf8,       // mov rax, rdi
      0x48, 0x01, 0xf8,       // add rax, rdi
      0x48, 0x01, 0xf8,       // add rax, rdi
      0xc3,                   // ret (clobbers all flags!)
    ];
    const leaCleanNew = [0x48, 0x8d, 0x04, 0x7f, 0xc3]; // lea rax, [rdi + rdi*2]; ret (preserves all flags!)
    const pfqElf = buildElfWithSymbol({ machine: 62, name: "pushfq_fn", binding: "global", bytes: pushfqOrig });
    const pfqPath = join(dir, "pushfq.elf");
    writeFileSync(pfqPath, pfqElf);

    // 6a. Dropping pushfq/popfq with flag-clobbering `add` -> REFUSED in check & apply!
    const rPfqChk = runCli(["native-patch-check", "--elf", pfqPath, "--symbol", "pushfq_fn", "--hex", bytesToHexLower(addClobberNew)]);
    assert.equal(rPfqChk.status, 1);
    assert.equal((JSON.parse(rPfqChk.stdout) as { code: string }).code, "patch-extra-flag-clobber");

    const badPfqMan = join(dir, "pushfq-bad.json");
    writeFileSync(badPfqMan, JSON.stringify(makeManualManifest({
      elfBytes: pfqElf,
      target: "linux-x86_64",
      symbol: "pushfq_fn",
      origBytes: pushfqOrig,
      newBytes: addClobberNew,
    })));
    const rPfqApp = runCli(["native-patch-apply", "--elf", pfqPath, "--manifest", badPfqMan, "--out", noOut]);
    assert.equal(rPfqApp.status, 1);
    assert.equal((JSON.parse(rPfqApp.stdout) as { code: string }).code, "patch-extra-flag-clobber");
    assert.equal(existsSync(noOut), false);

    // 6b. Flag-preserving `lea; ret` passes cleanly with zero flag clobber assumption!
    const rPfqLea = runCli(["native-patch-check", "--elf", pfqPath, "--symbol", "pushfq_fn", "--hex", bytesToHexLower(leaCleanNew)]);
    assert.equal(rPfqLea.status, 0, rPfqLea.stdout + rPfqLea.stderr);
    assert.deepEqual(
      (JSON.parse(rPfqLea.stdout) as { empirical_contract: { orig_flags_modified: string[] } }).empirical_contract.orig_flags_modified,
      [],
    );

    // 6c. Flag-clobbering `add` WITH explicit `rflags` assumption passes!
    const rPfqExplicit = runCli([
      "native-patch-check", "--elf", pfqPath, "--symbol", "pushfq_fn",
      "--hex", bytesToHexLower(addClobberNew),
      "--clobber-basis", "stb-global-sysv-c-abi",
      "--extra-clobbers", "rflags",
      "--clobber-justification", "STB_GLOBAL SysV callers do not preserve rflags",
    ]);
    assert.equal(rPfqExplicit.status, 0, rPfqExplicit.stdout + rPfqExplicit.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 2.1: x86-64 vzeroupper CFG hygiene enforced in check & apply", () => {
  const dir = fresh();
  try {
    const elf = buildElfWithSymbol({ machine: 62, name: "avx_target", binding: "global", bytes: X64_ORIG_RAX_ONLY });
    const elfPath = join(dir, "avx.elf");
    const noOut = join(dir, "avx-no-out.elf");
    writeFileSync(elfPath, elf);

    // vpxor ymm0, ymm0, ymm0 (c5 fd ef c0); lea rax, [rdi + rdi*2] (48 8d 04 7f); ret (c3) -> MISSING vzeroupper!
    const avxNoVzero = [0xc5, 0xfd, 0xef, 0xc0, 0x48, 0x8d, 0x04, 0x7f, 0xc3];
    // vpxor ymm0, ymm0, ymm0; vzeroupper (c5 f8 77); lea rax, [rdi + rdi*2]; ret -> CLEAN!
    const avxWithVzero = [0xc5, 0xfd, 0xef, 0xc0, 0xc5, 0xf8, 0x77, 0x48, 0x8d, 0x04, 0x7f, 0xc3];
    const allYmm = Array.from({ length: 16 }, (_, i) => "ymm" + String(i));

    // 1. Missing vzeroupper refused in check (even when ymm0 is authorized)
    const rNoVzChk = runCli([
      "native-patch-check", "--elf", elfPath, "--symbol", "avx_target",
      "--profile", "zerolang-avx2-v1",
      "--hex", bytesToHexLower(avxNoVzero),
      "--clobber-basis", "stb-global-sysv-c-abi",
      "--extra-clobbers", allYmm.join(","),
      "--clobber-justification", "SysV C ABI caller-saved AVX2 registers",
    ]);
    assert.equal(rNoVzChk.status, 1);
    assert.equal((JSON.parse(rNoVzChk.stdout) as { code: string }).code, "patch-missing-vzeroupper");

    // 2. Missing vzeroupper refused in apply too
    const badVzMan = join(dir, "bad-vzero.json");
    writeFileSync(badVzMan, JSON.stringify(makeManualManifest({
      elfBytes: elf,
      target: "linux-x86_64",
      symbol: "avx_target",
      origBytes: X64_ORIG_RAX_ONLY,
      newBytes: avxNoVzero,
      profile: "zerolang-avx2-v1",
      clobber_assumption: {
        basis: "stb-global-sysv-c-abi",
        extra_clobbers: allYmm,
        justification: "SysV C ABI caller-saved AVX2 registers",
      },
    })));
    const rNoVzApp = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", badVzMan, "--out", noOut]);
    assert.equal(rNoVzApp.status, 1);
    assert.equal((JSON.parse(rNoVzApp.stdout) as { code: string }).code, "patch-missing-vzeroupper");
    assert.equal(existsSync(noOut), false);

    // 3. With vzeroupper, WITHOUT authorizing ymm0..ymm15 -> refused as extra clobber (vzeroupper zeroes ymm0..15 upper)
    const rVzNoAuth = runCli([
      "native-patch-check", "--elf", elfPath, "--symbol", "avx_target",
      "--profile", "zerolang-avx2-v1",
      "--hex", bytesToHexLower(avxWithVzero),
    ]);
    assert.equal(rVzNoAuth.status, 1);
    assert.equal((JSON.parse(rVzNoAuth.stdout) as { code: string }).code, "patch-extra-clobber");

    // 4. With vzeroupper AND authorized ymm0..ymm15 on STB_GLOBAL -> PASSES check & apply
    const rVzOk = runCli([
      "native-patch-check", "--elf", elfPath, "--symbol", "avx_target",
      "--profile", "zerolang-avx2-v1",
      "--hex", bytesToHexLower(avxWithVzero),
      "--clobber-basis", "stb-global-sysv-c-abi",
      "--extra-clobbers", allYmm.join(","),
      "--clobber-justification", "SysV C ABI caller-saved AVX2 registers with vzeroupper",
    ]);
    assert.equal(rVzOk.status, 0, rVzOk.stdout + rVzOk.stderr);
    const okObj = JSON.parse(rVzOk.stdout) as {
      empirical_contract: { vzeroupper_required: boolean; vzeroupper_satisfied: boolean };
      proposed_manifest: NativePatchManifest;
    };
    assert.equal(okObj.empirical_contract.vzeroupper_required, true);
    assert.equal(okObj.empirical_contract.vzeroupper_satisfied, true);

    const okManPath = join(dir, "ok-vzero.json");
    const okOutPath = join(dir, "ok-vzero.elf");
    writeFileSync(okManPath, JSON.stringify(okObj.proposed_manifest, null, 2));
    const rVzApp = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", okManPath, "--out", okOutPath]);
    assert.equal(rVzApp.status, 0, rVzApp.stdout + rVzApp.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 2.1: return ABI mismatch (x86-64 ret imm16 and AArch64 retaa) refused in check & apply", () => {
  const dir = fresh();
  try {
    // x86-64 orig ends with `ret 8` (c2 08 00)
    const x64RetImmOrig = [0x48, 0x8d, 0x04, 0x7f, 0x90, 0x90, 0xc2, 0x08, 0x00];
    const x64PlainNew = [0x48, 0x8d, 0x04, 0x7f, 0xc3];
    const x64Elf = buildElfWithSymbol({ machine: 62, name: "stdcall_fn", binding: "global", bytes: x64RetImmOrig });
    const x64Path = join(dir, "retimm.elf");
    const noOut = join(dir, "retimm-no-out.elf");
    writeFileSync(x64Path, x64Elf);

    const rX64Chk = runCli([
      "native-patch-check", "--elf", x64Path, "--symbol", "stdcall_fn",
      "--hex", bytesToHexLower(x64PlainNew),
      "--clobber-basis", "stb-global-sysv-c-abi",
      "--extra-clobbers", "rax",
      "--clobber-justification", "testing return ABI mismatch takes precedence",
    ]);
    assert.equal(rX64Chk.status, 1);
    assert.equal((JSON.parse(rX64Chk.stdout) as { code: string }).code, "patch-return-abi-mismatch");

    const x64ManPath = join(dir, "retimm.json");
    writeFileSync(x64ManPath, JSON.stringify(makeManualManifest({
      elfBytes: x64Elf,
      target: "linux-x86_64",
      symbol: "stdcall_fn",
      origBytes: x64RetImmOrig,
      newBytes: x64PlainNew,
      clobber_assumption: {
        basis: "stb-global-sysv-c-abi",
        extra_clobbers: ["rax"],
        justification: "testing apply return ABI mismatch refusal",
      },
    })));
    const rX64App = runCli(["native-patch-apply", "--elf", x64Path, "--manifest", x64ManPath, "--out", noOut]);
    assert.equal(rX64App.status, 1);
    assert.equal((JSON.parse(rX64App.stdout) as { code: string }).code, "patch-return-abi-mismatch");

    // AArch64 orig ends with `retaa` (ff 0b 5f d6)
    const armRetaaOrig = [0x00, 0x00, 0x00, 0x8b, 0xff, 0x0b, 0x5f, 0xd6];
    const armPlainNew = [0x00, 0xf9, 0x7f, 0xd3, 0xc0, 0x03, 0x5f, 0xd6]; // lsl x0, x0, #1; ret
    const armElf = buildElfWithSymbol({ machine: 183, name: "pac_ret_fn", binding: "global", bytes: armRetaaOrig });
    const armPath = join(dir, "retaa.elf");
    writeFileSync(armPath, armElf);

    const rArmChk = runCli([
      "native-patch-check", "--elf", armPath, "--symbol", "pac_ret_fn",
      "--hex", bytesToHexLower(armPlainNew),
      "--clobber-basis", "stb-global-aapcs64-c-abi",
      "--extra-clobbers", "x0",
      "--clobber-justification", "testing AArch64 retaa mismatch refusal",
    ]);
    assert.equal(rArmChk.status, 1);
    assert.equal((JSON.parse(rArmChk.stdout) as { code: string }).code, "patch-return-abi-mismatch");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 2.1: --struct-bounds read/read_write, OOB refusal, and Writes(new) <= Writes(orig) enforcement", () => {
  const dir = fresh();
  try {
    // Pure read-only orig: mov rax, [rdi]; nop*8; ret (zero non-stack memory writes!)
    const roOrig = [0x48, 0x8b, 0x07, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3];
    // Read-only replacement: mov rax, [rdi + 8]; ret (in bounds for size=16)
    const roNewInBounds = [0x48, 0x8b, 0x47, 0x08, 0xc3];
    // OOB replacement: mov rax, [rdi + 16]; ret (out of bounds for size=16)
    const roNewOob = [0x48, 0x8b, 0x47, 0x10, 0xc3];
    // Extra store replacement: mov [rdi], rsi; mov rax, rsi; ret
    const rwNewStore = [0x48, 0x89, 0x37, 0x48, 0x89, 0xf0, 0xc3];

    const roElf = buildElfWithSymbol({ machine: 62, name: "read_hdr", binding: "global", bytes: roOrig });
    const roPath = join(dir, "ro.elf");
    const noOut = join(dir, "sb-no-out.elf");
    writeFileSync(roPath, roElf);

    const sbRoPath = join(dir, "sb-ro.json");
    writeFileSync(sbRoPath, JSON.stringify({
      params: [{ reg: "rdi", size: 16, access: "read", align: 8 }],
      justification: "rdi points to 16-byte immutable Header struct",
    }));

    // 1. Positive: read-only struct-bounds verifies in-bounds read -> check & apply succeed
    const rRoOk = runCli([
      "native-patch-check", "--elf", roPath, "--symbol", "read_hdr",
      "--hex", bytesToHexLower(roNewInBounds),
      "--struct-bounds", sbRoPath,
    ]);
    assert.equal(rRoOk.status, 0, rRoOk.stdout + rRoOk.stderr);
    const roChkObj = JSON.parse(rRoOk.stdout) as {
      assumptions: string[];
      proposed_manifest: NativePatchManifest;
    };
    assert.ok(roChkObj.assumptions.some((a) => a.startsWith("struct_bounds:[rdi:16:read]")));
    assert.equal(roChkObj.proposed_manifest.struct_bounds?.params[0]?.size, 16);

    const roManPath = join(dir, "ro-man.json");
    const roOutPath = join(dir, "ro-out.elf");
    writeFileSync(roManPath, JSON.stringify(roChkObj.proposed_manifest, null, 2));
    const rRoApp = runCli(["native-patch-apply", "--elf", roPath, "--manifest", roManPath, "--out", roOutPath]);
    assert.equal(rRoApp.status, 0, rRoApp.stdout + rRoApp.stderr);

    // 2. Negative: out-of-bounds read past size=16 refused by verifyLeaf
    const rOob = runCli([
      "native-patch-check", "--elf", roPath, "--symbol", "read_hdr",
      "--hex", bytesToHexLower(roNewOob),
      "--struct-bounds", sbRoPath,
    ]);
    assert.equal(rOob.status, 1);

    // 3. Negative: extra store refused EVEN WITH read_write struct_bounds when orig writes NO memory!
    const sbRwPath = join(dir, "sb-rw.json");
    writeFileSync(sbRwPath, JSON.stringify({
      params: [{ reg: "rdi", size: 16, access: "read_write", align: 8 }],
      justification: "rdi points to 16-byte mutable Header struct",
    }));
    const rExtraStoreChk = runCli([
      "native-patch-check", "--elf", roPath, "--symbol", "read_hdr",
      "--hex", bytesToHexLower(rwNewStore),
      "--struct-bounds", sbRwPath,
    ]);
    assert.equal(rExtraStoreChk.status, 1);
    assert.equal((JSON.parse(rExtraStoreChk.stdout) as { code: string }).code, "patch-extra-memory-write");

    const badStoreMan = join(dir, "bad-store-man.json");
    writeFileSync(badStoreMan, JSON.stringify(makeManualManifest({
      elfBytes: roElf,
      target: "linux-x86_64",
      symbol: "read_hdr",
      origBytes: roOrig,
      newBytes: rwNewStore,
      struct_bounds: {
        params: [{ reg: "rdi", size: 16, access: "read_write", align: 8 }],
        justification: "attempting store on read-only orig must fail in apply too",
      },
    })));
    const rExtraStoreApp = runCli(["native-patch-apply", "--elf", roPath, "--manifest", badStoreMan, "--out", noOut]);
    assert.equal(rExtraStoreApp.status, 1);
    assert.equal((JSON.parse(rExtraStoreApp.stdout) as { code: string }).code, "patch-extra-memory-write");
    assert.equal(existsSync(noOut), false);

    // 4. Positive: when orig DOES write non-stack memory, read_write struct_bounds store passes check & apply!
    const rwOrig = [0x48, 0x89, 0x37, 0x48, 0x89, 0xf0, 0x90, 0x90, 0x90, 0x90, 0xc3];
    const rwNewOffset8 = [0x48, 0x89, 0x77, 0x08, 0x48, 0x89, 0xf0, 0xc3];
    const rwElf = buildElfWithSymbol({ machine: 62, name: "write_hdr", binding: "global", bytes: rwOrig });
    const rwPath = join(dir, "rw.elf");
    writeFileSync(rwPath, rwElf);
    const rRwOk = runCli([
      "native-patch-check", "--elf", rwPath, "--symbol", "write_hdr",
      "--hex", bytesToHexLower(rwNewOffset8),
      "--struct-bounds", sbRwPath,
    ]);
    assert.equal(rRwOk.status, 0, rRwOk.stdout + rRwOk.stderr);
    const rwObj = JSON.parse(rRwOk.stdout) as {
      empirical_contract: { orig_writes_non_stack_memory: boolean; new_writes_non_stack_memory: boolean };
    };
    assert.equal(rwObj.empirical_contract.orig_writes_non_stack_memory, true);
    assert.equal(rwObj.empirical_contract.new_writes_non_stack_memory, true);

    // 5. Negative: struct_bounds register conflict with explicit --signature buf-len-to-u64 refused
    const rConflict = runCli([
      "native-patch-check", "--elf", roPath, "--symbol", "read_hdr",
      "--hex", bytesToHexLower(roNewInBounds),
      "--signature", "buf-len-to-u64",
      "--contract-justification", "conflicting buffer contract on rdi",
      "--struct-bounds", sbRoPath,
    ]);
    assert.equal(rConflict.status, 1);
    assert.equal((JSON.parse(rConflict.stdout) as { code: string }).code, "struct-bounds-arg-conflict");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 2.1: forbidden cpuid, syscall, extra stack, and conservative undecodable-orig handling", () => {
  const dir = fresh();
  try {
    const elf = buildElfWithSymbol({ machine: 62, name: "pure_leaf", binding: "global", bytes: X64_ORIG_RAX_ONLY });
    const elfPath = join(dir, "pure.elf");
    writeFileSync(elfPath, elf);

    // 1. Per-call cpuid refused
    const rCpuid = runCli(["native-patch-check", "--elf", elfPath, "--symbol", "pure_leaf", "--hex", "0fa2c3"]);
    assert.equal(rCpuid.status, 1);
    assert.equal((JSON.parse(rCpuid.stdout) as { code: string }).code, "patch-cpuid-forbidden");

    // 2. Syscall refused
    const rSys = runCli(["native-patch-check", "--elf", elfPath, "--symbol", "pure_leaf", "--hex", "0f05c3"]);
    assert.equal(rSys.status, 1);
    assert.equal((JSON.parse(rSys.stdout) as { code: string }).code, "patch-syscall-forbidden");

    // 3. Extra stack modification refused
    const rStack = runCli(["native-patch-check", "--elf", elfPath, "--symbol", "pure_leaf", "--hex", "4883ec084883c408c3"]);
    assert.equal(rStack.status, 1);
    assert.equal((JSON.parse(rStack.stdout) as { code: string }).code, "patch-not-frameless-leaf");

    // 4. Undecodable original (e.g. contains `hlt` = 0xf4 before ret): conservative empty clobber set refuses
    //    without explicit clobber_assumption, and succeeds with explicit STB_GLOBAL assumption recording
    //    `orig_contract:undecodable-conservative(...)` in assumptions ledger.
    const undecOrig = [0xf4, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3];
    const simpleNew = [0x48, 0x8d, 0x04, 0x7f, 0xc3];
    const undecElf = buildElfWithSymbol({ machine: 62, name: "opaque_c_fn", binding: "global", bytes: undecOrig });
    const undecPath = join(dir, "undec.elf");
    writeFileSync(undecPath, undecElf);

    const rUndecRefuse = runCli(["native-patch-check", "--elf", undecPath, "--symbol", "opaque_c_fn", "--hex", bytesToHexLower(simpleNew)]);
    assert.equal(rUndecRefuse.status, 1);
    assert.equal((JSON.parse(rUndecRefuse.stdout) as { code: string }).code, "patch-extra-clobber");

    const rUndecOk = runCli([
      "native-patch-check", "--elf", undecPath, "--symbol", "opaque_c_fn",
      "--hex", bytesToHexLower(simpleNew),
      "--clobber-basis", "stb-global-sysv-c-abi",
      "--extra-clobbers", "rax",
      "--clobber-justification", "STB_GLOBAL C function whose original body uses unmodeled opcodes",
    ]);
    assert.equal(rUndecOk.status, 0, rUndecOk.stdout + rUndecOk.stderr);
    const undecObj = JSON.parse(rUndecOk.stdout) as {
      empirical_contract: { orig_decoded: boolean; extra_clobbers_used: string[] };
      assumptions: string[];
    };
    assert.equal(undecObj.empirical_contract.orig_decoded, false);
    assert.deepEqual(undecObj.empirical_contract.extra_clobbers_used, ["rax"]);
    assert.ok(undecObj.assumptions.some((a) => a.startsWith("orig_contract:undecodable-conservative(")));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 2.1 security: oversized original symbol fails closed within budget (byte cap & instruction cap)", () => {
  const dir = fresh();
  try {
    const simpleNew = [0x48, 0x8d, 0x04, 0x7f, 0xc3];

    // 1. Over byte cap: 256 KiB original symbol (> 128 KiB MAX_ORIG_CONTRACT_DECODE_BYTES)
    //    must fail closed quickly with patch-orig-too-large (no multi-million allocation).
    const hugeSize = 262_144;
    const hugeOrig = new Array<number>(hugeSize).fill(0x90);
    hugeOrig[hugeSize - 1] = 0xc3;
    const hugeElf = buildElfWithSymbol({ machine: 62, name: "huge_fn", binding: "global", bytes: hugeOrig });
    const hugePath = join(dir, "huge.elf");
    writeFileSync(hugePath, hugeElf);

    const t0 = performance.now();
    const rHuge = runCli([
      "native-patch-check", "--elf", hugePath, "--symbol", "huge_fn",
      "--hex", bytesToHexLower(simpleNew),
      "--clobber-basis", "stb-global-sysv-c-abi",
      "--extra-clobbers", "rax",
      "--clobber-justification", "even with clobber_assumption oversized orig must fail closed",
    ]);
    const elapsedMs = performance.now() - t0;
    assert.equal(rHuge.status, 1);
    assert.equal((JSON.parse(rHuge.stdout) as { code: string }).code, "patch-orig-too-large");
    assert.ok(elapsedMs < 5000, `expected fast fail-closed on 256 KiB symbol, took ${elapsedMs.toFixed(1)} ms`);

    // 1b. Within raised 128 KiB / 32,768-insn cap: 20 KiB original (using 5-byte NOPs = ~4,096 insns)
    //     that previously exceeded the 16 KiB cap now succeeds!
    const medOrig: number[] = [];
    for (let i = 0; i < 4000; i++) medOrig.push(0x0f, 0x1f, 0x44, 0x00, 0x00); // 5B NOP * 4000 = 20,000 B
    medOrig.push(0xc3);
    const medElf = buildElfWithSymbol({ machine: 62, name: "med_fn", binding: "global", bytes: medOrig });
    const medPath = join(dir, "med.elf");
    writeFileSync(medPath, medElf);
    const rMedChk = runCli([
      "native-patch-check", "--elf", medPath, "--symbol", "med_fn",
      "--hex", bytesToHexLower(simpleNew),
      "--clobber-basis", "stb-global-sysv-c-abi",
      "--extra-clobbers", "rax",
      "--clobber-justification", "20 KiB original within raised 128 KiB empirical decode cap",
    ]);
    assert.equal(rMedChk.status, 0, rMedChk.stdout + rMedChk.stderr);

    // 2. Over instruction-count cap: 33,000 1-byte NOPs + ret = 33,001 B (<= 128 KiB byte cap,
    //    but > 32,768 MAX_ORIG_CONTRACT_DECODE_INSNS) -> refused in BOTH check & apply!
    const manyInsnLen = 33_001;
    const manyInsnOrig = new Array<number>(manyInsnLen).fill(0x90);
    manyInsnOrig[manyInsnLen - 1] = 0xc3;
    const manyElf = buildElfWithSymbol({ machine: 62, name: "many_insns_fn", binding: "global", bytes: manyInsnOrig });
    const manyPath = join(dir, "many.elf");
    const manyManPath = join(dir, "many-man.json");
    const noOut = join(dir, "many-no-out.elf");
    writeFileSync(manyPath, manyElf);

    const rManyChk = runCli([
      "native-patch-check", "--elf", manyPath, "--symbol", "many_insns_fn",
      "--hex", bytesToHexLower(simpleNew),
      "--clobber-basis", "stb-global-sysv-c-abi",
      "--extra-clobbers", "rax",
      "--clobber-justification", "testing instruction cap fails closed even with assumption",
    ]);
    assert.equal(rManyChk.status, 1);
    assert.equal((JSON.parse(rManyChk.stdout) as { code: string }).code, "patch-orig-too-large");

    writeFileSync(manyManPath, JSON.stringify(makeManualManifest({
      elfBytes: manyElf,
      target: "linux-x86_64",
      symbol: "many_insns_fn",
      origBytes: manyInsnOrig,
      newBytes: simpleNew,
      clobber_assumption: {
        basis: "stb-global-sysv-c-abi",
        extra_clobbers: ["rax"],
        justification: "testing apply enforces instruction cap fail-closed",
      },
    })));
    const rManyApp = runCli(["native-patch-apply", "--elf", manyPath, "--manifest", manyManPath, "--out", noOut]);
    assert.equal(rManyApp.status, 1);
    assert.equal((JSON.parse(rManyApp.stdout) as { code: string }).code, "patch-orig-too-large");
    assert.equal(existsSync(noOut), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 2.1 review fixes: padded ret imm16, caller-saved push/pop, Go ABIInternal struct-bounds, and vzeroupper XMM lane preservation", () => {
  const dir = fresh();
  try {
    // 1. r5104606264: `ret 8` followed by trailing NOP/INT3 padding -> refused as patch-return-abi-mismatch
    const paddedRetImmOrig = [0x48, 0x8d, 0x04, 0x7f, 0xc2, 0x08, 0x00, 0x0f, 0x1f, 0x40, 0x00, 0x90, 0xcc];
    const plainNew = [0x48, 0x8d, 0x04, 0x7f, 0xc3];
    const padRetElf = buildElfWithSymbol({ machine: 62, name: "padded_retimm", binding: "global", bytes: paddedRetImmOrig });
    const padRetPath = join(dir, "padded-retimm.elf");
    writeFileSync(padRetPath, padRetElf);
    const rPadRet = runCli([
      "native-patch-check", "--elf", padRetPath, "--symbol", "padded_retimm",
      "--hex", bytesToHexLower(plainNew),
      "--clobber-basis", "stb-global-sysv-c-abi",
      "--extra-clobbers", "rax",
      "--clobber-justification", "testing padded ret imm16 refusal",
    ]);
    assert.equal(rPadRet.status, 1);
    assert.equal((JSON.parse(rPadRet.stdout) as { code: string }).code, "patch-return-abi-mismatch");

    // 2. r5104606269: orig saves & restores caller-saved r11 (`push r11; mov r11, rdi; lea rax, [r11+r11*2]; pop r11; ret`)
    //    -> replacement clobbering r11 MUST be refused as patch-extra-clobber!
    const origSavesR11 = [
      0x41, 0x53,                   // push r11
      0x49, 0x89, 0xfb,             // mov r11, rdi
      0x4b, 0x8d, 0x04, 0x5b,       // lea rax, [r11 + r11*2]
      0x41, 0x5b,                   // pop r11
      0xc3,                         // ret
    ];
    const savesR11Elf = buildElfWithSymbol({ machine: 62, name: "saves_r11", binding: "global", bytes: origSavesR11 });
    const savesR11Path = join(dir, "saves-r11.elf");
    writeFileSync(savesR11Path, savesR11Elf);
    const rSavesR11 = runCli([
      "native-patch-check", "--elf", savesR11Path, "--symbol", "saves_r11",
      "--hex", bytesToHexLower(X64_CLOBBER_R11),
    ]);
    assert.equal(rSavesR11.status, 1);
    assert.equal((JSON.parse(rSavesR11.stdout) as { code: string }).code, "patch-extra-clobber");
    // Meanwhile a replacement that touches only rax (preserving r11) passes!
    const rSavesR11Ok = runCli([
      "native-patch-check", "--elf", savesR11Path, "--symbol", "saves_r11",
      "--hex", bytesToHexLower(plainNew),
    ]);
    assert.equal(rSavesR11Ok.status, 0, rSavesR11Ok.stdout + rSavesR11Ok.stderr);

    // 3. r5104606272: Go ABIInternal argument registers (`rax`, `rbx`, `rcx`, ...) accepted for --struct-bounds,
    //    and buffer-contract conflicts checked against Go ABIInternal's `rax`/`rbx` (not SysV `rdi`/`rsi`)!
    //    orig: mov rax, [rax]; nop*8; ret (reads through Go arg0 `rax`!)
    const goOrig = [0x48, 0x8b, 0x00, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3];
    const goNew = [0x48, 0x8b, 0x40, 0x08, 0xc3]; // mov rax, [rax + 8]; ret
    const goElf = buildElfWithSymbol({ machine: 62, name: "go_hdr", binding: "global", bytes: goOrig });
    const goPath = join(dir, "go-hdr.elf");
    writeFileSync(goPath, goElf);

    const sbGoRax = join(dir, "sb-go-rax.json");
    writeFileSync(sbGoRax, JSON.stringify({
      params: [{ reg: "rax", size: 16, access: "read", align: 8 }],
      justification: "Go ABIInternal arg0 rax points to 16-byte struct",
    }));
    const rGoOk = runCli([
      "native-patch-check", "--elf", goPath, "--symbol", "go_hdr",
      "--abi", "go-internal",
      "--hex", bytesToHexLower(goNew),
      "--struct-bounds", sbGoRax,
    ]);
    assert.equal(rGoOk.status, 0, rGoOk.stdout + rGoOk.stderr);

    // Conflict: --abi go-internal + --signature buf-len-to-u64 reserves `rax` and `rbx`
    const rGoConflict = runCli([
      "native-patch-check", "--elf", goPath, "--symbol", "go_hdr",
      "--abi", "go-internal",
      "--signature", "buf-len-to-u64",
      "--contract-justification", "testing Go ABIInternal buffer conflict on rax",
      "--hex", bytesToHexLower(goNew),
      "--struct-bounds", sbGoRax,
    ]);
    assert.equal(rGoConflict.status, 1);
    assert.equal((JSON.parse(rGoConflict.stdout) as { code: string }).code, "struct-bounds-arg-conflict");

    // 4. r5104606278: orig executes `vpxor ymm0, ymm0, ymm0; vzeroupper; lea rax, [rdi+rdi*2]; ret`
    //    -> replacement overwriting low XMM lane `xmm5` (`pxor xmm5, xmm5` = 66 0f ef ed) MUST be refused!
    //    -> replacement writing `ymm0` + `vzeroupper` PASSES!
    const origWithVzero = [
      0xc5, 0xfd, 0xef, 0xc0, // vpxor ymm0, ymm0, ymm0
      0xc5, 0xf8, 0x77,       // vzeroupper
      0x48, 0x8d, 0x04, 0x7f, // lea rax, [rdi + rdi*2]
      0x90, 0x90, 0xc3,       // nop; nop; ret
    ];
    const newClobbersXmm5 = [
      0x66, 0x0f, 0xef, 0xed, // pxor xmm5, xmm5 (corrupts low 128 bits of xmm5!)
      0x48, 0x8d, 0x04, 0x7f, // lea rax, [rdi + rdi*2]
      0xc3,
    ];
    const newRespectsVzero = [
      0xc5, 0xfd, 0xef, 0xc0, // vpxor ymm0, ymm0, ymm0
      0xc5, 0xf8, 0x77,       // vzeroupper
      0x48, 0x8d, 0x04, 0x7f, // lea rax, [rdi + rdi*2]
      0xc3,
    ];
    const vzOrigElf = buildElfWithSymbol({ machine: 62, name: "orig_vzero", binding: "global", bytes: origWithVzero });
    const vzOrigPath = join(dir, "orig-vzero.elf");
    writeFileSync(vzOrigPath, vzOrigElf);

    const rXmm5Refuse = runCli([
      "native-patch-check", "--elf", vzOrigPath, "--symbol", "orig_vzero",
      "--profile", "zerolang-avx2-v1",
      "--hex", bytesToHexLower(newClobbersXmm5),
    ]);
    assert.equal(rXmm5Refuse.status, 1);
    assert.equal((JSON.parse(rXmm5Refuse.stdout) as { code: string }).code, "patch-extra-clobber");

    const rVzRespectOk = runCli([
      "native-patch-check", "--elf", vzOrigPath, "--symbol", "orig_vzero",
      "--profile", "zerolang-avx2-v1",
      "--hex", bytesToHexLower(newRespectsVzero),
    ]);
    assert.equal(rVzRespectOk.status, 0, rVzRespectOk.stdout + rVzRespectOk.stderr);

    // 5. r5104785008: legacy SSE orig (`pxor xmm0, xmm0; lea rax, [rdi+rdi*2]; ret`) preserves
    //    upper bits of ymm0 -> VEX-128 replacement (`vpxor xmm0, xmm0, xmm0` = c5 f9 ef c0)
    //    implicitly zeroes ymm0_upper and MUST be refused with patch-extra-clobber!
    const sseOrig = [
      0x66, 0x0f, 0xef, 0xc0, // pxor xmm0, xmm0 (legacy SSE: preserves ymm0 upper bits)
      0x48, 0x8d, 0x04, 0x7f, // lea rax, [rdi + rdi*2]
      0x90, 0x90, 0xc3,
    ];
    const vex128New = [
      0xc5, 0xf9, 0xef, 0xc0, // vpxor xmm0, xmm0, xmm0 (VEX-128: zeroes ymm0 bits 255:128!)
      0x48, 0x8d, 0x04, 0x7f,
      0xc3,
    ];
    const sseOrigElf = buildElfWithSymbol({ machine: 62, name: "sse_orig", binding: "global", bytes: sseOrig });
    const sseOrigPath = join(dir, "sse-orig.elf");
    writeFileSync(sseOrigPath, sseOrigElf);

    const rVexOnSse = runCli([
      "native-patch-check", "--elf", sseOrigPath, "--symbol", "sse_orig",
      "--profile", "zerolang-avx2-v1",
      "--hex", bytesToHexLower(vex128New),
    ]);
    assert.equal(rVexOnSse.status, 1);
    assert.equal((JSON.parse(rVexOnSse.stdout) as { code: string }).code, "patch-extra-clobber");

    // Authorizing ymm0 explicitly on STB_GLOBAL allows VEX-128 replacement cleanly!
    const rVexOnSseAuth = runCli([
      "native-patch-check", "--elf", sseOrigPath, "--symbol", "sse_orig",
      "--profile", "zerolang-avx2-v1",
      "--hex", bytesToHexLower(vex128New),
      "--clobber-basis", "stb-global-sysv-c-abi",
      "--extra-clobbers", "ymm0",
      "--clobber-justification", "STB_GLOBAL SysV callers do not preserve upper ymm0",
    ]);
    assert.equal(rVexOnSseAuth.status, 0, rVexOnSseAuth.stdout + rVexOnSseAuth.stderr);

    // 6. r5104784998: AArch64 undecodable orig ending with plain RET (`c0 03 5f d6`) must be
    //    recognized as return_kind "ret" (not "unknown" from signed mask bug)!
    const armUndecRetOrig = [
      0x00, 0x00, 0x00, 0x00, // UDF #0 (undecodable by leaf decoder)
      0xc0, 0x03, 0x5f, 0xd6, // RET
    ];
    const armPlainRepl = [0x00, 0xf9, 0x7f, 0xd3, 0xc0, 0x03, 0x5f, 0xd6]; // lsl x0, x0, #1; ret
    const armUndecElf = buildElfWithSymbol({ machine: 183, name: "arm_undec_ret", binding: "global", bytes: armUndecRetOrig });
    const armUndecPath = join(dir, "arm-undec-ret.elf");
    writeFileSync(armUndecPath, armUndecElf);
    const rArmUndecOk = runCli([
      "native-patch-check", "--elf", armUndecPath, "--symbol", "arm_undec_ret",
      "--hex", bytesToHexLower(armPlainRepl),
      "--clobber-basis", "stb-global-aapcs64-c-abi",
      "--extra-clobbers", "x0",
      "--clobber-justification", "STB_GLOBAL AAPCS64 entrypoint with undecodable prefix and plain RET",
    ]);
    assert.equal(rArmUndecOk.status, 0, rArmUndecOk.stdout + rArmUndecOk.stderr);

    // 6b. Security finding on f9dee05: AArch64 `RET Xn` with n != 30 (e.g. `RET X16` = 0xd65f0200,
    //     `RET X1` = 0xd65f0020) MUST NOT collapse to `ret-x30`; both decoded and undecodable
    //     originals using non-x30 return registers must be refused in BOTH check & apply!
    const armNoOut = join(dir, "arm-retxn-no-out.elf");
    const armRetXnCases: readonly { label: string; orig: readonly number[] }[] = [
      // Decoded original: `add x0, x0, x0; ret x16` (0xd65f0200 = 00 02 5f d6)
      { label: "arm_decoded_ret_x16", orig: [0x00, 0x00, 0x00, 0x8b, 0x00, 0x02, 0x5f, 0xd6] },
      // Undecodable original: `udf #0; ret x16` (0xd65f0200)
      { label: "arm_undec_ret_x16", orig: [0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x5f, 0xd6] },
      // Undecodable original: `udf #0; ret x1` (0xd65f0020 = 20 00 5f d6)
      { label: "arm_undec_ret_x1", orig: [0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x5f, 0xd6] },
    ];
    for (let i = 0; i < armRetXnCases.length; i++) {
      const tc = armRetXnCases[i]!;
      const tcElf = buildElfWithSymbol({ machine: 183, name: tc.label, binding: "global", bytes: tc.orig });
      const tcPath = join(dir, `${tc.label}.elf`);
      const tcManPath = join(dir, `${tc.label}.json`);
      writeFileSync(tcPath, tcElf);

      const rTcChk = runCli([
        "native-patch-check", "--elf", tcPath, "--symbol", tc.label,
        "--hex", bytesToHexLower(armPlainRepl),
        "--clobber-basis", "stb-global-aapcs64-c-abi",
        "--extra-clobbers", "x0",
        "--clobber-justification", "testing AArch64 RET Xn (n != 30) return ABI mismatch refusal",
      ]);
      assert.equal(rTcChk.status, 1, `expected check reject for ${tc.label}`);
      assert.equal((JSON.parse(rTcChk.stdout) as { code: string }).code, "patch-return-abi-mismatch");

      writeFileSync(tcManPath, JSON.stringify(makeManualManifest({
        elfBytes: tcElf,
        target: "linux-aarch64",
        symbol: tc.label,
        origBytes: tc.orig,
        newBytes: armPlainRepl,
        clobber_assumption: {
          basis: "stb-global-aapcs64-c-abi",
          extra_clobbers: ["x0"],
          justification: "testing apply reject for AArch64 RET Xn (n != 30)",
        },
      })));
      const rTcApp = runCli(["native-patch-apply", "--elf", tcPath, "--manifest", tcManPath, "--out", armNoOut]);
      assert.equal(rTcApp.status, 1, `expected apply reject for ${tc.label}`);
      assert.equal((JSON.parse(rTcApp.stdout) as { code: string }).code, "patch-return-abi-mismatch");
      assert.equal(existsSync(armNoOut), false);
    }

    // 7. Security finding on 82f3f24: x86-64 `ret imm16` whose high immediate byte resembles
    //    NOP (0x90) or INT3 (0xcc) — including `ret 0x90c3` (c2 c3 90), `ret 0xccc3` (c2 c3 cc),
    //    `ret 0xcc00` (c2 00 cc), `ret 0x9000` (c2 00 90), both with decoded prefix and after an
    //    undecodable opcode (`hlt` = 0xf4) — MUST be refused in BOTH check & apply!
    const noOut = join(dir, "retimm-pad-no-out.elf");
    const retImmCases: readonly { label: string; orig: readonly number[] }[] = [
      { label: "ret_0x90c3", orig: [0x48, 0x8d, 0x04, 0x7f, 0xc2, 0xc3, 0x90] },
      { label: "ret_0xccc3", orig: [0x48, 0x8d, 0x04, 0x7f, 0xc2, 0xc3, 0xcc] },
      { label: "ret_0xcc00", orig: [0x48, 0x8d, 0x04, 0x7f, 0xc2, 0x00, 0xcc] },
      { label: "ret_0x9000", orig: [0x48, 0x8d, 0x04, 0x7f, 0xc2, 0x00, 0x90] },
      { label: "hlt_ret_0x90c3", orig: [0xf4, 0x90, 0x90, 0x90, 0xc2, 0xc3, 0x90] },
      { label: "hlt_ret_0xccc3", orig: [0xf4, 0x90, 0x90, 0x90, 0xc2, 0xc3, 0xcc] },
      { label: "hlt_ret_0xcc00", orig: [0xf4, 0x90, 0x90, 0x90, 0xc2, 0x00, 0xcc] },
    ];
    for (let i = 0; i < retImmCases.length; i++) {
      const tc = retImmCases[i]!;
      const tcElf = buildElfWithSymbol({ machine: 62, name: tc.label, binding: "global", bytes: tc.orig });
      const tcPath = join(dir, `${tc.label}.elf`);
      const tcManPath = join(dir, `${tc.label}.json`);
      writeFileSync(tcPath, tcElf);

      const rTcChk = runCli([
        "native-patch-check", "--elf", tcPath, "--symbol", tc.label,
        "--hex", bytesToHexLower(plainNew),
        "--clobber-basis", "stb-global-sysv-c-abi",
        "--extra-clobbers", "rax",
        "--clobber-justification", "testing ret imm16 high-byte padding collision refusal",
      ]);
      assert.equal(rTcChk.status, 1, `expected check reject for ${tc.label}`);
      assert.equal((JSON.parse(rTcChk.stdout) as { code: string }).code, "patch-return-abi-mismatch");

      writeFileSync(tcManPath, JSON.stringify(makeManualManifest({
        elfBytes: tcElf,
        target: "linux-x86_64",
        symbol: tc.label,
        origBytes: tc.orig,
        newBytes: plainNew,
        clobber_assumption: {
          basis: "stb-global-sysv-c-abi",
          extra_clobbers: ["rax"],
          justification: "testing apply reject for ret imm16 high-byte padding collision",
        },
      })));
      const rTcApp = runCli(["native-patch-apply", "--elf", tcPath, "--manifest", tcManPath, "--out", noOut]);
      assert.equal(rTcApp.status, 1, `expected apply reject for ${tc.label}`);
      assert.equal((JSON.parse(rTcApp.stdout) as { code: string }).code, "patch-return-abi-mismatch");
      assert.equal(existsSync(noOut), false);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
