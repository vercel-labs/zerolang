/**
 * Positive and negative tests for ELF/project image caps (`--max-image-bytes`),
 * combined `.data` + `.bss` tail (`p_memsz - p_filesz`) accounting, `MAX_SECTION_HEADERS = 4096`,
 * `EI_OSABI === 3` in `inspectImageEnvelope`, ELF page-congruence with disjoint rounded pages,
 * standalone x86-64 and AArch64 CPU feature gates, dual 4K/64K RELRO reporting, and optional
 * `intent.md` / `tests/public.json` (`ABSENT_FILE_DIGEST = "none:absent"`) for non-evaluator verify.
 */
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";

import { AARCH64_ARCH, X86_64_ARCH } from "../src/arch/descriptor.ts";
import { stepCpu } from "../src/arm64/emu/cpu.ts";
import { EmuMemory, PERM_R, PERM_W, PERM_X } from "../src/arm64/emu/memory.ts";
import { Arm64Cpu, STEP_OK, STEP_SVC } from "../src/arm64/emu/state.ts";
import {
  ABSENT_FILE_DIGEST,
  intentDigest,
  loadProject,
  testsDigest,
} from "../src/project/project.ts";
import { checkReceipt, digestBytes, digestText, sealReceipt, type Receipt } from "../src/receipt/receipt.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import {
  inspectImageEnvelope,
  MAX_HARDENING_IMAGE_BYTES,
  MAX_IMAGE_BYTES,
  MAX_SECTION_HEADERS,
  NONE_ENVELOPE_DIGEST,
  parseMaxImageBytes,
  STANDALONE_CPU_GATE_AES_BYTES,
  STANDALONE_CPU_GATE_AES_CET_BYTES,
  STANDALONE_CPU_GATE_ARM64_AES_BTI_BYTES,
  STANDALONE_CPU_GATE_ARM64_AES_BYTES,
  STANDALONE_CPU_GATE_ARM64_CRC32_BTI_BYTES,
  STANDALONE_CPU_GATE_ARM64_CRC32_BYTES,
  STANDALONE_CPU_GATE_ARM64_CRYPTO_BTI_BYTES,
  STANDALONE_CPU_GATE_ARM64_CRYPTO_BYTES,
  STANDALONE_CPU_GATE_ARM64_DOTPROD_BTI_BYTES,
  STANDALONE_CPU_GATE_ARM64_DOTPROD_BYTES,
  STANDALONE_CPU_GATE_ARM64_LSE_BTI_BYTES,
  STANDALONE_CPU_GATE_ARM64_LSE_BYTES,
  STANDALONE_CPU_GATE_ARM64_SHA_BTI_BYTES,
  STANDALONE_CPU_GATE_ARM64_SHA_BYTES,
  STANDALONE_CPU_GATE_AVX2_BYTES,
  STANDALONE_CPU_GATE_CRYPTO_BYTES,
  STANDALONE_CPU_GATE_CRYPTO_CET_BYTES,
  STANDALONE_CPU_GATE_SHA_BYTES,
  STANDALONE_CPU_GATE_SHA_CET_BYTES,
  STANDALONE_CPU_GATE_V2_BYTES,
  STANDALONE_CPU_GATE_V2_CET_BYTES,
  verifyElf,
  verifyElfHardening,
  type ElfVerifyResult,
} from "../src/verify/elf.ts";
import { deriveStandaloneElfRanges, verifyStandaloneElf } from "../src/verify/elf-project.ts";
import {
  AVX2_PROFILE,
  LEAF_PROFILE,
  SIMD_PROFILE,
} from "../src/verify/isa-profile.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { verifyProject } from "../src/verify/project-verify.ts";
import { ROOT, runCli } from "./harness.ts";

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

function w16(buf: number[] | Uint8Array, off: number, val: number): void {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
}

function w32(buf: number[] | Uint8Array, off: number, val: number): void {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
  buf[off + 2] = (val >>> 16) & 0xff;
  buf[off + 3] = (val >>> 24) & 0xff;
}

function w64(buf: number[] | Uint8Array, off: number, val: number): void {
  const lo = val >>> 0;
  const hi = Math.floor(val / 4294967296) >>> 0;
  w32(buf, off, lo);
  w32(buf, off + 4, hi);
}

type PhSpec = {
  type: number;
  flags: number;
  off: number;
  va: number;
  filesz: number;
  memsz: number;
  align: number;
};

function writeElfHeader(
  buf: number[] | Uint8Array,
  opts: {
    osabi?: number;
    type?: number;
    machine: number;
    entry: number;
    phoff?: number;
    shoff?: number;
    phnum: number;
    shentsize?: number;
    shnum?: number;
  },
): void {
  buf[0] = 0x7f;
  buf[1] = 0x45;
  buf[2] = 0x4c;
  buf[3] = 0x46;
  buf[4] = 2; // ELFCLASS64
  buf[5] = 1; // ELFDATA2LSB
  buf[6] = 1; // EV_CURRENT
  buf[7] = opts.osabi ?? 0;
  w16(buf, 16, opts.type ?? 2);
  w16(buf, 18, opts.machine);
  w32(buf, 20, 1);
  w64(buf, 24, opts.entry);
  w64(buf, 32, opts.phoff ?? 64);
  w64(buf, 40, opts.shoff ?? 0);
  w32(buf, 48, 0);
  w16(buf, 52, 64);
  w16(buf, 54, 56);
  w16(buf, 56, opts.phnum);
  w16(buf, 58, opts.shentsize ?? 0);
  w16(buf, 60, opts.shnum ?? 0);
  w16(buf, 62, 0);
}

function writePhdrs(buf: number[] | Uint8Array, phoff: number, phs: readonly PhSpec[]): void {
  for (let i = 0; i < phs.length; i++) {
    const at = phoff + i * 56;
    const p = phs[i]!;
    w32(buf, at + 0, p.type);
    w32(buf, at + 4, p.flags);
    w64(buf, at + 8, p.off);
    w64(buf, at + 16, p.va);
    w64(buf, at + 24, p.va);
    w64(buf, at + 32, p.filesz);
    w64(buf, at + 40, p.memsz);
    w64(buf, at + 48, p.align);
  }
}

/**
 * Builds a minimal standalone ELF64 (x86-64 or AArch64) with RO header segment, RX code segment,
 * optional RW `.data`+`.bss` segment, optional `PT_GNU_PROPERTY`, optional `PT_TLS`, and NX stack.
 */
function buildStandaloneFixture(opts: {
  arch: "x64" | "arm64";
  code: readonly number[];
  codeOff?: number;
  codeVa?: number;
  codeCap?: number;
  totalSize?: number;
  rodataFilesz?: number;
  rwData?: { off: number; va: number; filesz: number; memsz: number };
  x64IsaNeeded?: number;
  x64Cet?: boolean;
  arm64BtiPac?: boolean;
  includeTls?: boolean;
  shnum?: number;
  relaSectionAt?: number;
  osabi?: number;
  elfType?: number;
}): number[] {
  const isArm64 = opts.arch === "arm64";
  const trapPat = isArm64 ? [0x00, 0x00, 0x20, 0xd4] : [0xcc];
  const baseVa = opts.elfType === 3 ? 0 : 0x400000;
  const codeOff = opts.codeOff ?? 0x1000;
  const codeVa = opts.codeVa ?? (baseVa + codeOff);
  const codeCap = opts.codeCap ?? opts.code.length;

  const hasNote = (opts.x64IsaNeeded ?? 0) !== 0 || opts.x64Cet === true || opts.arm64BtiPac === true;
  const noteOff = 0x400;
  const noteBytes: number[] = [];
  if (hasNote) {
    const props: { type: number; val: number }[] = [];
    if (opts.x64Cet === true) {
      props.push({ type: 0xc0000002, val: 0x3 }); // IBT | SHSTK
    }
    if ((opts.x64IsaNeeded ?? 0) !== 0) {
      props.push({ type: 0xc0008002, val: opts.x64IsaNeeded! });
    }
    if (opts.arm64BtiPac === true) {
      props.push({ type: 0xc0000000, val: 0x3 }); // BTI | PAC
    }
    const descSize = props.length * 16;
    const totalNote = 16 + descSize;
    for (let i = 0; i < totalNote; i++) noteBytes.push(0);
    w32(noteBytes, 0, 4); // namesz = "GNU\0"
    w32(noteBytes, 4, descSize);
    w32(noteBytes, 8, 5); // NT_GNU_PROPERTY_TYPE_0
    noteBytes[12] = 0x47;
    noteBytes[13] = 0x4e;
    noteBytes[14] = 0x55;
    noteBytes[15] = 0x00;
    for (let i = 0; i < props.length; i++) {
      const pOff = 16 + i * 16;
      w32(noteBytes, pOff + 0, props[i]!.type);
      w32(noteBytes, pOff + 4, 4);
      w32(noteBytes, pOff + 8, props[i]!.val);
      w32(noteBytes, pOff + 12, 0);
    }
  }

  const shnum = opts.shnum ?? 0;
  const shBytes = shnum * 64;
  const rwEnd = opts.rwData !== undefined ? opts.rwData.off + opts.rwData.filesz : 0;
  const roFilesz = opts.rodataFilesz ?? (hasNote ? Math.max(0x500, noteOff + noteBytes.length) : 0x200);
  const codePageStart = Math.floor(codeOff / 0x1000) * 0x1000;
  const codePageEnd = Math.ceil((codeOff + codeCap) / 0x1000) * 0x1000;
  const minEnd = Math.max(roFilesz, codeOff + codeCap, rwEnd);
  // Keep section headers on a separate 4 KiB page so they never share an executable file page.
  const shoff = shnum > 0 ? Math.max(codePageEnd, Math.ceil(minEnd / 0x1000) * 0x1000) : 0;
  const totalSize = Math.max(opts.totalSize ?? 0, shoff + shBytes, minEnd);

  const img = new Array<number>(totalSize).fill(0);
  for (let i = 0; i < noteBytes.length; i++) {
    img[noteOff + i] = noteBytes[i]!;
  }
  // Fill the full mapped executable page range (when not overlapping page 0 header) with trap
  // padding, then write authored code bytes.
  const trapFillStart = codePageStart >= 0x1000 ? codePageStart : codeOff;
  const trapFillEnd = Math.min(totalSize, codePageEnd);
  for (let off = trapFillStart; off < trapFillEnd; off++) {
    img[off] = trapPat[(off - codePageStart) % trapPat.length]!;
  }
  for (let i = 0; i < opts.code.length; i++) {
    img[codeOff + i] = opts.code[i]!;
  }

  const phs: PhSpec[] = [
    { type: 1, flags: 4, off: 0, va: baseVa, filesz: roFilesz, memsz: roFilesz, align: 0x1000 },
    { type: 1, flags: 5, off: codeOff, va: codeVa, filesz: codeCap, memsz: codeCap, align: 0x1000 },
  ];
  if (opts.rwData !== undefined) {
    phs.push({
      type: 1,
      flags: 6,
      off: opts.rwData.off,
      va: opts.rwData.va,
      filesz: opts.rwData.filesz,
      memsz: opts.rwData.memsz,
      align: 0x1000,
    });
  }
  if (hasNote) {
    phs.push({
      type: 0x6474e553, // PT_GNU_PROPERTY
      flags: 4,
      off: noteOff,
      va: baseVa + noteOff,
      filesz: noteBytes.length,
      memsz: noteBytes.length,
      align: 8,
    });
  }
  if (opts.includeTls === true) {
    phs.push({
      type: 7, // PT_TLS
      flags: 4,
      off: 0,
      va: baseVa,
      filesz: 16,
      memsz: 16,
      align: 8,
    });
  }
  phs.push({
    type: 0x6474e551, // PT_GNU_STACK (NX)
    flags: 6,
    off: 0,
    va: 0,
    filesz: 0,
    memsz: 0,
    align: 16,
  });

  writeElfHeader(img, {
    osabi: opts.osabi ?? 0,
    type: opts.elfType ?? 2,
    machine: isArm64 ? 183 : 62,
    entry: codeVa,
    phoff: 64,
    shoff,
    phnum: phs.length,
    shentsize: shnum > 0 ? 64 : 0,
    shnum,
  });
  writePhdrs(img, 64, phs);

  if (shnum > 0 && opts.relaSectionAt !== undefined && opts.relaSectionAt < shnum) {
    const shAt = shoff + opts.relaSectionAt * 64;
    w32(img, shAt + 4, 4); // SHT_RELA
  }
  return img;
}

/* ---- 1. --max-image-bytes up to 64 MiB (x86-64 and AArch64 + projects) --- */

test("opt-in --max-image-bytes accepts > 1 MiB ELF and project images on x86-64 and AArch64 while default 1 MiB cap stays fail-closed", () => {
  assert.equal(parseMaxImageBytes("1048576"), MAX_IMAGE_BYTES);
  assert.equal(parseMaxImageBytes("0x200000"), 2 * 1024 * 1024);
  assert.equal(parseMaxImageBytes(String(MAX_HARDENING_IMAGE_BYTES)), MAX_HARDENING_IMAGE_BYTES);
  assert.equal(parseMaxImageBytes(String(MAX_IMAGE_BYTES - 1)), null);
  assert.equal(parseMaxImageBytes(String(MAX_HARDENING_IMAGE_BYTES + 1)), null);
  assert.equal(parseMaxImageBytes("not-a-number"), null);

  // x86-64 exit_group(0): 31 ff b8 e7 00 00 00 0f 05
  const x64Exit0 = [0x31, 0xff, 0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05];
  // AArch64 exit_group(0): mov x0, #0; mov x8, #94; svc #0
  const arm64Exit0 = [0x00, 0x00, 0x80, 0xd2, 0xc8, 0x0b, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4];

  const largeRoSize = 0x180000; // 1.5 MiB .rodata
  const x64Large = buildStandaloneFixture({
    arch: "x64",
    code: x64Exit0,
    rodataFilesz: largeRoSize,
    codeOff: largeRoSize,
    codeVa: 0x400000 + largeRoSize,
  });
  const arm64Large = buildStandaloneFixture({
    arch: "arm64",
    code: arm64Exit0,
    rodataFilesz: largeRoSize,
    codeOff: largeRoSize,
    codeVa: 0x400000 + largeRoSize,
  });

  // Negative: default 1 MiB cap refuses > 1 MiB ELF on both architectures, and NaN/Infinity fail closed.
  const x64Def = verifyStandaloneElf(x64Large, { allowSyscalls: "exit_group" });
  assert.equal(x64Def.status, "refused");
  if (x64Def.status === "refused") assert.equal(x64Def.report.code, "elf-layout");

  const armDef = verifyStandaloneElf(arm64Large, { allowSyscalls: "exit_group" });
  assert.equal(armDef.status, "refused");
  if (armDef.status === "refused") assert.equal(armDef.report.code, "elf-layout");

  for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    const res = verifyElf(x64Large, {
      layout: "standalone",
      ranges: deriveStandaloneElfRanges(x64Large, X86_64_ARCH),
      allowedSyscalls: ["exit_group"],
      maxImageBytes: bad,
    });
    assert.equal(res.ok, false);
    assert.equal(res.code, "elf-layout");
  }

  // Positive: opt-in maxImageBytes accepts 1.5 MiB ELF on both x86-64 and AArch64.
  const x64Ok = verifyStandaloneElf(x64Large, {
    allowSyscalls: "exit_group",
    maxImageBytes: 2 * 1024 * 1024,
  });
  assert.equal(x64Ok.status, "ok", x64Ok.status === "refused" ? x64Ok.report.message : "");

  const armOk = verifyStandaloneElf(arm64Large, {
    allowSyscalls: "exit_group",
    maxImageBytes: 2 * 1024 * 1024,
  });
  assert.equal(armOk.status, "ok", armOk.status === "refused" ? armOk.report.message : "");

  // End-to-end CLI: verify-elf, verify --project, create, project-range with --max-image-bytes.
  const dir = makeScratch("zl-max-image-");
  const x64Path = join(dir, "large-x64.elf");
  const armPath = join(dir, "large-arm64.elf");
  writeFileSync(x64Path, Buffer.from(x64Large));
  writeFileSync(armPath, Buffer.from(arm64Large));

  const cliDef = runCli(["verify-elf", "--elf", x64Path, "--allow-syscalls", "exit_group"]);
  assert.equal(cliDef.status, 1);
  assert.equal((JSON.parse(cliDef.stdout) as ElfVerifyResult).code, "elf-layout");

  const cliX64 = runCli([
    "verify-elf",
    "--elf", x64Path,
    "--allow-syscalls", "exit_group",
    "--max-image-bytes", String(2 * 1024 * 1024),
  ]);
  assert.equal(cliX64.status, 0, cliX64.stdout + cliX64.stderr);

  const cliArm = runCli([
    "verify-elf",
    "--elf", armPath,
    "--allow-syscalls", "exit_group",
    "--max-image-bytes", String(2 * 1024 * 1024),
  ]);
  assert.equal(cliArm.status, 0, cliArm.stdout + cliArm.stderr);

  // Out-of-range --max-image-bytes fails closed with exit 2.
  assert.equal(
    runCli(["verify-elf", "--elf", x64Path, "--max-image-bytes", String(MAX_HARDENING_IMAGE_BYTES + 1)]).status,
    2,
  );

  // Project with > 1 MiB ELF image: verify --project and create + project-range.
  const projDir = join(dir, "large-proj");
  mkdirSync(projDir, { recursive: true });
  writeFileSync(join(projDir, "app"), Buffer.from(x64Large));
  writeFileSync(
    join(projDir, "project.json"),
    JSON.stringify({
      schema: "zerolang-project-v1",
      target: "linux-x86_64",
      abi: "zerolang-leaf-v1",
      allowed_syscalls: ["exit_group"],
      ranges: [
        {
          range_id: "entry",
          file_offset: largeRoSize,
          capacity: x64Exit0.length,
          used_length: x64Exit0.length,
          allowed_edges: [],
        },
      ],
    }, null, 2) + "\n",
  );
  // Default cap refuses project image > 1 MiB.
  const projDef = runCli(["verify", "--project", projDir, "--layout", "standalone", "--no-compact"]);
  assert.equal(projDef.status, 1);
  assert.equal((JSON.parse(projDef.stdout) as { code: string }).code, "project-invalid");

  // With --max-image-bytes (and without intent.md / tests/public.json!), verify succeeds.
  const projOk = runCli([
    "verify",
    "--project", projDir,
    "--layout", "standalone",
    "--max-image-bytes", String(2 * 1024 * 1024),
    "--no-compact",
  ]);
  assert.equal(projOk.status, 0, projOk.stdout + projOk.stderr);

  // create + project-range accept --max-image-bytes up to 64 MiB and refuse past it.
  const createdDir = join(dir, "created-large");
  const createRes = runCli([
    "create",
    createdDir,
    "--range", `leaf:${String(largeRoSize)}:64`,
    "--leaf", "31 c0 c3",
    "--max-image-bytes", String(2 * 1024 * 1024),
  ]);
  assert.equal(createRes.status, 0, createRes.stdout + createRes.stderr);
  const addRangeRes = runCli([
    "project-range",
    "--project", createdDir,
    "--add", "ro_blob",
    "--offset", String(largeRoSize + 0x1000),
    "--capacity", "4096",
    "--kind", "data",
    "--max-image-bytes", String(2 * 1024 * 1024),
  ]);
  assert.equal(addRangeRes.status, 0, addRangeRes.stdout + addRangeRes.stderr);
});

/* ---- 2. BSS tail (p_memsz - p_filesz) + PT_TLS safety kept --------------- */

test("maxBssBytes applies to (p_memsz - p_filesz) on combined .data+.bss RW segments on x86-64 and AArch64 while PT_TLS stays refused", () => {
  const x64Exit0 = [0x31, 0xff, 0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05];
  const arm64Exit0 = [0x00, 0x00, 0x80, 0xd2, 0xc8, 0x0b, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4];

  // Combined .data (4 KiB file-backed) + .bss (2 MiB zero tail) => p_memsz = 2 MiB + 4 KiB.
  const bss2M = 2 * 1024 * 1024;
  const x64Combined = buildStandaloneFixture({
    arch: "x64",
    code: x64Exit0,
    rwData: { off: 0x2000, va: 0x402000, filesz: 0x1000, memsz: 0x1000 + bss2M },
  });
  const armCombined = buildStandaloneFixture({
    arch: "arm64",
    code: arm64Exit0,
    rwData: { off: 0x2000, va: 0x402000, filesz: 0x1000, memsz: 0x1000 + bss2M },
  });

  // Negative: default 1 MiB BSS cap refuses 2 MiB tail; 2 MiB - 1 also refuses.
  const x64TooBig = verifyStandaloneElf(x64Combined, { allowSyscalls: "exit_group" });
  assert.equal(x64TooBig.status, "refused");
  if (x64TooBig.status === "refused") assert.equal(x64TooBig.report.code, "elf-layout");

  const x64Tight = verifyStandaloneElf(x64Combined, { allowSyscalls: "exit_group", maxBssBytes: bss2M - 1 });
  assert.equal(x64Tight.status, "refused");
  if (x64Tight.status === "refused") assert.equal(x64Tight.report.code, "elf-layout");

  // Positive: exact maxBssBytes = 2 MiB accepts combined 4 KiB .data + 2 MiB .bss on BOTH x86-64 and AArch64!
  const x64Ok = verifyStandaloneElf(x64Combined, { allowSyscalls: "exit_group", maxBssBytes: bss2M });
  assert.equal(x64Ok.status, "ok", x64Ok.status === "refused" ? x64Ok.report.message : "");

  const armOk = verifyStandaloneElf(armCombined, { allowSyscalls: "exit_group", maxBssBytes: bss2M });
  assert.equal(armOk.status, "ok", armOk.status === "refused" ? armOk.report.message : "");

  // Positive: combined 4 KiB .data + 1 MiB .bss (total memsz = 1 MiB + 4 KiB, tail = 1 MiB) passes default cap!
  const x64DefaultTail = buildStandaloneFixture({
    arch: "x64",
    code: x64Exit0,
    rwData: { off: 0x2000, va: 0x402000, filesz: 0x1000, memsz: 0x1000 + MAX_IMAGE_BYTES },
  });
  const defTailOk = verifyStandaloneElf(x64DefaultTail, { allowSyscalls: "exit_group" });
  assert.equal(defTailOk.status, "ok", defTailOk.status === "refused" ? defTailOk.report.message : "");

  // Negative (SAFETY): executable segment with p_memsz > p_filesz is STILL refused even with --max-bss-bytes.
  const execBss = x64Combined.slice();
  w64(execBss, 64 + 56 + 40, 0x2000); // PT_LOAD[1] (PF_X) p_memsz > p_filesz
  const execBssRes = verifyStandaloneElf(execBss, { allowSyscalls: "exit_group", maxBssBytes: bss2M });
  assert.equal(execBssRes.status, "refused");

  // Negative (SAFETY): PT_TLS remains strictly refused in standalone verification.
  const tlsImg = buildStandaloneFixture({ arch: "x64", code: x64Exit0, includeTls: true });
  const tlsRes = verifyStandaloneElf(tlsImg, { allowSyscalls: "exit_group" });
  assert.equal(tlsRes.status, "refused");
  if (tlsRes.status === "refused") assert.equal(tlsRes.report.code, "elf-layout");
});

/* ---- 3. MAX_SECTION_HEADERS = 4096 --------------------------------------- */

test("verifyElf accepts up to MAX_SECTION_HEADERS (4096) section headers and refuses 4097 or SHT_RELA past 256", () => {
  assert.equal(MAX_SECTION_HEADERS, 4096);
  const x64Exit0 = [0x31, 0xff, 0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05];

  const img300 = buildStandaloneFixture({ arch: "x64", code: x64Exit0, shnum: 300 });
  const res300 = verifyStandaloneElf(img300, { allowSyscalls: "exit_group" });
  assert.equal(res300.status, "ok", res300.status === "refused" ? res300.report.message : "");

  const img4096 = buildStandaloneFixture({ arch: "x64", code: x64Exit0, shnum: 4096 });
  const res4096 = verifyStandaloneElf(img4096, { allowSyscalls: "exit_group" });
  assert.equal(res4096.status, "ok", res4096.status === "refused" ? res4096.report.message : "");

  // Negative 1: 4097 section headers fails closed with elf-malformed.
  const img4097 = buildStandaloneFixture({ arch: "x64", code: x64Exit0, shnum: 4097 });
  const res4097 = verifyStandaloneElf(img4097, { allowSyscalls: "exit_group" });
  assert.equal(res4097.status, "refused");
  if (res4097.status === "refused") assert.equal(res4097.report.code, "elf-malformed");

  // Negative 2: SHT_RELA hidden at section index 300 (> old 256 cap) is still caught and refused.
  const imgRela300 = buildStandaloneFixture({ arch: "x64", code: x64Exit0, shnum: 320, relaSectionAt: 300 });
  const resRela300 = verifyStandaloneElf(imgRela300, { allowSyscalls: "exit_group" });
  assert.equal(resRela300.status, "refused");
  if (resRela300.status === "refused") assert.equal(resRela300.report.code, "elf-relocation");
});

/* ---- 4. EI_OSABI === 3 in inspectImageEnvelope --------------------------- */

test("inspectImageEnvelope accepts EI_OSABI 0 and 3 (ELFOSABI_GNU) on x86-64 and AArch64 and refuses other OSABIs", () => {
  const dir = makeScratch("zl-osabi-");
  for (const tpl of ["elf64-pie", "elf64-pie-arm64"] as const) {
    const pdir = join(dir, tpl);
    const created = runCli(["new", pdir, "--template", tpl]);
    assert.equal(created.status, 0, created.stdout + created.stderr);
    const app = Array.from(readFileSync(join(pdir, "app")));

    // Positive: EI_OSABI === 0 (SysV) and EI_OSABI === 3 (GNU/Linux).
    assert.equal(app[7], 0);
    const env0 = inspectImageEnvelope(app);
    assert.equal(env0.kind, "pinned");
    assert.equal(env0.ok, true);

    const appGnu = app.slice();
    appGnu[7] = 3;
    const env3 = inspectImageEnvelope(appGnu);
    assert.equal(env3.kind, "pinned");
    assert.equal(env3.ok, true);
    if (env0.kind === "pinned" && env3.kind === "pinned") {
      assert.equal(env3.digest, env0.digest);
    }

    // Negative: EI_OSABI === 9 (FreeBSD) refused fail-closed.
    const appBsd = app.slice();
    appBsd[7] = 9;
    const env9 = inspectImageEnvelope(appBsd);
    assert.equal(env9.kind, "invalid");
    assert.equal(env9.ok, false);
    if (env9.kind === "invalid") assert.equal(env9.code, "elf-malformed");
  }
});

/* ---- 5. ELF page-congruence with disjoint rounded pages ------------------ */

test("verifyElf accepts page-congruent segments with trap-padded executable page prefixes and rejects header/unverified prefixes and branches into prefixes", () => {
  const x64Exit0 = [0x31, 0xff, 0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05];
  const arm64Exit0 = [0x00, 0x00, 0x80, 0xd2, 0xc8, 0x0b, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4];

  // Positive 1 (x86-64): page-congruent executable segment at off=0x1100, va=0x401100 with
  // trap-padded rounded-down prefix [0x1000, 0x1100) and non-executable page-congruent RW data
  // segment sharing file page 0 at off=0x200, va=0x402200 (disjoint virtual page [0x402000, 0x403000)).
  const congruentX64 = buildStandaloneFixture({
    arch: "x64",
    code: x64Exit0,
    rodataFilesz: 0x200,
    codeOff: 0x1100,
    codeVa: 0x401100,
    codeCap: 0x10,
    rwData: { off: 0x200, va: 0x402200, filesz: 0x40, memsz: 0x40 },
  });
  const congruentX64Res = verifyStandaloneElf(congruentX64, { allowSyscalls: "exit_group" });
  assert.equal(congruentX64Res.status, "ok", congruentX64Res.status === "refused" ? congruentX64Res.report.message : "");

  // Positive 2 (AArch64 parity): page-congruent executable segment at off=0x1100, va=0x401100 with
  // `brk #0`-padded prefix [0x1000, 0x1100) and non-exec RW data segment at off=0x200, va=0x402200.
  const congruentArm64 = buildStandaloneFixture({
    arch: "arm64",
    code: arm64Exit0,
    rodataFilesz: 0x200,
    codeOff: 0x1100,
    codeVa: 0x401100,
    codeCap: 0x10,
    rwData: { off: 0x200, va: 0x402200, filesz: 0x40, memsz: 0x40 },
  });
  const congruentArmRes = verifyStandaloneElf(congruentArm64, { allowSyscalls: "exit_group" });
  assert.equal(congruentArmRes.status, "ok", congruentArmRes.status === "refused" ? congruentArmRes.report.message : "");

  // Negative 1 (Security Review Finding 1 — HIGH): executable segment at off=0x100, va=0x401100
  // would map ELF header bytes [0x000, 0x100) as PROT_EXEC under Linux page rounding -> MUST fail closed (`elf-coverage`)!
  const execMapsHeader = buildStandaloneFixture({
    arch: "x64",
    code: x64Exit0,
    rodataFilesz: 0x100,
    codeOff: 0x100,
    codeVa: 0x401100,
    codeCap: 0x10,
  });
  const execMapsHeaderRes = verifyStandaloneElf(execMapsHeader, { allowSyscalls: "exit_group" });
  assert.equal(execMapsHeaderRes.status, "refused");
  if (execMapsHeaderRes.status === "refused") assert.equal(execMapsHeaderRes.report.code, "elf-coverage");

  // Negative 2 (Security Review Finding 1 — HIGH): non-trap bytes (hidden `0f 05` syscall!)
  // inside the rounded-down executable prefix [0x1000, 0x1100) -> MUST fail closed (`elf-coverage`)!
  const hiddenPrefixSyscall = congruentX64.slice();
  hiddenPrefixSyscall[0x1020] = 0x0f;
  hiddenPrefixSyscall[0x1021] = 0x05;
  const hiddenPrefixRes = verifyStandaloneElf(hiddenPrefixSyscall, { allowSyscalls: "exit_group" });
  assert.equal(hiddenPrefixRes.status, "refused");
  if (hiddenPrefixRes.status === "refused") assert.equal(hiddenPrefixRes.report.code, "elf-coverage");

  // Negative 3 (Security Review Finding 1 — HIGH): direct branch from authored code into the
  // rounded-down executable page prefix [0x401000, 0x401100) MUST be rejected (`edge-into-trap`)
  // on BOTH x86-64 and AArch64!
  // x86-64: `jmp 0x401000` from 0x401100 => e9 fb fe ff ff (rel32 = -0x105 = 0xfffffefb)
  const x64BranchPrefix = buildStandaloneFixture({
    arch: "x64",
    code: [0xe9, 0xfb, 0xfe, 0xff, 0xff],
    rodataFilesz: 0x200,
    codeOff: 0x1100,
    codeVa: 0x401100,
    codeCap: 0x10,
  });
  const x64BranchPrefixRes = verifyStandaloneElf(x64BranchPrefix, { allowSyscalls: "exit_group" });
  assert.equal(x64BranchPrefixRes.status, "refused");
  if (x64BranchPrefixRes.status === "refused") assert.equal(x64BranchPrefixRes.report.code, "edge-into-trap");

  // AArch64: `b 0x401000` from 0x401100 => imm26 = -64 (0x3ffffc0) => 0x17ffffc0 -> c0 ff ff 17
  const armBranchPrefix = buildStandaloneFixture({
    arch: "arm64",
    code: [0xc0, 0xff, 0xff, 0x17],
    rodataFilesz: 0x200,
    codeOff: 0x1100,
    codeVa: 0x401100,
    codeCap: 0x10,
  });
  const armBranchPrefixRes = verifyStandaloneElf(armBranchPrefix, { allowSyscalls: "exit_group" });
  assert.equal(armBranchPrefixRes.status, "refused");
  if (armBranchPrefixRes.status === "refused") assert.equal(armBranchPrefixRes.report.code, "edge-into-trap");

  // Negative 4 (Security Review Finding 1): direct branch into rounded-up page tail [0x401110, 0x402000) -> edge-into-trap.
  // x86-64: `jmp 0x401200` from 0x401100 => e9 fb 00 00 00 (rel32 = +0xfb)
  const x64BranchTail = buildStandaloneFixture({
    arch: "x64",
    code: [0xe9, 0xfb, 0x00, 0x00, 0x00],
    rodataFilesz: 0x200,
    codeOff: 0x1100,
    codeVa: 0x401100,
    codeCap: 0x10,
  });
  const x64BranchTailRes = verifyStandaloneElf(x64BranchTail, { allowSyscalls: "exit_group" });
  assert.equal(x64BranchTailRes.status, "refused");
  if (x64BranchTailRes.status === "refused") assert.equal(x64BranchTailRes.report.code, "edge-into-trap");

  // Negative 5: non-congruent segment (p_offset % 4096 != p_vaddr % 4096) -> elf-segment-unaligned.
  const badCongruence = buildStandaloneFixture({
    arch: "x64",
    code: x64Exit0,
    rodataFilesz: 0x100,
    codeOff: 0x1104,
    codeVa: 0x401100,
    codeCap: 0x10,
  });
  const badCongRes = verifyStandaloneElf(badCongruence, { allowSyscalls: "exit_group" });
  assert.equal(badCongRes.status, "refused");
  if (badCongRes.status === "refused") assert.equal(badCongRes.report.code, "elf-segment-unaligned");

  // Negative 6 (W^X safety!): RX [0x401100, 0x401110) and RW [0x401200, 0x401220) are raw-disjoint
  // and page-congruent, YET share mapped page [0x401000, 0x402000) -> MUST fail with elf-wx!
  const wxSharePage = buildStandaloneFixture({
    arch: "x64",
    code: x64Exit0,
    rodataFilesz: 0x100,
    codeOff: 0x1100,
    codeVa: 0x401100,
    codeCap: 0x10,
    rwData: { off: 0x2200, va: 0x401200, filesz: 0x20, memsz: 0x20 },
  });
  const wxRes = verifyStandaloneElf(wxSharePage, { allowSyscalls: "exit_group" });
  assert.equal(wxRes.status, "refused");
  if (wxRes.status === "refused") assert.equal(wxRes.report.code, "elf-wx");

  // Negative 7: RO [0x400000, 0x400100) and RX [0x400100, 0x400110) share mapped page [0x400000, 0x401000)
  // -> MUST fail with elf-segment-overlap!
  const samePageRoRx = buildStandaloneFixture({
    arch: "x64",
    code: x64Exit0,
    rodataFilesz: 0x100,
    codeOff: 0x100,
    codeVa: 0x400100,
    codeCap: 0x10,
  });
  const overlapRes = verifyStandaloneElf(samePageRoRx, { allowSyscalls: "exit_group" });
  assert.equal(overlapRes.status, "refused");
  if (overlapRes.status === "refused") assert.equal(overlapRes.report.code, "elf-segment-overlap");

  // Negative 8: ET_EXEC null-page mapping at vaddr 0x100 -> elf-layout.
  const nullPage = buildStandaloneFixture({
    arch: "x64",
    code: x64Exit0,
    rodataFilesz: 0x100,
    codeOff: 0x100,
    codeVa: 0x100,
    codeCap: 0x10,
  });
  const nullRes = verifyStandaloneElf(nullPage, { allowSyscalls: "exit_group" });
  assert.equal(nullRes.status, "refused");
  if (nullRes.status === "refused") assert.equal(nullRes.report.code, "elf-layout");
});

/* ---- 6. Standalone CPU gate pins for x86-64 and AArch64 ------------------ */

test("x86-64 standalone CPU gates (V2, AES, SHA, CRYPTO + CET) decode cleanly, verify, fail closed when under-leveled/tampered, and run live", () => {
  // Verify every new x86-64 standalone gate decodes cleanly without any stray encoding errors.
  for (const gate of [
    STANDALONE_CPU_GATE_V2_BYTES,
    STANDALONE_CPU_GATE_V2_CET_BYTES,
    STANDALONE_CPU_GATE_AES_BYTES,
    STANDALONE_CPU_GATE_AES_CET_BYTES,
    STANDALONE_CPU_GATE_SHA_BYTES,
    STANDALONE_CPU_GATE_SHA_CET_BYTES,
    STANDALONE_CPU_GATE_CRYPTO_BYTES,
    STANDALONE_CPU_GATE_CRYPTO_CET_BYTES,
  ]) {
    const dec = decodeLeaf(gate);
    assert.equal(dec.ok, true, dec.ok ? "" : `decodeLeaf failed at ${String(dec.offset)}: ${dec.message}`);
  }

  const exit0 = [0x31, 0xff, 0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05];
  // x86-64-v2 (admitted in zerolang-simd-v1): pshufb xmm0, xmm1 (66 0f 38 00 c1) + exit_group(0)
  const v2Body = [0x66, 0x0f, 0x38, 0x00, 0xc1, ...exit0];

  // Positive 1: standalone x86-64-v2 with pinned V2 gate + ISA_1_V2 note + trailing 0xCC trap padding.
  const v2Elf = buildStandaloneFixture({
    arch: "x64",
    code: [...STANDALONE_CPU_GATE_V2_BYTES, ...v2Body],
    codeCap: 0x100, // padded with 0xCC
    x64IsaNeeded: 0x2, // GNU_PROPERTY_X86_ISA_1_V2
  });
  const v2Res = verifyStandaloneElf(v2Elf, { profile: SIMD_PROFILE.id, allowSyscalls: "exit_group" });
  assert.equal(v2Res.status, "ok", v2Res.status === "refused" ? v2Res.report.message : "");

  // Positive 2: standalone AES, SHA, and CRYPTO+CET gates all match, cover x86-64-v2 + their feature bits,
  // and pass verifyElf (including `--cet required` for `_CET` variants).
  for (const [label, gate, cetReq] of [
    ["AES", STANDALONE_CPU_GATE_AES_BYTES, false],
    ["AES_CET", STANDALONE_CPU_GATE_AES_CET_BYTES, true],
    ["SHA", STANDALONE_CPU_GATE_SHA_BYTES, false],
    ["SHA_CET", STANDALONE_CPU_GATE_SHA_CET_BYTES, true],
    ["CRYPTO", STANDALONE_CPU_GATE_CRYPTO_BYTES, false],
    ["CRYPTO_CET", STANDALONE_CPU_GATE_CRYPTO_CET_BYTES, true],
    ["V2_CET", STANDALONE_CPU_GATE_V2_CET_BYTES, true],
  ] as const) {
    const img = buildStandaloneFixture({
      arch: "x64",
      code: [...gate, ...v2Body],
      codeCap: 0x140,
      x64IsaNeeded: 0x2,
      x64Cet: cetReq,
    });
    const res = verifyStandaloneElf(img, {
      profile: SIMD_PROFILE.id,
      allowSyscalls: "exit_group",
      cet: cetReq ? "required" : "optional",
    });
    assert.equal(res.status, "ok", `${label}: ${res.status === "refused" ? res.report.message : ""}`);
  }

  // Negative 1: v2 body without gate -> elf-missing-cpu-gate.
  const v2NoGate = buildStandaloneFixture({ arch: "x64", code: v2Body, x64IsaNeeded: 0x2 });
  const v2NoGateRes = verifyStandaloneElf(v2NoGate, { profile: SIMD_PROFILE.id, allowSyscalls: "exit_group" });
  assert.equal(v2NoGateRes.status, "refused");
  if (v2NoGateRes.status === "refused") assert.equal(v2NoGateRes.report.code, "elf-missing-cpu-gate");

  // Negative 2: v2 gate without ISA_1_V2 note -> elf-isa-note-missing.
  const v2NoNote = buildStandaloneFixture({
    arch: "x64",
    code: [...STANDALONE_CPU_GATE_V2_BYTES, ...v2Body],
    x64IsaNeeded: 0,
  });
  const v2NoNoteRes = verifyStandaloneElf(v2NoNote, { profile: SIMD_PROFILE.id, allowSyscalls: "exit_group" });
  assert.equal(v2NoNoteRes.status, "refused");
  if (v2NoNoteRes.status === "refused") assert.equal(v2NoNoteRes.report.code, "elf-isa-note-missing");

  // Negative 3: under-leveled V2 / AES / SHA / CRYPTO gates on AVX2 (v3) body -> elf-missing-cpu-gate.
  const avx2Body = [0xc5, 0xfd, 0xef, 0xc0, 0xc5, 0xf8, 0x77, ...exit0];
  for (const underGate of [
    STANDALONE_CPU_GATE_V2_BYTES,
    STANDALONE_CPU_GATE_AES_BYTES,
    STANDALONE_CPU_GATE_SHA_BYTES,
    STANDALONE_CPU_GATE_CRYPTO_BYTES,
  ]) {
    const avx2Under = buildStandaloneFixture({
      arch: "x64",
      code: [...underGate, ...avx2Body],
      x64IsaNeeded: 0x4,
    });
    const avx2UnderRes = verifyStandaloneElf(avx2Under, { profile: AVX2_PROFILE.id, allowSyscalls: "exit_group" });
    assert.equal(avx2UnderRes.status, "refused");
    if (avx2UnderRes.status === "refused") assert.equal(avx2UnderRes.report.code, "elf-missing-cpu-gate");
  }

  // Negative 4: 1-byte tampered V2 gate -> refused fail-closed.
  const tamperedV2 = v2Elf.slice();
  tamperedV2[0x1000 + 17] = (tamperedV2[0x1000 + 17] as number) ^ 0x01;
  const tamperedRes = verifyStandaloneElf(tamperedV2, { profile: SIMD_PROFILE.id, allowSyscalls: "exit_group" });
  assert.equal(tamperedRes.status, "refused");

  // Live native execution of standalone x86-64 V2 gate on Linux x86-64!
  if (process.platform === "linux" && process.arch === "x64") {
    const dir = makeScratch("zl-v2-gate-live-");
    const binPath = join(dir, "v2-standalone.elf");
    writeFileSync(binPath, Buffer.from(v2Elf));
    chmodSync(binPath, 0o755);
    const live = spawnSync(binPath, [], { encoding: "utf8" });
    assert.equal(live.status, 0, `standalone V2 gate ELF exited ${String(live.status)}: ${live.stderr}`);
  }
});

test("AArch64 standalone CPU gates (CRC32, LSE, AES, SHA, CRYPTO, DOTPROD + BTI) verify, fail closed, and pass/fail in AArch64 emulator", () => {
  const armExit0 = [0x00, 0x00, 0x80, 0xd2, 0xc8, 0x0b, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4];
  // LSE atomic `ldadd x1, x0, [x2]` (0xf8210040 -> 40 00 21 f8): decoded by decodeArm64Leaf AND flagged ARM64_FEAT_LSE!
  const lseBody = [0x40, 0x00, 0x21, 0xf8, ...armExit0];

  // Positive 1: LSE standalone ELF with pinned LSE gate + trailing brk #0 padding.
  const lseElf = buildStandaloneFixture({
    arch: "arm64",
    code: [...STANDALONE_CPU_GATE_ARM64_LSE_BYTES, ...lseBody],
    codeCap: 0x100,
  });
  const lseRes = verifyElf(lseElf, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: deriveStandaloneElfRanges(lseElf, AARCH64_ARCH),
    allowedSyscalls: ["exit_group"],
  });
  assert.equal(lseRes.ok, true, `${lseRes.code}: ${lseRes.message}`);

  // Positive 2: LSE standalone ELF with CRYPTO + BTI gate under `--bti-pac required`!
  const cryptoBtiElf = buildStandaloneFixture({
    arch: "arm64",
    code: [...STANDALONE_CPU_GATE_ARM64_CRYPTO_BTI_BYTES, ...lseBody],
    codeCap: 0x100,
    arm64BtiPac: true,
  });
  const cryptoBtiRes = verifyElf(cryptoBtiElf, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    btiPac: "required",
    ranges: deriveStandaloneElfRanges(cryptoBtiElf, AARCH64_ARCH),
    allowedSyscalls: ["exit_group"],
  });
  assert.equal(cryptoBtiRes.ok, true, `${cryptoBtiRes.code}: ${cryptoBtiRes.message}`);

  // Positive 3: all other AArch64 standalone gates (CRC32, AES, SHA, DOTPROD + BTI) verify cleanly as cpu-gate spans.
  for (const [label, gate, btiReq] of [
    ["CRC32", STANDALONE_CPU_GATE_ARM64_CRC32_BYTES, false],
    ["CRC32_BTI", STANDALONE_CPU_GATE_ARM64_CRC32_BTI_BYTES, true],
    ["AES", STANDALONE_CPU_GATE_ARM64_AES_BYTES, false],
    ["AES_BTI", STANDALONE_CPU_GATE_ARM64_AES_BTI_BYTES, true],
    ["SHA", STANDALONE_CPU_GATE_ARM64_SHA_BYTES, false],
    ["SHA_BTI", STANDALONE_CPU_GATE_ARM64_SHA_BTI_BYTES, true],
    ["DOTPROD", STANDALONE_CPU_GATE_ARM64_DOTPROD_BYTES, false],
    ["DOTPROD_BTI", STANDALONE_CPU_GATE_ARM64_DOTPROD_BTI_BYTES, true],
  ] as const) {
    const img = buildStandaloneFixture({
      arch: "arm64",
      code: [...gate, ...armExit0],
      codeCap: 0x100,
      arm64BtiPac: btiReq,
    });
    const res = verifyStandaloneElf(img, {
      allowSyscalls: "exit_group",
      btiPac: btiReq ? "required" : "optional",
    });
    assert.equal(res.status, "ok", `${label}: ${res.status === "refused" ? res.report.message : ""}`);
  }

  // Negative 1: LSE body with NO gate -> elf-missing-cpu-gate.
  const lseNoGate = buildStandaloneFixture({ arch: "arm64", code: lseBody });
  const lseNoGateRes = verifyElf(lseNoGate, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: deriveStandaloneElfRanges(lseNoGate, AARCH64_ARCH),
    allowedSyscalls: ["exit_group"],
  });
  assert.equal(lseNoGateRes.ok, false);
  assert.equal(lseNoGateRes.code, "elf-missing-cpu-gate");

  // Negative 2: wrong-feature gate (CRC32, AES, SHA, DOTPROD) on LSE body -> elf-missing-cpu-gate!
  for (const wrongGate of [
    STANDALONE_CPU_GATE_ARM64_CRC32_BYTES,
    STANDALONE_CPU_GATE_ARM64_AES_BYTES,
    STANDALONE_CPU_GATE_ARM64_SHA_BYTES,
    STANDALONE_CPU_GATE_ARM64_DOTPROD_BYTES,
  ]) {
    const wrongImg = buildStandaloneFixture({ arch: "arm64", code: [...wrongGate, ...lseBody] });
    const wrongRes = verifyElf(wrongImg, {
      arch: AARCH64_ARCH,
      layout: "standalone",
      ranges: deriveStandaloneElfRanges(wrongImg, AARCH64_ARCH),
      allowedSyscalls: ["exit_group"],
    });
    assert.equal(wrongRes.ok, false);
    assert.equal(wrongRes.code, "elf-missing-cpu-gate");
  }

  // Negative 3: 1-byte tampered AArch64 gate -> refused fail-closed.
  const tamperedArm = lseElf.slice();
  tamperedArm[0x1000 + 56] = (tamperedArm[0x1000 + 56] as number) ^ 0x01;
  const tamperedArmRes = verifyElf(tamperedArm, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: deriveStandaloneElfRanges(tamperedArm, AARCH64_ARCH),
    allowedSyscalls: ["exit_group"],
  });
  assert.equal(tamperedArmRes.ok, false);

  // Emulator execution proof for ALL 12 AArch64 standalone CPU gates (pass + fail paths)!
  const emuGateCases: { name: string; bytes: readonly number[]; hwcap: number }[] = [
    { name: "CRC32", bytes: STANDALONE_CPU_GATE_ARM64_CRC32_BYTES, hwcap: 1 << 7 },
    { name: "CRC32_BTI", bytes: STANDALONE_CPU_GATE_ARM64_CRC32_BTI_BYTES, hwcap: 1 << 7 },
    { name: "LSE", bytes: STANDALONE_CPU_GATE_ARM64_LSE_BYTES, hwcap: 1 << 8 },
    { name: "LSE_BTI", bytes: STANDALONE_CPU_GATE_ARM64_LSE_BTI_BYTES, hwcap: 1 << 8 },
    { name: "AES", bytes: STANDALONE_CPU_GATE_ARM64_AES_BYTES, hwcap: (1 << 3) | (1 << 4) },
    { name: "AES_BTI", bytes: STANDALONE_CPU_GATE_ARM64_AES_BTI_BYTES, hwcap: (1 << 3) | (1 << 4) },
    { name: "SHA", bytes: STANDALONE_CPU_GATE_ARM64_SHA_BYTES, hwcap: (1 << 5) | (1 << 6) },
    { name: "SHA_BTI", bytes: STANDALONE_CPU_GATE_ARM64_SHA_BTI_BYTES, hwcap: (1 << 5) | (1 << 6) },
    { name: "CRYPTO", bytes: STANDALONE_CPU_GATE_ARM64_CRYPTO_BYTES, hwcap: 0x01f8 },
    { name: "CRYPTO_BTI", bytes: STANDALONE_CPU_GATE_ARM64_CRYPTO_BTI_BYTES, hwcap: 0x01f8 },
    { name: "DOTPROD", bytes: STANDALONE_CPU_GATE_ARM64_DOTPROD_BYTES, hwcap: 1 << 20 },
    { name: "DOTPROD_BTI", bytes: STANDALONE_CPU_GATE_ARM64_DOTPROD_BTI_BYTES, hwcap: 1 << 20 },
  ];

  const runArm64GateInEmu = (
    gateBytes: readonly number[],
    hwcapVal: number,
  ): { kind: "pass"; sp: number } | { kind: "svc"; x0: number; x8: number } => {
    const codeBase = 0x401000;
    const stackBase = 0x700000;
    const entrySp = stackBase + 0x1000;
    const mem = new EmuMemory(64 * 4096);
    mem.mapPages(codeBase, 0x1000, PERM_R | PERM_X, true);
    mem.mapPages(stackBase, 0x2000, PERM_R | PERM_W, true);
    mem.loadBytes(codeBase, Uint8Array.from(gateBytes), 0, gateBytes.length);

    // Linux initial stack: argc=1, argv[0]=0x1234, NULL, envp[0]=0x5678, NULL, auxv=[(16, hwcapVal), (26, 0), (0, 0)].
    const stackWords = [1, 0x1234, 0, 0x5678, 0, 16, hwcapVal, 26, 0, 0, 0];
    const stackBuf = new Uint8Array(stackWords.length * 8);
    for (let i = 0; i < stackWords.length; i++) {
      w64(stackBuf, i * 8, stackWords[i]!);
    }
    mem.loadBytes(entrySp, stackBuf, 0, stackBuf.length);

    const cpu = new Arm64Cpu();
    cpu.setPc(codeBase);
    cpu.setReg(31, entrySp >>> 0, Math.floor(entrySp / 4294967296) >>> 0, true, true);
    const targetPc = codeBase + gateBytes.length;
    for (let step = 0; step < 200; step++) {
      if (cpu.getPc() === targetPc) {
        return { kind: "pass", sp: cpu.getRegAddr(31, true) };
      }
      const st = stepCpu(cpu, mem);
      if (st === STEP_SVC) {
        return { kind: "svc", x0: cpu.getRegLo(0, false), x8: cpu.getRegLo(8, false) };
      }
      assert.equal(st, STEP_OK, `unexpected emulator step status ${String(st)} at PC 0x${cpu.getPc().toString(16)}`);
    }
    assert.fail("gate did not terminate within 200 steps");
  };

  for (const gc of emuGateCases) {
    // Pass path: required AT_HWCAP bits present -> falls through to e_entry + gate.length with sp untouched!
    const pass = runArm64GateInEmu(gc.bytes, gc.hwcap);
    assert.equal(pass.kind, "pass", `${gc.name}: expected pass with hwcap 0x${gc.hwcap.toString(16)}`);
    if (pass.kind === "pass") {
      assert.equal(pass.sp, 0x701000, `${gc.name}: gate must preserve sp`);
    }
    // Fail path: hwcap = 0 -> calls exit_group(126) (x8=94, x0=126)!
    const fail = runArm64GateInEmu(gc.bytes, 0);
    assert.equal(fail.kind, "svc", `${gc.name}: expected svc exit_group(126) when hwcap=0`);
    if (fail.kind === "svc") {
      assert.equal(fail.x0, 126, `${gc.name}: exit code must be 126`);
      assert.equal(fail.x8, 94, `${gc.name}: syscall must be __NR_exit_group (94)`);
    }
  }
});

/* ---- 7. Dual 4K and 64K RELRO reporting ---------------------------------- */

test("verifyElfHardening reports both relro_4k and relro_64k alongside conservative relro on AArch64 and x86-64", () => {
  const buildRelroPie = (opts: {
    arch: "x64" | "arm64";
    relroSize: number;
    bindNow?: boolean;
    pltOutside4k?: boolean;
  }): Uint8Array => {
    const isArm64 = opts.arch === "arm64";
    const textOff = isArm64 ? 0x10000 : 0x2000;
    const dataOff = isArm64 ? 0x20000 : 0x4000;
    const total = dataOff + Math.max(0x10000, opts.relroSize + 0x2000);
    const b = new Uint8Array(total);
    writeElfHeader(b, {
      type: 3, // ET_DYN
      machine: isArm64 ? 183 : 62,
      entry: textOff,
      phoff: 64,
      phnum: 6,
    });
    if (isArm64) {
      w32(b, textOff, 0xd503245f); // bti c
      w32(b, textOff + 4, 0xd65f03c0); // ret
    } else {
      b[textOff] = 0xf3; b[textOff + 1] = 0x0f; b[textOff + 2] = 0x1e; b[textOff + 3] = 0xfa;
      b[textOff + 4] = 0xc3;
    }
    let dynSize = 32;
    if (opts.pltOutside4k === true) {
      const jmprelOff = 0x500;
      w64(b, jmprelOff, dataOff + 0x1008); // past 4K RELRO end!
      w64(b, jmprelOff + 8, isArm64 ? 1026 : 7); // JUMP_SLOT
      w64(b, jmprelOff + 16, 0);
      let dp = dataOff;
      w64(b, dp, 3); w64(b, dp + 8, dataOff + 0x100); dp += 16; // DT_PLTGOT
      w64(b, dp, 23); w64(b, dp + 8, jmprelOff); dp += 16; // DT_JMPREL
      w64(b, dp, 2); w64(b, dp + 8, 24); dp += 16; // DT_PLTRELSZ
      w64(b, dp, 20); w64(b, dp + 8, 7); dp += 16; // DT_PLTREL = DT_RELA
      if (opts.bindNow !== false) {
        w64(b, dp, 24); w64(b, dp + 8, 0); dp += 16; // DT_BIND_NOW
      }
      w64(b, dp, 0); w64(b, dp + 8, 0); dp += 16;
      dynSize = dp - dataOff;
    } else {
      if (opts.bindNow !== false) {
        w64(b, dataOff, 24); w64(b, dataOff + 8, 0);
        w64(b, dataOff + 16, 0); w64(b, dataOff + 24, 0);
      } else {
        w64(b, dataOff, 0); w64(b, dataOff + 8, 0);
        dynSize = 16;
      }
    }
    const phs: PhSpec[] = [
      { type: 1, flags: 4, off: 0, va: 0, filesz: 0x1000, memsz: 0x1000, align: isArm64 ? 0x10000 : 0x1000 },
      { type: 1, flags: 5, off: textOff, va: textOff, filesz: 0x1000, memsz: 0x1000, align: isArm64 ? 0x10000 : 0x1000 },
      { type: 1, flags: 6, off: dataOff, va: dataOff, filesz: total - dataOff, memsz: total - dataOff, align: isArm64 ? 0x10000 : 0x1000 },
      { type: 2, flags: 6, off: dataOff, va: dataOff, filesz: dynSize, memsz: dynSize, align: 8 },
      { type: 0x6474e552, flags: 4, off: dataOff, va: dataOff, filesz: opts.relroSize, memsz: opts.relroSize, align: 1 },
      { type: 0x6474e551, flags: 6, off: 0, va: 0, filesz: 0, memsz: 0, align: 16 },
    ];
    writePhdrs(b, 64, phs);
    return b;
  };

  // AArch64 4 KiB RELRO: conservative relro stays "none", relro_4k is "full", relro_64k is "none".
  const arm4k = verifyElfHardening(buildRelroPie({ arch: "arm64", relroSize: 0x1000 }));
  assert.equal(arm4k.ok, true);
  assert.equal(arm4k.elf.hardening.relro, "none");
  assert.equal(arm4k.elf.hardening.relro_4k, "full");
  assert.equal(arm4k.elf.hardening.relro_64k, "none");

  // AArch64 64 KiB RELRO: all three are "full".
  const arm64k = verifyElfHardening(buildRelroPie({ arch: "arm64", relroSize: 0x10000 }));
  assert.equal(arm64k.ok, true);
  assert.equal(arm64k.elf.hardening.relro, "full");
  assert.equal(arm64k.elf.hardening.relro_4k, "full");
  assert.equal(arm64k.elf.hardening.relro_64k, "full");

  // AArch64 4 KiB partial RELRO (no BIND_NOW).
  const arm4kPartial = verifyElfHardening(buildRelroPie({ arch: "arm64", relroSize: 0x1000, bindNow: false }));
  assert.equal(arm4kPartial.ok, true);
  assert.equal(arm4kPartial.elf.hardening.relro, "none");
  assert.equal(arm4kPartial.elf.hardening.relro_4k, "partial");
  assert.equal(arm4kPartial.elf.hardening.relro_64k, "none");

  // x86-64 4 KiB RELRO: relro === "full", relro_4k === "full", relro_64k === "none".
  const x64_4k = verifyElfHardening(buildRelroPie({ arch: "x64", relroSize: 0x1000 }));
  assert.equal(x64_4k.ok, true);
  assert.equal(x64_4k.elf.hardening.relro, "full");
  assert.equal(x64_4k.elf.hardening.relro_4k, "full");
  assert.equal(x64_4k.elf.hardening.relro_64k, "none");

  // Negative 1: sub-4K RELRO (0x400) reports "none" across relro, relro_4k, and relro_64k.
  const armSub4k = verifyElfHardening(buildRelroPie({ arch: "arm64", relroSize: 0x400 }));
  assert.equal(armSub4k.ok, true);
  assert.equal(armSub4k.elf.hardening.relro, "none");
  assert.equal(armSub4k.elf.hardening.relro_4k, "none");
  assert.equal(armSub4k.elf.hardening.relro_64k, "none");

  // Negative 2: PLT slot outside 4K RELRO cannot claim full relro_4k.
  const armPltOut = verifyElfHardening(buildRelroPie({ arch: "arm64", relroSize: 0x1000, pltOutside4k: true }));
  assert.equal(armPltOut.ok, true);
  assert.equal(armPltOut.elf.hardening.relro_4k, "partial");
  assert.equal(armPltOut.elf.hardening.relro_64k, "none");
});

/* ---- 8. Optional intent.md / tests/public.json + absent-file sentinel ---- */

test("intent.md and tests/public.json are optional for non-evaluator verify commands with ABSENT_FILE_DIGEST while evaluator commands stay strict", () => {
  assert.equal(ABSENT_FILE_DIGEST, "none:absent");
  assert.notEqual(ABSENT_FILE_DIGEST, digestText(""));

  const dir = makeScratch("zl-opt-spec-");
  const projDir = join(dir, "demo");
  const created = runCli(["new", projDir, "--template", "elf64-pie"]);
  assert.equal(created.status, 0, created.stdout + created.stderr);

  // Remove intent.md and tests/public.json so only project.json + app remain.
  unlinkSync(join(projDir, "intent.md"));
  unlinkSync(join(projDir, "tests", "public.json"));

  // Negative 1: default loadProject (evaluator strict mode) refuses missing spec files.
  const strictLoad = loadProject(projDir);
  assert.equal(strictLoad.ok, false);
  if (strictLoad.ok === false) assert.equal(strictLoad.code, "project-invalid");

  // Negative 2: evaluator commands (`test`, `receipt`) refuse missing spec files.
  const testRes = runCli(["test", "--project", projDir, "--no-compact"]);
  assert.equal(testRes.status, 1);
  assert.equal((JSON.parse(testRes.stdout) as { code: string }).code, "project-invalid");

  const receiptRes = runCli(["receipt", "--project", projDir, "--no-compact"]);
  assert.equal(receiptRes.status, 1);
  assert.equal((JSON.parse(receiptRes.stdout) as { code: string }).code, "project-invalid");

  // Positive 1: loadProject with allowMissingSpecFiles records absent sentinel distinct from empty SHA-256.
  const verifyLoad = loadProject(projDir, { allowMissingSpecFiles: true });
  assert.equal(verifyLoad.ok, true);
  if (verifyLoad.ok) {
    assert.equal(verifyLoad.project.intentPresent, false);
    assert.equal(verifyLoad.project.testsPresent, false);
    assert.equal(intentDigest(verifyLoad.project), ABSENT_FILE_DIGEST);
    assert.equal(testsDigest(verifyLoad.project), ABSENT_FILE_DIGEST);
  }

  // Positive 2: non-evaluator read-only commands (`verify`, `verify-elf`, `audit`) all succeed!
  const vRes = runCli(["verify", "--project", projDir, "--no-compact"]);
  assert.equal(vRes.status, 0, vRes.stdout + vRes.stderr);
  assert.equal((JSON.parse(vRes.stdout) as { ok: boolean }).ok, true);

  const veRes = runCli(["verify-elf", "--elf", join(projDir, "app"), "--project", projDir]);
  assert.equal(veRes.status, 0, veRes.stdout + veRes.stderr);
  assert.equal((JSON.parse(veRes.stdout) as ElfVerifyResult).ok, true);

  const audRes = runCli(["audit", "--project", projDir, "--no-compact"]);
  assert.equal(audRes.status, 0, audRes.stdout + audRes.stderr);
  assert.equal((JSON.parse(audRes.stdout) as { ok: boolean }).ok, true);

  // Positive 3: programmatic verifyProject also succeeds cleanly.
  const rep = verifyProject({ projectDir: projDir, verifierVersion: "0.21.3" });
  assert.equal(rep.ok, true, `${rep.code}: ${rep.message}`);

  // Negative 3 (Soundness): a receipt minted for an EMPTY intent.md (`digestText("")`) MUST NOT
  // authenticate when intent.md is absent (`intentPresent: false` -> `"none:absent"`).
  const rawApp = [0x31, 0xc0, 0xc3];
  const emptyReceipt: Receipt = {
    schema: "zerolang-receipt-v1",
    app_digest: digestBytes(rawApp),
    intent_digest: digestText(""),
    tests_digest: digestText(""),
    parent_digest: null,
    verifier: { name: "zero", version: "0.21.3", profile: LEAF_PROFILE.id },
    target: "linux-x86_64",
    abi: LEAF_PROFILE.abi,
    envelope_digest: NONE_ENVELOPE_DIGEST,
    results: { public: [], hidden: [] },
    ranges: [
      {
        range_id: "leaf",
        file_offset: 0,
        image_relative_va: 0,
        capacity: 3,
        used_length: 3,
        digest: digestBytes(rawApp),
        allowed_edges: [],
      },
    ],
  };
  const key = "test-receipt-key-absent-sentinel";
  const sealed = sealReceipt(emptyReceipt, key);
  // Sanity: present empty files DO match.
  assert.equal(
    checkReceipt(sealed, { app: rawApp, intent: "", tests: "", intentPresent: true, testsPresent: true }, key).ok,
    true,
  );
  // Absent files MUST fail closed with envelope-mismatch!
  const absentCheck = checkReceipt(
    sealed,
    { app: rawApp, intent: "", tests: "", intentPresent: false, testsPresent: false },
    key,
  );
  assert.equal(absentCheck.ok, false);
  if (absentCheck.ok === false) {
    assert.equal(absentCheck.code, "envelope-mismatch");
  }
});

/* ---- 9. Security Review Finding 2: proved callee-preservation in clone validation ---- */

test("verifyElf checkNativeThreadEntry enforces proved callee-saved summaries and rejects a helper that clobbers the worker-pointer register", () => {
  const spawnHex = parseHexInput(
    readFileSync(join(ROOT, "catalog", "sys", "spawn_worker@0.0.0", "x86_64", "code.hex"), "utf8"),
  );
  const exitHex = parseHexInput(
    readFileSync(join(ROOT, "catalog", "sys", "exit@0.0.0", "x86_64", "code.hex"), "utf8"),
  );
  assert.equal(spawnHex.ok, true);
  assert.equal(exitHex.ok, true);
  if (!spawnHex.ok || !exitHex.ok) return;

  const rel32 = (fromVa: number, insnLen: number, targetVa: number): number[] => {
    const d = (targetVa - (fromVa + insnLen)) | 0;
    return [d & 0xff, (d >>> 8) & 0xff, (d >>> 16) & 0xff, (d >>> 24) & 0xff];
  };

  const MAIN_VA = 0x2000;
  const WORKER_VA = 0x2100;
  const HELPER_VA = 0x2200;
  const SPAWN_VA = 0x2300;
  const EXIT_VA = 0x2500;

  // main:
  //   lea rbx, [rip + worker]      ; save verified worker entry VA in rbx (SysV callee-saved)
  //   call helper                  ; helper MUST be proved to preserve rbx!
  //   mov rdi, rbx                 ; worker entry VA
  //   xor esi, esi                 ; arg = 0
  //   mov edx, 16384               ; stack_bytes = 16384
  //   call spawn_worker
  //   xor edi, edi
  //   jmp exit
  const mainCode: number[] = [];
  mainCode.push(0x48, 0x8d, 0x1d, ...rel32(MAIN_VA + mainCode.length, 7, WORKER_VA));
  mainCode.push(0xe8, ...rel32(MAIN_VA + mainCode.length, 5, HELPER_VA));
  mainCode.push(0x48, 0x89, 0xdf); // mov rdi, rbx
  mainCode.push(0x31, 0xf6); // xor esi, esi
  mainCode.push(0xba, 0x00, 0x40, 0x00, 0x00); // mov edx, 16384
  mainCode.push(0xe8, ...rel32(MAIN_VA + mainCode.length, 5, SPAWN_VA));
  mainCode.push(0x31, 0xff); // xor edi, edi
  mainCode.push(0xe9, ...rel32(MAIN_VA + mainCode.length, 5, EXIT_VA));

  const workerCode = [0x31, 0xc0, 0xc3]; // xor eax, eax; ret
  const cleanHelper = [0x31, 0xc0, 0xc3]; // xor eax, eax; ret (preserves rbx)
  const clobberingHelper = [0x48, 0xc7, 0xc3, 0xef, 0xbe, 0xad, 0xde, 0xc3]; // mov rbx, -0x21524111; ret (clobbers rbx!)

  const buildClonePie = (helperCode: readonly number[]) => {
    const img = new Array<number>(0x2000).fill(0);
    for (let i = 0x1000; i < 0x1600; i++) img[i] = 0xcc;
    for (let i = 0; i < mainCode.length; i++) img[0x1000 + i] = mainCode[i]!;
    for (let i = 0; i < workerCode.length; i++) img[0x1100 + i] = workerCode[i]!;
    for (let i = 0; i < helperCode.length; i++) img[0x1200 + i] = helperCode[i]!;
    for (let i = 0; i < spawnHex.bytes.length; i++) img[0x1300 + i] = spawnHex.bytes[i]!;
    for (let i = 0; i < exitHex.bytes.length; i++) img[0x1500 + i] = exitHex.bytes[i]!;

    const phs: PhSpec[] = [
      { type: 1, flags: 4, off: 0, va: 0, filesz: 64 + 4 * 56, memsz: 64 + 4 * 56, align: 0x1000 },
      { type: 1, flags: 5, off: 0x1000, va: MAIN_VA, filesz: 0x600, memsz: 0x600, align: 0x1000 },
      { type: 1, flags: 6, off: 0x2000, va: 0x4000, filesz: 0, memsz: 0x1000, align: 0x1000 },
      { type: 0x6474e551, flags: 6, off: 0, va: 0, filesz: 0, memsz: 0, align: 16 },
    ];
    writeElfHeader(img, { type: 3, machine: 62, entry: MAIN_VA, phoff: 64, phnum: phs.length });
    writePhdrs(img, 64, phs);
    return {
      image: img,
      ranges: [
        { range_id: "main", file_offset: 0x1000, capacity: 0x100, used_length: mainCode.length, allowed_edges: [] },
        { range_id: "worker", file_offset: 0x1100, capacity: 0x100, used_length: workerCode.length, allowed_edges: [] },
        { range_id: "helper", file_offset: 0x1200, capacity: 0x100, used_length: helperCode.length, allowed_edges: [] },
      ],
      catalog: [
        {
          range_id: "cat_spawn_worker",
          file_offset: 0x1300,
          capacity: 0x200,
          used_length: spawnHex.bytes.length,
          verification_mode: "audited_syscall_primitive",
          side_effect_class: "syscall:clone",
        },
        {
          range_id: "cat_exit",
          file_offset: 0x1500,
          capacity: 0x100,
          used_length: exitHex.bytes.length,
          verification_mode: "audited_syscall_primitive",
          side_effect_class: "syscall:exit",
        },
      ],
    };
  };

  // Positive: helper proved to preserve rbx passes checkNativeThreadEntry.
  const good = buildClonePie(cleanHelper);
  const goodRes = verifyElf(good.image, {
    layout: "standalone",
    ranges: good.ranges,
    catalog: good.catalog,
    checkNativeThreadEntry: true,
    checkAllocLiveness: false,
  });
  assert.equal(goodRes.ok, true, `${goodRes.code}: ${goodRes.message}`);

  // Negative: helper clobbers rbx before spawn_worker -> MUST fail closed (`clone-unproved-worker-entry`)!
  const bad = buildClonePie(clobberingHelper);
  const badRes = verifyElf(bad.image, {
    layout: "standalone",
    ranges: bad.ranges,
    catalog: bad.catalog,
    checkNativeThreadEntry: true,
    checkAllocLiveness: false,
  });
  assert.equal(badRes.ok, false, "helper clobbering worker-pointer register rbx must be refused");
  assert.equal(badRes.code, "clone-unproved-worker-entry");
});
