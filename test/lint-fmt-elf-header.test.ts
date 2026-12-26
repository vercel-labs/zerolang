import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { elfHeaderPrefixEnd } from "../src/verify/source-map.ts";

const ROOT = join(import.meta.dirname, "..");
const CLI = join(ROOT, "src", "cli.ts");

function runCli(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [CLI, ...args], {
    cwd: ROOT,
    encoding: "utf8",
  });
  return { status: res.status ?? 1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

function u16le(n: number): number[] {
  return [n & 0xff, (n >>> 8) & 0xff];
}

function u32le(n: number): number[] {
  return [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff];
}

function u64le(lo: number, hi: number = 0): number[] {
  return [...u32le(lo), ...u32le(hi)];
}

function hexBytes(bytes: number[]): string {
  return bytes.map((b) => b.toString(16).padStart(2, "0")).join(" ");
}

/** Builds a minimal valid 120-byte ELF64 LE header + 1 PT_LOAD program header (without any `; data:` marker). */
function buildElf64HeaderLines(machine: number, totalSize: number): string[] {
  const ehdr: number[] = [
    0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
    ...u16le(2),          // e_type = ET_EXEC
    ...u16le(machine),    // e_machine (62 = x86_64, 183 = AArch64)
    ...u32le(1),          // e_version
    ...u64le(0x400078),   // e_entry
    ...u64le(64),         // e_phoff = 64
    ...u64le(0),          // e_shoff
    ...u32le(0),          // e_flags
    ...u16le(64),         // e_ehsize
    ...u16le(56),         // e_phentsize
    ...u16le(1),          // e_phnum = 1
    ...u16le(0),          // e_shentsize
    ...u16le(0),          // e_shnum
    ...u16le(0),          // e_shstrndx
  ];
  const phdr: number[] = [
    ...u32le(1),          // p_type = PT_LOAD
    ...u32le(5),          // p_flags = PF_R | PF_X
    ...u64le(0),          // p_offset
    ...u64le(0x400000),   // p_vaddr
    ...u64le(0x400000),   // p_paddr
    ...u64le(totalSize),  // p_filesz
    ...u64le(totalSize),  // p_memsz
    ...u64le(0x1000),     // p_align
  ];
  const header = [...ehdr, ...phdr];
  assert.equal(header.length, 120);
  const lines: string[] = [];
  for (let off = 0; off < header.length; off += 16) {
    const chunk = header.slice(off, Math.min(off + 16, header.length));
    lines.push(`${off.toString(16).padStart(4, "0")}: ${hexBytes(chunk)}`);
  }
  return lines;
}

test("zero lint, lint-offsets, and fmt skip ELF64 header and program headers without requiring ; data: markers", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-elf-lint-fmt-"));
  try {
    // 1. x86-64 whole-image ELF .hex without `; data:` on header
    const x64Path = join(dir, "prog-x64.hex");
    const x64Code = [
      "; _start:",
      "0078: b8 3c 00 00 00 ; mov eax, 60",
      "007d: 31 ff ; xor edi, edi",
      "007f: 0f 05 ; syscall",
      "",
    ];
    writeFileSync(x64Path, [...buildElf64HeaderLines(62, 120 + 9), ...x64Code].join("\n"), "utf8");

    const lintX64 = runCli(["lint", "--file", x64Path]);
    assert.equal(lintX64.status, 0, lintX64.stdout + lintX64.stderr);
    const lintObj = JSON.parse(lintX64.stdout) as { ok: boolean; problems: unknown[] };
    assert.equal(lintObj.ok, true);
    assert.equal(lintObj.problems.length, 0);

    const offX64 = runCli(["lint-offsets", "--file", x64Path]);
    assert.equal(offX64.status, 0, offX64.stdout + offX64.stderr);
    assert.equal((JSON.parse(offX64.stdout) as { ok: boolean }).ok, true);

    const fmtX64 = runCli(["fmt", "--file", x64Path]);
    assert.equal(fmtX64.status, 0, fmtX64.stdout + fmtX64.stderr);
    const fmtCheckX64 = runCli(["fmt", "--file", x64Path, "--check"]);
    assert.equal(fmtCheckX64.status, 0, fmtCheckX64.stdout + fmtCheckX64.stderr);
    assert.ok(readFileSync(x64Path, "utf8").startsWith("0000: 7f 45 4c 46"));

    // 2. AArch64 whole-image ELF .hex without `; data:` on header
    const armPath = join(dir, "prog-arm64.hex");
    const armCode = [
      "; _start:",
      "0078: a8 0b 80 d2 ; mov x8, #93",
      "007c: 00 00 80 d2 ; mov x0, #0",
      "0080: 01 00 00 d4 ; svc #0",
      "",
    ];
    writeFileSync(armPath, [...buildElf64HeaderLines(183, 120 + 12), ...armCode].join("\n"), "utf8");

    const lintArm = runCli(["lint", "--target", "linux-aarch64", "--file", armPath]);
    assert.equal(lintArm.status, 0, lintArm.stdout + lintArm.stderr);
    assert.equal((JSON.parse(lintArm.stdout) as { ok: boolean }).ok, true);

    const fmtArm = runCli(["fmt", "--target", "linux-aarch64", "--file", armPath]);
    assert.equal(fmtArm.status, 0, fmtArm.stdout + fmtArm.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("negative controls: code errors after ELF header and non-ELF magic bytes are still refused by lint and fmt", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-elf-lint-neg-"));
  try {
    // 1. Comment mismatch after ELF header MUST still fail lint
    const badComment = join(dir, "bad-comment.hex");
    writeFileSync(
      badComment,
      [
        ...buildElf64HeaderLines(62, 120 + 5),
        "; _start:",
        "0078: b8 3c 00 00 00 ; mov eax, 99",
        "",
      ].join("\n"),
      "utf8",
    );
    const lBadComment = runCli(["lint", "--file", badComment]);
    assert.equal(lBadComment.status, 1, lBadComment.stdout);

    // 2. Undecodable bytes after ELF header MUST still fail fmt & lint
    const badCode = join(dir, "bad-code.hex");
    writeFileSync(
      badCode,
      [
        ...buildElf64HeaderLines(62, 120 + 2),
        "; _start:",
        "0078: 48 48 ; redundant REX in code",
        "",
      ].join("\n"),
      "utf8",
    );
    assert.equal(runCli(["lint", "--file", badCode]).status, 1);
    assert.equal(runCli(["fmt", "--file", badCode, "--check"]).status, 1);

    // 3. Non-ELF prefix bytes (`7f 45 4c 00`) are NOT skipped
    assert.equal(elfHeaderPrefixEnd([0x7f, 0x45, 0x4c, 0x00, 2, 1, 1, ...new Array<number>(60).fill(0)]), 0);

    // 4. Review regression (PRRT_kwDOSejWrM7JIqlb): when ELF program headers follow code (e_phoff > 64),
    // code between byte 64 and e_phoff is STILL linted (never silently swallowed), both with and without `; code:`.
    const trailingPhdrPath = join(dir, "trailing-phdr.hex");
    const hdr = new Array<number>(64).fill(0);
    hdr[0] = 0x7f; hdr[1] = 0x45; hdr[2] = 0x4c; hdr[3] = 0x46;
    hdr[4] = 2; hdr[5] = 1; hdr[6] = 1;
    hdr[16] = 2; hdr[18] = 62; hdr[20] = 1;
    hdr[32] = 0x48; // e_phoff = 0x48 (after 8 bytes of code at 0x40..0x48!)
    hdr[52] = 64; hdr[54] = 56; hdr[56] = 1;
    const phdr = new Array<number>(56).fill(0);
    phdr[0] = 1; phdr[4] = 5;
    const hexLine = (bs: number[]) => bs.map((b) => b.toString(16).padStart(2, "0")).join(" ");
    writeFileSync(
      trailingPhdrPath,
      [
        hexLine(hdr.slice(0, 16)),
        hexLine(hdr.slice(16, 32)),
        hexLine(hdr.slice(32, 48)),
        hexLine(hdr.slice(48, 64)),
        "; code: entry before trailing phdr",
        "0040: b8 3c 00 00 00 ; mov eax, 99", // intentional wrong comment!
        "0045: 31 ff 90 ; xor edi, edi",
        hexLine(phdr.slice(0, 28)),
        hexLine(phdr.slice(28, 56)),
        "",
      ].join("\n"),
      "utf8",
    );
    const lTrailing = runCli(["lint", "--file", trailingPhdrPath]);
    assert.equal(lTrailing.status, 1, "code placed before trailing program headers must still be linted and fail on bad comment");

    // 5. Review regression (src/arm64/hex-tools.ts:630): AArch64 ELF header with e_type and e_machine
    // on separate 2-byte lines must be skipped cleanly by `zero lint-offsets --target linux-aarch64`!
    const armSplitPath = join(dir, "arm-split-hdr.hex");
    const aHdr = new Array<number>(64).fill(0);
    aHdr[0] = 0x7f; aHdr[1] = 0x45; aHdr[2] = 0x4c; aHdr[3] = 0x46;
    aHdr[4] = 2; aHdr[5] = 1; aHdr[6] = 1;
    aHdr[16] = 2; aHdr[18] = 183; aHdr[20] = 1; // e_type=2 (2 bytes), e_machine=183 (2 bytes)
    aHdr[32] = 64; aHdr[52] = 64; aHdr[54] = 56; aHdr[56] = 1;
    writeFileSync(
      armSplitPath,
      [
        hexLine(aHdr.slice(0, 16)),
        hexLine(aHdr.slice(16, 18)) + " ; e_type (2 bytes)",
        hexLine(aHdr.slice(18, 20)) + " ; e_machine (2 bytes)",
        hexLine(aHdr.slice(20, 32)),
        hexLine(aHdr.slice(32, 48)),
        hexLine(aHdr.slice(48, 64)),
        hexLine(phdr.slice(0, 28)),
        hexLine(phdr.slice(28, 56)),
        "0078: 00 00 80 d2 ; mov x0, #0",
        "007c: c0 03 5f d6 ; ret",
        "",
      ].join("\n"),
      "utf8",
    );
    const armOff = runCli(["lint-offsets", "--target", "linux-aarch64", "--file", armSplitPath]);
    assert.equal(armOff.status, 0, armOff.stdout + armOff.stderr);

    // 6. Review regression (discussion_r5061581437): a source line spanning the boundary between
    //    the 64-byte ELF header and an immediately following program-header table (bytes 56..72)
    //    must still be classified as ELF header data and pass both lint and fmt!
    const boundaryPath = join(dir, "boundary-64.hex");
    const fullHdr = new Array<number>(120).fill(0);
    fullHdr[0] = 0x7f; fullHdr[1] = 0x45; fullHdr[2] = 0x4c; fullHdr[3] = 0x46;
    fullHdr[4] = 2; fullHdr[5] = 1; fullHdr[6] = 1;
    fullHdr[16] = 2; fullHdr[18] = 62; fullHdr[20] = 1;
    fullHdr[32] = 64; fullHdr[52] = 64; fullHdr[54] = 56; fullHdr[56] = 1;
    fullHdr[64] = 1; fullHdr[68] = 5;
    writeFileSync(
      boundaryPath,
      [
        hexLine(fullHdr.slice(0, 56)),
        hexLine(fullHdr.slice(56, 72)) + " ; spans byte 64 boundary",
        hexLine(fullHdr.slice(72, 120)),
        "0078: 31 c0 ; xor eax, eax",
        "007a: c3 ; ret",
        "",
      ].join("\n"),
      "utf8",
    );
    const lBound = runCli(["lint", "--file", boundaryPath]);
    assert.equal(lBound.status, 0, lBound.stdout + lBound.stderr);
    const fBound = runCli(["fmt", "--file", boundaryPath]);
    assert.equal(fBound.status, 0, fBound.stdout + fBound.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
