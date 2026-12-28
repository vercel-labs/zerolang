import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deriveStandaloneElfRanges, verifyStandaloneElf } from "../src/verify/elf-project.ts";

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

function buildStandaloneElf64(opts: {
  machine: number;
  code: number[];
  entryOffsetInCode?: number;
  codeFlags?: number;
  flatExecutableHeader?: boolean;
}): number[] {
  const vaddrBase = 0x400000;
  if (opts.flatExecutableHeader === true) {
    const headerSize = 64 + 56 * 2;
    const totalSize = headerSize + opts.code.length;
    const entryOff = headerSize + (opts.entryOffsetInCode ?? 0);
    return [
      0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
      ...u16le(2), ...u16le(opts.machine), ...u32le(1),
      ...u64le(vaddrBase + entryOff), ...u64le(64), ...u64le(0), ...u32le(0),
      ...u16le(64), ...u16le(56), ...u16le(2), ...u16le(0), ...u16le(0), ...u16le(0),
      // Single flat PF_R|PF_X segment covering EHDR (violates executable coverage!)
      ...u32le(1), ...u32le(opts.codeFlags ?? 5), ...u64le(0), ...u64le(vaddrBase), ...u64le(vaddrBase),
      ...u64le(totalSize), ...u64le(totalSize), ...u64le(0x1000),
      ...u32le(0x6474e551), ...u32le(6), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(16),
      ...opts.code,
    ];
  }

  // Proper standalone ELF64: PT_LOAD 0 (PF_R header at 0x0), PT_LOAD 1 (PF_R|PF_X code at 0x1000), PT_GNU_STACK (NX).
  const codeOff = 0x1000;
  const codeVaddr = vaddrBase + codeOff;
  const entryOff = codeOff + (opts.entryOffsetInCode ?? 0);
  const headerBytes = 64 + 56 * 3;
  const ehdr: number[] = [
    0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
    ...u16le(2),                    // ET_EXEC
    ...u16le(opts.machine),         // 62 = x86_64, 183 = AArch64
    ...u32le(1),                    // EV_CURRENT
    ...u64le(vaddrBase + entryOff), // e_entry
    ...u64le(64),                   // e_phoff
    ...u64le(0),                    // e_shoff
    ...u32le(0),                    // e_flags
    ...u16le(64),                   // e_ehsize
    ...u16le(56),                   // e_phentsize
    ...u16le(3),                    // e_phnum = 3 (RO header + RX code + PT_GNU_STACK)
    ...u16le(0),
    ...u16le(0),
    ...u16le(0),
  ];
  const ptRo: number[] = [
    ...u32le(1),           // PT_LOAD
    ...u32le(4),           // PF_R (non-executable ELF header!)
    ...u64le(0),           // p_offset
    ...u64le(vaddrBase),   // p_vaddr
    ...u64le(vaddrBase),   // p_paddr
    ...u64le(headerBytes), // p_filesz
    ...u64le(headerBytes), // p_memsz
    ...u64le(0x1000),      // p_align
  ];
  const ptCode: number[] = [
    ...u32le(1),                      // PT_LOAD
    ...u32le(opts.codeFlags ?? 5),    // PF_R | PF_X
    ...u64le(codeOff),                // p_offset
    ...u64le(codeVaddr),              // p_vaddr
    ...u64le(codeVaddr),              // p_paddr
    ...u64le(opts.code.length),       // p_filesz
    ...u64le(opts.code.length),       // p_memsz
    ...u64le(0x1000),                 // p_align
  ];
  const ptGnuStack: number[] = [
    ...u32le(0x6474e551),  // PT_GNU_STACK
    ...u32le(6),           // PF_R | PF_W (NX stack)
    ...u64le(0),
    ...u64le(0),
    ...u64le(0),
    ...u64le(0),
    ...u64le(0),
    ...u64le(16),
  ];
  const pad = new Array<number>(codeOff - headerBytes).fill(0);
  return [...ehdr, ...ptRo, ...ptCode, ...ptGnuStack, ...pad, ...opts.code];
}

function bytesToHexFile(bytes: number[]): string {
  const lines: string[] = [];
  for (let off = 0; off < bytes.length; off += 16) {
    const chunk = bytes.slice(off, Math.min(off + 16, bytes.length));
    lines.push(`${off.toString(16).padStart(4, "0")}: ${chunk.map((b) => b.toString(16).padStart(2, "0")).join(" ")}`);
  }
  return lines.join("\n") + "\n";
}

test("verify-elf verifies standalone x86-64 and AArch64 whole-image ELFs and .hex files without --project", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-verify-elf-standalone-"));
  try {
    // x86-64: `_start` (`mov eax, 231; xor edi, edi; syscall` -> exit_group(0))
    const x64Code = [
      0xb8, 0xe7, 0x00, 0x00, 0x00,       // mov eax, 231 (exit_group)
      0x31, 0xff,                         // xor edi, edi
      0x0f, 0x05,                         // syscall
    ];
    const x64Bytes = buildStandaloneElf64({ machine: 62, code: x64Code });
    const x64ElfPath = join(dir, "x64.elf");
    const x64HexPath = join(dir, "x64.hex");
    writeFileSync(x64ElfPath, Buffer.from(x64Bytes));
    writeFileSync(x64HexPath, bytesToHexFile(x64Bytes), "utf8");

    // Binary `--elf` with explicit `--allow-syscalls exit_group` passes
    const resBin = runCli(["verify-elf", "--elf", x64ElfPath, "--allow-syscalls", "exit_group"]);
    assert.equal(resBin.status, 0, resBin.stdout + resBin.stderr);
    assert.equal((JSON.parse(resBin.stdout) as { ok: boolean }).ok, true);

    // Whole-image `.hex` `--file` with `--allow-syscalls elf-static` passes
    const resHex = runCli(["verify-elf", "--file", x64HexPath, "--allow-syscalls", "elf-static"]);
    assert.equal(resHex.status, 0, resHex.stdout + resHex.stderr);
    assert.equal((JSON.parse(resHex.stdout) as { ok: boolean }).ok, true);

    // AArch64: `mov x8, #94 (exit_group); mov x0, #0; svc #0` (auto-detects EM_AARCH64!)
    const armCode = [
      0xc8, 0x0b, 0x80, 0xd2, // mov x8, #94
      0x00, 0x00, 0x80, 0xd2, // mov x0, #0
      0x01, 0x00, 0x00, 0xd4, // svc #0
    ];
    const armBytes = buildStandaloneElf64({ machine: 183, code: armCode });
    const armHexPath = join(dir, "arm64.hex");
    writeFileSync(armHexPath, bytesToHexFile(armBytes), "utf8");

    const resArm = runCli(["verify-elf", "--file", armHexPath, "--allow-syscalls", "exit_group"]);
    assert.equal(resArm.status, 0, resArm.stdout + resArm.stderr);
    assert.equal((JSON.parse(resArm.stdout) as { ok: boolean }).ok, true);

    // Trailing trap padding (`0xcc` on x86-64, `00 00 20 d4` on AArch64) is trimmed from `used_length` (not rejected as elf-inline-data)
    const x64Padded = buildStandaloneElf64({ machine: 62, code: [...x64Code, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc] });
    const x64PadPath = join(dir, "x64-padded.elf");
    writeFileSync(x64PadPath, Buffer.from(x64Padded));
    const resX64Pad = runCli(["verify-elf", "--elf", x64PadPath, "--allow-syscalls", "exit_group"]);
    assert.equal(resX64Pad.status, 0, resX64Pad.stdout + resX64Pad.stderr);
    assert.equal((JSON.parse(resX64Pad.stdout) as { ok: boolean }).ok, true);

    const armPadded = buildStandaloneElf64({ machine: 183, code: [...armCode, 0x00, 0x00, 0x20, 0xd4, 0x00, 0x00, 0x20, 0xd4] });
    const armPadPath = join(dir, "arm64-padded.elf");
    writeFileSync(armPadPath, Buffer.from(armPadded));
    const resArmPad = runCli(["verify-elf", "--elf", armPadPath, "--allow-syscalls", "exit_group"]);
    assert.equal(resArmPad.status, 0, resArmPad.stdout + resArmPad.stderr);
    assert.equal((JSON.parse(resArmPad.stdout) as { ok: boolean }).ok, true);

    // Final x86-64 instruction whose operand ends in `0xCC` (`mov edi, 0xcc000000`):
    // instruction-boundary trimming must NOT slice into the operand!
    const x64EndsCc = [
      0xb8, 0xe7, 0x00, 0x00, 0x00, // 00: mov eax, 231 (exit_group)
      0x31, 0xff,                   // 05: xor edi, edi
      0x0f, 0x05,                   // 07: syscall (terminates)
      0xbf, 0x00, 0x00, 0x00, 0xcc, // 09: mov edi, 0xcc000000 (last byte is 0xCC!)
    ];
    const x64EndsCcPath = join(dir, "x64-ends-cc.elf");
    writeFileSync(x64EndsCcPath, Buffer.from(buildStandaloneElf64({ machine: 62, code: x64EndsCc })));
    const resEndsCc = runCli(["verify-elf", "--elf", x64EndsCcPath, "--allow-syscalls", "exit_group"]);
    assert.equal(resEndsCc.status, 0, resEndsCc.stdout + resEndsCc.stderr);
    assert.equal((JSON.parse(resEndsCc.stdout) as { ok: boolean }).ok, true);

    // Same instruction ending in 0xCC PLUS trailing 0xCC trap padding -> trims ONLY the padding!
    const x64EndsCcPadPath = join(dir, "x64-ends-cc-pad.elf");
    writeFileSync(x64EndsCcPadPath, Buffer.from(buildStandaloneElf64({ machine: 62, code: [...x64EndsCc, 0xcc, 0xcc] })));
    const resEndsCcPad = runCli(["verify-elf", "--elf", x64EndsCcPadPath, "--allow-syscalls", "exit_group"]);
    assert.equal(resEndsCcPad.status, 0, resEndsCcPad.stdout + resEndsCcPad.stderr);
    assert.equal((JSON.parse(resEndsCcPad.stdout) as { ok: boolean }).ok, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("standalone verify-elf fails closed on undeclared syscalls, forbidden syscalls, W^X, target mismatch, and bad CLI flags", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-verify-elf-neg-"));
  try {
    const x64Code = [0xb8, 0xe7, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05];
    const x64Elf = join(dir, "x64.elf");
    const wxElf = join(dir, "wx.elf");
    const flatExecHdrElf = join(dir, "flat-exec-hdr.elf");
    writeFileSync(x64Elf, Buffer.from(buildStandaloneElf64({ machine: 62, code: x64Code })));
    writeFileSync(wxElf, Buffer.from(buildStandaloneElf64({ machine: 62, code: x64Code, codeFlags: 7 }))); // PF_R|PF_W|PF_X!
    writeFileSync(flatExecHdrElf, Buffer.from(buildStandaloneElf64({ machine: 62, code: x64Code, flatExecutableHeader: true })));

    // 1. Omitting --allow-syscalls on a binary that issues syscall -> refused (exit 1)
    const noSys = runCli(["verify-elf", "--elf", x64Elf]);
    assert.equal(noSys.status, 1, noSys.stdout + noSys.stderr);
    assert.equal((JSON.parse(noSys.stdout) as { ok: boolean }).ok, false);

    // 2. Permanently forbidden syscall -> usage refusal (exit 2)
    const forb = runCli(["verify-elf", "--elf", x64Elf, "--allow-syscalls", "execve"]);
    assert.equal(forb.status, 2);

    // 3. Unknown syscall -> usage refusal (exit 2)
    const unk = runCli(["verify-elf", "--elf", x64Elf, "--allow-syscalls", "not_a_real_syscall"]);
    assert.equal(unk.status, 2);

    // 4. W^X segment -> refused (exit 1)
    const wx = runCli(["verify-elf", "--elf", wxElf, "--allow-syscalls", "exit_group"]);
    assert.equal(wx.status, 1, wx.stdout + wx.stderr);
    assert.equal((JSON.parse(wx.stdout) as { ok: boolean }).ok, false);

    // 4b. Executable ELF header (flat PF_R|PF_X starting at offset 0) -> refused with elf-coverage (exit 1)
    const flatRes = runCli(["verify-elf", "--elf", flatExecHdrElf, "--allow-syscalls", "exit_group"]);
    assert.equal(flatRes.status, 1, flatRes.stdout + flatRes.stderr);
    assert.equal((JSON.parse(flatRes.stdout) as { code: string }).code, "elf-coverage");

    // 5. Target mismatch (--target linux-aarch64 on x86-64 ELF) -> refused (exit 1)
    const mm = runCli(["verify-elf", "--elf", x64Elf, "--target", "linux-aarch64", "--allow-syscalls", "exit_group"]);
    assert.equal(mm.status, 1);

    // 6. Both --elf and --file or neither -> exit 2
    assert.equal(runCli(["verify-elf"]).status, 2);
    assert.equal(runCli(["verify-elf", "--elf", x64Elf, "--file", x64Elf]).status, 2);
    assert.equal(runCli(["verify-elf", "--elf", x64Elf, "--layout", "envelope"]).status, 2);

    // 7. Security hardening: grant-gated syscalls (`socket`, `clone`) exceeding elf-static ceiling -> exit 2
    assert.equal(runCli(["verify-elf", "--elf", x64Elf, "--allow-syscalls", "socket"]).status, 2);
    assert.equal(runCli(["verify-elf", "--elf", x64Elf, "--allow-syscalls", "clone"]).status, 2);

    // 8. Security hardening: oversized --allow-syscalls list (> 128 entries) -> exit 2
    const hugeList = new Array<string>(130).fill("exit_group").join(",");
    assert.equal(runCli(["verify-elf", "--elf", x64Elf, "--allow-syscalls", hugeList]).status, 2);

    // 9. Security hardening: symlink passed to --file is refused via O_NOFOLLOW -> exit 2
    const hexReal = join(dir, "real.hex");
    const hexLink = join(dir, "link.hex");
    writeFileSync(hexReal, bytesToHexFile(buildStandaloneElf64({ machine: 62, code: x64Code })), "utf8");
    symlinkSync(hexReal, hexLink);
    assert.equal(runCli(["verify-elf", "--file", hexLink, "--allow-syscalls", "exit_group"]).status, 2);

    // 10. Security hardening: default ISA profile is enforced when --profile is omitted (AVX2 instruction refused under default leaf profile)
    // `vpaddd ymm0, ymm1, ymm2` (c5 f5 fe c2) + exit_group
    const avx2Code = [0xc5, 0xf5, 0xfe, 0xc2, 0xb8, 0xe7, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05];
    const avx2Elf = join(dir, "avx2.elf");
    writeFileSync(avx2Elf, Buffer.from(buildStandaloneElf64({ machine: 62, code: avx2Code })));
    const avx2Res = runCli(["verify-elf", "--elf", avx2Elf, "--allow-syscalls", "exit_group"]);
    assert.equal(avx2Res.status, 1, "default leaf ISA profile must refuse AVX2 when --profile is omitted");

    // 11. Scoped verify-elf security parity (`--scope`):
    //     a) Positive control: valid standalone ELF under `--scope entry` succeeds.
    const scopedOk = runCli(["verify-elf", "--elf", x64Elf, "--allow-syscalls", "exit_group", "--scope", "entry"]);
    assert.equal(scopedOk.status, 0, scopedOk.stdout + scopedOk.stderr);

    //     b) `--scope` enforces the same 4 MiB hex-source cap (5 MiB hex file refused with exit 2).
    const bigHex = join(dir, "big.hex");
    writeFileSync(bigHex, "; " + "a".repeat(5 * 1024 * 1024) + "\n", "utf8");
    assert.equal(
      runCli(["verify-elf", "--file", bigHex, "--allow-syscalls", "exit_group", "--scope", "entry"]).status,
      2,
    );

    //     c) `--scope` refuses symlinks on both `--file` and `--elf`.
    assert.equal(
      runCli(["verify-elf", "--file", hexLink, "--allow-syscalls", "exit_group", "--scope", "entry"]).status,
      2,
    );
    const elfLink = join(dir, "link.elf");
    symlinkSync(x64Elf, elfLink);
    assert.equal(
      runCli(["verify-elf", "--elf", elfLink, "--allow-syscalls", "exit_group", "--scope", "entry"]).status,
      2,
    );

    //     d) `--scope` refuses oversized `--indirect-targets` (> 1024 entries) and grant-gated syscalls.
    const hugeIndirect = new Array<string>(1025).fill("0x401000").join(",");
    assert.equal(
      runCli(["verify-elf", "--elf", x64Elf, "--indirect-targets", hugeIndirect, "--scope", "entry"]).status,
      2,
    );
    assert.equal(
      runCli(["verify-elf", "--elf", x64Elf, "--allow-syscalls", "socket", "--scope", "entry"]).status,
      2,
    );

    // 12. Security regression: with no --allow-syscalls (default verify profile), a forged return
    //     that redirects `ret` onto `int 0x80` (`cd 80`) hidden inside a `mov` immediate must fail closed!
    //     00: mov eax, 0x80cd9090 (b8 90 90 cd 80) -> `cd 80` at +3
    //     05: mov ebx, 0x401003   (bb 03 10 40 00) -> address of hidden `int 0x80`
    //     0a: push rbx            (53)             -> forge return address on stack (allowed in leaf profile)
    //     0b: ret                 (c3)
    const forgedRetCode = [
      0xb8, 0x90, 0x90, 0xcd, 0x80,
      0xbb, 0x03, 0x10, 0x40, 0x00,
      0x53,
      0xc3,
    ];
    const forgedRetElf = join(dir, "forged-ret-int80.elf");
    writeFileSync(forgedRetElf, Buffer.from(buildStandaloneElf64({ machine: 62, code: forgedRetCode })));
    const forgedRetRes = runCli(["verify-elf", "--elf", forgedRetElf]);
    assert.equal(forgedRetRes.status, 1, `forged return onto hidden int 0x80 must fail closed: ${forgedRetRes.stdout}${forgedRetRes.stderr}`);
    const forgedRetReport = JSON.parse(forgedRetRes.stdout) as { ok: boolean; code: string; message: string };
    assert.equal(forgedRetReport.ok, false);
    assert.equal(forgedRetReport.code, "elf-syscall");
    assert.match(forgedRetReport.message, /uncontrolled return/);

    //     12b. Stack-slot overwrite `mov [rsp], rcx; ret` targeting hidden `int 0x80` without --allow-syscalls also fails closed.
    const forgedOverwriteCode = [
      0xb8, 0x90, 0x90, 0xcd, 0x80, // 00: mov eax, 0x80cd9090 (`cd 80` at +3)
      0xb9, 0x03, 0x10, 0x40, 0x00, // 05: mov ecx, 0x401003
      0x48, 0x89, 0x0c, 0x24,       // 0a: mov [rsp], rcx
      0xc3,                         // 0e: ret
    ];
    const forgedOverwriteElf = join(dir, "forged-overwrite-int80.elf");
    writeFileSync(forgedOverwriteElf, Buffer.from(buildStandaloneElf64({ machine: 62, code: forgedOverwriteCode })));
    const forgedOverwriteRes = runCli(["verify-elf", "--elf", forgedOverwriteElf]);
    assert.equal(forgedOverwriteRes.status, 1, `forged [rsp] overwrite + ret must fail closed: ${forgedOverwriteRes.stdout}${forgedOverwriteRes.stderr}`);
    const forgedOverwriteReport = JSON.parse(forgedOverwriteRes.stdout) as { ok: boolean; code: string; message: string };
    assert.equal(forgedOverwriteReport.ok, false);
    assert.equal(forgedOverwriteReport.code, "elf-syscall");
    assert.match(forgedOverwriteReport.message, /uncontrolled return/);

    // 13. Security Review finding 1b: standalone ELF with NO --allow-syscalls and NO `int 0x80`
    //     or `syscall` bytes, but an uncontrolled `ret` in `_start` (`push rax; ret`) -> refused.
    const forgedRetOnlyCode = [
      0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
      0x50,                         // push rax
      0xc3,                         // ret (uncontrolled return in entry)
    ];
    const forgedRetVerdict = verifyStandaloneElf(buildStandaloneElf64({ machine: 62, code: forgedRetOnlyCode }));
    assert.equal(forgedRetVerdict.status, "refused", "uncontrolled return in standalone entry must fail closed even with no syscall allowlist");
    if (forgedRetVerdict.status === "refused") {
      assert.equal(forgedRetVerdict.report.code, "elf-syscall");
      assert.match(forgedRetVerdict.report.message, /uncontrolled return/);
    }

    // 14. Security Review finding 1c: hidden `cd 80` inside immediate even WITHOUT any `ret`
    //     (pure straight-line `mov eax, 0x000080cd; jmp -2`) must still be caught as `int80`.
    const pureInt80Imm = [
      0xb8, 0xcd, 0x80, 0x00, 0x00, // mov eax, 0x000080cd
      0xeb, 0xfe,                   // jmp .
    ];
    const pureInt80Verdict = verifyStandaloneElf(buildStandaloneElf64({ machine: 62, code: pureInt80Imm }));
    assert.equal(pureInt80Verdict.status, "refused", "raw cd 80 (int 0x80) bytes must be refused anywhere in executable spans");
    if (pureInt80Verdict.status === "refused") {
      assert.equal(pureInt80Verdict.report.code, "elf-syscall");
      assert.ok(pureInt80Verdict.report.syscalls.some((s) => s.encoding === "int80" && s.allowed === false));
    }

    // 15. Security Review finding 2: crafted ELF with 64 overlapping PT_LOAD (PF_X) headers over
    //     the same executable bytes must reject overlaps structurally BEFORE any decoding.
    const phCount = 64;
    const codeOff = 0x1000;
    const overlapImg = new Array<number>(codeOff + 4096).fill(0x90); // 4 KiB of NOPs
    overlapImg[0] = 0x7f; overlapImg[1] = 0x45; overlapImg[2] = 0x4c; overlapImg[3] = 0x46;
    overlapImg[4] = 2; overlapImg[5] = 1; overlapImg[6] = 1;
    // e_type = ET_EXEC (2), e_machine = 62 (x86-64), e_version = 1
    overlapImg[16] = 2; overlapImg[18] = 62; overlapImg[20] = 1;
    // e_entry = 0x401000
    overlapImg[24] = 0x00; overlapImg[25] = 0x10; overlapImg[26] = 0x40;
    // e_phoff = 64, e_ehsize = 64, e_phentsize = 56, e_phnum = 64
    overlapImg[32] = 64; overlapImg[52] = 64; overlapImg[54] = 56; overlapImg[56] = phCount;
    for (let i = 0; i < phCount; i++) {
      const p = 64 + i * 56;
      // p_type = PT_LOAD (1), p_flags = PF_R | PF_X (5)
      overlapImg[p] = 1;
      overlapImg[p + 4] = 5;
      // p_offset = 0x1000, p_vaddr = 0x401000, p_paddr = 0x401000, p_filesz = 4096, p_memsz = 4096, p_align = 0x1000
      overlapImg[p + 8] = 0x00; overlapImg[p + 9] = 0x10;
      overlapImg[p + 16] = 0x00; overlapImg[p + 17] = 0x10; overlapImg[p + 18] = 0x40;
      overlapImg[p + 24] = 0x00; overlapImg[p + 25] = 0x10; overlapImg[p + 26] = 0x40;
      overlapImg[p + 32] = 0x00; overlapImg[p + 33] = 0x10;
      overlapImg[p + 40] = 0x00; overlapImg[p + 41] = 0x10;
      overlapImg[p + 48] = 0x00; overlapImg[p + 49] = 0x10;
    }
    assert.deepEqual(deriveStandaloneElfRanges(overlapImg), []);
    assert.equal(verifyStandaloneElf(overlapImg).status, "refused");

    // 16. Security Review finding 3: `cd 80` (`int 0x80`) split across two executable PT_LOAD
    //     segments that are non-adjacent in the file (0x1000 vs 0x3000) but adjacent in virtual
    //     memory (0x401000+0x1000 == 0x402000) must be caught by virtual-memory scanning.
    const splitImg = new Array<number>(0x4000).fill(0);
    for (let k = 0x1000; k < 0x2000; k++) splitImg[k] = 0x90;
    for (let k = 0x3000; k < 0x4000; k++) splitImg[k] = 0x90;
    splitImg[0] = 0x7f; splitImg[1] = 0x45; splitImg[2] = 0x4c; splitImg[3] = 0x46;
    splitImg[4] = 2; splitImg[5] = 1; splitImg[6] = 1;
    splitImg[16] = 2; splitImg[18] = 62; splitImg[20] = 1;
    // e_entry = 0x401000
    splitImg[24] = 0x00; splitImg[25] = 0x10; splitImg[26] = 0x40;
    // e_phoff = 64, e_ehsize = 64, e_phentsize = 56, e_phnum = 3
    splitImg[32] = 64; splitImg[52] = 64; splitImg[54] = 56; splitImg[56] = 3;
    // PT_LOAD 0: PF_R|PF_X, p_offset=0x1000, p_vaddr=0x401000, p_filesz=0x1000, p_memsz=0x1000
    const writePhdr = (idx: number, type: number, flags: number, off: number, vaddr: number, sz: number, align: number): void => {
      const p = 64 + idx * 56;
      for (let b = 0; b < 56; b++) splitImg[p + b] = 0;
      const w32 = (pos: number, v: number): void => {
        splitImg[pos] = v & 0xff; splitImg[pos + 1] = (v >>> 8) & 0xff;
        splitImg[pos + 2] = (v >>> 16) & 0xff; splitImg[pos + 3] = (v >>> 24) & 0xff;
      };
      w32(p, type); w32(p + 4, flags);
      w32(p + 8, off); w32(p + 16, vaddr); w32(p + 24, vaddr);
      w32(p + 32, sz); w32(p + 40, sz); w32(p + 48, align);
    };
    writePhdr(0, 1, 5, 0x1000, 0x401000, 0x1000, 0x1000);
    writePhdr(1, 1, 5, 0x3000, 0x402000, 0x1000, 0x1000);
    writePhdr(2, 0x6474e551, 6, 0, 0, 0, 16); // PT_GNU_STACK NX
    // Segment 0 ends with `mov al, 0xcd` (`b0 cd`) so last byte at vaddr 0x401fff is 0xcd
    splitImg[0x1ffe] = 0xb0;
    splitImg[0x1fff] = 0xcd;
    // Segment 1 starts at vaddr 0x402000 (file 0x3000) with `add byte ptr [rax], 0` (`80 00 00`),
    // putting `0x80` immediately after `0xcd` in virtual memory, followed by `jmp .` (`eb fe`)
    splitImg[0x3000] = 0x80;
    splitImg[0x3001] = 0x00;
    splitImg[0x3002] = 0x00;
    splitImg[0x3003] = 0xeb;
    splitImg[0x3004] = 0xfe;
    for (let k = 0x3005; k < 0x4000; k++) splitImg[k] = 0xcc;
    const splitVerdict = verifyStandaloneElf(splitImg);
    assert.equal(splitVerdict.status, "refused", "int 0x80 split across vaddr-adjacent non-file-adjacent PT_LOAD segments must fail closed");
    if (splitVerdict.status === "refused") {
      assert.equal(splitVerdict.report.code, "elf-syscall");
      assert.ok(splitVerdict.report.syscalls.some((s) => s.encoding === "int80" && s.allowed === false));
    }

    // Security Review finding (a): AArch64 return-target soundness must NOT be exempted on
    // fixed-width ISAs — overwriting `x30` (LR) and returning (`ret`) could jump straight to
    // any aligned instruction (such as a certified switch's `br xN` dispatch), bypassing guards.
    // Encode: `mov x30, x0` (0xaa0003fe -> fe 03 00 aa); `ret` (0xd65f03c0 -> c0 03 5f d6)
    const arm64ForgeLr = buildStandaloneElf64({
      machine: 183, // EM_AARCH64
      code: [0xfe, 0x03, 0x00, 0xaa, 0xc0, 0x03, 0x5f, 0xd6],
    });
    const arm64ForgeRes = verifyStandaloneElf(arm64ForgeLr, { target: "linux-aarch64" });
    assert.equal(
      arm64ForgeRes.status,
      "refused",
      "AArch64 standalone ELF that overwrites x30 before ret must fail closed",
    );
    if (arm64ForgeRes.status === "refused") {
      assert.equal(arm64ForgeRes.report.code, "elf-syscall");
    }

    // Positive AArch64 control: pure leaf preserving entry x30 (`mov x0, #0; ret`) still verifies!
    const arm64PureRet = buildStandaloneElf64({
      machine: 183,
      code: [0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6],
    });
    const arm64PureRes = verifyStandaloneElf(arm64PureRet, { target: "linux-aarch64" });
    assert.equal(
      arm64PureRes.status,
      "ok",
      "AArch64 standalone ELF preserving entry x30 must still verify",
    );

    // Security Review finding (b): x86-64 syscall-free standalone image where span A writes
    // the stack (`push rax; jmp ret_span`) and jumps into a pure `ret` span B MUST be refused
    // because per-span purity of B says nothing about the incoming stack top from A!
    const buildTwoSpanRetElf = (spanACode: readonly number[]): number[] => {
      const img = new Array<number>(0x3000).fill(0);
      img[0] = 0x7f; img[1] = 0x45; img[2] = 0x4c; img[3] = 0x46;
      img[4] = 2; img[5] = 1; img[6] = 1;
      const w16 = (off: number, v: number) => { img[off] = v & 0xff; img[off + 1] = (v >>> 8) & 0xff; };
      const w32 = (off: number, v: number) => {
        img[off] = v & 0xff; img[off + 1] = (v >>> 8) & 0xff;
        img[off + 2] = (v >>> 16) & 0xff; img[off + 3] = (v >>> 24) & 0xff;
      };
      const w64 = (off: number, v: number) => { w32(off, v >>> 0); w32(off + 4, Math.floor(v / 0x100000000) >>> 0); };
      w16(16, 2); w16(18, 62); w32(20, 1);
      w64(24, 0x401000); w64(32, 64); w16(52, 64); w16(54, 56); w16(56, 3);
      const wp = (idx: number, type: number, flags: number, off: number, va: number, sz: number, align: number) => {
        const b = 64 + idx * 56;
        w32(b, type); w32(b + 4, flags); w64(b + 8, off); w64(b + 16, va);
        w64(b + 24, va); w64(b + 32, sz); w64(b + 40, sz); w64(b + 48, align);
      };
      // PT_LOAD 0: span A at file 0x1000 -> VA 0x401000
      wp(0, 1, 5, 0x1000, 0x401000, spanACode.length, 0x1000);
      // PT_LOAD 1: pure return span B at file 0x2000 -> VA 0x402000 (`ret` = 0xc3)
      wp(1, 1, 5, 0x2000, 0x402000, 1, 0x1000);
      // PT_GNU_STACK NX
      wp(2, 0x6474e551, 6, 0, 0, 0, 16);
      for (let i = 0; i < spanACode.length; i++) img[0x1000 + i] = spanACode[i] as number;
      img[0x2000] = 0xc3; // pure `ret`
      return img;
    };
    // Impure span A: `push rax` (50); `jmp +0x0ffa` (e9 fa 0f 00 00 -> 0x401006 + 0x0ffa = 0x402000)
    const impureJmpElf = buildTwoSpanRetElf([0x50, 0xe9, 0xfa, 0x0f, 0x00, 0x00]);
    const impureJmpRes = verifyStandaloneElf(impureJmpElf);
    assert.equal(
      impureJmpRes.status,
      "refused",
      "x86-64 stack-writing span jumping into a pure ret span must fail closed",
    );
    if (impureJmpRes.status === "refused") {
      assert.equal(impureJmpRes.report.code, "elf-syscall");
    }

    // Positive x86-64 control: pure span A (`xor eax, eax` = 31 c0; `jmp 0x402000` = e9 f9 0f 00 00) -> pure ret span B!
    const pureJmpElf = buildTwoSpanRetElf([0x31, 0xc0, 0xe9, 0xf9, 0x0f, 0x00, 0x00]);
    const pureJmpRes = verifyStandaloneElf(pureJmpElf);
    assert.equal(
      pureJmpRes.status,
      "ok",
      "x86-64 pure span jumping into a pure ret span must still verify",
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("verify-elf accepts ELFOSABI_GNU (3) and read-only PT_GNU_EH_FRAME while refusing non-Linux OS ABI and malformed/writable/duplicate PT_GNU_EH_FRAME", () => {
  const buildWithEh = (opts: {
    osabi?: number;
    ehFlags?: number;
    ehOff?: number;
    ehFilesz?: number;
    ehMemsz?: number;
    duplicateEh?: boolean;
  } = {}): number[] => {
    const code = [0xb8, 0xe7, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05]; // exit_group(0)
    const phCount = opts.duplicateEh ? 4 : 3;
    const img = new Array<number>(0x2000).fill(0);
    img[0] = 0x7f; img[1] = 0x45; img[2] = 0x4c; img[3] = 0x46;
    img[4] = 2; img[5] = 1; img[6] = 1; img[7] = opts.osabi ?? 3; // ELFOSABI_GNU
    const w16 = (off: number, v: number) => { img[off] = v & 0xff; img[off + 1] = (v >>> 8) & 0xff; };
    const w32 = (off: number, v: number) => {
      img[off] = v & 0xff; img[off + 1] = (v >>> 8) & 0xff;
      img[off + 2] = (v >>> 16) & 0xff; img[off + 3] = (v >>> 24) & 0xff;
    };
    const w64 = (off: number, v: number) => { w32(off, v >>> 0); w32(off + 4, Math.floor(v / 0x100000000) >>> 0); };
    w16(16, 2); w16(18, 62); w32(20, 1);
    w64(24, 0x401000); w64(32, 64); w16(52, 64); w16(54, 56); w16(56, phCount);
    const wp = (idx: number, type: number, flags: number, off: number, va: number, fsz: number, msz: number, align: number) => {
      const b = 64 + idx * 56;
      w32(b, type); w32(b + 4, flags); w64(b + 8, off); w64(b + 16, va);
      w64(b + 24, va); w64(b + 32, fsz); w64(b + 40, msz); w64(b + 48, align);
    };
    wp(0, 1, 5, 0x1000, 0x401000, code.length, code.length, 0x1000);
    wp(1, 0x6474e551, 6, 0, 0, 0, 0, 16); // PT_GNU_STACK NX
    const ehOff = opts.ehOff ?? 0x1800;
    const ehFsz = opts.ehFilesz ?? 16;
    const ehMsz = opts.ehMemsz ?? ehFsz;
    wp(2, 0x6474e550, opts.ehFlags ?? 4, ehOff, 0x401800, ehFsz, ehMsz, 4); // PT_GNU_EH_FRAME
    if (opts.duplicateEh) {
      wp(3, 0x6474e550, 4, 0x1810, 0x401810, 16, 16, 4);
    }
    for (let i = 0; i < code.length; i++) img[0x1000 + i] = code[i] as number;
    return img;
  };

  // Positive: ELFOSABI_GNU (3) + valid read-only PT_GNU_EH_FRAME verifies cleanly.
  const okRes = verifyStandaloneElf(buildWithEh(), { allowSyscalls: "exit_group" });
  assert.equal(okRes.status, "ok", okRes.status === "ok" ? "" : JSON.stringify(okRes));

  // Negatives: unknown OS ABI (9 = FreeBSD), writable/executable/OOB/mismatched/duplicate PT_GNU_EH_FRAME fail closed.
  const badOsabi = verifyStandaloneElf(buildWithEh({ osabi: 9 }), { allowSyscalls: "exit_group" });
  assert.equal(badOsabi.status, "refused");
  if (badOsabi.status === "refused") assert.equal(badOsabi.report.code, "elf-malformed");

  for (const [label, opts] of [
    ["writable PT_GNU_EH_FRAME", { ehFlags: 6 }],
    ["executable PT_GNU_EH_FRAME", { ehFlags: 5 }],
    ["file/mem size mismatch PT_GNU_EH_FRAME", { ehFilesz: 16, ehMemsz: 32 }],
    ["OOB PT_GNU_EH_FRAME", { ehOff: 0x1ff8, ehFilesz: 32 }],
    ["duplicate PT_GNU_EH_FRAME", { duplicateEh: true }],
  ] as const) {
    const r = verifyStandaloneElf(buildWithEh(opts), { allowSyscalls: "exit_group" });
    assert.equal(r.status, "refused", `${label} must be refused`);
    if (r.status === "refused") assert.equal(r.report.code, "elf-program-header", label);
  }
});
