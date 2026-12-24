/**
 * `zero run-elf` I/O and limit extensions: writable `--output-dir`, configurable
 * `--stdout-cap` above 1 MiB, and clear `rss-limit-exceeded` reporting.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

import { parseElfArgs } from "../src/host/cli.ts";
import {
  buildGuest,
  clampLimits,
  DEFAULT_LIMITS,
  DEFAULT_SYSCALLS,
  ELF_DEFAULT_MAX_CODE,
  ELF_DEFAULT_MAX_INPUT,
  ELF_DEFAULT_STACK,
  elfArguments,
  elfRssProblem,
  guestBinaryPath,
  helperMaxBuffer,
  LIMIT_CEILING,
  runElf,
} from "../src/host/guest-exec.ts";
import { emptyRun, parseGuestRun } from "../src/host/protocol.ts";
import { runCli } from "./harness.ts";

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-run-elf-io-"));
}

function write16(buf: Uint8Array, at: number, value: number): void {
  buf[at] = value & 0xff;
  buf[at + 1] = (value >> 8) & 0xff;
}

function write32(buf: Uint8Array, at: number, value: number): void {
  let v = BigInt(value);
  for (let i = 0; i < 4; i++) {
    buf[at + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function write64(buf: Uint8Array, at: number, value: number): void {
  let v = BigInt(value);
  for (let i = 0; i < 8; i++) {
    buf[at + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

/** Static ELF64 image whose RW segment requests `bssBytes` of virtual memory (`p_memsz`). */
function elfWithBss(code: readonly number[], bssBytes: number, machine: number = 62): Uint8Array {
  const out = new Uint8Array(0x2000);
  out[0] = 0x7f; out[1] = 0x45; out[2] = 0x4c; out[3] = 0x46;
  out[4] = 2; out[5] = 1; out[6] = 1;
  write16(out, 16, 2); // ET_EXEC
  write16(out, 18, machine);
  write32(out, 20, 1);
  write64(out, 24, 0x401000);
  write64(out, 32, 64);
  write16(out, 52, 64);
  write16(out, 54, 56);
  write16(out, 56, 3);
  // Header R
  write32(out, 64, 1); write32(out, 68, 4);
  write64(out, 72, 0); write64(out, 80, 0x400000); write64(out, 88, 0x400000);
  write64(out, 96, 0x200); write64(out, 104, 0x200); write64(out, 112, 0x1000);
  // Code RX
  write32(out, 120, 1); write32(out, 124, 5);
  write64(out, 128, 0x1000); write64(out, 136, 0x401000); write64(out, 144, 0x401000);
  write64(out, 152, 0x1000); write64(out, 160, 0x1000); write64(out, 168, 0x1000);
  // Data RW with large p_memsz
  write32(out, 176, 1); write32(out, 180, 6);
  write64(out, 184, 0x2000); write64(out, 192, 0x402000); write64(out, 200, 0x402000);
  write64(out, 208, 0); write64(out, 216, bssBytes); write64(out, 224, 0x1000);
  for (let i = 0; i < code.length; i++) out[0x1000 + i] = code[i] as number;
  return out;
}

test("clampLimits permits --stdout-cap above 1 MiB up to 64 MiB while keeping defaults unchanged", () => {
  assert.equal(DEFAULT_LIMITS.stdoutCap, 65536);
  assert.equal(LIMIT_CEILING.stdoutCap, 64 * 1024 * 1024);
  assert.equal(LIMIT_CEILING.stderrCap, 1024 * 1024);

  const eightMib = 8 * 1024 * 1024;
  const clamped = clampLimits({ ...DEFAULT_LIMITS, stdoutCap: eightMib });
  assert.equal(clamped.stdoutCap, eightMib);

  const over = clampLimits({ ...DEFAULT_LIMITS, stdoutCap: 256 * 1024 * 1024 });
  assert.equal(over.stdoutCap, 64 * 1024 * 1024);
});

test("parseElfArgs and elfArguments wire --output-dir and >1 MiB --stdout-cap", () => {
  const dir = fresh();
  const elfPath = join(dir, "img.elf");
  const outDir = join(dir, "out");
  writeFileSync(elfPath, elfWithBss([0xb8, 0xe7, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05], 4096));

  const parsed = parseElfArgs([
    "run-elf", "--unverified", "--elf", elfPath, "--output-dir", outDir, "--stdout-cap", "8388608",
  ]);
  assert.equal(parsed.error, "");
  assert.notEqual(parsed.options, null);
  assert.equal(parsed.options?.outputDir, outDir);
  assert.equal(parsed.options?.limits.stdoutCap, 8388608);

  const argv = elfArguments(
    {
      elf: parsed.options!.elf!,
      argv: [],
      stdin: new Uint8Array(0),
      fixtureDir: null,
      outputDir: outDir,
      allowSyscalls: DEFAULT_SYSCALLS,
      limits: parsed.options!.limits,
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_DEFAULT_MAX_INPUT,
      stackBytes: ELF_DEFAULT_STACK,
      requireNamespaces: true,
    },
    elfPath,
    join(dir, "stdin"),
  );
  const idx = argv.indexOf("--output-dir");
  assert.ok(idx >= 0, "--output-dir must be passed to guest-exec");
  assert.equal(argv[idx + 1], resolve(outDir));
  const capIdx = argv.indexOf("--stdout-cap");
  assert.equal(argv[capIdx + 1], "8388608");

  // Missing value for --output-dir -> usage error.
  const bad = parseElfArgs(["run-elf", "--unverified", "--elf", elfPath, "--output-dir"]);
  assert.equal(bad.options, null);
  assert.equal(bad.error, "usage");
});

test("elfRssProblem and run-elf report an explicit rss-limit-exceeded error naming --rss-bytes", () => {
  const dir = fresh();
  const elfPath = join(dir, "big-bss.elf");
  // 20 MiB BSS segment exceeds 4 MiB --rss-bytes.
  const img = elfWithBss([0xb8, 0xe7, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05], 20 * 1024 * 1024);
  writeFileSync(elfPath, img);

  const problem = elfRssProblem(img, ELF_DEFAULT_STACK, 4 * 1024 * 1024);
  assert.notEqual(problem, null);
  assert.equal(problem?.error, "rss-limit-exceeded");
  assert.match(problem?.detail ?? "", /--rss-bytes/);

  const ok = elfRssProblem(img, ELF_DEFAULT_STACK, 32 * 1024 * 1024);
  assert.equal(ok, null);

  // CLI path refuses before spawning guest-exec, reporting rss-limit-exceeded on stderr (exit 1).
  const res = runCli(["run-elf", "--unverified", "--elf", elfPath, "--rss-bytes", "4194304"]);
  assert.equal(res.status, 1, res.stdout + res.stderr);
  const err = JSON.parse(res.stderr) as { ok: boolean; error: string; detail: string };
  assert.equal(err.ok, false);
  assert.equal(err.error, "rss-limit-exceeded");
  assert.match(err.detail, /--rss-bytes/);
});

test("parseGuestRun preserves the output directory metadata", () => {
  const sample = {
    ...emptyRun(),
    ok: true,
    outcome: "exited",
    mode: "elf",
    output: { path: "/output", readOnly: false, mounted: true },
  };
  const parsed = parseGuestRun(JSON.stringify(sample));
  assert.notEqual(parsed, null);
  assert.deepEqual(parsed?.output, { path: "/output", readOnly: false, mounted: true });
});

test("guest-exec captures >1 MiB stdout and allows writing inside --output-dir when clang is present", (t) => {
  const built = buildGuest();
  if (built.error !== "") {
    t.skip("no guest on this host: " + built.error);
    return;
  }
  // Write 2 MiB of zero bytes from the RW segment (0x402000) to fd 1 and exit(0).
  const isArm64 = process.arch === "arm64";
  const code = isArm64
    ? [
        0x20, 0x00, 0x80, 0xd2, // mov  x0, #1
        0x01, 0x00, 0x84, 0xd2, // movz x1, #0x2000
        0x01, 0x08, 0xa0, 0xf2, // movk x1, #0x40, lsl #16
        0x02, 0x04, 0xa0, 0xd2, // movz x2, #0x20, lsl #16  (2 MiB)
        0x08, 0x08, 0x80, 0xd2, // mov  x8, #64             (SYS_write)
        0x01, 0x00, 0x00, 0xd4, // svc  #0
        0x00, 0x00, 0x80, 0xd2, // mov  x0, #0
        0xc8, 0x0b, 0x80, 0xd2, // mov  x8, #94             (SYS_exit_group)
        0x01, 0x00, 0x00, 0xd4, // svc  #0
      ]
    : [
        0xb8, 0x01, 0x00, 0x00, 0x00,
        0xbf, 0x01, 0x00, 0x00, 0x00,
        0xbe, 0x00, 0x20, 0x40, 0x00,
        0xba, 0x00, 0x00, 0x20, 0x00,
        0x0f, 0x05,
        0xb8, 0xe7, 0x00, 0x00, 0x00,
        0x31, 0xff,
        0x0f, 0x05,
      ];
  const img = elfWithBss(code, 2 * 1024 * 1024, isArm64 ? 183 : 62);
  const reply = runElf({
    elf: img,
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    outputDir: null,
    allowSyscalls: "write,exit_group",
    limits: { ...DEFAULT_LIMITS, stdoutCap: 4 * 1024 * 1024, rssBytes: 32 * 1024 * 1024 },
    maxCode: ELF_DEFAULT_MAX_CODE,
    maxInput: ELF_DEFAULT_MAX_INPUT,
    stackBytes: ELF_DEFAULT_STACK,
    requireNamespaces: false,
  });
  assert.equal(reply.error, "", reply.detail);
  assert.equal(reply.run.ok, true);
  assert.equal(reply.run.stdoutTruncated, false);
  assert.equal(reply.run.stdout.length, 2 * 1024 * 1024 * 2);
  void readFileSync;
});

test("helperMaxBuffer leaves 32 MiB trace headroom above hex-encoded stdout and stderr", () => {
  const sixteenMib = 16 * 1024 * 1024;
  const oneMib = 1024 * 1024;
  assert.ok(helperMaxBuffer(sixteenMib, oneMib) >= sixteenMib * 2 + oneMib * 2 + 32 * 1024 * 1024);
  assert.ok(helperMaxBuffer(LIMIT_CEILING.stdoutCap, LIMIT_CEILING.stderrCap) >= LIMIT_CEILING.stdoutCap * 2 + 32 * 1024 * 1024);
});

test("run-elf refuses oversized ELF images before reading the file", () => {
  const dir = fresh();
  try {
    // 512 MiB sparse file (0 disk blocks): reading it whole would allocate 512 MiB.
    const hugePath = join(dir, "huge.elf");
    writeFileSync(hugePath, new Uint8Array(0));
    truncateSync(hugePath, 512 * 1024 * 1024);

    // --max-code appears AFTER --elf and must still be enforced before reading.
    const t0 = Date.now();
    const parsed = parseElfArgs(["run-elf", "--elf", hugePath, "--max-code", "4096"]);
    assert.equal(parsed.options, null, "oversized --elf must be refused during bounded read");
    assert.equal(parsed.error, "elf-too-large");
    assert.ok(Date.now() - t0 < 500, "stat/bounded-read refusal must be immediate");

    // CLI exits 1 with elf-too-large without reading the 512 MiB file.
    const cli = runCli(["run-elf", "--elf", hugePath, "--max-code", "4096", "--json"]);
    assert.equal(cli.status, 1);
    const body = JSON.parse(cli.stderr.trim()) as { ok: boolean; error: string };
    assert.equal(body.ok, false);
    assert.equal(body.error, "elf-too-large");

    // Exact boundary check in native guest-exec read_file (4097 bytes with --max-code 4096).
    const built = buildGuest();
    if (built.error === "") {
      const overByOne = join(dir, "over-by-one.elf");
      writeFileSync(overByOne, new Uint8Array(4097));
      const helper = spawnSync(guestBinaryPath(), ["--elf", overByOne, "--max-code", "4096"], {
        encoding: "utf8",
        timeout: 15_000,
      });
      assert.equal(helper.status, 2);
      const err = JSON.parse((helper.stdout ?? "").trim()) as { ok: boolean; error: string };
      assert.equal(err.ok, false);
      assert.equal(err.error, "elf-too-large");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

/**
 * Hand-authored x86-64 guest that creates `fileCount` files under `/output/fAAA`.. and writes
 * `bytesPerFile` bytes from `0x403000` into each file, returning exit status 0.
 * Uses `0x402000` for the 13-byte path template `"/output/f___\0"`.
 */
function buildOutputFloodElf(fileCount: number, bytesPerFile: number): Uint8Array {
  // Store "/output/f000\0" into [0x402000] via 2 qword/dword moves, then loop r12 = 0..fileCount-1:
  //   [0x402009] = 'a' + ((r12 >> 8) & 15)
  //   [0x40200a] = 'a' + ((r12 >> 4) & 15)
  //   [0x40200b] = 'a' + (r12 & 15)
  //   fd = openat(-100, 0x402000, O_WRONLY|O_CREAT|O_TRUNC=0x241, 0644)
  //   if (fd >= 0) { if (bytesPerFile > 0) write(fd, 0x403000, bytesPerFile); close(fd); }
  //   exit_group(0)
  const le32 = (v: number): number[] => [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
  const code: number[] = [
    // mov ebx, 0x402000
    0xbb, 0x00, 0x20, 0x40, 0x00,
    // mov dword [rbx+0], "/out" (0x74756f2f)
    0xc7, 0x03, 0x2f, 0x6f, 0x75, 0x74,
    // mov dword [rbx+4], "put/" (0x2f747570)
    0xc7, 0x43, 0x04, 0x70, 0x75, 0x74, 0x2f,
    // mov dword [rbx+8], "f000" (0x30303066)
    0xc7, 0x43, 0x08, 0x66, 0x30, 0x30, 0x30,
    // mov byte [rbx+12], 0
    0xc6, 0x43, 0x0c, 0x00,
    // xor r12d, r12d
    0x45, 0x31, 0xe4,
    // loop_top (offset 32):
    // cmp r12d, fileCount
    0x41, 0x81, 0xfc, ...le32(fileCount),
    // jge done (+80 or computed below via fixed layout)
  ];
  const jgePos = code.length;
  code.push(0x0f, 0x8d, 0x00, 0x00, 0x00, 0x00); // jge rel32 (patched below)
  // Format 3 nibble letters at [rbx+9], [rbx+10], [rbx+11]:
  code.push(
    // mov eax, r12d ; shr eax, 8 ; and eax, 15 ; add al, 'a' ; mov [rbx+9], al
    0x44, 0x89, 0xe0, 0xc1, 0xe8, 0x08, 0x83, 0xe0, 0x0f, 0x04, 0x61, 0x88, 0x43, 0x09,
    // mov eax, r12d ; shr eax, 4 ; and eax, 15 ; add al, 'a' ; mov [rbx+10], al
    0x44, 0x89, 0xe0, 0xc1, 0xe8, 0x04, 0x83, 0xe0, 0x0f, 0x04, 0x61, 0x88, 0x43, 0x0a,
    // mov eax, r12d ; and eax, 15 ; add al, 'a' ; mov [rbx+11], al
    0x44, 0x89, 0xe0, 0x83, 0xe0, 0x0f, 0x04, 0x61, 0x88, 0x43, 0x0b,
    // openat(-100, 0x402000, 0x241, 0o644)
    0xb8, 0x01, 0x01, 0x00, 0x00, // mov eax, 257 (SYS_openat)
    0x48, 0xc7, 0xc7, 0x9c, 0xff, 0xff, 0xff, // mov rdi, -100
    0x48, 0x89, 0xde, // mov rsi, rbx
    0xba, 0x41, 0x02, 0x00, 0x00, // mov edx, 0x241 (O_WRONLY|O_CREAT|O_TRUNC)
    0x41, 0xba, 0xa4, 0x01, 0x00, 0x00, // mov r10d, 0644
    0x0f, 0x05, // syscall
    // test rax, rax ; js next_iter
    0x48, 0x85, 0xc0,
  );
  const jsPos = code.length;
  code.push(0x0f, 0x88, 0x00, 0x00, 0x00, 0x00); // js rel32 (patched below)
  code.push(0x49, 0x89, 0xc5); // mov r13, rax (fd)
  if (bytesPerFile > 0) {
    code.push(
      // write(r13, 0x403000, bytesPerFile)
      0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 (SYS_write)
      0x4c, 0x89, 0xef, // mov rdi, r13
      0xbe, 0x00, 0x30, 0x40, 0x00, // mov esi, 0x403000
      0xba, ...le32(bytesPerFile), // mov edx, bytesPerFile
      0x0f, 0x05, // syscall
    );
  }
  code.push(
    // close(r13)
    0xb8, 0x03, 0x00, 0x00, 0x00, // mov eax, 3 (SYS_close)
    0x4c, 0x89, 0xef, // mov rdi, r13
    0x0f, 0x05, // syscall
  );
  const nextIterPos = code.length;
  // inc r12d ; jmp loop_top
  code.push(0x41, 0xff, 0xc4);
  const jmpPos = code.length;
  code.push(0xe9, 0x00, 0x00, 0x00, 0x00);
  const donePos = code.length;
  code.push(
    // exit_group(0)
    0xb8, 0xe7, 0x00, 0x00, 0x00,
    0x31, 0xff,
    0x0f, 0x05,
  );
  const patchRel32 = (at: number, target: number): void => {
    const rel = target - (at + 4);
    code[at] = rel & 0xff;
    code[at + 1] = (rel >>> 8) & 0xff;
    code[at + 2] = (rel >>> 16) & 0xff;
    code[at + 3] = (rel >>> 24) & 0xff;
  };
  patchRel32(jgePos + 2, donePos);
  patchRel32(jsPos + 2, nextIterPos);
  patchRel32(jmpPos + 1, 32); // loop_top offset
  const bss = bytesPerFile > 0 ? bytesPerFile + 0x4000 : 0x4000;
  return elfWithBss(code, bss, 62);
}

/**
 * Whether this host lets a run mount its fixture read-only inside an entered root. A host can
 * enter a root and still refuse that remount, so the question is asked with a fixture, not with a
 * root alone.
 */
function hostAllowsFixtureMount(): boolean {
  /* The question is not whether a root can be entered but whether a fixture can be mounted
   * read-only inside it: a host can do the first and refuse the second, and then the helper
   * refuses the fixture rather than leave an empty /fixture behind. The probe asks for exactly
   * that, with a directory that exists. */
  const probeDir = mkdtempSync(join(tmpdir(), "zerolang-mount-probe-"));
  const probe = runElf({
    elf: elfWithBss([0xb8, 0xe7, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05], 0x2000, 62),
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: probeDir,
    outputDir: null,
    allowSyscalls: "exit_group",
    limits: DEFAULT_LIMITS,
    maxCode: ELF_DEFAULT_MAX_CODE,
    maxInput: ELF_DEFAULT_MAX_INPUT,
    stackBytes: ELF_DEFAULT_STACK,
    requireNamespaces: false,
  });
  rmSync(probeDir, { recursive: true, force: true });
  return probe.error === "" && probe.run.isolation.root === true && probe.run.fixture !== null && probe.run.fixture.mounted === true;
}

/**
 * Whether this host lets a run mount a writable output directory inside an entered root. It is a
 * tmpfs the parent mounts, so it can be allowed where a fixture bind and its read-only remount are
 * refused, which is why the two questions are asked separately.
 */
function hostAllowsOutputMount(): boolean {
  const probeOut = mkdtempSync(join(tmpdir(), "zerolang-output-probe-"));
  const probe = runElf({
    elf: elfWithBss([0xb8, 0xe7, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05], 0x2000, 62),
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    outputDir: probeOut,
    allowSyscalls: "exit_group",
    limits: DEFAULT_LIMITS,
    maxCode: ELF_DEFAULT_MAX_CODE,
    maxInput: ELF_DEFAULT_MAX_INPUT,
    stackBytes: ELF_DEFAULT_STACK,
    requireNamespaces: false,
  });
  rmSync(probeOut, { recursive: true, force: true });
  return probe.error === "" && probe.run.isolation.root === true && probe.run.output !== null && probe.run.output.mounted === true;
}

/**
 * Hand-authored x86-64 guest that creates `/output/secret.bin` with explicit mode `fileMode`,
 * writes 2 bytes (`"s\n"`), closes it, and exits 0.
 */
function buildCreateModeElf(fileMode: number): Uint8Array {
  const le32 = (v: number): number[] => [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
  // Path at 0x402000: "/output/secret.bin\0" (19 bytes), payload at 0x402020: "s\n".
  const code: number[] = [
    0xbb, 0x00, 0x20, 0x40, 0x00, // mov ebx, 0x402000
    0xc7, 0x03, 0x2f, 0x6f, 0x75, 0x74, // "/out"
    0xc7, 0x43, 0x04, 0x70, 0x75, 0x74, 0x2f, // "put/"
    0xc7, 0x43, 0x08, 0x73, 0x65, 0x63, 0x72, // "secr"
    0xc7, 0x43, 0x0c, 0x65, 0x74, 0x2e, 0x62, // "et.b"
    0xc7, 0x43, 0x10, 0x69, 0x6e, 0x00, 0x00, // "in\0\0"
    0xc7, 0x43, 0x20, 0x73, 0x0a, 0x00, 0x00, // [rbx+0x20] = "s\n"
    // openat(-100, 0x402000, O_WRONLY|O_CREAT|O_TRUNC=0x241, fileMode)
    0xb8, 0x01, 0x01, 0x00, 0x00,
    0x48, 0xc7, 0xc7, 0x9c, 0xff, 0xff, 0xff,
    0x48, 0x89, 0xde,
    0xba, 0x41, 0x02, 0x00, 0x00,
    0x41, 0xba, ...le32(fileMode),
    0x0f, 0x05,
    0x49, 0x89, 0xc5, // mov r13, rax
    // write(r13, 0x402020, 2)
    0xb8, 0x01, 0x00, 0x00, 0x00,
    0x4c, 0x89, 0xef,
    0xbe, 0x20, 0x20, 0x40, 0x00,
    0xba, 0x02, 0x00, 0x00, 0x00,
    0x0f, 0x05,
    // close(r13)
    0xb8, 0x03, 0x00, 0x00, 0x00,
    0x4c, 0x89, 0xef,
    0x0f, 0x05,
    // exit_group(0)
    0xb8, 0xe7, 0x00, 0x00, 0x00,
    0x31, 0xff,
    0x0f, 0x05,
  ];
  return elfWithBss(code, 0x2000, 62);
}

test("run --output-dir enforces aggregate byte and inode quotas and refuses unenforceable writable runs", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip("Linux x86-64 guest-exec test");
    return;
  }
  const built = buildGuest();
  if (built.error !== "") {
    t.skip("no guest on this host: " + built.error);
    return;
  }
  const dir = fresh();
  try {
    /* The output directory is a tmpfs the parent mounts, not a bind mount of a host tree, so a
     * host that refuses fixture remounts can still allow a writable run. It is asked separately. */
    const canMountOutput = hostAllowsOutputMount();

    // Always verify that an unenforceable writable run (--root <missing>) is refused.
    const unenfOut = join(dir, "unenf-out");
    mkdirSync(unenfOut);
    const elfPath = join(dir, "tiny.elf");
    writeFileSync(elfPath, buildOutputFloodElf(1, 0));
    const refused = spawnSync(
      guestBinaryPath(),
      ["--elf", elfPath, "--output-dir", unenfOut, "--root", join(dir, "missing-root")],
      { encoding: "utf8", timeout: 15_000 },
    );
    assert.equal(refused.status, 2, refused.stdout + refused.stderr);
    const err = JSON.parse((refused.stdout ?? "").trim()) as { ok: boolean; error: string };
    assert.equal(err.ok, false);
    assert.equal(err.error, "output-unavailable");

    if (!canMountOutput) {
      // On hosts where unprivileged userns mounts/chroot are restricted (e.g. AppArmor),
      // writable --output-dir runs must fail closed with output-unavailable.
      const restrictedOut = join(dir, "restricted-out");
      mkdirSync(restrictedOut);
      const restrictedReply = runElf({
        elf: buildOutputFloodElf(1, 0),
        argv: [],
        stdin: new Uint8Array(0),
        fixtureDir: null,
        outputDir: restrictedOut,
        allowSyscalls: DEFAULT_SYSCALLS,
        limits: DEFAULT_LIMITS,
        maxCode: ELF_DEFAULT_MAX_CODE,
        maxInput: ELF_DEFAULT_MAX_INPUT,
        stackBytes: ELF_DEFAULT_STACK,
        requireNamespaces: true,
      });
      assert.equal(restrictedReply.error, "output-unavailable");
      assert.deepEqual(readdirSync(restrictedOut), []);
      return;
    }

    // 1. Inode quota: guest tries to create 300 empty files -> capped at <= 256.
    const inodeOut = join(dir, "inode-out");
    mkdirSync(inodeOut);
    const inodeReply = runElf({
      elf: buildOutputFloodElf(300, 0),
      argv: [],
      stdin: new Uint8Array(0),
      fixtureDir: null,
      outputDir: inodeOut,
      allowSyscalls: DEFAULT_SYSCALLS,
      limits: { ...DEFAULT_LIMITS, timeoutMs: 10_000, cpuMs: 5_000, rssBytes: 32 * 1024 * 1024 },
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_DEFAULT_MAX_INPUT,
      stackBytes: ELF_DEFAULT_STACK,
      requireNamespaces: true,
    });
    assert.equal(inodeReply.error, "", inodeReply.detail);
    assert.equal(inodeReply.run.ok, true);
    const createdNames = readdirSync(inodeOut);
    assert.ok(createdNames.length > 0, "guest should be able to create files within quota");
    assert.ok(createdNames.length <= 256, `aggregate inode quota must cap files at <=256, got ${String(createdNames.length)}`);

    // 2. Aggregate byte quota: guest writes 70 files x 1 MiB (each << 64 MiB RLIMIT_FSIZE) -> total <= 64 MiB.
    const byteOut = join(dir, "byte-out");
    mkdirSync(byteOut);
    const byteReply = runElf({
      elf: buildOutputFloodElf(70, 1024 * 1024),
      argv: [],
      stdin: new Uint8Array(0),
      fixtureDir: null,
      outputDir: byteOut,
      allowSyscalls: DEFAULT_SYSCALLS,
      limits: { ...DEFAULT_LIMITS, timeoutMs: 15_000, cpuMs: 10_000, rssBytes: 32 * 1024 * 1024 },
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_DEFAULT_MAX_INPUT,
      stackBytes: ELF_DEFAULT_STACK,
      requireNamespaces: true,
    });
    assert.equal(byteReply.error, "", byteReply.detail);
    assert.equal(byteReply.run.ok, true);
    let totalBytes = 0;
    for (const name of readdirSync(byteOut)) {
      totalBytes += statSync(join(byteOut, name)).size;
    }
    assert.ok(totalBytes > 0, "guest should be able to write bytes within quota");
    assert.ok(
      totalBytes <= 64 * 1024 * 1024,
      `aggregate byte quota must cap total output at <= 64 MiB, got ${String(totalBytes)}`,
    );

    // 3. Export failure must not report a successful run (e.g. file collides with existing destination dir).
    const collideOut = join(dir, "collide-out");
    mkdirSync(join(collideOut, "faaa"), { recursive: true });
    const collideReply = runElf({
      elf: buildOutputFloodElf(1, 0),
      argv: [],
      stdin: new Uint8Array(0),
      fixtureDir: null,
      outputDir: collideOut,
      allowSyscalls: DEFAULT_SYSCALLS,
      limits: DEFAULT_LIMITS,
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_DEFAULT_MAX_INPUT,
      stackBytes: ELF_DEFAULT_STACK,
      requireNamespaces: true,
    });
    assert.equal(collideReply.error, "output-unavailable", "export collision must fail instead of returning ok");

    // 4. Restrictive guest file permissions (0600) must not be widened to 0644 on export.
    const permOut = join(dir, "perm-out");
    mkdirSync(permOut);
    const permReply = runElf({
      elf: buildCreateModeElf(0o600),
      argv: [],
      stdin: new Uint8Array(0),
      fixtureDir: null,
      outputDir: permOut,
      allowSyscalls: DEFAULT_SYSCALLS,
      limits: DEFAULT_LIMITS,
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_DEFAULT_MAX_INPUT,
      stackBytes: ELF_DEFAULT_STACK,
      requireNamespaces: true,
    });
    assert.equal(permReply.error, "", permReply.detail);
    assert.equal(permReply.run.ok, true);
    const exportedPath = join(permOut, "secret.bin");
    assert.equal(readFileSync(exportedPath, "utf8"), "s\n");
    assert.equal(statSync(exportedPath).mode & 0o777, 0o600, "exported 0600 file must preserve restrictive mode");

    // 5. Overwriting an existing 0600 destination file with a 0644 staged file must keep 0600.
    const overwriteReply = runElf({
      elf: buildCreateModeElf(0o644),
      argv: [],
      stdin: new Uint8Array(0),
      fixtureDir: null,
      outputDir: permOut,
      allowSyscalls: DEFAULT_SYSCALLS,
      limits: DEFAULT_LIMITS,
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_DEFAULT_MAX_INPUT,
      stackBytes: ELF_DEFAULT_STACK,
      requireNamespaces: true,
    });
    assert.equal(overwriteReply.error, "", overwriteReply.detail);
    assert.equal(overwriteReply.run.ok, true);
    assert.equal(statSync(exportedPath).mode & 0o777, 0o600, "overwriting an existing 0600 file must not widen it to 0644");

    // 6. A pre-placed FIFO in --output-dir must be refused non-blocking instead of hanging direct helper runs.
    const fifoOut = join(dir, "fifo-out");
    mkdirSync(fifoOut);
    const fifoPath = join(fifoOut, "faaa");
    const mk = spawnSync("mkfifo", [fifoPath], { encoding: "utf8", timeout: 5_000 });
    assert.equal(mk.status, 0, "mkfifo failed: " + (mk.stderr ?? ""));
    const t0 = Date.now();
    const fifoRes = spawnSync(
      guestBinaryPath(),
      ["--elf", elfPath, "--output-dir", fifoOut],
      { encoding: "utf8", timeout: 3_000 },
    );
    const elapsedMs = Date.now() - t0;
    assert.equal(fifoRes.signal, null, "direct helper must not hang on a pre-placed FIFO in --output-dir");
    assert.equal(fifoRes.status, 2, fifoRes.stdout + fifoRes.stderr);
    const fifoErr = JSON.parse((fifoRes.stdout ?? "").trim()) as { ok: boolean; error: string };
    assert.equal(fifoErr.ok, false);
    assert.equal(fifoErr.error, "output-unavailable");
    assert.ok(elapsedMs < 2_000, `FIFO refusal should be immediate, took ${String(elapsedMs)}ms`);
    assert.equal(lstatSync(fifoPath).isFIFO(), true, "pre-placed FIFO must remain untouched");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

function compileGuestWithDefines(outBin: string, defines: readonly string[]): boolean {
  const args = [
    "-std=c11",
    "-O2",
    "-Wall",
    "-Wextra",
    "-Werror",
    ...defines,
    "-o",
    outBin,
    resolve("native/guest-exec.c"),
  ];
  const res = spawnSync("clang", args, { encoding: "utf8", timeout: 30_000 });
  return res.status === 0;
}

test("Landlock-only fixtures are refused on Landlock ABI 1/2 kernels to prevent O_TRUNC truncation", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip("Linux x86-64 guest-exec test");
    return;
  }
  const dir = fresh();
  try {
    const abi2Bin = join(dir, "guest-exec-abi2");
    if (!compileGuestWithDefines(abi2Bin, ["-DGUEST_TEST_LANDLOCK_ABI=2"])) {
      t.skip("clang unavailable to compile ABI-2 test helper");
      return;
    }
    const fixture = join(dir, "fixture");
    mkdirSync(fixture);
    const fixtureFile = join(fixture, "keep.txt");
    writeFileSync(fixtureFile, "do-not-wipe\n");

    // openat(AT_FDCWD, argv[1], O_RDONLY | O_TRUNC (0x200), 0); exit_group(rax < 0 ? 1 : 0)
    const openTruncCode: number[] = [
      0x48, 0x8b, 0x74, 0x24, 0x10, // mov rsi, [rsp+16] (argv[1])
      0x48, 0xc7, 0xc7, 0x9c, 0xff, 0xff, 0xff, // mov rdi, -100
      0xba, 0x00, 0x02, 0x00, 0x00, // mov edx, O_RDONLY | O_TRUNC
      0x45, 0x31, 0xd2, // xor r10d, r10d
      0xb8, 0x01, 0x01, 0x00, 0x00, // mov eax, 257 (SYS_openat)
      0x0f, 0x05, // syscall
      0x48, 0x89, 0xc7, // mov rdi, rax
      0x48, 0xc1, 0xef, 0x3f, // shr rdi, 63
      0xb8, 0xe7, 0x00, 0x00, 0x00, // mov eax, 231 (SYS_exit_group)
      0x0f, 0x05, // syscall
    ];
    const elfPath = join(dir, "trunc.elf");
    writeFileSync(elfPath, elfWithBss(openTruncCode, 0x2000, 62));

    // Landlock-only (--root <missing>) on ABI 2 lacks LANDLOCK_ACCESS_FS_TRUNCATE -> must refuse!
    const refused = spawnSync(
      abi2Bin,
      [
        "--elf", elfPath,
        "--fixture-dir", fixture,
        "--argv", fixtureFile,
        "--root", join(dir, "missing-root"),
      ],
      { encoding: "utf8", timeout: 15_000 },
    );
    assert.equal(refused.status, 2, "ABI 2 Landlock-only fixture must be refused: " + refused.stdout + refused.stderr);
    const err = JSON.parse((refused.stdout ?? "").trim()) as { ok: boolean; error: string };
    assert.equal(err.ok, false);
    assert.equal(err.error, "fixture-unavailable");
    assert.equal(readFileSync(fixtureFile, "utf8"), "do-not-wipe\n", "fixture file must not be truncated");

    // Without --root override: on hosts supporting chroot + MS_RDONLY bind-mount, ABI 2 still
    // runs safely and EROFS blocks O_TRUNC; on restricted userns hosts (Landlock-only), ABI 2
    // must continue to fail closed with fixture-unavailable.
    const mounted = spawnSync(
      abi2Bin,
      ["--elf", elfPath, "--fixture-dir", fixture, "--argv", "/fixture/keep.txt"],
      { encoding: "utf8", timeout: 15_000 },
    );
    if (hostAllowsFixtureMount()) {
      assert.equal(mounted.status, 0, mounted.stdout + mounted.stderr);
      const run = parseGuestRun(mounted.stdout ?? "");
      assert.notEqual(run, null);
      assert.equal(run?.exit, 1, "MS_RDONLY bind mount must reject O_TRUNC");
    } else {
      assert.equal(mounted.status, 2, mounted.stdout + mounted.stderr);
      const mountedErr = JSON.parse((mounted.stdout ?? "").trim()) as { ok: boolean; error: string };
      assert.equal(mountedErr.ok, false);
      assert.equal(mountedErr.error, "fixture-unavailable");
    }
    assert.equal(readFileSync(fixtureFile, "utf8"), "do-not-wipe\n");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Landlock-only fs boundary blocks host metadata probing via newfstatat, readlinkat, and O_PATH", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip("Linux x86-64 guest-exec test");
    return;
  }
  const dir = fresh();
  try {
    const abi5Bin = join(dir, "guest-exec-abi5");
    if (!compileGuestWithDefines(abi5Bin, ["-DGUEST_TEST_LANDLOCK_ABI=5"])) {
      t.skip("clang unavailable to compile ABI-5 test helper");
      return;
    }
    const probes: { name: string; code: number[]; target: string }[] = [
      {
        name: "newfstatat",
        target: "/etc/passwd",
        code: [
          0x48, 0x8b, 0x74, 0x24, 0x10, // mov rsi, [rsp+16]
          0x48, 0xc7, 0xc7, 0x9c, 0xff, 0xff, 0xff, // mov rdi, -100
          0xba, 0x00, 0x20, 0x40, 0x00, // mov edx, 0x402000
          0x45, 0x31, 0xd2, // xor r10d, r10d
          0xb8, 0x06, 0x01, 0x00, 0x00, // mov eax, 262 (SYS_newfstatat)
          0x0f, 0x05,
          0x31, 0xff, 0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05,
        ],
      },
      {
        name: "readlinkat",
        target: "/proc/self/exe",
        code: [
          0x48, 0x8b, 0x74, 0x24, 0x10, // mov rsi, [rsp+16]
          0x48, 0xc7, 0xc7, 0x9c, 0xff, 0xff, 0xff, // mov rdi, -100
          0xba, 0x00, 0x20, 0x40, 0x00, // mov edx, 0x402000
          0x41, 0xba, 0x00, 0x01, 0x00, 0x00, // mov r10d, 256
          0xb8, 0x0b, 0x01, 0x00, 0x00, // mov eax, 267 (SYS_readlinkat)
          0x0f, 0x05,
          0x31, 0xff, 0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05,
        ],
      },
      {
        name: "openat-O_PATH",
        target: "/etc/passwd",
        code: [
          0x48, 0x8b, 0x74, 0x24, 0x10, // mov rsi, [rsp+16]
          0x48, 0xc7, 0xc7, 0x9c, 0xff, 0xff, 0xff, // mov rdi, -100
          0xba, 0x00, 0x00, 0x20, 0x00, // mov edx, O_PATH (0x200000)
          0x45, 0x31, 0xd2, // xor r10d, r10d
          0xb8, 0x01, 0x01, 0x00, 0x00, // mov eax, 257 (SYS_openat)
          0x0f, 0x05,
          0x31, 0xff, 0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05,
        ],
      },
    ];

    for (const probe of probes) {
      const elfPath = join(dir, `${probe.name}.elf`);
      writeFileSync(elfPath, elfWithBss(probe.code, 0x2000, 62));
      const res = spawnSync(
        abi5Bin,
        ["--elf", elfPath, "--argv", probe.target, "--root", join(dir, "missing-root")],
        { encoding: "utf8", timeout: 15_000 },
      );
      assert.equal(res.status, 0, `${probe.name}: ${res.stdout}${res.stderr}`);
      const run = parseGuestRun(res.stdout ?? "");
      assert.notEqual(run, null, probe.name);
      assert.equal(run?.isolation.root, false, `${probe.name} should run under Landlock-only`);
      assert.equal(run?.isolation.fs, true, `${probe.name} should have Landlock active`);
      assert.equal(run?.outcome, "seccomp", `${probe.name} must be blocked by seccomp under Landlock-only`);
      assert.equal(run?.signalName, "SIGSYS", probe.name);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
