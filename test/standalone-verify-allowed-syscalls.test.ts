/**
 * Tests for per-project `allowed_syscalls` honoring in `zero verify --layout standalone`
 * and `zero test --project` on both `linux-aarch64` and `linux-x86_64`.
 *
 * Every positive fixture is paired with negative fixtures that verify undeclared, unproved,
 * or non-standalone syscalls still fail closed.
 */
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";

import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { verifyLeaf, FUNC_V2_PROFILE } from "../src/verify/index.ts";
import { FUNC_ARM64_V2_PROFILE } from "../src/verify/isa-arm64.ts";
import type { JumpTableContext } from "../src/verify/jump-tables.ts";
import { runCli } from "./harness.ts";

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
  out[at + 1] = (value >>> 8) & 0xff;
}

function write32(out: Uint8Array, at: number, value: number): void {
  out[at] = value & 0xff;
  out[at + 1] = (value >>> 8) & 0xff;
  out[at + 2] = (value >>> 16) & 0xff;
  out[at + 3] = (value >>> 24) & 0xff;
}

function write64(out: Uint8Array, at: number, value: number): void {
  const lo = value >>> 0;
  const hi = Math.floor(value / 4294967296) >>> 0;
  write32(out, at, lo);
  write32(out, at + 4, hi);
}

function writePhdr(
  out: Uint8Array,
  index: number,
  type: number,
  flags: number,
  offset: number,
  vaddr: number,
  filesz: number,
  memsz: number,
  align: number,
): void {
  const at = 64 + index * 56;
  write32(out, at + 0, type);
  write32(out, at + 4, flags);
  write64(out, at + 8, offset);
  write64(out, at + 16, vaddr);
  write64(out, at + 24, vaddr);
  write64(out, at + 32, filesz);
  write64(out, at + 40, memsz);
  write64(out, at + 48, align);
}

function buildStandaloneElf(options: {
  machine: 62 | 183;
  codeHex: string;
  elfType?: 2 | 3;
  codeOffset?: number;
  codeSize?: number;
}): Uint8Array {
  const elfType = options.elfType ?? 2; // ET_EXEC
  const codeOffset = options.codeOffset ?? 0x1000;
  const codeSize = options.codeSize ?? 0x100;
  const baseVa = elfType === 3 ? 0 : 0x400000;
  const codeVa = baseVa + codeOffset;
  const phCount = 3; // RO header + RX code + PT_GNU_STACK
  const out = new Uint8Array(codeOffset + codeSize);

  out[0] = 0x7f;
  out[1] = 0x45;
  out[2] = 0x4c;
  out[3] = 0x46;
  out[4] = 2; // ELFCLASS64
  out[5] = 1; // ELFDATA2LSB
  out[6] = 1; // EV_CURRENT
  out[7] = 0; // ELFOSABI_NONE
  write16(out, 16, elfType);
  write16(out, 18, options.machine);
  write32(out, 20, 1);
  write64(out, 24, codeVa);
  write64(out, 32, 64);
  write64(out, 40, 0);
  write32(out, 48, 0);
  write16(out, 52, 64);
  write16(out, 54, 56);
  write16(out, 56, phCount);
  write16(out, 58, 64);
  write16(out, 60, 0);
  write16(out, 62, 0);

  const headerEnd = 64 + phCount * 56;
  writePhdr(out, 0, 1, 4, 0, baseVa, headerEnd, headerEnd, 0x1000);
  writePhdr(out, 1, 1, 5, codeOffset, codeVa, codeSize, codeSize, 0x1000);
  writePhdr(out, 2, 0x6474e551, 6, 0, 0, 0, 0, 16);

  if (options.machine === 183) {
    // Fill RX slack with AArch64 `brk #0` (0xd4200000 -> 00 00 20 d4).
    for (let i = codeOffset; i + 3 < codeOffset + codeSize; i += 4) {
      out[i] = 0x00;
      out[i + 1] = 0x00;
      out[i + 2] = 0x20;
      out[i + 3] = 0xd4;
    }
  } else {
    // Fill RX slack with x86-64 `int3` (0xcc).
    out.fill(0xcc, codeOffset, codeOffset + codeSize);
  }

  const code = parseHexBytes(options.codeHex);
  for (let i = 0; i < code.length; i++) {
    out[codeOffset + i] = code[i] as number;
  }
  return out;
}

function writeStandaloneProject(
  dir: string,
  options: {
    target: "linux-aarch64" | "linux-x86_64";
    abi: string;
    app: Uint8Array;
    usedLength: number;
    capacity?: number;
    allowedSyscalls?: string[];
  },
): void {
  mkdirSync(join(dir, "tests"), { recursive: true });
  writeFileSync(join(dir, "app"), options.app);
  writeFileSync(join(dir, "intent.md"), "# Standalone syscall test\n", "utf8");
  writeFileSync(join(dir, "tests", "public.json"), JSON.stringify({ cases: [] }, null, 2) + "\n", "utf8");
  const proj: Record<string, unknown> = {
    schema: "zerolang-project-v1",
    target: options.target,
    abi: options.abi,
    ranges: [
      {
        range_id: "main",
        file_offset: 0x1000,
        capacity: options.capacity ?? 0x100,
        used_length: options.usedLength,
        allowed_edges: [],
      },
    ],
  };
  if (options.allowedSyscalls !== undefined) {
    proj.allowed_syscalls = options.allowedSyscalls;
  }
  writeFileSync(join(dir, "project.json"), JSON.stringify(proj, null, 2) + "\n", "utf8");
}

test("linux-aarch64 standalone verify and test honor project.json allowed_syscalls and fail closed on undeclared or unproved svc #0", () => {
  // Hand-authored AArch64 standalone sequence under zerolang-neon-arm64-v1:
  //   e2 03 01 aa   mov  x2, x1       ; count = input len (proved <= buf.len)
  //   e1 03 00 aa   mov  x1, x0       ; buf = input ptr (proved readable region "buf")
  //   20 00 80 d2   movz x0, #1       ; fd = stdout
  //   08 08 80 d2   movz x8, #64      ; SYS_write (64)
  //   01 00 00 d4   svc  #0
  //   00 00 80 d2   movz x0, #0       ; exit status = 0
  //   c8 0b 80 d2   movz x8, #94      ; SYS_exit_group (94)
  //   01 00 00 d4   svc  #0
  const okCodeHex =
    "e20301aa" +
    "e10300aa" +
    "200080d2" +
    "080880d2" +
    "010000d4" +
    "000080d2" +
    "c80b80d2" +
    "010000d4";
  const okApp = buildStandaloneElf({ machine: 183, elfType: 3, codeHex: okCodeHex });
  const dir = makeScratch("zerolang-standalone-arm64-sys-");

  // Positive: declared allowed_syscalls accepted by verify-elf, verify --layout standalone, and test.
  writeStandaloneProject(dir, {
    target: "linux-aarch64",
    abi: "zerolang-neon-arm64-v1",
    app: okApp,
    usedLength: okCodeHex.length / 2,
    allowedSyscalls: ["write", "exit_group"],
  });

  const vElf = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir, "--layout", "standalone", "--json"]);
  assert.equal(vElf.status, 0, vElf.stdout + vElf.stderr);
  assert.equal(parseJsonOut(vElf.stdout).ok, true);

  const vProj = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(vProj.status, 0, vProj.stdout + vProj.stderr);
  const vProjJson = parseJsonOut(vProj.stdout);
  assert.equal(vProjJson.ok, true);
  assert.equal(vProjJson.code, "verified");

  const tProj = runCli(["test", "--project", dir, "--no-compact", "--json"]);
  assert.equal(tProj.status, 0, tProj.stdout + tProj.stderr);
  const tProjJson = parseJsonOut(tProj.stdout);
  assert.equal(tProjJson.ok, true);
  assert.equal(tProjJson.code, "verified");

  // Negative 1: undeclared syscall (`write` omitted from allowed_syscalls) is refused by both verify and test.
  writeStandaloneProject(dir, {
    target: "linux-aarch64",
    abi: "zerolang-neon-arm64-v1",
    app: okApp,
    usedLength: okCodeHex.length / 2,
    allowedSyscalls: ["exit_group"],
  });

  const vUndecl = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(vUndecl.status, 1, vUndecl.stdout + vUndecl.stderr);
  assert.equal(parseJsonOut(vUndecl.stdout).code, "elf-syscall");

  const tUndecl = runCli(["test", "--project", dir, "--no-compact", "--json"]);
  assert.equal(tUndecl.status, 1, tUndecl.stdout + tUndecl.stderr);
  assert.equal(parseJsonOut(tUndecl.stdout).code, "elf-syscall");

  // Negative 2: no allowed_syscalls at all is still refused by both verify and test.
  writeStandaloneProject(dir, {
    target: "linux-aarch64",
    abi: "zerolang-neon-arm64-v1",
    app: okApp,
    usedLength: okCodeHex.length / 2,
  });

  const vNone = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(vNone.status, 1, vNone.stdout + vNone.stderr);
  assert.equal(parseJsonOut(vNone.stdout).code, "elf-syscall");

  const tNone = runCli(["test", "--project", dir, "--no-compact", "--json"]);
  assert.equal(tNone.status, 1, tNone.stdout + tNone.stderr);
  assert.equal(parseJsonOut(tNone.stdout).code, "opcode-not-allowed");

  // Negative 3: unproved dynamic syscall number (`mov x8, x0; svc #0`) fails closed even with allowlist.
  const dynCodeHex =
    "e80300aa" + // mov x8, x0 (unproved)
    "010000d4" + // svc #0
    "c80b80d2" + // movz x8, #94
    "010000d4";  // svc #0
  const dynApp = buildStandaloneElf({ machine: 183, elfType: 3, codeHex: dynCodeHex });
  writeStandaloneProject(dir, {
    target: "linux-aarch64",
    abi: "zerolang-neon-arm64-v1",
    app: dynApp,
    usedLength: dynCodeHex.length / 2,
    allowedSyscalls: ["write", "exit_group"],
  });

  const vDyn = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(vDyn.status, 1, vDyn.stdout + vDyn.stderr);
  assert.equal(parseJsonOut(vDyn.stdout).code, "elf-syscall");

  const tDyn = runCli(["test", "--project", dir, "--no-compact", "--json"]);
  assert.equal(tDyn.status, 1, tDyn.stdout + tDyn.stderr);
  assert.equal(parseJsonOut(tDyn.stdout).code, "elf-syscall");

  // Negative 4 (soundness): `svc #0` overwrites x0 with the syscall return value, so
  // dereferencing x0 after `svc #0` must fail closed as an unproven pointer.
  const clobberPtrHex =
    "e20301aa" + // mov x2, x1 (count = len)
    "e10300aa" + // mov x1, x0 (buf = proved input pointer)
    "200080d2" + // movz x0, #1
    "080880d2" + // movz x8, #64 (write)
    "010000d4" + // svc #0 (buffer proved, but overwrites x0!)
    "010040f9" + // ldr x1, [x0] (unsound dereference of syscall return value)
    "c80b80d2" + // movz x8, #94 (exit_group)
    "010000d4";  // svc #0
  const clobberApp = buildStandaloneElf({ machine: 183, elfType: 3, codeHex: clobberPtrHex });
  writeStandaloneProject(dir, {
    target: "linux-aarch64",
    abi: "zerolang-neon-arm64-v1",
    app: clobberApp,
    usedLength: clobberPtrHex.length / 2,
    allowedSyscalls: ["write", "exit_group"],
  });

  const vClobber = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(vClobber.status, 1, vClobber.stdout + vClobber.stderr);
  assert.equal(parseJsonOut(vClobber.stdout).code, "illegal-memory-access");

  const tClobber = runCli(["test", "--project", dir, "--no-compact", "--json"]);
  assert.equal(tClobber.status, 1, tClobber.stdout + tClobber.stderr);
  assert.equal(parseJsonOut(tClobber.stdout).code, "illegal-memory-access");

  // Negative 5: standalone `verify-leaf` (outside a project) still refuses `svc #0`.
  const vLeaf = runCli([
    "verify-leaf",
    "--target", "linux-aarch64",
    "--profile", "zerolang-neon-arm64-v1",
    "--hex", okCodeHex,
    "--no-compact",
  ]);
  assert.equal(vLeaf.status, 1);
  assert.equal(parseJsonOut(vLeaf.stdout).code, "opcode-not-allowed");
});

test("linux-x86_64 standalone verify and test honor project.json allowed_syscalls and fail closed on undeclared or envelope syscalls", () => {
  // Hand-authored x86-64 standalone sequence:
  //   48 89 f2         mov rdx, rsi     ; count = input len (proved <= buf.len)
  //   48 89 fe         mov rsi, rdi     ; buf = input ptr (proved readable region "buf")
  //   b8 01 00 00 00   mov eax, 1       ; SYS_write (1)
  //   bf 01 00 00 00   mov edi, 1       ; fd = stdout
  //   0f 05            syscall
  //   b8 e7 00 00 00   mov eax, 231     ; SYS_exit_group (231)
  //   31 ff            xor edi, edi     ; status = 0
  //   0f 05            syscall
  const okCodeHex =
    "4889f2" +
    "4889fe" +
    "b801000000" +
    "bf01000000" +
    "0f05" +
    "b8e7000000" +
    "31ff" +
    "0f05";
  const okApp = buildStandaloneElf({ machine: 62, elfType: 2, codeHex: okCodeHex, codeSize: 0x80 });
  const dir = makeScratch("zerolang-standalone-x64-sys-");

  // Positive: declared allowed_syscalls accepted by verify-elf, verify --layout standalone, and test.
  writeStandaloneProject(dir, {
    target: "linux-x86_64",
    abi: "zerolang-leaf-v1",
    app: okApp,
    capacity: 0x80,
    usedLength: okCodeHex.length / 2,
    allowedSyscalls: ["write", "exit_group"],
  });

  const vElf = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir, "--layout", "standalone", "--json"]);
  assert.equal(vElf.status, 0, vElf.stdout + vElf.stderr);
  assert.equal(parseJsonOut(vElf.stdout).ok, true);

  const vProj = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(vProj.status, 0, vProj.stdout + vProj.stderr);
  const vProjJson = parseJsonOut(vProj.stdout);
  assert.equal(vProjJson.ok, true);
  assert.equal(vProjJson.code, "verified");

  const tProj = runCli(["test", "--project", dir, "--no-compact", "--json"]);
  assert.equal(tProj.status, 0, tProj.stdout + tProj.stderr);
  const tProjJson = parseJsonOut(tProj.stdout);
  assert.equal(tProjJson.ok, true);
  assert.equal(tProjJson.code, "verified");

  // Negative 1: undeclared syscall (`write` omitted) is refused by both verify and test.
  writeStandaloneProject(dir, {
    target: "linux-x86_64",
    abi: "zerolang-leaf-v1",
    app: okApp,
    capacity: 0x80,
    usedLength: okCodeHex.length / 2,
    allowedSyscalls: ["exit_group"],
  });

  const vUndecl = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(vUndecl.status, 1, vUndecl.stdout + vUndecl.stderr);
  assert.equal(parseJsonOut(vUndecl.stdout).code, "elf-syscall");

  const tUndecl = runCli(["test", "--project", dir, "--no-compact", "--json"]);
  assert.equal(tUndecl.status, 1, tUndecl.stdout + tUndecl.stderr);
  assert.equal(parseJsonOut(tUndecl.stdout).code, "elf-syscall");

  // Negative 2: omitting allowed_syscalls is refused by both verify and test.
  writeStandaloneProject(dir, {
    target: "linux-x86_64",
    abi: "zerolang-leaf-v1",
    app: okApp,
    capacity: 0x80,
    usedLength: okCodeHex.length / 2,
  });

  const vNone = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(vNone.status, 1, vNone.stdout + vNone.stderr);
  assert.equal(parseJsonOut(vNone.stdout).code, "elf-syscall");

  const tNone = runCli(["test", "--project", dir, "--no-compact", "--json"]);
  assert.equal(tNone.status, 1, tNone.stdout + tNone.stderr);
  assert.equal(parseJsonOut(tNone.stdout).code, "opcode-not-allowed");

  // Positive 2 + Negative 3: envelope layout honors declared allowed_syscalls in both verify and test,
  // and still fails closed when a syscall is omitted or allowed_syscalls is absent.
  const envDir = join(makeScratch("zerolang-env-x64-sys-"), "proj");
  const created = runCli(["new", envDir, "--template", "elf64-pie"]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  const envApp = readFileSync(join(envDir, "app"));
  const envProj = JSON.parse(readFileSync(join(envDir, "project.json"), "utf8")) as {
    ranges: { file_offset: number; capacity: number; used_length: number }[];
    allowed_syscalls?: string[];
  };
  const r0 = envProj.ranges[0]!;
  const syscBytes = parseHexBytes(okCodeHex);
  envApp.fill(0xcc, r0.file_offset, r0.file_offset + r0.capacity);
  for (let i = 0; i < syscBytes.length; i++) {
    envApp[r0.file_offset + i] = syscBytes[i] as number;
  }
  r0.used_length = syscBytes.length;
  envProj.allowed_syscalls = ["write", "exit_group"];
  const envCopy = makeScratch("zerolang-env-x64-copy-");
  mkdirSync(join(envCopy, "tests"), { recursive: true });
  writeFileSync(join(envCopy, "app"), envApp);
  writeFileSync(join(envCopy, "project.json"), JSON.stringify(envProj, null, 2) + "\n", "utf8");
  writeFileSync(join(envCopy, "intent.md"), "# Envelope syscall test\n", "utf8");
  writeFileSync(join(envCopy, "tests", "public.json"), JSON.stringify({ cases: [] }, null, 2) + "\n", "utf8");

  const vEnvOk = runCli(["verify", "--project", envCopy, "--no-compact", "--json"]);
  assert.equal(vEnvOk.status, 0, vEnvOk.stdout + vEnvOk.stderr);
  assert.equal(parseJsonOut(vEnvOk.stdout).ok, true);

  const tEnvOk = runCli(["test", "--project", envCopy, "--no-compact", "--json"]);
  assert.equal(tEnvOk.status, 0, tEnvOk.stdout + tEnvOk.stderr);
  assert.equal(parseJsonOut(tEnvOk.stdout).ok, true);

  // Envelope negative A: undeclared syscall (`write` omitted) fails closed.
  envProj.allowed_syscalls = ["exit_group"];
  writeFileSync(join(envCopy, "project.json"), JSON.stringify(envProj, null, 2) + "\n", "utf8");
  const vEnvUndecl = runCli(["verify", "--project", envCopy, "--no-compact", "--json"]);
  assert.equal(vEnvUndecl.status, 1, vEnvUndecl.stdout + vEnvUndecl.stderr);
  assert.equal(parseJsonOut(vEnvUndecl.stdout).code, "elf-syscall");
  const tEnvUndecl = runCli(["test", "--project", envCopy, "--no-compact", "--json"]);
  assert.equal(tEnvUndecl.status, 1, tEnvUndecl.stdout + tEnvUndecl.stderr);
  assert.equal(parseJsonOut(tEnvUndecl.stdout).code, "elf-syscall");

  // Envelope negative B: omitting allowed_syscalls entirely fails closed.
  delete envProj.allowed_syscalls;
  writeFileSync(join(envCopy, "project.json"), JSON.stringify(envProj, null, 2) + "\n", "utf8");
  const vEnvNone = runCli(["verify", "--project", envCopy, "--no-compact", "--json"]);
  assert.equal(vEnvNone.status, 1, vEnvNone.stdout + vEnvNone.stderr);
  assert.equal(parseJsonOut(vEnvNone.stdout).code, "elf-syscall");
  const tEnvNone = runCli(["test", "--project", envCopy, "--no-compact", "--json"]);
  assert.equal(tEnvNone.status, 1, tEnvNone.stdout + tEnvNone.stderr);
  assert.equal(parseJsonOut(tEnvNone.stdout).code, "opcode-not-allowed");
});

test("linux-aarch64 read() into a pointer spill slot invalidates frame facts so reload + load/store fails closed", () => {
  // Hand-authored AArch64 standalone sequence (zerolang-neon-arm64-v1):
  //   +00: ff 43 00 d1   sub  sp, sp, #16
  //   +04: e0 03 00 f9   str  x0, [sp]          ; spill verified buf pointer into [sp]
  //   +08: 3f 20 00 f1   cmp  x1, #8            ; prove buf has >= 8 bytes
  //   +0c: 23 01 00 54   b.lo +0x24 (-> +0x30)  ; skip if len < 8
  //   +10: 00 00 80 d2   movz x0, #0            ; fd = stdin
  //   +14: e1 03 00 91   add  x1, sp, #0        ; buf = sp (overlaps spill slot!)
  //   +18: 02 01 80 d2   movz x2, #8            ; len = 8
  //   +1c: e8 07 80 d2   movz x8, #63           ; SYS_read (63)
  //   +20: 01 00 00 d4   svc  #0                ; read(0, sp, 8) overwrites [sp]
  //   +24: e3 03 40 f9   ldr  x3, [sp]          ; reload from [sp] (must be top, not PtrVal)
  //   +28: 64 00 40 f9   ldr  x4, [x3]          ; load through reloaded pointer -> MUST REFUSE
  //   +2c: 64 00 00 f9   str  x4, [x3]          ; store through reloaded pointer -> MUST REFUSE
  //   +30: ff 43 00 91   add  sp, sp, #16
  //   +34: 00 00 80 d2   movz x0, #0
  //   +38: c8 0b 80 d2   movz x8, #94           ; SYS_exit_group (94)
  //   +3c: 01 00 00 d4   svc  #0
  const readSpillLoadStoreHex =
    "ff4300d1" +
    "e00300f9" +
    "3f2000f1" +
    "23010054" +
    "000080d2" +
    "e1030091" +
    "020180d2" +
    "e80780d2" +
    "010000d4" +
    "e30340f9" +
    "640040f9" +
    "640000f9" +
    "ff430091" +
    "000080d2" +
    "c80b80d2" +
    "010000d4";
  const dir = makeScratch("zerolang-arm64-read-spill-");
  const exploitApp = buildStandaloneElf({ machine: 183, elfType: 3, codeHex: readSpillLoadStoreHex });
  writeStandaloneProject(dir, {
    target: "linux-aarch64",
    abi: "zerolang-neon-arm64-v1",
    app: exploitApp,
    usedLength: readSpillLoadStoreHex.length / 2,
    allowedSyscalls: ["read", "exit_group"],
  });

  const vExploit = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(vExploit.status, 1, vExploit.stdout + vExploit.stderr);
  assert.equal(parseJsonOut(vExploit.stdout).code, "illegal-memory-access");

  const tExploit = runCli(["test", "--project", dir, "--no-compact", "--json"]);
  assert.equal(tExploit.status, 1, tExploit.stdout + tExploit.stderr);
  assert.equal(parseJsonOut(tExploit.stdout).code, "illegal-memory-access");

  // Load-only variant after read() into spill slot must also be refused.
  const readSpillLoadOnlyHex =
    "ff4300d1" +
    "e00300f9" +
    "3f2000f1" +
    "03010054" + // b.lo +0x20 (-> +0x2c)
    "000080d2" +
    "e1030091" +
    "020180d2" +
    "e80780d2" + // SYS_read (63)
    "010000d4" +
    "e30340f9" + // ldr x3, [sp]
    "640040f9" + // ldr x4, [x3] -> MUST REFUSE
    "ff430091" +
    "000080d2" +
    "c80b80d2" +
    "010000d4";
  const loadOnlyApp = buildStandaloneElf({ machine: 183, elfType: 3, codeHex: readSpillLoadOnlyHex });
  writeStandaloneProject(dir, {
    target: "linux-aarch64",
    abi: "zerolang-neon-arm64-v1",
    app: loadOnlyApp,
    usedLength: readSpillLoadOnlyHex.length / 2,
    allowedSyscalls: ["read", "exit_group"],
  });
  const vLoadOnly = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(vLoadOnly.status, 1, vLoadOnly.stdout + vLoadOnly.stderr);
  assert.equal(parseJsonOut(vLoadOnly.stdout).code, "illegal-memory-access");

  // Control: calling SYS_write (64) with a proved readable buffer [x0, x0+8) preserves the
  // spilled pointer across the syscall so the bounded 8-byte load verifies cleanly.
  const writeSpillControlHex =
    "ff4300d1" + // sub  sp, sp, #16
    "e00300f9" + // str  x0, [sp]
    "3f2000f1" + // cmp  x1, #8
    "03010054" + // b.lo +0x20 (-> +0x2c)
    "e10300aa" + // mov  x1, x0 (proved readable buf with >= 8 bytes!)
    "200080d2" + // movz x0, #1 (stdout)
    "020180d2" + // movz x2, #8
    "080880d2" + // movz x8, #64 (SYS_write)
    "010000d4" + // svc  #0
    "e30340f9" + // ldr  x3, [sp]
    "640040f9" + // ldr  x4, [x3]
    "ff430091" + // add  sp, sp, #16
    "000080d2" + // movz x0, #0
    "c80b80d2" + // movz x8, #94 (SYS_exit_group)
    "010000d4";  // svc  #0
  const controlApp = buildStandaloneElf({ machine: 183, elfType: 3, codeHex: writeSpillControlHex });
  writeStandaloneProject(dir, {
    target: "linux-aarch64",
    abi: "zerolang-neon-arm64-v1",
    app: controlApp,
    usedLength: writeSpillControlHex.length / 2,
    allowedSyscalls: ["write", "exit_group"],
  });
  const vControl = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(vControl.status, 0, vControl.stdout + vControl.stderr);
  assert.equal(parseJsonOut(vControl.stdout).ok, true);

  // `sendmmsg` (nr 269) touches guest memory through struct/iovec pointers that cannot be
  // proved in a declared region, so standalone verify refuses it fail-closed.
  const sendmmsgSpillHex = readSpillLoadOnlyHex.replace("e80780d2", "a82180d2");
  const sendmmsgApp = buildStandaloneElf({ machine: 183, elfType: 3, codeHex: sendmmsgSpillHex });
  writeStandaloneProject(dir, {
    target: "linux-aarch64",
    abi: "zerolang-neon-arm64-v1",
    app: sendmmsgApp,
    usedLength: sendmmsgSpillHex.length / 2,
    allowedSyscalls: ["sendmmsg", "exit_group"],
  });
  const vSendmmsg = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(vSendmmsg.status, 1, vSendmmsg.stdout + vSendmmsg.stderr);
  assert.equal(parseJsonOut(vSendmmsg.stdout).code, "illegal-memory-access");

  // Unknown-effect syscall (`ioctl`, nr 29) stays refused fail-closed even if declared in allowed_syscalls.
  const ioctlHex =
    "a80380d2" + // movz x8, #29 (ioctl)
    "010000d4" + // svc #0
    "c80b80d2" + // movz x8, #94 (exit_group)
    "010000d4";  // svc #0
  const ioctlApp = buildStandaloneElf({ machine: 183, elfType: 3, codeHex: ioctlHex });
  writeStandaloneProject(dir, {
    target: "linux-aarch64",
    abi: "zerolang-neon-arm64-v1",
    app: ioctlApp,
    usedLength: ioctlHex.length / 2,
    allowedSyscalls: ["ioctl", "exit_group"],
  });
  const vIoctl = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(vIoctl.status, 1, vIoctl.stdout + vIoctl.stderr);
  assert.equal(parseJsonOut(vIoctl.stdout).code, "opcode-not-allowed");

  const tIoctl = runCli(["test", "--project", dir, "--no-compact", "--json"]);
  assert.equal(tIoctl.status, 1, tIoctl.stdout + tIoctl.stderr);
  assert.equal(parseJsonOut(tIoctl.stdout).code, "opcode-not-allowed");

  // Stale flag fact across AArch64 `svc #0` must not refine the overwritten `x0` return value:
  //   +00: e2 03 00 aa   mov  x2, x0        ; save verified buf pointer
  //   +04: 20 00 80 d2   movz x0, #1
  //   +08: 1f 00 01 eb   cmp  x0, x1        ; flag fact comparing old x0 against len (x1)
  //   +0c: 88 15 80 d2   movz x8, #172      ; SYS_getpid (172, scalar no_mem)
  //   +10: 01 00 00 d4   svc  #0            ; overwrites x0 and must clear flag facts
  //   +14: 42 00 00 54   b.hs +8 (-> +0x1c) ; would falsely refine new x0 < x1 if flags survived
  //   +18: 44 68 60 38   ldrb w4, [x2, x0]  ; indexed load using syscall return x0 -> MUST REFUSE
  //   +1c: 00 00 80 d2   movz x0, #0
  //   +20: c8 0b 80 d2   movz x8, #94       ; SYS_exit_group (94)
  //   +24: 01 00 00 d4   svc  #0
  const staleFlagHex =
    "e20300aa" +
    "200080d2" +
    "1f0001eb" +
    "881580d2" +
    "010000d4" +
    "42000054" +
    "44686038" +
    "000080d2" +
    "c80b80d2" +
    "010000d4";
  const staleFlagApp = buildStandaloneElf({ machine: 183, elfType: 3, codeHex: staleFlagHex });
  writeStandaloneProject(dir, {
    target: "linux-aarch64",
    abi: "zerolang-neon-arm64-v1",
    app: staleFlagApp,
    usedLength: staleFlagHex.length / 2,
    allowedSyscalls: ["getpid", "exit_group"],
  });
  const vStaleFlag = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(vStaleFlag.status, 1, vStaleFlag.stdout + vStaleFlag.stderr);
  assert.equal(parseJsonOut(vStaleFlag.stdout).code, "illegal-memory-access");
});

test("linux-x86_64 read() into a pointer spill slot invalidates frame facts and unknown syscalls fail closed", () => {
  // Hand-authored x86-64 standalone sequence (zerolang-func-v2):
  //   48 83 ec 10         sub rsp, 16
  //   48 89 3c 24         mov [rsp], rdi        ; spill verified buf pointer into [rsp]
  //   48 83 fe 08         cmp rsi, 8            ; prove buf has >= 8 bytes
  //   72 18               jb  +24               ; skip to add rsp, 16
  //   31 ff               xor edi, edi          ; fd = stdin
  //   48 89 e6            mov rsi, rsp          ; buf = rsp (overlaps spill slot!)
  //   ba 08 00 00 00      mov edx, 8            ; len = 8
  //   31 c0               xor eax, eax          ; SYS_read (0)
  //   0f 05               syscall               ; read(0, rsp, 8) overwrites [rsp]
  //   4c 8b 04 24         mov r8, [rsp]         ; reload from [rsp] (must be top)
  //   4d 8b 08            mov r9, [r8]          ; load through reloaded pointer -> MUST REFUSE
  //   4d 89 08            mov [r8], r9          ; store through reloaded pointer -> MUST REFUSE
  //   48 83 c4 10         add rsp, 16
  //   b8 e7 00 00 00      mov eax, 231          ; SYS_exit_group (231)
  //   31 ff               xor edi, edi
  //   0f 05               syscall
  const readSpillHex =
    "4883ec10" +
    "48893c24" +
    "4883fe08" +
    "7218" +
    "31ff" +
    "4889e6" +
    "ba08000000" +
    "31c0" +
    "0f05" +
    "4c8b0424" +
    "4d8b08" +
    "4d8908" +
    "4883c410" +
    "b8e7000000" +
    "31ff" +
    "0f05";
  const dir = makeScratch("zerolang-x64-read-spill-");
  const exploitApp = buildStandaloneElf({ machine: 62, elfType: 2, codeHex: readSpillHex, codeSize: 0x100 });
  writeStandaloneProject(dir, {
    target: "linux-x86_64",
    abi: "zerolang-func-v2",
    app: exploitApp,
    capacity: 0x100,
    usedLength: readSpillHex.length / 2,
    allowedSyscalls: ["read", "exit_group"],
  });

  const vExploit = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(vExploit.status, 1, vExploit.stdout + vExploit.stderr);
  assert.equal(parseJsonOut(vExploit.stdout).code, "illegal-memory-access");

  const tExploit = runCli(["test", "--project", dir, "--no-compact", "--json"]);
  assert.equal(tExploit.status, 1, tExploit.stdout + tExploit.stderr);
  assert.equal(parseJsonOut(tExploit.stdout).code, "illegal-memory-access");

  // `sendmmsg` (nr 307 = 0x133) writes `msg_len` back into `mmsghdr`, so it must havoc
  // tracked frame spill slots on x86-64 too.
  const sendmmsgX64Hex =
    "4883ec10" +
    "48893c24" +
    "4883fe08" +
    "7218" +
    "31ff" +
    "4889e6" +
    "ba08000000" +
    "b833010000" + // mov eax, 307 (sendmmsg)
    "0f05" +
    "4c8b0424" +
    "4d8b08" +
    "4883c410" +
    "b8e7000000" +
    "31ff" +
    "0f05";
  const sendmmsgX64App = buildStandaloneElf({ machine: 62, elfType: 2, codeHex: sendmmsgX64Hex, codeSize: 0x100 });
  writeStandaloneProject(dir, {
    target: "linux-x86_64",
    abi: "zerolang-func-v2",
    app: sendmmsgX64App,
    capacity: 0x100,
    usedLength: sendmmsgX64Hex.length / 2,
    allowedSyscalls: ["sendmmsg", "exit_group"],
  });
  const vSendmmsgX64 = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(vSendmmsgX64.status, 1, vSendmmsgX64.stdout + vSendmmsgX64.stderr);
  assert.equal(parseJsonOut(vSendmmsgX64.stdout).code, "illegal-memory-access");

  // Unknown-effect syscall (`ioctl`, nr 16) stays refused fail-closed even if declared in allowed_syscalls.
  const ioctlHex =
    "b810000000" + // mov eax, 16 (ioctl)
    "0f05" +       // syscall
    "b8e7000000" + // mov eax, 231 (exit_group)
    "31ff" +       // xor edi, edi
    "0f05";        // syscall
  const ioctlApp = buildStandaloneElf({ machine: 62, elfType: 2, codeHex: ioctlHex, codeSize: 0x100 });
  writeStandaloneProject(dir, {
    target: "linux-x86_64",
    abi: "zerolang-func-v2",
    app: ioctlApp,
    capacity: 0x100,
    usedLength: ioctlHex.length / 2,
    allowedSyscalls: ["ioctl", "exit_group"],
  });

  const vIoctl = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(vIoctl.status, 1, vIoctl.stdout + vIoctl.stderr);
  assert.equal(parseJsonOut(vIoctl.stdout).code, "opcode-not-allowed");

  const tIoctl = runCli(["test", "--project", dir, "--no-compact", "--json"]);
  assert.equal(tIoctl.status, 1, tIoctl.stdout + tIoctl.stderr);
  assert.equal(parseJsonOut(tIoctl.stdout).code, "opcode-not-allowed");
});

test("standalone verify refuses memory-touching syscalls whose buffer cannot be proved in region with required permissions", () => {
  const dir = makeScratch("zerolang-syscall-buf-bounds-");

  // 1. AArch64 `write` with unproven buffer pointer (x1 is len integer, x2 is top) MUST be refused.
  const armUnprovenWriteHex =
    "200080d2" + // movz x0, #1
    "080880d2" + // movz x8, #64 (write)
    "010000d4" + // svc #0
    "000080d2" + // movz x0, #0
    "c80b80d2" + // movz x8, #94 (exit_group)
    "010000d4";  // svc #0
  writeStandaloneProject(dir, {
    target: "linux-aarch64",
    abi: "zerolang-neon-arm64-v1",
    app: buildStandaloneElf({ machine: 183, elfType: 3, codeHex: armUnprovenWriteHex }),
    usedLength: armUnprovenWriteHex.length / 2,
    allowedSyscalls: ["write", "exit_group"],
  });
  const armUnprovenWrite = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(armUnprovenWrite.status, 1, armUnprovenWrite.stdout + armUnprovenWrite.stderr);
  assert.equal(parseJsonOut(armUnprovenWrite.stdout).code, "illegal-memory-access");

  // 2. AArch64 `write` with out-of-bounds length (`len + 1`) MUST be refused.
  const armOobWriteHex =
    "22040091" + // add x2, x1, #1 (exceeds region length!)
    "e10300aa" + // mov x1, x0
    "200080d2" + // movz x0, #1
    "080880d2" + // movz x8, #64 (write)
    "010000d4" + // svc #0
    "000080d2" + // movz x0, #0
    "c80b80d2" + // movz x8, #94 (exit_group)
    "010000d4";  // svc #0
  writeStandaloneProject(dir, {
    target: "linux-aarch64",
    abi: "zerolang-neon-arm64-v1",
    app: buildStandaloneElf({ machine: 183, elfType: 3, codeHex: armOobWriteHex }),
    usedLength: armOobWriteHex.length / 2,
    allowedSyscalls: ["write", "exit_group"],
  });
  const armOobWrite = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(armOobWrite.status, 1, armOobWrite.stdout + armOobWrite.stderr);
  assert.equal(parseJsonOut(armOobWrite.stdout).code, "illegal-memory-access");

  // 3. AArch64 `read` into read-only input region `"buf"` MUST be refused (not writable).
  const armReadRoHex =
    "e20301aa" + // mov x2, x1
    "e10300aa" + // mov x1, x0 (read-only buf!)
    "000080d2" + // movz x0, #0 (stdin)
    "e80780d2" + // movz x8, #63 (read)
    "010000d4" + // svc #0
    "000080d2" + // movz x0, #0
    "c80b80d2" + // movz x8, #94 (exit_group)
    "010000d4";  // svc #0
  writeStandaloneProject(dir, {
    target: "linux-aarch64",
    abi: "zerolang-neon-arm64-v1",
    app: buildStandaloneElf({ machine: 183, elfType: 3, codeHex: armReadRoHex }),
    usedLength: armReadRoHex.length / 2,
    allowedSyscalls: ["read", "exit_group"],
  });
  const armReadRo = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(armReadRo.status, 1, armReadRo.stdout + armReadRo.stderr);
  assert.equal(parseJsonOut(armReadRo.stdout).code, "illegal-memory-access");

  // 4. AArch64 `read` into unproven buffer with NO subsequent reload MUST still be refused (not merely havoc frame).
  const armReadUnprovenHex =
    "ff4300d1" + // sub sp, sp, #16
    "000080d2" + // movz x0, #0
    "e1030091" + // add x1, sp, #0 (untracked pointer)
    "020180d2" + // movz x2, #8
    "e80780d2" + // movz x8, #63 (read)
    "010000d4" + // svc #0
    "ff430091" + // add sp, sp, #16
    "000080d2" + // movz x0, #0
    "c80b80d2" + // movz x8, #94 (exit_group)
    "010000d4";  // svc #0
  writeStandaloneProject(dir, {
    target: "linux-aarch64",
    abi: "zerolang-neon-arm64-v1",
    app: buildStandaloneElf({ machine: 183, elfType: 3, codeHex: armReadUnprovenHex }),
    usedLength: armReadUnprovenHex.length / 2,
    allowedSyscalls: ["read", "exit_group"],
  });
  const armReadUnproven = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(armReadUnproven.status, 1, armReadUnproven.stdout + armReadUnproven.stderr);
  assert.equal(parseJsonOut(armReadUnproven.stdout).code, "illegal-memory-access");

  // 5. x86-64 `write` with unproven buffer and `read` into read-only `"buf"` MUST be refused.
  const x64UnprovenWriteHex =
    "b801000000" + // mov eax, 1 (write)
    "bf01000000" + // mov edi, 1
    "0f05" +       // syscall (rsi=len int, rdx=top)
    "b8e7000000" + // mov eax, 231 (exit_group)
    "31ff" +       // xor edi, edi
    "0f05";        // syscall
  writeStandaloneProject(dir, {
    target: "linux-x86_64",
    abi: "zerolang-leaf-v1",
    app: buildStandaloneElf({ machine: 62, elfType: 2, codeHex: x64UnprovenWriteHex, codeSize: 0x80 }),
    capacity: 0x80,
    usedLength: x64UnprovenWriteHex.length / 2,
    allowedSyscalls: ["write", "exit_group"],
  });
  const x64UnprovenWrite = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(x64UnprovenWrite.status, 1, x64UnprovenWrite.stdout + x64UnprovenWrite.stderr);
  assert.equal(parseJsonOut(x64UnprovenWrite.stdout).code, "illegal-memory-access");

  const x64ReadRoHex =
    "4889f2" +     // mov rdx, rsi
    "4889fe" +     // mov rsi, rdi (read-only buf!)
    "31ff" +       // xor edi, edi
    "31c0" +       // xor eax, eax (read)
    "0f05" +       // syscall
    "b8e7000000" + // mov eax, 231 (exit_group)
    "31ff" +       // xor edi, edi
    "0f05";        // syscall
  writeStandaloneProject(dir, {
    target: "linux-x86_64",
    abi: "zerolang-leaf-v1",
    app: buildStandaloneElf({ machine: 62, elfType: 2, codeHex: x64ReadRoHex, codeSize: 0x80 }),
    capacity: 0x80,
    usedLength: x64ReadRoHex.length / 2,
    allowedSyscalls: ["read", "exit_group"],
  });
  const x64ReadRo = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(x64ReadRo.status, 1, x64ReadRo.stdout + x64ReadRo.stderr);
  assert.equal(parseJsonOut(x64ReadRo.stdout).code, "illegal-memory-access");

  // 6. Memory-touching struct syscall (`gettimeofday`) with unprovable out-param pointer MUST be refused.
  const x64GettimeofdayHex =
    "b860000000" + // mov eax, 96 (gettimeofday)
    "0f05" +       // syscall
    "b8e7000000" + // mov eax, 231 (exit_group)
    "31ff" +       // xor edi, edi
    "0f05";        // syscall
  writeStandaloneProject(dir, {
    target: "linux-x86_64",
    abi: "zerolang-leaf-v1",
    app: buildStandaloneElf({ machine: 62, elfType: 2, codeHex: x64GettimeofdayHex, codeSize: 0x80 }),
    capacity: 0x80,
    usedLength: x64GettimeofdayHex.length / 2,
    allowedSyscalls: ["gettimeofday", "exit_group"],
  });
  const x64Gtod = runCli(["verify", "--project", dir, "--layout", "standalone", "--no-compact", "--json"]);
  assert.equal(x64Gtod.status, 1, x64Gtod.stdout + x64Gtod.stderr);
  assert.equal(parseJsonOut(x64Gtod.stdout).code, "illegal-memory-access");

  // 7. Positive + negative writable-region `read(0, out, len)` check via verifyLeaf with contract.
  //   48 89 f2         mov rdx, rsi     ; count = len
  //   48 89 fe         mov rsi, rdi     ; buf = writable scratch region
  //   31 ff            xor edi, edi     ; fd = 0
  //   31 c0            xor eax, eax     ; SYS_read (0)
  //   0f 05            syscall          ; offset 10
  //   c3               ret
  const readWritableBytes = parseHexBytes("4889f24889fe31ff31c00f05c3");
  const rawContract = {
    schema: "zerolang-contract-v1",
    id: "test/read_writable",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-func-v2",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: readWritableBytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        {
          reg: "rdi",
          name: "out",
          kind: "ptr",
          access: "write",
          regions: ["scratch"],
          span_bytes: { op: "param", reg: "rsi" },
          align: 1,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "len",
          kind: "int",
          width: 64,
          signed: false,
          min: 0,
          max: 4096,
        },
      ],
      returns: [{ reg: "rax", name: "n", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
  const parsedC = parseJson(JSON.stringify(rawContract));
  assert.equal(parsedC.ok, true);
  if (!parsedC.ok) return;
  const checkedC = validateContract(parsedC.value);
  assert.equal(checkedC.ok, true, checkedC.ok ? "" : JSON.stringify(checkedC.errors));
  if (!checkedC.ok) return;

  const allowedRead = {
    offsets: new Set<number>([10]),
    terminatingOffsets: new Set<number>(),
    namesByOffset: new Map<number, string>([[10, "read"]]),
  };
  const okRead = verifyLeaf(readWritableBytes, FUNC_V2_PROFILE, null, checkedC.value, null, undefined, null, null, null, allowedRead);
  assert.equal(okRead.ok, true, okRead.ok ? "" : okRead.message);

  // Negative: `lea rdx, [rsi + 1]` overflows the declared writable region by 1 byte -> MUST REFUSE.
  const readOobBytes = parseHexBytes("488d56014889fe31ff31c00f05c3");
  const allowedReadOob = {
    offsets: new Set<number>([11]),
    terminatingOffsets: new Set<number>(),
    namesByOffset: new Map<number, string>([[11, "read"]]),
  };
  const oobRead = verifyLeaf(readOobBytes, FUNC_V2_PROFILE, null, checkedC.value, null, undefined, null, null, null, allowedReadOob);
  assert.equal(oobRead.ok, false);
  assert.equal(oobRead.code, "illegal-memory-access");
});

function makeContract(
  target: "linux-x86_64" | "linux-aarch64",
  codeBytes: number,
  params: readonly Record<string, unknown>[],
): RoutineContract {
  const isArm = target === "linux-aarch64";
  const raw = {
    schema: "zerolang-contract-v1",
    id: `test/flat_sys_${isArm ? "arm64" : "x64"}`,
    version: "0.0.0",
    target,
    isa_profile: isArm ? "zerolang-func-arm64-v2" : "zerolang-func-v2",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: codeBytes,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params,
      returns: [
        {
          reg: isArm ? "x0" : "rax",
          name: "rc",
          kind: "int",
          width: 64,
          signed: false,
          min: 0,
          max: "profile.max_u64",
        },
      ],
      clobbers: isArm
        ? ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "flags"]
        : ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: isArm
        ? ["x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp"]
        : ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: 0,
      stack_align: isArm ? 16 : 8,
    },
    memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
  const parsed = parseJson(JSON.stringify(raw));
  if (!parsed.ok) throw new Error(parsed.message);
  const checked = validateContract(parsed.value);
  if (!checked.ok) throw new Error(JSON.stringify(checked.errors));
  return checked.value;
}

function ptrParam(reg: string, name: string, access: "read" | "write", region: string, constBytes: number): Record<string, unknown> {
  return {
    reg,
    name,
    kind: "ptr",
    access,
    regions: [region],
    span_bytes: { op: "const", value: constBytes },
    align: 1,
    nullable: false,
  };
}

function intParam(reg: string, name: string, min: number, max: number): Record<string, unknown> {
  return { reg, name, kind: "int", width: 64, signed: false, min, max };
}

function arm64WordsHex(words: readonly number[]): string {
  let out = "";
  for (const w of words) {
    out += (w & 0xff).toString(16).padStart(2, "0");
    out += ((w >>> 8) & 0xff).toString(16).padStart(2, "0");
    out += ((w >>> 16) & 0xff).toString(16).padStart(2, "0");
    out += ((w >>> 24) & 0xff).toString(16).padStart(2, "0");
  }
  return out;
}

test("synchronous flat-buffer syscall memory effects: positive and negative proofs on x86-64 and AArch64", () => {
  const oneAllowed = (offset: number, name: string) => ({
    offsets: new Set<number>([offset]),
    terminatingOffsets: new Set<number>(),
    namesByOffset: new Map<number, string>([[offset, name]]),
  });

  // --- 1. fstat: arch-aware fixed struct size (144 B on x86-64, 128 B on AArch64) ---
  {
    const x64Bytes = parseHexBytes("b8050000000f05c3"); // mov eax, 5; syscall (@5); ret
    const okX64 = verifyLeaf(
      x64Bytes,
      FUNC_V2_PROFILE,
      null,
      makeContract("linux-x86_64", x64Bytes.length, [intParam("rdi", "fd", 0, 1024), ptrParam("rsi", "st", "write", "scratch", 144)]),
      null, undefined, null, null, null,
      oneAllowed(5, "fstat"),
    );
    assert.equal(okX64.ok, true, okX64.ok ? "" : okX64.message);

    const shortX64 = verifyLeaf(
      x64Bytes,
      FUNC_V2_PROFILE,
      null,
      makeContract("linux-x86_64", x64Bytes.length, [intParam("rdi", "fd", 0, 1024), ptrParam("rsi", "st", "write", "scratch", 143)]),
      null, undefined, null, null, null,
      oneAllowed(5, "fstat"),
    );
    assert.equal(shortX64.ok, false);
    assert.equal(shortX64.code, "illegal-memory-access");

    const roX64 = verifyLeaf(
      x64Bytes,
      FUNC_V2_PROFILE,
      null,
      makeContract("linux-x86_64", x64Bytes.length, [intParam("rdi", "fd", 0, 1024), ptrParam("rsi", "st", "read", "buf", 144)]),
      null, undefined, null, null, null,
      oneAllowed(5, "fstat"),
    );
    assert.equal(roX64.ok, false);
    assert.equal(roX64.code, "illegal-memory-access");

    // AArch64: movz x8, #80 (0xd2800a08); svc #0 (0xd4000001 @4); ret (0xd65f03c0)
    const armBytes = parseHexBytes(arm64WordsHex([0xd2800a08, 0xd4000001, 0xd65f03c0]));
    const okArm = verifyLeaf(
      armBytes,
      FUNC_ARM64_V2_PROFILE,
      null,
      makeContract("linux-aarch64", armBytes.length, [intParam("x0", "fd", 0, 1024), ptrParam("x1", "st", "write", "scratch", 128)]),
      null, undefined, null, null, null,
      oneAllowed(4, "fstat"),
    );
    assert.equal(okArm.ok, true, okArm.ok ? "" : okArm.message);

    const shortArm = verifyLeaf(
      armBytes,
      FUNC_ARM64_V2_PROFILE,
      null,
      makeContract("linux-aarch64", armBytes.length, [intParam("x0", "fd", 0, 1024), ptrParam("x1", "st", "write", "scratch", 127)]),
      null, undefined, null, null, null,
      oneAllowed(4, "fstat"),
    );
    assert.equal(shortArm.ok, false);
    assert.equal(shortArm.code, "illegal-memory-access");
  }

  // --- 2. clock_gettime (16B), pipe2 (8B), uname (390B) ---
  {
    const cases: Array<{ name: string; hex: string; reg: string; okSize: number }> = [
      { name: "clock_gettime", hex: "b8e40000000f05c3", reg: "rsi", okSize: 16 },
      { name: "pipe2", hex: "b8250100000f05c3", reg: "rdi", okSize: 8 },
      { name: "uname", hex: "b83f0000000f05c3", reg: "rdi", okSize: 390 },
    ];
    for (const c of cases) {
      const b = parseHexBytes(c.hex);
      const ok = verifyLeaf(
        b, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", b.length, [ptrParam(c.reg, "out", "write", "scratch", c.okSize)]),
        null, undefined, null, null, null, oneAllowed(5, c.name),
      );
      assert.equal(ok.ok, true, `${c.name} positive failed: ${ok.ok ? "" : ok.message}`);

      const bad = verifyLeaf(
        b, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", b.length, [ptrParam(c.reg, "out", "write", "scratch", c.okSize - 1)]),
        null, undefined, null, null, null, oneAllowed(5, c.name),
      );
      assert.equal(bad.ok, false, `${c.name} short buffer must fail`);
      assert.equal(bad.code, "illegal-memory-access");
    }
  }

  // --- 3. nanosleep: read_fixed(0, 16) + nullable write_fixed(1, 16) on x86-64 and AArch64 ---
  {
    // x86-64 NULL rem: xor esi, esi; mov eax, 35; syscall (@7); ret
    const nullRemX64 = parseHexBytes("31f6b8230000000f05c3");
    assert.equal(
      verifyLeaf(
        nullRemX64, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", nullRemX64.length, [ptrParam("rdi", "req", "read", "buf", 16)]),
        null, undefined, null, null, null, oneAllowed(7, "nanosleep"),
      ).ok,
      true,
    );
    assert.equal(
      verifyLeaf(
        nullRemX64, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", nullRemX64.length, [ptrParam("rdi", "req", "read", "buf", 15)]),
        null, undefined, null, null, null, oneAllowed(7, "nanosleep"),
      ).code,
      "illegal-memory-access",
    );

    // x86-64 non-NULL rem: mov eax, 35; syscall (@5); ret
    const bothX64 = parseHexBytes("b8230000000f05c3");
    assert.equal(
      verifyLeaf(
        bothX64, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", bothX64.length, [
          ptrParam("rdi", "req", "read", "buf", 16),
          ptrParam("rsi", "rem", "write", "scratch", 16),
        ]),
        null, undefined, null, null, null, oneAllowed(5, "nanosleep"),
      ).ok,
      true,
    );
    assert.equal(
      verifyLeaf(
        bothX64, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", bothX64.length, [
          ptrParam("rdi", "req", "read", "buf", 16),
          ptrParam("rsi", "rem", "write", "scratch", 15),
        ]),
        null, undefined, null, null, null, oneAllowed(5, "nanosleep"),
      ).code,
      "illegal-memory-access",
    );
    assert.equal(
      verifyLeaf(
        bothX64, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", bothX64.length, [
          ptrParam("rdi", "req", "read", "buf", 16),
          ptrParam("rsi", "rem", "read", "buf", 16),
        ]),
        null, undefined, null, null, null, oneAllowed(5, "nanosleep"),
      ).code,
      "illegal-memory-access",
    );

    // AArch64 NULL rem: movz x1, #0 (0xd2800001); movz x8, #101 (0xd2800ca8); svc #0 (@8); ret
    const armNano = parseHexBytes(arm64WordsHex([0xd2800001, 0xd2800ca8, 0xd4000001, 0xd65f03c0]));
    assert.equal(
      verifyLeaf(
        armNano, FUNC_ARM64_V2_PROFILE, null,
        makeContract("linux-aarch64", armNano.length, [ptrParam("x0", "req", "read", "buf", 16)]),
        null, undefined, null, null, null, oneAllowed(8, "nanosleep"),
      ).ok,
      true,
    );
    assert.equal(
      verifyLeaf(
        armNano, FUNC_ARM64_V2_PROFILE, null,
        makeContract("linux-aarch64", armNano.length, [ptrParam("x0", "req", "read", "buf", 15)]),
        null, undefined, null, null, null, oneAllowed(8, "nanosleep"),
      ).code,
      "illegal-memory-access",
    );
  }

  // --- 4. openat & statx: read_cstr (NUL-terminated .rodata or >= 4096 B) + write_fixed(256) ---
  {
    const nulPath = Array.from(Buffer.from("/fixture/a.txt\0", "utf8"));
    const nonNulPath = Array.from(Buffer.from("no_nul_anywhere", "utf8"));
    const roOkCtx: JumpTableContext = { codeVa: 0x401000, roRegions: [{ va: 0x402000, bytes: nulPath }], isPie: false };
    const roBadCtx: JumpTableContext = { codeVa: 0x401000, roRegions: [{ va: 0x402000, bytes: nonNulPath }], isPie: false };

    // x86-64 openat with RIP-relative .rodata path:
    //   lea rsi, [rip + 0xff9] -> 0x401000 + 7 + 0xff9 = 0x402000; mov eax, 257; syscall (@12); ret
    const x64OpenRo = parseHexBytes("488d35f90f0000b8010100000f05c3");
    assert.equal(
      verifyLeaf(
        x64OpenRo, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", x64OpenRo.length, [intParam("rdi", "dirfd", 0, 1024)]),
        null, undefined, null, roOkCtx, null, oneAllowed(12, "openat"),
      ).ok,
      true,
    );
    assert.equal(
      verifyLeaf(
        x64OpenRo, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", x64OpenRo.length, [intParam("rdi", "dirfd", 0, 1024)]),
        null, undefined, null, roBadCtx, null, oneAllowed(12, "openat"),
      ).code,
      "illegal-memory-access",
    );

    // x86-64 openat with declared >= 4096 B readable buffer (positive) vs 4095 B (negative)
    const x64OpenBuf = parseHexBytes("b8010100000f05c3");
    assert.equal(
      verifyLeaf(
        x64OpenBuf, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", x64OpenBuf.length, [ptrParam("rsi", "path", "read", "buf", 4096)]),
        null, undefined, null, null, null, oneAllowed(5, "openat"),
      ).ok,
      true,
    );
    assert.equal(
      verifyLeaf(
        x64OpenBuf, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", x64OpenBuf.length, [ptrParam("rsi", "path", "read", "buf", 4095)]),
        null, undefined, null, null, null, oneAllowed(5, "openat"),
      ).code,
      "illegal-memory-access",
    );

    // x86-64 statx: NUL .rodata path in rsi + 256 B writable buffer in r8
    const x64Statx = parseHexBytes("488d35f90f0000b84c0100000f05c3");
    assert.equal(
      verifyLeaf(
        x64Statx, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", x64Statx.length, [ptrParam("r8", "stx", "write", "scratch", 256)]),
        null, undefined, null, roOkCtx, null, oneAllowed(12, "statx"),
      ).ok,
      true,
    );
    assert.equal(
      verifyLeaf(
        x64Statx, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", x64Statx.length, [ptrParam("r8", "stx", "write", "scratch", 255)]),
        null, undefined, null, roOkCtx, null, oneAllowed(12, "statx"),
      ).code,
      "illegal-memory-access",
    );
    assert.equal(
      verifyLeaf(
        x64Statx, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", x64Statx.length, [ptrParam("r8", "stx", "write", "scratch", 256)]),
        null, undefined, null, roBadCtx, null, oneAllowed(12, "statx"),
      ).code,
      "illegal-memory-access",
    );

    // AArch64 openat & statx with `adr x1, +0x1000` (0x10008001) pointing into verified .rodata
    const armOpen = parseHexBytes(arm64WordsHex([0x10008001, 0xd2800708, 0xd4000001, 0xd65f03c0]));
    assert.equal(
      verifyLeaf(
        armOpen, FUNC_ARM64_V2_PROFILE, null,
        makeContract("linux-aarch64", armOpen.length, [intParam("x0", "dirfd", 0, 1024)]),
        null, undefined, null, roOkCtx, null, oneAllowed(8, "openat"),
      ).ok,
      true,
    );
    assert.equal(
      verifyLeaf(
        armOpen, FUNC_ARM64_V2_PROFILE, null,
        makeContract("linux-aarch64", armOpen.length, [intParam("x0", "dirfd", 0, 1024)]),
        null, undefined, null, roBadCtx, null, oneAllowed(8, "openat"),
      ).code,
      "illegal-memory-access",
    );

    const armStatx = parseHexBytes(arm64WordsHex([0x10008001, 0xd2802468, 0xd4000001, 0xd65f03c0]));
    assert.equal(
      verifyLeaf(
        armStatx, FUNC_ARM64_V2_PROFILE, null,
        makeContract("linux-aarch64", armStatx.length, [ptrParam("x4", "stx", "write", "scratch", 256)]),
        null, undefined, null, roOkCtx, null, oneAllowed(8, "statx"),
      ).ok,
      true,
    );
    assert.equal(
      verifyLeaf(
        armStatx, FUNC_ARM64_V2_PROFILE, null,
        makeContract("linux-aarch64", armStatx.length, [ptrParam("x4", "stx", "write", "scratch", 255)]),
        null, undefined, null, roOkCtx, null, oneAllowed(8, "statx"),
      ).code,
      "illegal-memory-access",
    );
  }

  // --- 5. sendto & recvfrom: flat buffer + optional sockaddr ---
  {
    // sendto with NULL dest_addr: xor r8d, r8d; xor r9d, r9d; mov eax, 44; syscall (@11); ret
    const sendNull = parseHexBytes("4531c04531c9b82c0000000f05c3");
    assert.equal(
      verifyLeaf(
        sendNull, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", sendNull.length, [
          ptrParam("rsi", "buf", "read", "buf", 64),
          intParam("rdx", "len", 0, 64),
        ]),
        null, undefined, null, null, null, oneAllowed(11, "sendto"),
      ).ok,
      true,
    );

    // sendto with non-NULL dest_addr (r8, r9): positive (16 <= 16) and negative (17 > 16)
    const sendAddr = parseHexBytes("b82c0000000f05c3");
    assert.equal(
      verifyLeaf(
        sendAddr, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", sendAddr.length, [
          ptrParam("rsi", "buf", "read", "buf", 64),
          intParam("rdx", "len", 0, 64),
          ptrParam("r8", "addr", "read", "rodata", 16),
          intParam("r9", "addrlen", 0, 16),
        ]),
        null, undefined, null, null, null, oneAllowed(5, "sendto"),
      ).ok,
      true,
    );
    assert.equal(
      verifyLeaf(
        sendAddr, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", sendAddr.length, [
          ptrParam("rsi", "buf", "read", "buf", 64),
          intParam("rdx", "len", 0, 64),
          ptrParam("r8", "addr", "read", "rodata", 16),
          intParam("r9", "addrlen", 0, 17),
        ]),
        null, undefined, null, null, null, oneAllowed(5, "sendto"),
      ).code,
      "illegal-memory-access",
    );

    // recvfrom with NULL src_addr & addrlen: xor r8d, r8d; xor r9d, r9d; mov eax, 45; syscall (@11); ret
    const recvNull = parseHexBytes("4531c04531c9b82d0000000f05c3");
    assert.equal(
      verifyLeaf(
        recvNull, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", recvNull.length, [
          ptrParam("rsi", "buf", "write", "scratch", 64),
          intParam("rdx", "len", 0, 64),
        ]),
        null, undefined, null, null, null, oneAllowed(11, "recvfrom"),
      ).ok,
      true,
    );

    // recvfrom with mismatched NULL src_addr + non-NULL unproven addrlen MUST refuse
    const recvMismatch = parseHexBytes("4531c0b82d0000000f05c3");
    assert.equal(
      verifyLeaf(
        recvMismatch, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", recvMismatch.length, [
          ptrParam("rsi", "buf", "write", "scratch", 64),
          intParam("rdx", "len", 0, 64),
          intParam("r9", "bad_addrlen", 1, 16),
        ]),
        null, undefined, null, null, null, oneAllowed(8, "recvfrom"),
      ).code,
      "illegal-memory-access",
    );

    // recvfrom with non-NULL src_addr (128B) + addrlen (4B): positive vs 127B src_addr vs 3B addrlen
    const recvAddr = parseHexBytes("b82d0000000f05c3");
    assert.equal(
      verifyLeaf(
        recvAddr, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", recvAddr.length, [
          ptrParam("rsi", "buf", "write", "scratch", 64),
          intParam("rdx", "len", 0, 64),
          ptrParam("r8", "src", "write", "arena", 128),
          ptrParam("r9", "srclen", "write", "stack", 4),
        ]),
        null, undefined, null, null, null, oneAllowed(5, "recvfrom"),
      ).ok,
      true,
    );
    assert.equal(
      verifyLeaf(
        recvAddr, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", recvAddr.length, [
          ptrParam("rsi", "buf", "write", "scratch", 64),
          intParam("rdx", "len", 0, 64),
          ptrParam("r8", "src", "write", "arena", 127),
          ptrParam("r9", "srclen", "write", "stack", 4),
        ]),
        null, undefined, null, null, null, oneAllowed(5, "recvfrom"),
      ).code,
      "illegal-memory-access",
    );
    assert.equal(
      verifyLeaf(
        recvAddr, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", recvAddr.length, [
          ptrParam("rsi", "buf", "write", "scratch", 64),
          intParam("rdx", "len", 0, 64),
          ptrParam("r8", "src", "write", "arena", 128),
          ptrParam("r9", "srclen", "write", "stack", 3),
        ]),
        null, undefined, null, null, null, oneAllowed(5, "recvfrom"),
      ).code,
      "illegal-memory-access",
    );
  }

  // --- 6. setsockopt: pointer-free (level, optname) allowlist; refuse nested-pointer options & non-constants ---
  {
    const u32Hex = (v: number): string =>
      (v & 0xff).toString(16).padStart(2, "0") +
      ((v >>> 8) & 0xff).toString(16).padStart(2, "0") +
      ((v >>> 16) & 0xff).toString(16).padStart(2, "0") +
      ((v >>> 24) & 0xff).toString(16).padStart(2, "0");

    // mov r10, rcx; mov esi, <level>; mov edx, <optname>; mov eax, 54; syscall (@18); ret
    const x64Setsockopt = (level: number, optname: number): number[] =>
      parseHexBytes("4989ca" + "be" + u32Hex(level) + "ba" + u32Hex(optname) + "b8360000000f05c3");

    // Positive: SOL_SOCKET (1) + SO_REUSEADDR (2), IPPROTO_TCP (6) + TCP_NODELAY (1), IPPROTO_IPV6 (41) + IPV6_V6ONLY (26)
    for (const [level, optname] of [[1, 2], [6, 1], [41, 26]] as const) {
      const b = x64Setsockopt(level, optname);
      const r = verifyLeaf(
        b, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", b.length, [
          intParam("rdi", "fd", 0, 1024),
          ptrParam("rcx", "optval", "read", "buf", 16),
          intParam("r8", "optlen", 4, 4),
        ]),
        null, undefined, null, null, null, oneAllowed(18, "setsockopt"),
      );
      assert.equal(r.ok, true, `setsockopt(${level}, ${optname}) should pass: ${r.ok ? "" : r.message}`);
    }

    // Negative: SOL_SOCKET (1) + SO_ATTACH_FILTER (26) carries nested sock_filter* pointer -> MUST REFUSE!
    // Also refuse SO_ATTACH_BPF (1, 50), SO_BINDTODEVICE (1, 25), and unknown options.
    for (const [level, optname] of [[1, 26], [1, 50], [1, 51], [1, 25], [99, 1]] as const) {
      const b = x64Setsockopt(level, optname);
      const r = verifyLeaf(
        b, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", b.length, [
          intParam("rdi", "fd", 0, 1024),
          ptrParam("rcx", "optval", "read", "buf", 16),
          intParam("r8", "optlen", 16, 16),
        ]),
        null, undefined, null, null, null, oneAllowed(18, "setsockopt"),
      );
      assert.equal(r.ok, false, `setsockopt(${level}, ${optname}) must be refused`);
      assert.equal(r.code, "illegal-memory-access");
    }

    // Negative: OOB optval/optlen even on allowlisted (SOL_SOCKET, SO_REUSEADDR) -> MUST REFUSE!
    {
      const b = x64Setsockopt(1, 2);
      const r = verifyLeaf(
        b, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", b.length, [
          intParam("rdi", "fd", 0, 1024),
          ptrParam("rcx", "optval", "read", "buf", 3),
          intParam("r8", "optlen", 4, 4),
        ]),
        null, undefined, null, null, null, oneAllowed(18, "setsockopt"),
      );
      assert.equal(r.ok, false);
      assert.equal(r.code, "illegal-memory-access");
    }

    // Negative: non-constant optname or non-constant level -> MUST REFUSE fail-closed!
    {
      // mov r10, rcx; mov eax, 54; syscall (@8); ret
      const dynBytes = parseHexBytes("4989cab8360000000f05c3");
      const dynOpt = verifyLeaf(
        dynBytes, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", dynBytes.length, [
          intParam("rdi", "fd", 0, 1024),
          intParam("rsi", "level", 1, 1),
          intParam("rdx", "optname", 2, 26),
          ptrParam("rcx", "optval", "read", "buf", 16),
          intParam("r8", "optlen", 4, 4),
        ]),
        null, undefined, null, null, null, oneAllowed(8, "setsockopt"),
      );
      assert.equal(dynOpt.ok, false, "non-constant optname must fail closed");
      assert.equal(dynOpt.code, "illegal-memory-access");

      const dynLevel = verifyLeaf(
        dynBytes, FUNC_V2_PROFILE, null,
        makeContract("linux-x86_64", dynBytes.length, [
          intParam("rdi", "fd", 0, 1024),
          intParam("rsi", "level", 1, 41),
          intParam("rdx", "optname", 26, 26),
          ptrParam("rcx", "optval", "read", "buf", 16),
          intParam("r8", "optlen", 4, 4),
        ]),
        null, undefined, null, null, null, oneAllowed(8, "setsockopt"),
      );
      assert.equal(dynLevel.ok, false, "non-constant level must fail closed");
      assert.equal(dynLevel.code, "illegal-memory-access");
    }

    // AArch64: positive SOL_SOCKET/SO_REUSEADDR (1, 2) vs negative SOL_SOCKET/SO_ATTACH_FILTER (1, 26)
    const armSetsockopt = (level: number, optname: number): number[] =>
      parseHexBytes(arm64WordsHex([
        (0xd2800001 | ((level & 0xffff) << 5)) >>> 0,
        (0xd2800002 | ((optname & 0xffff) << 5)) >>> 0,
        0xd2801a08, // movz x8, #208 (SYS_setsockopt)
        0xd4000001, // svc #0 (@12)
        0xd65f03c0, // ret
      ]));
    const armOk = armSetsockopt(1, 2);
    assert.equal(
      verifyLeaf(
        armOk, FUNC_ARM64_V2_PROFILE, null,
        makeContract("linux-aarch64", armOk.length, [
          intParam("x0", "fd", 0, 1024),
          ptrParam("x3", "optval", "read", "buf", 16),
          intParam("x4", "optlen", 4, 4),
        ]),
        null, undefined, null, null, null, oneAllowed(12, "setsockopt"),
      ).ok,
      true,
    );
    const armAttachFilter = armSetsockopt(1, 26);
    assert.equal(
      verifyLeaf(
        armAttachFilter, FUNC_ARM64_V2_PROFILE, null,
        makeContract("linux-aarch64", armAttachFilter.length, [
          intParam("x0", "fd", 0, 1024),
          ptrParam("x3", "optval", "read", "buf", 16),
          intParam("x4", "optlen", 16, 16),
        ]),
        null, undefined, null, null, null, oneAllowed(12, "setsockopt"),
      ).code,
      "illegal-memory-access",
    );
  }

  // --- 7. Explicitly refused syscalls stay refused fail-closed ---
  {
    const stub = parseHexBytes("b8000000000f05c3");
    const c = makeContract("linux-x86_64", stub.length, []);
    for (const unproven of ["readv", "writev", "futex"]) {
      const r = verifyLeaf(stub, FUNC_V2_PROFILE, null, c, null, undefined, null, null, null, oneAllowed(5, unproven));
      assert.equal(r.ok, false, `${unproven} must stay refused`);
      assert.equal(r.code, "illegal-memory-access", `${unproven} expected illegal-memory-access, got ${r.code}`);
    }
    for (const unknown of ["rt_sigreturn", "mremap", "set_tid_address", "set_robust_list", "rseq"]) {
      const r = verifyLeaf(stub, FUNC_V2_PROFILE, null, c, null, undefined, null, null, null, oneAllowed(5, unknown));
      assert.equal(r.ok, false, `${unknown} must stay refused`);
      assert.equal(r.code, "opcode-not-allowed", `${unknown} expected opcode-not-allowed, got ${r.code}`);
    }
  }
});

