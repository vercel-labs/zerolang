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
  //   20 00 80 d2   movz x0, #1       ; fd = stdout
  //   08 08 80 d2   movz x8, #64      ; SYS_write (64)
  //   01 00 00 d4   svc  #0
  //   00 00 80 d2   movz x0, #0       ; exit status = 0
  //   c8 0b 80 d2   movz x8, #94      ; SYS_exit_group (94)
  //   01 00 00 d4   svc  #0
  const okCodeHex =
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
    "080880d2" + // movz x8, #64 (write)
    "010000d4" + // svc #0 (overwrites x0!)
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
  //   b8 01 00 00 00   mov eax, 1       ; SYS_write (1)
  //   bf 01 00 00 00   mov edi, 1       ; fd = stdout
  //   0f 05            syscall
  //   b8 e7 00 00 00   mov eax, 231     ; SYS_exit_group (231)
  //   31 ff            xor edi, edi     ; status = 0
  //   0f 05            syscall
  const okCodeHex =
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

  // Negative 3: envelope layout still refuses raw syscalls in leaf_main even when allowed_syscalls is set.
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
  writeFileSync(join(envCopy, "intent.md"), "# Envelope syscall negative test\n", "utf8");
  writeFileSync(join(envCopy, "tests", "public.json"), JSON.stringify({ cases: [] }, null, 2) + "\n", "utf8");

  const vEnv = runCli(["verify", "--project", envCopy, "--no-compact", "--json"]);
  assert.equal(vEnv.status, 1, vEnv.stdout + vEnv.stderr);
  assert.equal(parseJsonOut(vEnv.stdout).code, "opcode-not-allowed");

  const tEnv = runCli(["test", "--project", envCopy, "--no-compact", "--json"]);
  assert.equal(tEnv.status, 1, tEnv.stdout + tEnv.stderr);
  assert.equal(parseJsonOut(tEnv.stdout).code, "opcode-not-allowed");
});
