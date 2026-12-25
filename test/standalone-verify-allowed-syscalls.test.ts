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

  // Control: replacing SYS_read (63) with SYS_write (64, no_mem_write) preserves the
  // spilled pointer across the syscall so the bounded 8-byte load verifies cleanly.
  const writeSpillControlHex = readSpillLoadOnlyHex.replace("e80780d2", "080880d2");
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

  // `sendmmsg` (nr 269) writes `msg_len` back into each `mmsghdr`, so it must havoc
  // tracked frame spill slots too (refusing reload + load through the spilled pointer).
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
  //   +0c: 08 08 80 d2   movz x8, #64       ; SYS_write (64)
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
    "080880d2" +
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
    allowedSyscalls: ["write", "exit_group"],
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
