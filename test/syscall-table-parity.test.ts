/**
 * Cross-table parity and fail-closed policy tests for `src/verify/syscall-catalog.ts`:
 *   1. `LINUX_SYSCALL_CATALOG` & `PERMANENTLY_FORBIDDEN_SYSCALLS` (52 names)
 *   2. `src/verify/syscalls.ts` (`linuxSyscallNumberForName`, `validateAllowedSyscalls`,
 *      and `classifySyscallMemoryEffect`)
 *   3. `native/guest-exec.c` (`SYSCALL_NAMES`, `ELF_SYSCALLS`)
 *   4. `src/arm64/emu/syscall.ts` (`ARM64_SYSCALL_TABLE`, `handleSyscall`)
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { AARCH64_ARCH, X86_64_ARCH } from "../src/arch/descriptor.ts";
import {
  FUZZ_DEFAULT_CEILING,
  LEAF_DEFAULT_CEILING,
  LINUX_SYSCALL_CATALOG,
  PERMANENTLY_FORBIDDEN_SYSCALLS,
  RUN_ELF_DEFAULT_CEILING_ARM64,
  RUN_ELF_DEFAULT_CEILING_X64,
  baselineCeilingForCommand,
  isPermanentlyForbiddenSyscall,
  lookupSyscallCatalog,
  resolveExecutionPolicy,
} from "../src/verify/syscall-catalog.ts";
import {
  MAX_ALLOWED_SYSCALLS,
  classifySyscallMemoryEffect,
  linuxSyscallNameForNumber,
  linuxSyscallNumberForName,
  validateAllowedSyscalls,
} from "../src/verify/syscalls.ts";
import { SYSCALL_RELATIONAL_SPECS } from "../src/verify/syscall-contracts.ts";
import { parseStandaloneAllowSyscalls } from "../src/verify/elf-project.ts";
import { ROOT, runCli } from "./harness.ts";

function extractCStringList(source: string, arrayName: string): string[] {
  const start = source.indexOf(arrayName + "[] = {");
  assert.ok(start >= 0, `missing ${arrayName} in native/guest-exec.c`);
  const end = source.indexOf("};", start);
  assert.ok(end > start, `unterminated ${arrayName} in native/guest-exec.c`);
  return [...source.slice(start, end).matchAll(/"([^"]+)"/g)].map((m) => m[1]!);
}

test("canonical catalog integrity: exact 52 forbidden names, unique entries, and unique per-arch numbers", () => {
  assert.equal(PERMANENTLY_FORBIDDEN_SYSCALLS.length, 52);
  const forbiddenSet = new Set<string>(PERMANENTLY_FORBIDDEN_SYSCALLS);
  assert.equal(forbiddenSet.size, 52, "PERMANENTLY_FORBIDDEN_SYSCALLS must have 52 unique names");

  const seenNames = new Set<string>();
  const seenX64 = new Set<number>();
  const seenArm64 = new Set<number>();

  for (const entry of LINUX_SYSCALL_CATALOG) {
    assert.equal(seenNames.has(entry.name), false, `duplicate catalog entry: ${entry.name}`);
    seenNames.add(entry.name);
    if (entry.x64Nr !== null) {
      assert.equal(seenX64.has(entry.x64Nr), false, `duplicate x86-64 nr ${entry.x64Nr} on ${entry.name}`);
      seenX64.add(entry.x64Nr);
    }
    if (entry.arm64Nr !== null) {
      assert.equal(seenArm64.has(entry.arm64Nr), false, `duplicate arm64 nr ${entry.arm64Nr} on ${entry.name}`);
      seenArm64.add(entry.arm64Nr);
    }
    if (forbiddenSet.has(entry.name)) {
      assert.equal(entry.tier, "forbidden", `${entry.name} must have tier forbidden`);
      assert.equal(entry.guestExec, "forbidden", `${entry.name} must have guestExec forbidden`);
      assert.equal(entry.arm64Emu, "forbidden", `${entry.name} must have arm64Emu forbidden`);
    } else {
      assert.notEqual(entry.tier, "forbidden", `${entry.name} is not in PERMANENTLY_FORBIDDEN_SYSCALLS`);
      assert.notEqual(entry.guestExec, "forbidden", `${entry.name} must not have guestExec forbidden`);
      assert.notEqual(entry.arm64Emu, "forbidden", `${entry.name} must not have arm64Emu forbidden`);
    }
  }

  for (const name of PERMANENTLY_FORBIDDEN_SYSCALLS) {
    const rec = lookupSyscallCatalog(name);
    assert.ok(rec !== null, `forbidden syscall ${name} must appear in LINUX_SYSCALL_CATALOG`);
    assert.equal(isPermanentlyForbiddenSyscall(name), true);
  }
});

test("verifier table, classifySyscallMemoryEffect, and SYSCALL_RELATIONAL_SPECS parity with LINUX_SYSCALL_CATALOG", () => {
  const syscallsSrc = readFileSync(join(ROOT, "src", "verify", "syscalls.ts"), "utf8");

  // Full bidirectional name/number parity with LINUX_SYSCALL_CATALOG for both architectures.
  assert.equal(MAX_ALLOWED_SYSCALLS, 256);
  for (const entry of LINUX_SYSCALL_CATALOG) {
    assert.equal(
      linuxSyscallNumberForName(X86_64_ARCH, entry.name),
      entry.x64Nr,
      `x86-64 nr mismatch for ${entry.name}`,
    );
    if (entry.x64Nr !== null) {
      assert.equal(
        linuxSyscallNameForNumber(X86_64_ARCH, entry.x64Nr),
        entry.name,
        `x86-64 reverse lookup mismatch for nr ${entry.x64Nr}`,
      );
    }
    assert.equal(
      linuxSyscallNumberForName(AARCH64_ARCH, entry.name),
      entry.arm64Nr,
      `arm64 nr mismatch for ${entry.name}`,
    );
    if (entry.arm64Nr !== null) {
      assert.equal(
        linuxSyscallNameForNumber(AARCH64_ARCH, entry.arm64Nr),
        entry.name,
        `arm64 reverse lookup mismatch for nr ${entry.arm64Nr}`,
      );
    }
  }

  // Previously missing catalog syscalls are now resolved cleanly by name and number,
  // while still keeping their memory-effect / deny checks strictly separate.
  for (const name of ["mincore", "sysinfo", "sigaltstack", "mlock", "restart_syscall", "fadvise64", "faccessat2", "sched_getaffinity"]) {
    const rec = lookupSyscallCatalog(name);
    assert.ok(rec !== null && rec.x64Nr !== null, `${name} must exist in catalog`);
    assert.equal(linuxSyscallNumberForName(X86_64_ARCH, name), rec.x64Nr);
    assert.equal(linuxSyscallNameForNumber(X86_64_ARCH, rec.x64Nr), name);
    assert.equal(validateAllowedSyscalls([name], X86_64_ARCH).ok, true);
  }

  // Every permanently forbidden syscall must classify as "unknown" (fail-closed) in classifySyscallMemoryEffect.
  for (const name of PERMANENTLY_FORBIDDEN_SYSCALLS) {
    const eff = classifySyscallMemoryEffect(name);
    assert.equal(eff.kind, "unknown", `forbidden syscall ${name} must classify as unknown, got ${eff.kind}`);
  }
  // Every case listed in classifySyscallMemoryEffect must be in the catalog and non-forbidden.
  const effStart = syscallsSrc.indexOf("export function classifySyscallMemoryEffect");
  const effEnd = syscallsSrc.indexOf("\n}\n", effStart);
  for (const m of syscallsSrc.slice(effStart, effEnd).matchAll(/case "([^"]+)":/g)) {
    const name = m[1]!;
    const rec = lookupSyscallCatalog(name);
    assert.ok(rec !== null, `classifySyscallMemoryEffect case ${name} missing from LINUX_SYSCALL_CATALOG`);
    assert.equal(isPermanentlyForbiddenSyscall(name), false, `classifySyscallMemoryEffect must not model forbidden ${name}`);
  }

  // Kept explicitly refused in classifySyscallMemoryEffect until effect-specific proofs exist.
  for (const unmodeled of ["rt_sigreturn", "mremap", "set_tid_address", "set_robust_list", "rseq", "sigaltstack", "ioctl", "prctl", "fcntl", "mmap", "mprotect", "munmap", "clone"]) {
    assert.equal(classifySyscallMemoryEffect(unmodeled).kind, "unknown", `${unmodeled} must remain unknown`);
  }
  for (const unproven of ["readv", "writev", "futex", "sendmsg", "recvmsg", "sendmmsg", "recvmmsg"]) {
    assert.equal(classifySyscallMemoryEffect(unproven).kind, "unproven_mem", `${unproven} must remain unproven_mem`);
  }

  // Every row in SYSCALL_RELATIONAL_SPECS beyond the 6 explicit special policy-checked syscalls
  // MUST be paired with a proved synchronous memory effect in classifySyscallMemoryEffect.
  const specialPolicyRows = new Set(["mmap", "munmap", "mprotect", "clone", "futex", "seccomp"]);
  for (const [name, spec] of Object.entries(SYSCALL_RELATIONAL_SPECS)) {
    assert.equal(spec.name, name);
    const rec = lookupSyscallCatalog(name);
    assert.ok(rec !== null, `SYSCALL_RELATIONAL_SPECS entry ${name} missing from LINUX_SYSCALL_CATALOG`);
    assert.equal(isPermanentlyForbiddenSyscall(name), false, `SYSCALL_RELATIONAL_SPECS must not include forbidden ${name}`);
    if (!specialPolicyRows.has(name)) {
      const eff = classifySyscallMemoryEffect(name);
      assert.notEqual(eff.kind, "unknown", `SYSCALL_RELATIONAL_SPECS entry ${name} lacks proved memory effect (got unknown)`);
      assert.notEqual(eff.kind, "unproven_mem", `SYSCALL_RELATIONAL_SPECS entry ${name} lacks proved memory effect (got unproven_mem)`);
    }
  }

  // Standalone parseStandaloneAllowSyscalls keeps default elf-static ceiling fail-closed
  // and admits higher tiers only with explicit operator grants (never forbidden syscalls).
  assert.equal(parseStandaloneAllowSyscalls("socket", "linux-x86_64").ok, false);
  assert.equal(parseStandaloneAllowSyscalls("socket,sendto,recvfrom", "linux-x86_64", ["net"]).ok, true);
  assert.equal(parseStandaloneAllowSyscalls("pipe2", "linux-aarch64").ok, false);
  assert.equal(parseStandaloneAllowSyscalls("pipe2", "linux-aarch64", ["ipc"]).ok, true);
  assert.equal(parseStandaloneAllowSyscalls("execve", "linux-x86_64", ["core-ext", "fs-ro", "fs-rw", "ipc", "threads", "net"]).ok, false);
});

test("native/guest-exec.c and src/arm64/emu/syscall.ts parity with LINUX_SYSCALL_CATALOG", () => {
  const guestSrc = readFileSync(join(ROOT, "native", "guest-exec.c"), "utf8");
  const guestNames = new Set<string>(extractCStringList(guestSrc, "SYSCALL_NAMES"));
  const elfStatic = extractCStringList(guestSrc, "ELF_SYSCALLS");

  assert.deepEqual(RUN_ELF_DEFAULT_CEILING_X64, elfStatic, "RUN_ELF_DEFAULT_CEILING_X64 must match ELF_SYSCALLS");
  assert.equal(RUN_ELF_DEFAULT_CEILING_X64.length, 30);
  assert.equal(RUN_ELF_DEFAULT_CEILING_ARM64.length, 27);
  assert.equal(FUZZ_DEFAULT_CEILING.length, 23);
  assert.equal(LEAF_DEFAULT_CEILING.length, 4);

  // `clone3` is the one name guest-exec.c may hold that the catalog keeps permanently forbidden: its
  // flag struct cannot be filtered by seccomp, so a guest program never gets it, but the opt-in
  // `runtime-libc-threads` profile (or an explicit `--allow-syscalls clone3`) hands it to the ptrace
  // supervisor, which reads that struct and validates every flag before the call proceeds. Every
  // other name in the table must still be a catalog-supported, non-forbidden syscall.
  const THREAD_OPT_IN_NAMES: ReadonlySet<string> = new Set(["clone3"]);
  for (const name of guestNames) {
    const rec = lookupSyscallCatalog(name);
    assert.ok(rec !== null, `guest-exec.c syscall ${name} missing from LINUX_SYSCALL_CATALOG`);
    if (THREAD_OPT_IN_NAMES.has(name)) {
      assert.equal(isPermanentlyForbiddenSyscall(name), true, `${name} must stay permanently forbidden for guest programs`);
      assert.equal(rec.guestExec, "forbidden", `catalog must keep ${name} forbidden outside the opt-in thread profile`);
      continue;
    }
    assert.equal(isPermanentlyForbiddenSyscall(name), false, `guest-exec.c must never contain forbidden ${name}`);
    assert.equal(rec.guestExec, "supported", `catalog must mark guest-exec.c syscall ${name} supported`);
  }

  // The opt-in stays narrow: only THREAD_EXTRAS declares clone, clone3 is turned into -ENOSYS
  // directly in kernel BPF (zero user-memory TOCTOU) and denied in ptrace, and clone enforces
  // a strict positive flag allowlist.
  const threadExtras = extractCStringList(guestSrc, "THREAD_EXTRAS");
  assert.ok(threadExtras.includes("clone"), "runtime-libc-threads must declare clone");
  assert.equal(threadExtras.includes("clone3"), false, "runtime-libc-threads must not allow clone3 past kernel BPF");
  for (const list of [elfStatic, extractCStringList(guestSrc, "RUNTIME_LIBC_SYSCALLS")]) {
    assert.equal(list.includes("clone"), false, "default guest ceilings must never declare clone");
    assert.equal(list.includes("clone3"), false, "default guest ceilings must never declare clone3");
  }
  assert.ok(
    guestSrc.includes("SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA)") && guestSrc.includes("if (nr == SYS_clone3)"),
    "clone3 must be turned into -ENOSYS in kernel BPF and denied in ptrace",
  );
  assert.ok(
    guestSrc.includes("(flags & ~allowed) != 0"),
    "thread clone must enforce a strict positive flag allowlist",
  );
  for (const entry of LINUX_SYSCALL_CATALOG) {
    if (entry.guestExec === "supported") {
      assert.equal(guestNames.has(entry.name), true, `catalog marks ${entry.name} guestExec=supported but missing from guest-exec.c`);
    }
  }

  const emuSrc = readFileSync(join(ROOT, "src", "arm64", "emu", "syscall.ts"), "utf8");
  const tblMatch = emuSrc.match(/const ARM64_SYSCALL_TABLE[^=]*=\s*\[([\s\S]*?)\];/);
  assert.ok(tblMatch !== null, "missing ARM64_SYSCALL_TABLE");
  const emuTable = new Map<string, number>();
  for (const m of tblMatch[1]!.matchAll(/\{\s*name:\s*"([^"]+)",\s*nr:\s*(\d+)\s*\}/g)) {
    emuTable.set(m[1]!, Number(m[2]!));
  }
  const handlerBody = emuSrc.slice(emuSrc.indexOf("public handleSyscall"));
  const handledNrs = new Set<number>();
  for (const m of handlerBody.matchAll(/nr === (\d+)/g)) handledNrs.add(Number(m[1]!));
  for (const m of handlerBody.matchAll(/nr >= (\d+) && nr <= (\d+)/g)) {
    for (let k = Number(m[1]!); k <= Number(m[2]!); k++) handledNrs.add(k);
  }

  for (const [name, nr] of emuTable) {
    assert.equal(isPermanentlyForbiddenSyscall(name), false, `arm64/emu must never contain forbidden ${name}`);
    const rec = lookupSyscallCatalog(name);
    assert.ok(rec !== null, `arm64/emu syscall ${name} missing from LINUX_SYSCALL_CATALOG`);
    assert.equal(rec.arm64Nr, nr, `arm64/emu nr mismatch for ${name}`);
    const expected = handledNrs.has(nr) ? "supported" : "unavailable";
    assert.equal(rec.arm64Emu, expected, `catalog arm64Emu status mismatch for ${name}`);
  }
  for (const entry of LINUX_SYSCALL_CATALOG) {
    if (entry.arm64Emu === "supported") {
      assert.equal(emuTable.has(entry.name), true, `catalog marks ${entry.name} arm64Emu=supported but missing from table`);
    }
  }
});

test("validateAllowedSyscalls accepts valid syscalls and refuses every permanently forbidden syscall (including CLI project.json)", () => {
  const okX64 = validateAllowedSyscalls(["read", "write", "socket", "exit_group"], X86_64_ARCH);
  assert.equal(okX64.ok, true);
  const okArm = validateAllowedSyscalls(["read", "write", "openat", "exit_group"], AARCH64_ARCH);
  assert.equal(okArm.ok, true);

  for (const name of PERMANENTLY_FORBIDDEN_SYSCALLS) {
    for (const arch of [X86_64_ARCH, AARCH64_ARCH]) {
      const res = validateAllowedSyscalls(["write", name, "exit_group"], arch);
      assert.equal(res.ok, false, `validateAllowedSyscalls must refuse forbidden ${name} on ${arch.id}`);
      if (!res.ok) {
        assert.match(res.message, /permanently forbidden/);
      }
    }
  }

  // CLI check: project.json declaring execve or fork fails closed with project-invalid.
  const dir = mkdtempSync(join(tmpdir(), "zerolang-forbidden-sys-"));
  try {
    assert.equal(runCli(["new", dir, "--template", "elf64-pie"]).status, 0);
    const projPath = join(dir, "project.json");
    const base = JSON.parse(readFileSync(projPath, "utf8")) as Record<string, unknown>;
    for (const bad of ["execve", "fork", "ptrace", "io_uring_setup", "kill", "wait4"]) {
      writeFileSync(projPath, JSON.stringify({ ...base, allowed_syscalls: ["write", bad, "exit_group"] }, null, 2));
      const res = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir]);
      assert.equal(res.status, 1, `verify-elf must refuse ${bad}`);
      const json = JSON.parse(res.stdout) as { ok: boolean; code: string; message: string };
      assert.equal(json.ok, false);
      assert.equal(json.code, "project-invalid");
      assert.match(json.message, /permanently forbidden/);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("resolveExecutionPolicy enforces separate ceilings, pre-grant ISA exclusions, completeness, grants, and explicit overrides", () => {
  // 1. Separate baselines: run-elf admits openat (elf-static), fuzz requires fs-ro grant for openat, run-leaf keeps LEAF_DEFAULT_CEILING.
  assert.equal(baselineCeilingForCommand("run-elf", "linux-x86_64").includes("openat"), true);
  assert.equal(baselineCeilingForCommand("fuzz", "linux-x86_64").includes("openat"), false);
  assert.equal(baselineCeilingForCommand("run-leaf", "linux-x86_64").length, 4);

  const elfOpen = resolveExecutionPolicy({
    command: "run-elf",
    runner: "guest-exec",
    arch: "linux-x86_64",
    provedSyscalls: ["openat", "read", "close", "exit_group"],
    operatorGrants: [],
  });
  assert.equal(elfOpen.ok, true);
  if (elfOpen.ok) {
    assert.deepEqual(elfOpen.effectiveSyscalls, ["openat", "read", "close", "exit_group", "rt_sigreturn"]);
  }

  const fuzzOpen = resolveExecutionPolicy({
    command: "fuzz",
    runner: "guest-exec",
    arch: "linux-x86_64",
    provedSyscalls: ["openat", "read", "exit_group"],
    operatorGrants: [],
  });
  assert.equal(fuzzOpen.ok, false);
  if (!fuzzOpen.ok) {
    assert.equal(fuzzOpen.code, "capability-grant-required");
    assert.deepEqual(fuzzOpen.missingGrants, ["fs-ro"]);
  }

  // 2. Pure leaf with empty provedSyscalls stays at LEAF_DEFAULT_CEILING (never falls back to elf-static).
  const pureLeaf = resolveExecutionPolicy({
    command: "run-leaf",
    runner: "guest-exec",
    arch: "linux-x86_64",
    provedSyscalls: [],
    operatorGrants: [],
  });
  assert.equal(pureLeaf.ok, true);
  if (pureLeaf.ok) {
    assert.deepEqual(pureLeaf.effectiveSyscalls, LEAF_DEFAULT_CEILING);
  }

  // 3. ISA pinned-TLS exclusion rejects arch_prctl BEFORE baseline or --grant core-ext.
  const tlsBlocked = resolveExecutionPolicy({
    command: "run-elf",
    runner: "guest-exec",
    arch: "linux-x86_64",
    provedSyscalls: ["arch_prctl", "write", "exit_group"],
    operatorGrants: ["core-ext"],
    pinnedTls: true,
  });
  assert.equal(tlsBlocked.ok, false);
  if (!tlsBlocked.ok) {
    assert.equal(tlsBlocked.code, "syscall-isa-excluded");
    assert.equal(tlsBlocked.syscall, "arch_prctl");
  }

  // 4. T5 networking (`socket`) succeeds on `guest-exec` with `net` grant, and fails closed
  //    on `arm64-emu` (unsupported runner) even when other proved sites are supported.
  const okGuestNet = resolveExecutionPolicy({
    command: "run-elf",
    runner: "guest-exec",
    arch: "linux-x86_64",
    provedSyscalls: ["write", "socket", "exit_group"],
    operatorGrants: ["net"],
  });
  assert.equal(okGuestNet.ok, true);
  if (okGuestNet.ok) {
    assert.deepEqual(okGuestNet.effectiveSyscalls, ["write", "socket", "exit_group", "rt_sigreturn"]);
    assert.deepEqual(okGuestNet.requiredGrants, ["net"]);
  }

  const unavailNet = resolveExecutionPolicy({
    command: "run-elf",
    runner: "arm64-emu",
    arch: "linux-aarch64",
    provedSyscalls: ["write", "socket", "exit_group"],
    operatorGrants: ["net"],
  });
  assert.equal(unavailNet.ok, false);
  if (!unavailNet.ok) {
    assert.equal(unavailNet.code, "runner-capability-unavailable");
    assert.equal(unavailNet.syscall, "socket");
  }

  const unavailEmuClone = resolveExecutionPolicy({
    command: "run-elf",
    runner: "arm64-emu",
    arch: "linux-aarch64",
    provedSyscalls: ["write", "clone", "exit_group"],
    operatorGrants: ["threads"],
  });
  assert.equal(unavailEmuClone.ok, false);
  if (!unavailEmuClone.ok) {
    assert.equal(unavailEmuClone.code, "runner-capability-unavailable");
    assert.equal(unavailEmuClone.syscall, "clone");
  }

  // 5. Grant unlocks supported tier (e.g., epoll_create1 with ipc grant).
  const noIpc = resolveExecutionPolicy({
    command: "run-elf",
    runner: "guest-exec",
    arch: "linux-x86_64",
    provedSyscalls: ["epoll_create1", "exit_group"],
    operatorGrants: [],
  });
  assert.equal(noIpc.ok, false);
  if (!noIpc.ok) {
    assert.equal(noIpc.code, "capability-grant-required");
    assert.deepEqual(noIpc.missingGrants, ["ipc"]);
  }

  const withIpc = resolveExecutionPolicy({
    command: "run-elf",
    runner: "guest-exec",
    arch: "linux-x86_64",
    provedSyscalls: ["epoll_create1", "exit_group"],
    operatorGrants: ["ipc"],
  });
  assert.equal(withIpc.ok, true);
  if (withIpc.ok) {
    assert.deepEqual(withIpc.requiredGrants, ["ipc"]);
    assert.deepEqual(withIpc.effectiveSyscalls, ["epoll_create1", "exit_group", "rt_sigreturn"]);
  }

  // 6. Explicit allowlist refuses widening, missing required proved sites, and forbidden names.
  const widen = resolveExecutionPolicy({
    command: "run-elf",
    runner: "guest-exec",
    arch: "linux-x86_64",
    provedSyscalls: ["write", "exit_group"],
    operatorGrants: [],
    explicitAllowSyscalls: ["write", "openat", "exit_group"],
  });
  assert.equal(widen.ok, false);
  if (!widen.ok) assert.equal(widen.code, "syscall-exceeds-verified");

  const omitReq = resolveExecutionPolicy({
    command: "run-elf",
    runner: "guest-exec",
    arch: "linux-x86_64",
    provedSyscalls: ["write", "exit_group"],
    operatorGrants: [],
    explicitAllowSyscalls: ["exit_group"],
  });
  assert.equal(omitReq.ok, false);
  if (!omitReq.ok) assert.equal(omitReq.code, "syscall-missing-required");

  // 7. Regression: t0-safe syscall outside run-elf default ceiling (`clock_gettime`) is unlocked by `core-ext`.
  const noClockGrant = resolveExecutionPolicy({
    command: "run-elf",
    runner: "guest-exec",
    arch: "linux-x86_64",
    provedSyscalls: ["clock_gettime", "exit_group"],
    operatorGrants: [],
  });
  assert.equal(noClockGrant.ok, false);
  if (!noClockGrant.ok) {
    assert.equal(noClockGrant.code, "capability-grant-required");
    assert.deepEqual(noClockGrant.missingGrants, ["core-ext"]);
  }

  const withClockGrant = resolveExecutionPolicy({
    command: "run-elf",
    runner: "guest-exec",
    arch: "linux-x86_64",
    provedSyscalls: ["clock_gettime", "exit_group"],
    operatorGrants: ["core-ext"],
  });
  assert.equal(withClockGrant.ok, true);
  if (withClockGrant.ok) {
    assert.deepEqual(withClockGrant.effectiveSyscalls, ["clock_gettime", "exit_group", "rt_sigreturn"]);
  }

  // 8. Regression: empty provedSyscalls with explicitAllowSyscalls still rejects unproved syscalls.
  const emptyProvedWiden = resolveExecutionPolicy({
    command: "run-elf",
    runner: "guest-exec",
    arch: "linux-x86_64",
    provedSyscalls: [],
    operatorGrants: [],
    explicitAllowSyscalls: ["openat"],
  });
  assert.equal(emptyProvedWiden.ok, false);
  if (!emptyProvedWiden.ok) assert.equal(emptyProvedWiden.code, "syscall-exceeds-verified");

  const emptyProvedNecessities = resolveExecutionPolicy({
    command: "run-leaf",
    runner: "guest-exec",
    arch: "linux-x86_64",
    provedSyscalls: [],
    operatorGrants: [],
    explicitAllowSyscalls: ["exit_group", "rt_sigreturn"],
  });
  assert.equal(emptyProvedNecessities.ok, true);

  const forb = resolveExecutionPolicy({
    command: "run-elf",
    runner: "guest-exec",
    arch: "linux-x86_64",
    provedSyscalls: ["execve"],
    operatorGrants: ["core-ext"],
  });
  assert.equal(forb.ok, false);
  if (!forb.ok) assert.equal(forb.code, "syscall-permanently-forbidden");
});
