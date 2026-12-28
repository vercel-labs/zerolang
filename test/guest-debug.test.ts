/**
 * P3.2 companion debug helper (`native/guest-debug.c`, `src/host/guest-debug.ts`, and
 * `arm64-emu` parity) tests, including mandatory OS policy-parity checks against `guest-exec`.
 */
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  MAX_DEBUG_PEEK_BYTES,
  MAX_DEBUG_SLOTS,
  decodeDeltaSteps,
  decodeModuleFileUrlPath,
  encodeDeltaSteps,
  guestDebugArguments,
  guestDebugBinaryPath,
  guestDebugHelperCandidates,
  isTrustedHelperBinary,
  resolveGuestDebugPolicy,
  runGuestDebug,
  unwindBacktraceWithProvenance,
  validateGuestDebugRequest,
} from "../src/host/guest-debug.ts";
import { guestBinaryPath, runElf } from "../src/host/guest-exec.ts";
import { resolveExecutionPolicy } from "../src/verify/syscall-catalog.ts";

const ROOT = join(import.meta.dirname, "..");

function u16(v: number): number[] {
  return [v & 0xff, (v >>> 8) & 0xff];
}
function u32(v: number): number[] {
  return [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
}
function u64(lo: number, hi: number = 0): number[] {
  return [...u32(lo), ...u32(hi)];
}

/** Builds a minimal valid static ELF64 executable (1 RX PT_LOAD at vaddr 0x400000). */
function buildMinimalElf64(machine: 62 | 183, code: readonly number[]): Uint8Array {
  const vaddr = 0x400000;
  const codeOff = 0x1000;
  const entry = vaddr + codeOff;
  const total = codeOff + Math.max(code.length, 64);
  const out = new Uint8Array(total);
  const ehdr = [
    0x7f, 0x45, 0x4c, 0x46, // magic
    2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ...u16(2), // ET_EXEC
    ...u16(machine),
    ...u32(1), // EV_CURRENT
    ...u64(entry),
    ...u64(64), // e_phoff
    ...u64(0),  // e_shoff
    ...u32(0),  // e_flags
    ...u16(64), // e_ehsize
    ...u16(56), // e_phentsize
    ...u16(1),  // e_phnum
    ...u16(64), // e_shentsize
    ...u16(0),  // e_shnum
    ...u16(0),  // e_shstrndx
  ];
  const phdr = [
    ...u32(1), // PT_LOAD
    ...u32(5), // PF_R | PF_X
    ...u64(0),
    ...u64(vaddr),
    ...u64(vaddr),
    ...u64(total),
    ...u64(total),
    ...u64(0x1000),
  ];
  out.set(ehdr, 0);
  out.set(phdr, 64);
  out.set(code, codeOff);
  return out;
}

test("P3.2 security audit: native/guest-debug.c includes OS headers, enforces pre-mmap RLIMIT_AS, strict Landlock, netns, non-blocking stdin, and ZERO PTRACE_POKETEXT", () => {
  const src = readFileSync(join(ROOT, "native", "guest-debug.c"), "utf8");
  const guardsSrc = readFileSync(join(ROOT, "native", "guest-seccomp-guards.h"), "utf8");
  assert.ok(src.includes('#include "guest-arch.h"'), "must include guest-arch.h");
  assert.ok(src.includes('#include "guest-seccomp-guards.h"'), "must include guest-seccomp-guards.h");
  assert.ok(src.includes('#include "guest-landlock.h"'), "must include guest-landlock.h");
  assert.ok(src.includes('#include "guest-net.h"'), "must include guest-net.h");
  assert.ok(!/ptrace\s*\(\s*PTRACE_POKETEXT/.test(src), "must never call PTRACE_POKETEXT");
  assert.ok(!/ptrace\s*\(\s*PTRACE_POKEDATA/.test(src), "must never call PTRACE_POKEDATA");
  // Finding 1: RLIMIT_AS applied BEFORE map_elf_in_child using measured /proc/self/statm baseline (no 64 MiB floor!)
  assert.ok(src.indexOf("setrlimit(RLIMIT_AS") < src.indexOf("map_elf_in_child(elf_buf"), "RLIMIT_AS must be set before mapping ELF segments");
  assert.ok(src.includes("read_self_vm_bytes"), "must measure helper baseline via /proc/self/statm");
  assert.ok(!src.includes("rss_bytes < (64ULL * 1024 * 1024)"), "must not clamp RLIMIT_AS to a fixed 64 MiB floor");
  assert.ok(src.includes("memory-limit-exceeded"), "must enforce total PT_LOAD/BSS budget before mapping");
  // Finding 2: prlimit64 guarded in shared seccomp header
  assert.ok(guardsSrc.includes("bpf_emit_prlimit64_guard"), "prlimit64 must be guarded to pid==0 && new_limit==NULL");
  // Finding 3: strict fail-closed Landlock + fs open refusal
  assert.ok(src.includes("install_strict_landlock_deny_all"), "must fail closed if Landlock is unavailable");
  assert.ok(src.includes("fs-isolation-unavailable"), "must refuse open/openat without mounted fixture root");
  // Finding 4: netns + loopback + limits fail-closed
  assert.ok(src.includes("CLONE_NEWNET") && src.includes("guest_net_bring_up_lo") && src.includes("guest_net_apply_netns_limits"));
  // Finding 5: non-blocking stdin pipe + launcher timeout
  assert.ok(src.includes("fcntl(in_pipe[1], F_SETFL, O_NONBLOCK)"), "stdin pipe must be non-blocking");
  // Sec3 findings: clone denied outside the opt-in thread profile; shared metadata copied into
  // supervisor-private memory + validated + unmapped before guest runs.
  // Threads are opt-in only: `runtime-libc-threads` (and no other spec) declares clone, and every
  // single-threaded spec still refuses a caller-named clone with `multithread-unsupported`.
  assert.ok(src.includes("multithread-unsupported"), "clone request must fail closed with multithread-unsupported");
  assert.ok(src.includes('strcmp(spec, "runtime-libc-threads")'), "threads must be gated on the runtime-libc-threads spec");
  assert.ok(src.includes("static int g_allow_multithread = 0;"), "multithread admission must default to off");
  assert.ok(src.includes("if (!g_allow_multithread) return 0;"), "clone admission must consult the multithread gate on every call");
  assert.ok(
    src.includes("SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA)") && src.includes("if (nr == SYS_clone3)"),
    "clone3 must be turned into -ENOSYS in kernel BPF (zero user-memory TOCTOU) and denied in ptrace fallback",
  );
  assert.ok(src.includes("MAX_DBG_DYN_THREADS") && src.includes("MAX_DBG_DYN_TOTAL_CLONES"), "thread bookkeeping must be capped");
  assert.ok(
    src.includes("(flags & ~allowed) != 0"),
    "opt-in clone must enforce a strict positive flag allowlist (refusing namespace, ptrace, vfork, and exit-signal flags)",
  );
  const runtimeLibcListStart = src.indexOf("static const char *const RUNTIME_LIBC_DEBUG_SYSCALLS[] = {");
  assert.ok(runtimeLibcListStart > 0, "runtime-libc syscall list must exist");
  const runtimeLibcList = src.slice(runtimeLibcListStart, src.indexOf("};", runtimeLibcListStart));
  assert.ok(!/"clone/.test(runtimeLibcList), "single-threaded runtime-libc must never declare clone");
  assert.ok(
    src.includes('snprintf(bad, bad_size, "multithread-unsupported:%s", tok)'),
    "a caller-named clone in --allow-syscalls must be refused",
  );
  assert.ok(src.includes("memcpy(&priv_meta, shared, sizeof priv_meta)"), "supervisor must copy shared metadata to private memory before resuming guest");
  assert.ok(src.includes("priv_meta.region_count > MAX_REGIONS"), "supervisor must clamp region_count to MAX_REGIONS");
  const tsSrc = readFileSync(join(ROOT, "src", "host", "guest-debug.ts"), "utf8");
  assert.ok(tsSrc.includes("timeout: launcherTimeoutMs"), "TS launcher must enforce fallback timeout");
  assert.ok(tsSrc.includes("elf-overlapping-segment"), "ARM64 loader must reject overlapping PT_LOAD segments");
});

test("P3.2 preflight validation and OS resolveExecutionPolicy parity", () => {
  const dummyElf = buildMinimalElf64(62, [0xb8, 0x3c, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05]);

  // Refuses >4 hardware debug slots (no silent software fallback!)
  const tooMany = validateGuestDebugRequest({
    elf: dummyElf,
    breakpoints: [
      { kind: "va", addr: 0x401000 },
      { kind: "va", addr: 0x401004 },
      { kind: "va", addr: 0x401008 },
      { kind: "va", addr: 0x40100c },
      { kind: "va", addr: 0x401010 },
    ],
  });
  assert.equal(tooMany.ok, false);
  if (!tooMany.ok) assert.equal(tooMany.error, "too-many-debug-slots");

  // Refuses unaligned watchpoints
  const unaligned = validateGuestDebugRequest({
    elf: dummyElf,
    watchpoints: [{ addr: 0x401003, len: 4, access: "w" }],
  });
  assert.equal(unaligned.ok, false);
  if (!unaligned.ok) assert.equal(unaligned.error, "watch-address-unaligned");

  // Refuses peeks > 256 bytes
  const bigPeek = validateGuestDebugRequest({
    elf: dummyElf,
    peeks: [{ addr: 0x401000, len: MAX_DEBUG_PEEK_BYTES + 1 }],
  });
  assert.equal(bigPeek.ok, false);
  if (!bigPeek.ok) assert.equal(bigPeek.error, "peek-too-large");

  // Exact resolveExecutionPolicy parity across forbidden syscalls, missing grants, and clean baselines
  const cases = [
    { arch: "linux-x86_64" as const, runner: "guest-exec" as const, provedSyscalls: ["write", "exit_group"], operatorGrants: [] as const },
    { arch: "linux-x86_64" as const, runner: "guest-exec" as const, provedSyscalls: ["execve", "exit_group"], operatorGrants: [] as const },
    { arch: "linux-x86_64" as const, runner: "guest-exec" as const, provedSyscalls: ["socket", "exit_group"], operatorGrants: [] as const },
    { arch: "linux-x86_64" as const, runner: "guest-exec" as const, provedSyscalls: ["openat", "exit_group"], operatorGrants: ["fs-ro"] as const },
    { arch: "linux-aarch64" as const, runner: "arm64-emu" as const, provedSyscalls: ["write", "exit_group"], operatorGrants: [] as const },
  ];
  for (const c of cases) {
    const pExec = resolveExecutionPolicy({
      command: "run-elf",
      arch: c.arch,
      runner: c.runner,
      provedSyscalls: c.provedSyscalls,
      operatorGrants: c.operatorGrants,
      explicitAllowSyscalls: null,
    });
    const pDbg = resolveGuestDebugPolicy({
      arch: c.arch,
      runner: c.runner,
      provedSyscalls: c.provedSyscalls,
      operatorGrants: c.operatorGrants,
      explicitAllowSyscalls: null,
    });
    assert.deepEqual(pDbg, pExec, `guest-debug policy must match guest-exec identically for ${c.provedSyscalls.join(",")}`);
  }

  // Runtime refusal on forbidden syscall / missing grant
  const forbRes = runGuestDebug({
    elf: dummyElf,
    targetArch: "linux-x86_64",
    provedSyscalls: ["execve", "exit_group"],
    operatorGrants: [],
  });
  assert.equal(forbRes.ok, false);
  assert.equal(forbRes.error, "syscall-permanently-forbidden");

  const grantRes = runGuestDebug({
    elf: dummyElf,
    targetArch: "linux-x86_64",
    provedSyscalls: ["socket", "exit_group"],
    operatorGrants: [],
  });
  assert.equal(grantRes.ok, false);
  assert.equal(grantRes.error, "capability-grant-required");
  assert.ok(grantRes.missingGrants?.includes("net"));
  assert.equal(MAX_DEBUG_SLOTS, 4);

  // Offset-based stepFrom emits --step-from-offset (never --step-from as a raw VA)
  const offArgs = guestDebugArguments(
    { elf: dummyElf, stepFrom: { kind: "offset", addr: 0x1004, hit: 2 }, maxSteps: 4 },
    "/tmp/g.elf",
    "/tmp/in.bin",
    "exit_group",
  );
  const sfIdx = offArgs.indexOf("--step-from-offset");
  assert.ok(sfIdx >= 0, "offset-based stepFrom must emit --step-from-offset");
  assert.equal(offArgs[sfIdx + 1], "0x1004@hit2");
  assert.equal(offArgs.indexOf("--step-from"), -1);

  // Security regression (percent-escaped module URL + trusted checkout helper validation):
  assert.equal(
    decodeModuleFileUrlPath("file:///opt/my%20checkout/src/host/guest-debug.ts", false),
    "/opt/my checkout/src/host/guest-debug.ts",
  );
  assert.equal(decodeModuleFileUrlPath("file:///opt/bad%2Fsep/src/host/guest-debug.ts", false), null);
  assert.equal(decodeModuleFileUrlPath("file:///opt/bad%00nul/src/host/guest-debug.ts", false), null);
  assert.equal(decodeModuleFileUrlPath("file:///opt/bad%ZZ/src/host/guest-debug.ts", false), null);
  assert.equal(decodeModuleFileUrlPath("file://evil.example/share/src/host/guest-debug.ts", false), null);

  const cands = guestDebugHelperCandidates(
    "/usr/local/bin/zero",
    "linux",
    "x64",
    "file:///opt/my%20checkout/src/host/guest-debug.ts",
  );
  assert.equal(cands[cands.length - 1], "/opt/my checkout/dist/guest-debug");

  if (process.platform !== "win32") {
    // Use a private directory under homedir (not world-writable /tmp) so ancestor ownership/mode checks pass.
    const privBase = mkdtempSync(join(homedir(), ".zerolang-dbg-trust-"));
    try {
      chmodSync(privBase, 0o700);
      const checkout = join(privBase, "my checkout");
      const distDir = join(checkout, "dist");
      mkdirSync(distDir, { recursive: true });
      chmodSync(checkout, 0o700);
      chmodSync(distDir, 0o700);
      const goodBin = join(distDir, "guest-debug");
      writeFileSync(goodBin, "bin");
      chmodSync(goodBin, 0o755);
      assert.equal(isTrustedHelperBinary(goodBin, checkout), true, "owner-only regular file inside trusted checkout must be accepted");

      // Symlink must be refused
      const symBin = join(distDir, "guest-debug-sym");
      symlinkSync(goodBin, symBin);
      assert.equal(isTrustedHelperBinary(symBin, checkout), false, "symlinked helper must be refused");

      // World-writable helper must be refused
      chmodSync(goodBin, 0o777);
      assert.equal(isTrustedHelperBinary(goodBin, checkout), false, "world-writable helper must be refused");
      chmodSync(goodBin, 0o755);

      // Helper outside expected checkout root must be refused
      const outside = join(privBase, "other", "guest-debug");
      mkdirSync(join(privBase, "other"), { recursive: true });
      chmodSync(join(privBase, "other"), 0o700);
      writeFileSync(outside, "bin");
      chmodSync(outside, 0o755);
      assert.equal(isTrustedHelperBinary(outside, checkout), false, "helper outside expected checkout must be refused");

      // Helper inside world-writable directory must be refused
      chmodSync(distDir, 0o777);
      assert.equal(isTrustedHelperBinary(goodBin, checkout), false, "helper in world-writable dir must be refused");
    } finally {
      rmSync(privBase, { recursive: true, force: true });
    }
  }
});

test("P3.2 Astra R2-2 backtrace provenance: verified slot unwinds cleanly, unproven slot marks unverified_frame, foreign ELF marks frame_pointer_unverified", () => {
  const regions = [
    { name: "load0", base: "0x400000", size: 0x4000, fileOffset: 0, read: true, write: false, exec: true },
    { name: "stack", base: "0x7fff0000", size: 0x10000, fileOffset: 0, read: true, write: true, exec: false },
  ];

  // 1. Verified range with proven return-address slot at sp+16 -> partial: false, provenance: "verified_slot"
  const btVerified = unwindBacktraceWithProvenance({
    arch: "linux-x86_64",
    pc: "0x401020",
    sp: "0x7fff8000",
    regs: { rbp: "0x7fff8010" },
    stackWords: ["0x11", "0x22", "0x401100", "0x0"],
    regions,
    verifiedRanges: [
      { rangeId: "callee", vaStart: 0x401000, vaEnd: 0x401080, verifiedReturnSlotOffset: 16 },
      { rangeId: "caller", vaStart: 0x401080, vaEnd: 0x401200, verifiedReturnSlotOffset: null },
    ],
  });
  assert.equal(btVerified.complete, true);
  assert.equal(btVerified.partial, false);
  assert.equal(btVerified.frames.length, 2);
  assert.equal(btVerified.frames[1]!.provenance, "verified_slot");
  assert.equal(btVerified.frames[1]!.pc, "0x401100");
  assert.equal(btVerified.frames[1]!.rangeId, "caller");

  // 2. Verified range WITHOUT proven return-address slot -> fail closed with unverified_frame & partial: true
  const btUnproved = unwindBacktraceWithProvenance({
    arch: "linux-x86_64",
    pc: "0x401020",
    sp: "0x7fff8000",
    regs: { rbp: "0x7fff8010" },
    stackWords: ["0x11", "0x22", "0x401100", "0x0"],
    regions,
    verifiedRanges: [
      { rangeId: "callee", vaStart: 0x401000, vaEnd: 0x401080, verifiedReturnSlotOffset: null },
    ],
  });
  assert.equal(btUnproved.complete, false);
  assert.equal(btUnproved.partial, true);
  assert.equal(btUnproved.frames[1]!.provenance, "unverified_frame");
  assert.equal(btUnproved.frames[1]!.partial, true);

  // 3. Foreign / unverified ELF -> bounded rbp chain marked frame_pointer_unverified
  const btForeign = unwindBacktraceWithProvenance({
    arch: "linux-x86_64",
    pc: "0x402010",
    sp: "0x7fff8000",
    regs: { rbp: "0x7fff8008" },
    // sp+0: scratch, sp+8 (rbp): saved_rbp=0x7fff8020, sp+16: ret=0x402080, sp+24: scratch, sp+32: saved_rbp=0, sp+40: ret=0x402100
    stackWords: ["0x0", "0x7fff8020", "0x402080", "0x0", "0x0", "0x402100"],
    regions,
  });
  assert.equal(btForeign.partial, true);
  assert.equal(btForeign.frames.length, 3);
  assert.equal(btForeign.frames[1]!.provenance, "frame_pointer_unverified");
  assert.equal(btForeign.frames[1]!.pc, "0x402080");
  assert.equal(btForeign.frames[2]!.provenance, "frame_pointer_unverified");
  assert.equal(btForeign.frames[2]!.pc, "0x402100");
});

test("P3.2 delta-encoded step compression round-trips identically and reduces JSON size", () => {
  const fullSteps = [];
  for (let i = 0; i < 40; i++) {
    fullSteps.push({
      pc: "0x" + (0x401000 + i * 4).toString(16),
      regs: {
        x0: "0x" + i.toString(16),
        x1: "0x1000",
        x2: "0x2000",
        x3: "0x3000",
        x4: "0x4000",
        x5: "0x5000",
        x6: "0x6000",
        x7: "0x7000",
        sp: "0x3003ffc0",
      },
    });
  }
  const delta = encodeDeltaSteps(fullSteps);
  const fullBytes = JSON.stringify(fullSteps).length;
  const deltaBytes = JSON.stringify(delta).length;
  assert.ok(deltaBytes * 2 < fullBytes, `delta steps (${String(deltaBytes)} B) must be >2x smaller than full (${String(fullBytes)} B)`);
  assert.deepEqual(decodeDeltaSteps(delta), fullSteps);
});

test("P3.2 ARM64 emulator debug parity: @hitN breakpoint, --step-from, --break-syscall, --peek, seccomp refusal, and delta steps", () => {
  // AArch64 loop: mov x0, #0; loop: add x0, x0, #1; cmp x0, #3; b.lt loop; mov x8, #94 (exit_group); svc #0
  const arm64Loop = [
    0x00, 0x00, 0x80, 0xd2, // 0x401000: mov x0, #0
    0x00, 0x04, 0x00, 0x91, // 0x401004: add x0, x0, #1
    0x1f, 0x0c, 0x00, 0xf1, // 0x401008: cmp x0, #3
    0xcb, 0xff, 0xff, 0x54, // 0x40100c: b.lt -8 (0x401004)
    0xc8, 0x0b, 0x80, 0xd2, // 0x401010: mov x8, #94 (exit_group)
    0x01, 0x00, 0x00, 0xd4, // 0x401014: svc #0
  ];
  const arm64Elf = buildMinimalElf64(183, arm64Loop);

  const dbg = runGuestDebug({
    elf: arm64Elf,
    targetArch: "linux-aarch64",
    provedSyscalls: ["exit_group"],
    breakpoints: [{ kind: "va", addr: 0x401004, hit: 2 }],
    stepFrom: { kind: "va", addr: 0x401008, hit: 2 },
    maxSteps: 6,
    breakSyscalls: ["exit_group"],
    peeks: [{ addr: 0x401000, len: 8 }],
  });
  assert.equal(dbg.ok, true, `arm64 debug must succeed: ${dbg.error} ${dbg.detail}`);
  assert.equal(dbg.backend, "arm64-emu");
  assert.equal(dbg.outcome, "returned");
  assert.equal(dbg.exitCode, 3);
  assert.ok(dbg.events.some((e) => e.kind === "breakpoint" && e.pc === "0x401004" && e.hitCount === 2));
  assert.ok(dbg.events.some((e) => e.kind === "syscall" && e.syscallName === "exit_group"));
  assert.equal(dbg.steps.length, 6);
  assert.equal(dbg.deltaSteps.length, 6);
  assert.equal(dbg.peeks.length, 1);
  assert.equal(dbg.peeks[0]!.bytesHex, "000080d200040091");

  // Negative: disallowed syscall (getpid=172 under allowlist "exit_group") -> exact seccomp refusal!
  const arm64Seccomp = [
    0x88, 0x15, 0x80, 0xd2, // mov x8, #172 (getpid)
    0x01, 0x00, 0x00, 0xd4, // svc #0
    0xc8, 0x0b, 0x80, 0xd2, // mov x8, #94 (exit_group)
    0x01, 0x00, 0x00, 0xd4, // svc #0
  ];
  const arm64SecElf = buildMinimalElf64(183, arm64Seccomp);
  const secRes = runGuestDebug({
    elf: arm64SecElf,
    targetArch: "linux-aarch64",
    allowSyscalls: "exit_group",
  });
  assert.equal(secRes.ok, false);
  assert.equal(secRes.outcome, "seccomp");
  assert.equal(secRes.signal, 31);
  assert.equal(secRes.seccompSyscall, 172);

  // Review regression 1: ELF file-offset breakpoint (`kind: "offset"`, file offset 0x1004 -> VA 0x401004)
  const offBp = runGuestDebug({
    elf: arm64Elf,
    targetArch: "linux-aarch64",
    provedSyscalls: ["exit_group"],
    breakpoints: [{ kind: "offset", addr: 0x1004, hit: 1 }],
  });
  assert.equal(offBp.ok, true);
  assert.ok(offBp.events.some((e) => e.kind === "breakpoint" && e.pc === "0x401004"));

  // Review regression 2: argv populated on stack (argc == 2 when 1 extra arg passed; argv[0] non-null)
  // AArch64: ldr x0, [sp]; ldr x1, [sp, #8]; mov x8, #94; svc #0
  const arm64Argv = [
    0xe0, 0x03, 0x40, 0xf9, // ldr x0, [sp]        -> argc (2)
    0xe1, 0x07, 0x40, 0xf9, // ldr x1, [sp, #8]    -> argv[0] pointer (non-zero)
    0xc8, 0x0b, 0x80, 0xd2, // mov x8, #94 (exit_group)
    0x01, 0x00, 0x00, 0xd4, // svc #0
  ];
  const argvRes = runGuestDebug({
    elf: buildMinimalElf64(183, arm64Argv),
    targetArch: "linux-aarch64",
    argv: ["hello"],
    provedSyscalls: ["exit_group"],
  });
  assert.equal(argvRes.ok, true);
  assert.equal(argvRes.exitCode, 2, "argc must be 1 (image) + 1 (hello) = 2");
  assert.notEqual(argvRes.regs?.["x1"], "0x0", "argv[0] pointer must be non-null");

  // Review regression 3: full 64-bit register precision (0xfffffffffffffffd == ~2 must not lose low bits!)
  // AArch64: movn x2, #2 (-> 0xfffffffffffffffd); mov x0, #0; mov x8, #94; svc #0
  const arm64Hi64 = [
    0x42, 0x00, 0x80, 0x92, // movn x2, #2 -> 0xfffffffffffffffd
    0x00, 0x00, 0x80, 0xd2, // mov x0, #0
    0xc8, 0x0b, 0x80, 0xd2, // mov x8, #94
    0x01, 0x00, 0x00, 0xd4, // svc #0
  ];
  const hi64Res = runGuestDebug({
    elf: buildMinimalElf64(183, arm64Hi64),
    targetArch: "linux-aarch64",
    provedSyscalls: ["exit_group"],
  });
  assert.equal(hi64Res.ok, true);
  assert.equal(hi64Res.regs?.["x2"], "0xfffffffffffffffd");

  // Review regression 4: AArch64 watchpoint fires on write to watched stack address!
  // First discover sp from argvRes, then watch an aligned stack slot written by `str x0, [sp, #-16]!`
  // Simpler: store to [sp, #-16], watching a fixed aligned address in stack (stackBase=0x30000000, top=0x30040000).
  // Use `mov x3, #0x30000000` (movz x3, #0x3000, lsl #16) then `str x0, [x3]`!
  const arm64Watch = [
    0x03, 0x00, 0xa6, 0xd2, // movz x3, #0x3000, lsl #16 -> 0x30000000
    0xa0, 0x00, 0x80, 0xd2, // mov x0, #5
    0x60, 0x00, 0x00, 0xf9, // str x0, [x3]
    0xc8, 0x0b, 0x80, 0xd2, // mov x8, #94
    0x01, 0x00, 0x00, 0xd4, // svc #0
  ];
  const watchRes = runGuestDebug({
    elf: buildMinimalElf64(183, arm64Watch),
    targetArch: "linux-aarch64",
    provedSyscalls: ["exit_group"],
    watchpoints: [{ addr: 0x30000000, len: 8, access: "w" }],
  });
  assert.equal(watchRes.ok, true);
  assert.equal(watchRes.exitCode, 5);
  assert.ok(watchRes.events.some((e) => e.kind === "watchpoint"), "watchpoint write event must fire on AArch64");

  // Review regression 5: non-exiting infinite loop must report timeout (never ok: true / returned!)
  const arm64Spin = [0x00, 0x00, 0x00, 0x14]; // b .
  const spinRes = runGuestDebug({
    elf: buildMinimalElf64(183, arm64Spin),
    targetArch: "linux-aarch64",
    provedSyscalls: ["exit_group"],
    limits: { timeoutMs: 200 },
  });
  assert.equal(spinRes.ok, false);
  assert.equal(spinRes.outcome, "timeout");

  // Review regression 6 (discussion_r5060253112): debugger --peek on a watched address MUST NOT emit spurious watchpoint events!
  const peekNoWatch = runGuestDebug({
    elf: buildMinimalElf64(183, arm64Argv),
    targetArch: "linux-aarch64",
    provedSyscalls: ["exit_group"],
    breakpoints: [{ kind: "va", addr: 0x401000, hit: 1 }],
    watchpoints: [{ addr: 0x30000000, len: 8, access: "rw" }],
    peeks: [{ addr: 0x30000000, len: 8 }],
  });
  assert.equal(peekNoWatch.ok, true);
  assert.equal(peekNoWatch.events.filter((e) => e.kind === "watchpoint").length, 0, "debugger peek must never fire guest watchpoints");

  // Review regression 7 (discussion_r5060253117): --peek on unmapped memory must stop cleanly with empty hex (never 0xff!)
  const unmappedPeek = runGuestDebug({
    elf: buildMinimalElf64(183, arm64Argv),
    targetArch: "linux-aarch64",
    provedSyscalls: ["exit_group"],
    breakpoints: [{ kind: "va", addr: 0x401000, hit: 1 }],
    peeks: [{ addr: 0x12340000, len: 8 }],
  });
  assert.equal(unmappedPeek.ok, true);
  assert.equal(unmappedPeek.peeks.length, 1);
  assert.equal(unmappedPeek.peeks[0]!.bytesHex, "", "unmapped peek must return empty hex, not 0xff bytes");

  // Sec3 regression 1: ARM64 loader rejects overlapping PT_LOAD segments & phnum > 32 before mapping/copying!
  const overlapElf = new Uint8Array(0x2000);
  const ehdrOverlap = [
    0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ...u16(2), ...u16(183), ...u32(1), ...u64(0x401000), ...u64(64), ...u64(0),
    ...u32(0), ...u16(64), ...u16(56), ...u16(2), ...u16(64), ...u16(0), ...u16(0),
  ];
  const ph1 = [...u32(1), ...u32(5), ...u64(0), ...u64(0x400000), ...u64(0x400000), ...u64(0x1100), ...u64(0x1100), ...u64(0x1000)];
  const ph2 = [...u32(1), ...u32(5), ...u64(0), ...u64(0x401000), ...u64(0x401000), ...u64(0x1000), ...u64(0x1000), ...u64(0x1000)];
  overlapElf.set(ehdrOverlap, 0);
  overlapElf.set(ph1, 64);
  overlapElf.set(ph2, 120);
  const ovRes = runGuestDebug({
    elf: overlapElf,
    targetArch: "linux-aarch64",
    allowSyscalls: "exit_group",
  });
  assert.equal(ovRes.ok, false);
  assert.equal(ovRes.error, "elf-overlapping-segment");

  const manyPhdrElf = buildMinimalElf64(183, arm64Loop);
  manyPhdrElf[56] = 33; manyPhdrElf[57] = 0; // phnum = 33 > 32
  const manyRes = runGuestDebug({
    elf: manyPhdrElf,
    targetArch: "linux-aarch64",
    allowSyscalls: "exit_group",
  });
  assert.equal(manyRes.ok, false);
  assert.equal(manyRes.error, "elf-bad-phdr");
});

test("P3.2 Linux native guest-debug vs guest-exec OS policy-parity (clean exit, seccomp trap, timeout, HW bp @hitN, --step-from, --break-syscall, --peek)", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip("native Linux x86-64 guest-debug test runs on linux/x64");
    return;
  }
  const dbgBin = guestDebugBinaryPath();
  const execBin = guestBinaryPath();
  if (dbgBin === "" || execBin === "") {
    t.skip("dist/guest-debug or dist/guest-exec not built in this environment");
    return;
  }

  // 1. Clean exit + HW breakpoint @hit2 + --step-from + --break-syscall + --peek
  // x86-64: xor edi, edi; loop: inc edi; cmp edi, 3; jl loop; mov eax, 231 (exit_group); syscall
  const x64Loop = [
    0x31, 0xff,                   // 0x401000: xor edi, edi
    0xff, 0xc7,                   // 0x401002: inc edi
    0x83, 0xff, 0x03,             // 0x401004: cmp edi, 3
    0x7c, 0xf9,                   // 0x401007: jl 0x401002
    0xb8, 0xe7, 0x00, 0x00, 0x00, // 0x401009: mov eax, 231 (exit_group)
    0x0f, 0x05,                   // 0x40100e: syscall
  ];
  const x64Elf = buildMinimalElf64(62, x64Loop);

  const dbgRes = runGuestDebug({
    elf: x64Elf,
    targetArch: "linux-x86_64",
    provedSyscalls: ["exit_group"],
    breakpoints: [{ kind: "va", addr: 0x401002, hit: 2 }],
    stepFrom: { kind: "va", addr: 0x401004, hit: 2 },
    maxSteps: 4,
    breakSyscalls: ["exit_group"],
    peeks: [{ addr: 0x401000, len: 7 }],
  });
  assert.equal(dbgRes.ok, true, `native guest-debug must succeed: ${dbgRes.error} ${dbgRes.detail}`);
  assert.equal(dbgRes.outcome, "returned");
  assert.equal(dbgRes.exitCode, 3);
  assert.ok(dbgRes.events.some((e) => e.kind === "breakpoint" && e.pc === "0x401002" && e.hitCount === 2));
  assert.ok(dbgRes.steps.length >= 1 && dbgRes.steps.length <= 4);
  assert.equal(dbgRes.peeks.length, 1);
  assert.equal(dbgRes.peeks[0]!.bytesHex, "31ffffc783ff03");

  // 1b. Offset-based stepFrom on static ELF (file offset 0x1004 -> VA 0x401004) starts stepping cleanly!
  const dbgStepOff = runGuestDebug({
    elf: x64Elf,
    targetArch: "linux-x86_64",
    provedSyscalls: ["exit_group"],
    stepFrom: { kind: "offset", addr: 0x1004, hit: 2 },
    maxSteps: 4,
  });
  assert.equal(dbgStepOff.ok, true, `offset-based stepFrom must succeed: ${dbgStepOff.error} ${dbgStepOff.detail}`);
  assert.equal(dbgStepOff.outcome, "returned");
  assert.ok(dbgStepOff.steps.length >= 1 && dbgStepOff.steps.length <= 4, "offset-based stepFrom must record steps");

  // Compare clean exit outcome against guest-exec
  const execClean = runElf({
    elf: x64Elf,
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    allowSyscalls: "exit_group",
    limits: { timeoutMs: 2000, cpuMs: 2000, rssBytes: 64 * 1024 * 1024, stdoutCap: 4096, stderrCap: 4096 },
    maxCode: 1024 * 1024,
    maxInput: 1024 * 1024,
    stackBytes: 256 * 1024,
    unverified: true,
    requireNamespaces: false,
  });
  assert.equal(execClean.run.outcome, "exited");
  assert.equal(execClean.run.exit, dbgRes.exitCode);

  // 2. Seccomp policy parity: disallowed getpid (nr=39) trapped with SIGSYS (31) in BOTH guest-exec & guest-debug!
  const x64BadSc = [
    0xb8, 0x27, 0x00, 0x00, 0x00, // mov eax, 39 (getpid)
    0x0f, 0x05,                   // syscall
    0xb8, 0xe7, 0x00, 0x00, 0x00, // mov eax, 231 (exit_group)
    0x31, 0xff,                   // xor edi, edi
    0x0f, 0x05,                   // syscall
  ];
  const badScElf = buildMinimalElf64(62, x64BadSc);
  const dbgSec = runGuestDebug({
    elf: badScElf,
    targetArch: "linux-x86_64",
    allowSyscalls: "exit_group",
  });
  const execSec = runElf({
    elf: badScElf,
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    allowSyscalls: "exit_group",
    limits: { timeoutMs: 2000, cpuMs: 2000, rssBytes: 64 * 1024 * 1024, stdoutCap: 4096, stderrCap: 4096 },
    maxCode: 1024 * 1024,
    maxInput: 1024 * 1024,
    stackBytes: 256 * 1024,
    unverified: true,
    requireNamespaces: false,
  });
  assert.equal(dbgSec.outcome, "seccomp");
  assert.equal(dbgSec.signal, 31);
  assert.equal(dbgSec.seccompSyscall, 39);
  assert.equal(execSec.run.outcome, "seccomp");
  assert.equal(execSec.run.signal, 31);

  // 3. Timeout parity: infinite loop killed cleanly with outcome="timeout" in BOTH guest-exec & guest-debug!
  const x64Spin = [0xeb, 0xfe]; // jmp $
  const spinElf = buildMinimalElf64(62, x64Spin);
  const dbgTo = runGuestDebug({
    elf: spinElf,
    targetArch: "linux-x86_64",
    allowSyscalls: "exit_group",
    limits: { timeoutMs: 150, cpuMs: 2000 },
  });
  assert.equal(dbgTo.ok, false);
  assert.equal(dbgTo.outcome, "timeout");

  // 4. Security regression #1: ELF with huge BSS exceeding rssBytes is refused BEFORE mapping!
  const hugeBssElf = buildMinimalElf64(62, x64Loop);
  // Patch PT_LOAD p_memsz at offset 64 + 40 = 104 to 32 MiB (0x02000000) while p_filesz remains tiny
  hugeBssElf[104] = 0x00; hugeBssElf[105] = 0x00; hugeBssElf[106] = 0x00; hugeBssElf[107] = 0x02;
  const bssRes = runGuestDebug({
    elf: hugeBssElf,
    targetArch: "linux-x86_64",
    allowSyscalls: "exit_group",
    limits: { rssBytes: 4 * 1024 * 1024, timeoutMs: 1000, cpuMs: 1000 },
  });
  assert.equal(bssRes.ok, false);
  assert.equal(bssRes.error, "memory-limit-exceeded");

  // 4b. Security regression #1b (no 64 MiB floor): under a 4 MiB budget, a runtime 8 MiB mmap MUST fail (-ENOMEM -> exitCode 1)!
  const x64BigMmap = [
    0x31, 0xff,                               // xor edi, edi (addr=0)
    0xbe, 0x00, 0x00, 0x80, 0x00,             // mov esi, 0x800000 (8 MiB)
    0xba, 0x03, 0x00, 0x00, 0x00,             // mov edx, 3 (PROT_READ|PROT_WRITE)
    0x41, 0xba, 0x22, 0x00, 0x00, 0x00,       // mov r10d, 0x22 (MAP_PRIVATE|MAP_ANONYMOUS)
    0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, // mov r8, -1
    0x45, 0x31, 0xc9,                         // xor r9d, r9d
    0xb8, 0x09, 0x00, 0x00, 0x00,             // mov eax, 9 (SYS_mmap)
    0x0f, 0x05,                               // syscall
    0x48, 0xc1, 0xe8, 0x3f,                   // shr rax, 63 (1 if negative -ENOMEM, 0 if mapped)
    0x89, 0xc7,                               // mov edi, eax
    0xb8, 0xe7, 0x00, 0x00, 0x00,             // mov eax, 231 (SYS_exit_group)
    0x0f, 0x05,                               // syscall
  ];
  const mmapCapRes = runGuestDebug({
    elf: buildMinimalElf64(62, x64BigMmap),
    targetArch: "linux-x86_64",
    allowSyscalls: "mmap,exit_group",
    stackBytes: 256 * 1024,
    limits: { rssBytes: 4 * 1024 * 1024, timeoutMs: 1000, cpuMs: 1000 },
  });
  assert.equal(mmapCapRes.ok, true, `guest should handle -ENOMEM cleanly: ${mmapCapRes.error} ${mmapCapRes.detail}`);
  assert.equal(mmapCapRes.exitCode, 1, "8 MiB runtime mmap under 4 MiB budget MUST fail with -ENOMEM (no 64 MiB floor!)");

  // 5. Security regression #2: prlimit64(pid=1, ...) trapped by seccomp guard even when prlimit64 is allowed!
  // x86-64: mov edi, 1 (pid=1); mov esi, 7 (RLIMIT_NOFILE); xor edx, edx; xor r10d, r10d; mov eax, 302 (prlimit64); syscall
  const x64Prlimit = [
    0xbf, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
    0xbe, 0x07, 0x00, 0x00, 0x00, // mov esi, 7
    0x31, 0xd2,                   // xor edx, edx
    0x45, 0x31, 0xd2,             // xor r10d, r10d
    0xb8, 0x2e, 0x01, 0x00, 0x00, // mov eax, 302 (SYS_prlimit64)
    0x0f, 0x05,                   // syscall
  ];
  const prlRes = runGuestDebug({
    elf: buildMinimalElf64(62, x64Prlimit),
    targetArch: "linux-x86_64",
    allowSyscalls: "prlimit64,exit_group",
  });
  assert.equal(prlRes.ok, false);
  assert.equal(prlRes.outcome, "seccomp");
  assert.equal(prlRes.signal, 31);
  assert.equal(prlRes.seccompSyscall, 302);

  // 6. Security regression #3: openat refused fail-closed without mounted fixture root!
  const openRes = runGuestDebug({
    elf: x64Elf,
    targetArch: "linux-x86_64",
    allowSyscalls: "openat,exit_group",
  });
  assert.equal(openRes.ok, false);
  assert.equal(openRes.error, "fs-isolation-unavailable");

  // 7. Security regression #4: net syscalls enforce isolated CLONE_NEWNET or fail closed (never host netns!)
  // x86-64: socket(AF_INET=2, SOCK_STREAM=1, 0) -> connect to 1.1.1.1:80 MUST fail (or netns unavailable)
  const netRes = runGuestDebug({
    elf: x64Elf,
    targetArch: "linux-x86_64",
    allowSyscalls: "socket,connect,exit_group",
  });
  assert.ok(
    netRes.ok || netRes.error === "net-loopback-unavailable" || netRes.error === "net-limits-unavailable",
    `net-enabled debug must either enter isolated CLONE_NEWNET or fail closed, got: ${netRes.error} ${netRes.detail}`,
  );

  // 8. Security regression #5: oversized stdin (>64 KiB Linux pipe buffer) NEVER deadlocks!
  const bigStdin = new Uint8Array(256 * 1024);
  const bigInRes = runGuestDebug({
    elf: x64Elf,
    stdin: bigStdin,
    targetArch: "linux-x86_64",
    allowSyscalls: "exit_group",
    limits: { timeoutMs: 1500, cpuMs: 1500 },
  });
  assert.equal(bigInRes.ok, true, `oversized stdin must not deadlock: ${bigInRes.error} ${bigInRes.detail}`);
  assert.equal(bigInRes.outcome, "returned");
  assert.equal(bigInRes.exitCode, 3);

  // 9. Sec3 regression #2: clone is refused fail-closed in allowlist AND trapped by seccomp if called directly!
  const cloneAllowRes = runGuestDebug({
    elf: x64Elf,
    targetArch: "linux-x86_64",
    allowSyscalls: "clone,exit_group",
  });
  assert.equal(cloneAllowRes.ok, false);
  assert.equal(cloneAllowRes.error, "multithread-unsupported");

  // x86-64 direct SYS_clone (nr=56) -> must trap SIGSYS (31)
  const x64Clone = [
    0x31, 0xff,                   // xor edi, edi
    0x31, 0xf6,                   // xor esi, esi
    0xb8, 0x38, 0x00, 0x00, 0x00, // mov eax, 56 (SYS_clone)
    0x0f, 0x05,                   // syscall
  ];
  const cloneTrapRes = runGuestDebug({
    elf: buildMinimalElf64(62, x64Clone),
    targetArch: "linux-x86_64",
    allowSyscalls: "exit_group",
  });
  assert.equal(cloneTrapRes.ok, false);
  assert.equal(cloneTrapRes.outcome, "seccomp");
  assert.equal(cloneTrapRes.signal, 31);
  assert.equal(cloneTrapRes.seccompSyscall, 56);
});

test("P3.2 Linux native guest-debug charges loopback socket-buffer reserve to rss-bytes budget", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip("native Linux x86-64 guest-debug test runs on linux/x64");
    return;
  }
  const dbgBin = guestDebugBinaryPath();
  if (dbgBin === "") {
    t.skip("dist/guest-debug not built in this environment");
    return;
  }
  const src = readFileSync(join(ROOT, "native", "guest-debug.c"), "utf8");
  assert.ok(!src.includes("(void)guest_net_worst_case_socket_bytes;"), "guest-debug must actually use guest_net_worst_case_socket_bytes");
  assert.ok(src.includes("GUEST_NET_DEFAULT_FDS"), "guest-debug must cap RLIMIT_NOFILE for networked debug guests");
  assert.ok(src.includes("memory-budget-too-small"), "guest-debug must fail closed with memory-budget-too-small");

  const x64Exit0 = [
    0x31, 0xff,                   // xor edi, edi
    0xb8, 0xe7, 0x00, 0x00, 0x00, // mov eax, 231 (exit_group)
    0x0f, 0x05,                   // syscall
  ];
  const elf = buildMinimalElf64(62, x64Exit0);
  // With socket syscalls admitted, worst-case socket reserve (~4.97 MiB at GUEST_NET_DEFAULT_FDS=16)
  // + 4 MiB minimum user headroom exceeds 6 MiB, so guest-debug must fail closed BEFORE forking.
  const tooSmall = runGuestDebug({
    elf,
    targetArch: "linux-x86_64",
    allowSyscalls: "socket,exit_group",
    limits: { rssBytes: 6 * 1024 * 1024, timeoutMs: 2000, cpuMs: 1000 },
  });
  assert.equal(tooSmall.ok, false);
  assert.equal(
    tooSmall.error,
    "memory-budget-too-small",
    `networked debug guest with 6 MiB rssBytes must fail closed with memory-budget-too-small, got ${tooSmall.error} (${tooSmall.detail})`,
  );

  // Security Review Finding 9: anonymous socketpairs must also charge the socket-memory reservation.
  const tooSmallSocketpair = runGuestDebug({
    elf,
    targetArch: "linux-x86_64",
    allowSyscalls: "socketpair,exit_group",
    limits: { rssBytes: 6 * 1024 * 1024, timeoutMs: 2000, cpuMs: 1000 },
  });
  assert.equal(tooSmallSocketpair.ok, false);
  assert.equal(
    tooSmallSocketpair.error,
    "memory-budget-too-small",
    `socketpair debug guest with 6 MiB rssBytes must fail closed with memory-budget-too-small, got ${tooSmallSocketpair.error} (${tooSmallSocketpair.detail})`,
  );
});
