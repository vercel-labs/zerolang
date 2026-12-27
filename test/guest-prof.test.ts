/**
 * P3.4 companion profiling helper (`native/guest-prof.c`, `src/host/guest-prof.ts`,
 * `zero profile --elf`, and `arm64-emu` PC sampling) tests with OS policy-parity and
 * full isolation security regressions.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  MAX_PROF_SAMPLES,
  MAX_SAMPLE_HZ,
  MIN_SAMPLE_HZ,
  aggregateHotIps,
  guestProfBinaryPath,
  resolveGuestProfPolicy,
  runGuestProf,
  validateGuestProfRequest,
} from "../src/host/guest-prof.ts";
import { resolveExecutionPolicy } from "../src/verify/syscall-catalog.ts";

const ROOT = join(import.meta.dirname, "..");

function u16(v: number): number[] { return [v & 0xff, (v >>> 8) & 0xff]; }
function u32(v: number): number[] { return [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff]; }
function u64(lo: number, hi: number = 0): number[] { return [...u32(lo), ...u32(hi)]; }

function buildMinimalElf64(machine: 62 | 183, code: readonly number[]): Uint8Array {
  const vaddr = 0x400000;
  const codeOff = 0x1000;
  const entry = vaddr + codeOff;
  const total = codeOff + Math.max(code.length, 64);
  const out = new Uint8Array(total);
  const ehdr = [
    0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ...u16(2), ...u16(machine), ...u32(1), ...u64(entry), ...u64(64), ...u64(0),
    ...u32(0), ...u16(64), ...u16(56), ...u16(1), ...u16(64), ...u16(0), ...u16(0),
  ];
  const phdr = [
    ...u32(1), ...u32(5), ...u64(0), ...u64(vaddr), ...u64(vaddr), ...u64(total), ...u64(total), ...u64(0x1000),
  ];
  out.set(ehdr, 0);
  out.set(phdr, 64);
  out.set(code, codeOff);
  return out;
}

test("P3.4 security audit: native/guest-prof.c enforces all OS isolation boundaries and ZERO PTRACE_POKETEXT", () => {
  const src = readFileSync(join(ROOT, "native", "guest-prof.c"), "utf8");
  const tsSrc = readFileSync(join(ROOT, "src", "host", "guest-prof.ts"), "utf8");
  assert.ok(src.includes('#include "guest-arch.h"'));
  assert.ok(src.includes('#include "guest-seccomp-guards.h"'));
  assert.ok(src.includes('#include "guest-landlock.h"'));
  assert.ok(src.includes('#include "guest-net.h"'));
  assert.ok(src.includes("attr.exclude_kernel = 1;"));
  assert.ok(src.includes("attr.exclude_hv = 1;"));
  assert.ok(!/ptrace\s*\(\s*PTRACE_POKETEXT/.test(src));
  assert.ok(!/ptrace\s*\(\s*PTRACE_POKEDATA/.test(src));
  assert.ok(src.indexOf("setrlimit(RLIMIT_AS") < src.indexOf("map_elf_in_child(elf_buf"));
  assert.ok(src.includes("read_self_vm_bytes"));
  assert.ok(!src.includes("rss_bytes < (64ULL * 1024 * 1024)"));
  assert.ok(src.includes("install_strict_landlock_deny_all"));
  assert.ok(src.includes("fs-isolation-unavailable"));
  assert.ok(src.includes("multithread-unsupported") && !src.includes('{"clone", SYS_clone}'));
  assert.ok(src.includes("memcpy(&priv_meta, shared, sizeof priv_meta)"));
  assert.ok(src.includes("fcntl(in_pipe[1], F_SETFL, O_NONBLOCK)"));
  assert.ok(src.includes("guest_net_worst_case_socket_bytes(GUEST_NET_DEFAULT_FDS)"), "net profiling must deduct kernel socket kmem reserve from RLIMIT_AS budget");
  assert.ok(tsSrc.includes("timeout: launcherTimeoutMs"));
  assert.ok(tsSrc.includes("elf-overlapping-segment"));
});

test("P3.4 preflight validation and exact resolveExecutionPolicy parity", () => {
  const dummyElf = buildMinimalElf64(62, [0xb8, 0xe7, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05]);

  assert.equal(validateGuestProfRequest({ elf: dummyElf, sampleHz: MIN_SAMPLE_HZ - 1 }).ok, false);
  assert.equal(validateGuestProfRequest({ elf: dummyElf, sampleHz: MAX_SAMPLE_HZ + 1 }).ok, false);
  assert.equal(validateGuestProfRequest({ elf: dummyElf, maxSamples: MAX_PROF_SAMPLES + 1 }).ok, false);

  const cases = [
    { arch: "linux-x86_64" as const, runner: "guest-exec" as const, provedSyscalls: ["write", "exit_group"], operatorGrants: [] as const },
    { arch: "linux-x86_64" as const, runner: "guest-exec" as const, provedSyscalls: ["execve", "exit_group"], operatorGrants: [] as const },
    { arch: "linux-x86_64" as const, runner: "guest-exec" as const, provedSyscalls: ["socket", "exit_group"], operatorGrants: [] as const },
    { arch: "linux-aarch64" as const, runner: "arm64-emu" as const, provedSyscalls: ["exit_group"], operatorGrants: [] as const },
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
    const pProf = resolveGuestProfPolicy({
      arch: c.arch,
      runner: c.runner,
      provedSyscalls: c.provedSyscalls,
      operatorGrants: c.operatorGrants,
      explicitAllowSyscalls: null,
    });
    assert.deepEqual(pProf, pExec);
  }

  const forb = runGuestProf({ elf: dummyElf, targetArch: "linux-x86_64", provedSyscalls: ["execve"], operatorGrants: [] });
  assert.equal(forb.ok, false);
  assert.equal(forb.error, "syscall-permanently-forbidden");

  const grant = runGuestProf({ elf: dummyElf, targetArch: "linux-x86_64", provedSyscalls: ["socket"], operatorGrants: [] });
  assert.equal(grant.ok, false);
  assert.equal(grant.error, "capability-grant-required");
});

test("P3.4 ARM64 emulator PC sampling + zero profile --elf CLI + hex attribution + overlapping PT_LOAD & seccomp refusals", () => {
  const arm64Hot = [
    0x80, 0x0c, 0x80, 0xd2, // 0x401000: mov x0, #100
    0x00, 0x04, 0x00, 0xd1, // 0x401004: sub x0, x0, #1
    0xe0, 0xff, 0xff, 0xb5, // 0x401008: cbnz x0, -4 (0x401004)
    0xc8, 0x0b, 0x80, 0xd2, // 0x40100c: mov x8, #94 (exit_group)
    0x01, 0x00, 0x00, 0xd4, // 0x401010: svc #0
  ];
  const elf = buildMinimalElf64(183, arm64Hot);

  const prof = runGuestProf({ elf, targetArch: "linux-aarch64", provedSyscalls: ["exit_group"], sampleEvery: 4 });
  assert.equal(prof.ok, true, `${prof.error} ${prof.detail}`);
  assert.equal(prof.backend, "arm64-emu");
  assert.equal(prof.pmuMode, "emu-pc-sample");
  assert.equal(prof.exitCode, 0);
  assert.ok(prof.counters.instructions >= 200);
  assert.ok(prof.samples.length >= 40);
  const hot = aggregateHotIps(prof.samples, 5);
  assert.ok(hot.some((h) => h.ip === "0x401004" || h.ip === "0x401008"));

  const dir = mkdtempSync(join(tmpdir(), "zerolang-p34-cli-"));
  try {
    const elfPath = join(dir, "hot.elf");
    const hexPath = join(dir, "hot.hex");
    writeFileSync(elfPath, elf);
    writeFileSync(
      hexPath,
      [
        "0000: 80 0c 80 d2 ; entry: mov x0, #100",
        "0004: 00 04 00 d1 ; hot_loop: sub x0, x0, #1",
        "0008: e0 ff ff b5 ; cbnz x0, hot_loop",
        "000c: c8 0b 80 d2 ; done: mov x8, #94",
        "0010: 01 00 00 d4 ; svc #0",
      ].join("\n") + "\n",
    );
    const cli = spawnSync(
      process.execPath,
      [join(ROOT, "src", "cli.ts"), "profile", "--elf", elfPath, "--file", hexPath, "--allow-syscalls", "exit_group", "--sample-every", "4"],
      { encoding: "utf8" },
    );
    assert.equal(cli.status, 0, cli.stdout + cli.stderr);
    const body = JSON.parse(cli.stdout) as {
      ok: boolean;
      code: string;
      sampleCount: number;
      mapped: { hotRanges: { rangeId: string; samples: number }[] };
    };
    assert.equal(body.ok, true);
    assert.equal(body.code, "elf-profiled");
    assert.ok(body.sampleCount >= 40);
    assert.equal(body.mapped.hotRanges[0]!.rangeId, "hot_loop");

    // Regression (discussion_r5060933576): profile --elf forwards --stdin-hex to the guest!
    // AArch64: sub sp, sp, #16; mov x0, #0 (fd 0); mov x1, sp; mov x2, #4; mov x8, #63 (read); svc #0; mov x8, #94 (exit_group); svc #0
    const readStdinArm64 = [
      0xff, 0x43, 0x00, 0xd1, // sub sp, sp, #16
      0x00, 0x00, 0x80, 0xd2, // mov x0, #0
      0xe1, 0x03, 0x00, 0x91, // mov x1, sp
      0x82, 0x00, 0x80, 0xd2, // mov x2, #4
      0xe8, 0x07, 0x80, 0xd2, // mov x8, #63 (read)
      0x01, 0x00, 0x00, 0xd4, // svc #0 (x0 = bytes read)
      0xc8, 0x0b, 0x80, 0xd2, // mov x8, #94 (exit_group)
      0x01, 0x00, 0x00, 0xd4, // svc #0
    ];
    const stdinElfPath = join(dir, "stdin.elf");
    writeFileSync(stdinElfPath, buildMinimalElf64(183, readStdinArm64));
    const stdinCli = spawnSync(
      process.execPath,
      [join(ROOT, "src", "cli.ts"), "profile", "--elf", stdinElfPath, "--allow-syscalls", "read,exit_group", "--stdin-hex", "616263"],
      { encoding: "utf8" },
    );
    assert.equal(stdinCli.status, 0, stdinCli.stdout + stdinCli.stderr);
    const stdinBody = JSON.parse(stdinCli.stdout) as { ok: boolean; exitCode: number };
    assert.equal(stdinBody.ok, true);
    assert.equal(stdinBody.exitCode, 3, "profile --elf must forward --stdin-hex (3 bytes read)");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  // Negative: overlapping PT_LOAD segments refused fail-closed
  const overlapElf = new Uint8Array(0x2000);
  overlapElf.set([
    0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ...u16(2), ...u16(183), ...u32(1), ...u64(0x401000), ...u64(64), ...u64(0),
    ...u32(0), ...u16(64), ...u16(56), ...u16(2), ...u16(64), ...u16(0), ...u16(0),
  ], 0);
  overlapElf.set([...u32(1), ...u32(5), ...u64(0), ...u64(0x400000), ...u64(0x400000), ...u64(0x1100), ...u64(0x1100), ...u64(0x1000)], 64);
  overlapElf.set([...u32(1), ...u32(5), ...u64(0), ...u64(0x401000), ...u64(0x401000), ...u64(0x1000), ...u64(0x1000), ...u64(0x1000)], 120);
  const ovRes = runGuestProf({ elf: overlapElf, targetArch: "linux-aarch64", allowSyscalls: "exit_group" });
  assert.equal(ovRes.ok, false);
  assert.equal(ovRes.error, "elf-overlapping-segment");

  // Negative: disallowed getpid (172) -> seccomp refusal
  const secElf = buildMinimalElf64(183, [0x88, 0x15, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4]);
  const secRes = runGuestProf({ elf: secElf, targetArch: "linux-aarch64", allowSyscalls: "exit_group" });
  assert.equal(secRes.ok, false);
  assert.equal(secRes.outcome, "seccomp");
  assert.equal(secRes.signal, 31);
  assert.equal(secRes.seccompSyscall, 172);
});

test("P3.4 Linux native guest-prof smoke and security isolation parity (clone, openat, huge BSS, 4 MiB RLIMIT_AS, oversized stdin)", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip("native Linux x86-64 guest-prof test runs on linux/x64");
    return;
  }
  if (guestProfBinaryPath() === "") {
    t.skip("dist/guest-prof not built in this environment");
    return;
  }
  const x64Loop = [
    0xb9, 0x40, 0x4b, 0x4c, 0x00,
    0xff, 0xc9,
    0x75, 0xfc,
    0xb8, 0xe7, 0x00, 0x00, 0x00,
    0x31, 0xff,
    0x0f, 0x05,
  ];
  const elf = buildMinimalElf64(62, x64Loop);
  const res = runGuestProf({ elf, targetArch: "linux-x86_64", provedSyscalls: ["exit_group"], sampleHz: 500 });
  assert.equal(res.ok, true, `${res.error} ${res.detail}`);
  assert.equal(res.outcome, "returned");
  assert.equal(res.exitCode, 0);
  assert.ok(res.elapsedNs > 0);

  // Refusals: clone & openat
  assert.equal(runGuestProf({ elf, targetArch: "linux-x86_64", allowSyscalls: "clone,exit_group" }).error, "multithread-unsupported");
  assert.equal(runGuestProf({ elf, targetArch: "linux-x86_64", allowSyscalls: "openat,exit_group" }).error, "fs-isolation-unavailable");

  // Huge BSS refused before mapping
  const hugeBss = buildMinimalElf64(62, x64Loop);
  hugeBss[104] = 0x00; hugeBss[105] = 0x00; hugeBss[106] = 0x00; hugeBss[107] = 0x02;
  assert.equal(
    runGuestProf({ elf: hugeBss, targetArch: "linux-x86_64", allowSyscalls: "exit_group", limits: { rssBytes: 4 * 1024 * 1024 } }).error,
    "memory-limit-exceeded",
  );

  // Oversized stdin (>64 KiB) never deadlocks
  const bigIn = runGuestProf({ elf, stdin: new Uint8Array(256 * 1024), targetArch: "linux-x86_64", allowSyscalls: "exit_group" });
  assert.equal(bigIn.ok, true);

  // Regression (discussion_r5060933578): --arg places first argument at argv[1] with argc == 2 (argv[0] = "image")!
  // x86-64: mov edi, dword [rsp] (argc); mov eax, 231 (exit_group); syscall
  const argcElf = buildMinimalElf64(62, [0x8b, 0x3c, 0x24, 0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05]);
  const argcRes = runGuestProf({ elf: argcElf, argv: ["first-arg"], targetArch: "linux-x86_64", allowSyscalls: "exit_group" });
  assert.equal(argcRes.ok, true);
  assert.equal(argcRes.exitCode, 2, "passing 1 --arg must yield argc == 2 with argv[0] = image and argv[1] = first-arg");

  // Security regression #4: net-enabled profiling deducts socket kmem reserve and rejects too-small rssBytes!
  const netSmallRes = runGuestProf({
    elf,
    targetArch: "linux-x86_64",
    allowSyscalls: "socket,exit_group",
    limits: { rssBytes: 2 * 1024 * 1024 },
  });
  assert.equal(netSmallRes.ok, false);
  assert.ok(
    netSmallRes.error === "memory-limit-exceeded" ||
      netSmallRes.error === "net-loopback-unavailable" ||
      netSmallRes.error === "net-limits-unavailable",
    `net-enabled small budget must fail closed, got: ${netSmallRes.error}`,
  );
});

test("security review: native guest-prof counts anonymous socketpairs in socket-memory reservation", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip("native Linux x86-64 guest-prof test runs on linux/x64");
    return;
  }
  const profBin = guestProfBinaryPath();
  if (profBin === "") {
    t.skip("dist/guest-prof not built in this environment");
    return;
  }
  const x64Exit0 = [0x31, 0xff, 0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05];
  const elf = buildMinimalElf64(62, x64Exit0);
  const spSmallRes = runGuestProf({
    elf,
    targetArch: "linux-x86_64",
    allowSyscalls: "socketpair,exit_group",
    limits: { rssBytes: 6 * 1024 * 1024, timeoutMs: 2000, cpuMs: 1000 },
  });
  assert.equal(spSmallRes.ok, false);
  assert.equal(
    spSmallRes.error,
    "memory-limit-exceeded",
    `socketpair native profiler guest with 6 MiB rssBytes must fail closed with memory-limit-exceeded, got: ${spSmallRes.error} (${spSmallRes.detail})`,
  );
});

test("security review: AArch64 emulator profiling enforces configured cpuMs ceiling like x86-64", () => {
  // Finite AArch64 loop: movz x0, #0x1e, lsl #16 (~1.97M iters, ~3.93M insns < MAX_INSNS);
  // subs x0, x0, #1; b.ne -4; movz x8, #94 (exit_group); svc #0
  const arm64Spin = [
    0xc0, 0x03, 0xa0, 0xd2, // movz x0, #0x1e, lsl #16
    0x00, 0x04, 0x00, 0xf1, // subs x0, x0, #1
    0xe1, 0xff, 0xff, 0x54, // b.ne -4
    0xc8, 0x0b, 0x80, 0xd2, // movz x8, #94 (exit_group)
    0x01, 0x00, 0x00, 0xd4, // svc #0
  ];
  const elf = buildMinimalElf64(183, arm64Spin);

  // Tight CPU budget (5 ms) with generous wall timeout (30 s): must stop with outcome "timeout" and SIGXCPU (24).
  const cpuHit = runGuestProf({
    elf,
    targetArch: "linux-aarch64",
    allowSyscalls: "exit_group",
    limits: { timeoutMs: 30_000, cpuMs: 5 },
    sampleEvery: 64,
  });
  assert.equal(cpuHit.ok, false, "AArch64 profiling must enforce cpuMs ceiling");
  assert.equal(cpuHit.outcome, "timeout");
  assert.equal(cpuHit.signal, 24, "AArch64 CPU-time expiry should report SIGXCPU (24) matching x86-64");

  // Positive control: generous cpuMs allows the same loop to complete normally.
  const cpuOk = runGuestProf({
    elf,
    targetArch: "linux-aarch64",
    allowSyscalls: "exit_group",
    limits: { timeoutMs: 30_000, cpuMs: 10_000 },
    sampleEvery: 1024,
  });
  assert.equal(cpuOk.ok, true, `expected finite loop to finish within generous cpuMs: ${cpuOk.error} ${cpuOk.detail}`);
  assert.equal(cpuOk.outcome, "returned");

  // Regression (PR #1110 review): wall time exceeding cpuMs while CPU usage stays below cpuMs and
  // wall time stays below timeoutMs must NOT trigger a premature memory-limit failure in EmuMemory.
  const exit0Elf = buildMinimalElf64(183, [
    0xc8, 0x0b, 0x80, 0xd2, // movz x8, #94 (exit_group)
    0x00, 0x00, 0x80, 0xd2, // movz x0, #0
    0x01, 0x00, 0x00, 0xd4, // svc #0
  ]);
  const realDateNow = Date.now;
  let nowCalls = 0;
  const baseNow = realDateNow();
  Date.now = () => {
    nowCalls += 1;
    // First call captures startMs; subsequent calls simulate 50 ms of wall preemption (> cpuMs=20, < timeoutMs=5000).
    return nowCalls === 1 ? baseNow : baseNow + 50;
  };
  let wallPastCpuRes;
  try {
    wallPastCpuRes = runGuestProf({
      elf: exit0Elf,
      targetArch: "linux-aarch64",
      allowSyscalls: "exit_group",
      limits: { timeoutMs: 5000, cpuMs: 20 },
    });
  } finally {
    Date.now = realDateNow;
  }
  assert.equal(
    wallPastCpuRes.ok,
    true,
    `wall time past cpuMs with low CPU usage must not fail before timeoutMs: ${wallPastCpuRes.error} (${wallPastCpuRes.detail})`,
  );
  assert.equal(wallPastCpuRes.outcome, "returned");
  assert.equal(wallPastCpuRes.exitCode, 0);
});
