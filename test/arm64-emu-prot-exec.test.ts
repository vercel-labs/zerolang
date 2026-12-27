/**
 * Built-in AArch64 emulator W^X / PROT_EXEC and MAP_FIXED security regressions,
 * plus frozen legacy OS runner syscall baseline assertions.
 *
 * All AArch64 instruction sequences in this file are hand-authored hex bytes copied
 * verbatim into the static ELF64 test container (`test/emu/arm64-fixture.ts`).
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";

import { runArm64ElfEmu } from "../src/arm64/emu/index.ts";
import { DEFAULT_SYSCALLS } from "../src/host/guest-exec.ts";
import { deriveAllowedSyscalls } from "../src/verify/syscalls.ts";
import { arm64Elf } from "./emu/arm64-fixture.ts";
import { runCli } from "./harness.ts";

let scratch: string = "";

before(() => {
  scratch = mkdtempSync(join(tmpdir(), "zerolang-arm64-prot-exec-"));
});

after(() => {
  if (scratch !== "") {
    rmSync(scratch, { recursive: true, force: true });
  }
});

const EMU_LIMITS = {
  timeoutMs: 2000,
  cpuMs: 1000,
  rssBytes: 16 * 1024 * 1024,
  stdoutCap: 4096,
  stderrCap: 4096,
};

/**
 * `mmap(NULL, 4096, PROT_READ|PROT_WRITE=3, MAP_PRIVATE|MAP_ANONYMOUS=0x22, -1, 0)`
 * -> store byte 42 at `[base]` -> `mprotect(base, 4096, PROT_READ=1)`
 * -> load byte from `[base]` -> `exit_group(42)`
 */
const MMAP_RW_MPROTECT_R_EXIT_42: string =
  "000080d2 010082d2 620080d2 430480d2 04008092 050080d2 c81b80d2 010000d4 " +
  "e90300aa 4a058052 2a010039 " +
  "e00309aa 010082d2 220080d2 481c80d2 010000d4 " +
  "20014039 c80b80d2 010000d4";

/** `mmap(NULL, 4096, PROT_EXEC=4, MAP_PRIVATE|MAP_ANONYMOUS=0x22, -1, 0)` ; `exit_group(0)` */
const MMAP_PROT_EXEC_4: string =
  "000080d2 010082d2 820080d2 430480d2 04008092 050080d2 c81b80d2 010000d4 000080d2 c80b80d2 010000d4";

/** `mmap(NULL, 4096, PROT_READ|PROT_EXEC=5, MAP_PRIVATE|MAP_ANONYMOUS=0x22, -1, 0)` ; `exit_group(0)` */
const MMAP_PROT_RX_5: string =
  "000080d2 010082d2 a20080d2 430480d2 04008092 050080d2 c81b80d2 010000d4 000080d2 c80b80d2 010000d4";

/** `mmap(NULL, 4096, PROT_WRITE|PROT_EXEC=6, MAP_PRIVATE|MAP_ANONYMOUS=0x22, -1, 0)` ; `exit_group(0)` */
const MMAP_PROT_WX_6: string =
  "000080d2 010082d2 c20080d2 430480d2 04008092 050080d2 c81b80d2 010000d4 000080d2 c80b80d2 010000d4";

/** `mmap(NULL, 4096, PROT_READ|PROT_WRITE|PROT_EXEC=7, MAP_PRIVATE|MAP_ANONYMOUS=0x22, -1, 0)` ; `exit_group(0)` */
const MMAP_PROT_RWX_7: string =
  "000080d2 010082d2 e20080d2 430480d2 04008092 050080d2 c81b80d2 010000d4 000080d2 c80b80d2 010000d4";

/** `mmap(NULL, 0, PROT_EXEC=4, MAP_PRIVATE|MAP_ANONYMOUS=0x22, -1, 0)` ; `exit_group(0)` */
const MMAP_ZERO_LEN_PROT_EXEC: string =
  "000080d2 010080d2 820080d2 430480d2 04008092 050080d2 c81b80d2 010000d4 000080d2 c80b80d2 010000d4";

/**
 * `mmap(NULL, 4096, PROT_READ|PROT_WRITE=3, MAP_PRIVATE|MAP_ANONYMOUS=0x22, -1, 0)`
 * -> write a `ret` instruction -> `mprotect(base, 4096, PROT_READ|PROT_EXEC=5)` -> `exit_group(0)`
 */
const MMAP_RW_THEN_MPROTECT_RX: string =
  "000080d2 010082d2 620080d2 430480d2 04008092 050080d2 c81b80d2 010000d4 " +
  "e90300aa 4a058052 2a010039 " +
  "e00309aa 010082d2 a20080d2 481c80d2 010000d4 " +
  "000080d2 c80b80d2 010000d4";

/** `mmap(0x44000000, 4096, RW, MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED=0x32, -1, 0)` -> store 42 -> load -> `exit_group(42)` */
const MAP_FIXED_UNMAPPED_OK: string =
  "0080a8d2 010082d2 620080d2 430680d2 04008092 050080d2 c81b80d2 010000d4 " +
  "e90300aa 4a058052 2a010039 20014039 c80b80d2 010000d4";

/** `mmap(0x401000 (.text), 4096, RW, MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED=0x32, -1, 0)` ; `exit_group(ret)` */
const MAP_FIXED_OVER_TEXT: string =
  "000082d2 0008a0f2 010082d2 620080d2 430680d2 04008092 050080d2 c81b80d2 010000d4 c80b80d2 010000d4";

/** `mmap(0x3ff000 (segment-guard), 4096, RW, MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED=0x32, -1, 0)` ; `exit_group(ret)` */
const MAP_FIXED_OVER_SEGMENT_GUARD: string =
  "00009ed2 e007a0f2 010082d2 620080d2 430680d2 04008092 050080d2 c81b80d2 010000d4 c80b80d2 010000d4";

/** `mmap(0x2ffff000 (stack-guard), 4096, RW, MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED=0x32, -1, 0)` ; `exit_group(ret)` */
const MAP_FIXED_OVER_STACK_GUARD: string =
  "00009ed2 e0ffa5f2 010082d2 620080d2 430680d2 04008092 050080d2 c81b80d2 010000d4 c80b80d2 010000d4";

function runEmuElf(codeHex: string, allowSyscalls: string = "elf-static") {
  return runArm64ElfEmu({
    elf: arm64Elf({ codeHex }),
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    allowSyscalls,
    limits: EMU_LIMITS,
    maxCode: 0x10000,
    maxInput: 4096,
    stackBytes: 65536,
    requireNamespaces: false,
  });
}

test("ARM64 emulator positive: anonymous RW mmap followed by PROT_READ mprotect succeeds", () => {
  const res = runEmuElf(MMAP_RW_MPROTECT_R_EXIT_42);
  assert.equal(res.error, "", res.detail);
  assert.equal(res.run.outcome, "exited");
  assert.equal(res.run.exit, 42);
});

test("ARM64 emulator negative: any PROT_EXEC mmap traps with seccomp / SIGSYS under both elf-static and custom allowlists", () => {
  const cases: readonly [string, string][] = [
    ["PROT_EXEC (4)", MMAP_PROT_EXEC_4],
    ["PROT_READ|PROT_EXEC (5)", MMAP_PROT_RX_5],
    ["PROT_WRITE|PROT_EXEC (6)", MMAP_PROT_WX_6],
    ["PROT_READ|PROT_WRITE|PROT_EXEC (7)", MMAP_PROT_RWX_7],
    ["length=0 with PROT_EXEC (4)", MMAP_ZERO_LEN_PROT_EXEC],
  ];
  for (const allow of ["elf-static", "mmap,exit_group"]) {
    for (const [label, hex] of cases) {
      const res = runEmuElf(hex, allow);
      assert.equal(res.error, "", `${label} (${allow}): ${res.detail}`);
      assert.equal(res.run.outcome, "seccomp", `${label} (${allow}) must trap with seccomp`);
      assert.equal(res.run.signal, 31, `${label} (${allow}) must report signal 31`);
      assert.equal(res.run.signalName, "SIGSYS", `${label} (${allow}) must report SIGSYS`);
    }
  }
});

test("ARM64 emulator negative: mmap(RW) -> write -> mprotect(PROT_READ|PROT_EXEC) traps with seccomp / SIGSYS", () => {
  for (const allow of ["elf-static", "mmap,mprotect,exit_group"]) {
    const res = runEmuElf(MMAP_RW_THEN_MPROTECT_RX, allow);
    assert.equal(res.error, "", `${allow}: ${res.detail}`);
    assert.equal(res.run.outcome, "seccomp", `mprotect(RX) under ${allow} must trap with seccomp`);
    assert.equal(res.run.signal, 31);
    assert.equal(res.run.signalName, "SIGSYS");
  }
});

test("ARM64 emulator MAP_FIXED: unmapped anonymous page succeeds; verified .text, segment-guard, and stack-guard return -EPERM", () => {
  const okRes = runEmuElf(MAP_FIXED_UNMAPPED_OK);
  assert.equal(okRes.error, "", okRes.detail);
  assert.equal(okRes.run.outcome, "exited");
  assert.equal(okRes.run.exit, 42);

  for (const [label, hex] of [
    ["verified .text (0x401000)", MAP_FIXED_OVER_TEXT],
    ["segment-guard (0x3ff000)", MAP_FIXED_OVER_SEGMENT_GUARD],
    ["stack-guard (0x2ffff000)", MAP_FIXED_OVER_STACK_GUARD],
  ] as const) {
    const refused = runEmuElf(hex);
    assert.equal(refused.error, "", `${label}: ${refused.detail}`);
    assert.equal(refused.run.outcome, "exited", `${label} must return -EPERM cleanly`);
    assert.equal(refused.run.exit, 255, `${label} must return -EPERM (-1 & 0xff = 255)`);
  }
});

test("CLI parity: zero run-elf on AArch64 enforces PROT_EXEC SIGSYS and MAP_FIXED refusal under both Node and dist/zero", () => {
  const rxPath = join(scratch, "cli-mmap-rx.elf");
  const fixedTextPath = join(scratch, "cli-fixed-text.elf");
  const okPath = join(scratch, "cli-mmap-ok.elf");
  writeFileSync(rxPath, arm64Elf({ codeHex: MMAP_PROT_RX_5 }));
  writeFileSync(fixedTextPath, arm64Elf({ codeHex: MAP_FIXED_OVER_TEXT }));
  writeFileSync(okPath, arm64Elf({ codeHex: MMAP_RW_MPROTECT_R_EXIT_42 }));

  const rRx = runCli(["run-elf", "--unverified", "--elf", rxPath, "--json"]);
  assert.equal(rRx.status, 1, rRx.stdout + rRx.stderr);
  const jRx = JSON.parse(rRx.stdout) as { outcome: string; signal: number; signalName: string };
  assert.equal(jRx.outcome, "seccomp");
  assert.equal(jRx.signal, 31);
  assert.equal(jRx.signalName, "SIGSYS");

  const rFixed = runCli(["run-elf", "--unverified", "--elf", fixedTextPath, "--json"]);
  assert.equal(rFixed.status, 0, rFixed.stdout + rFixed.stderr);
  const jFixed = JSON.parse(rFixed.stdout) as { outcome: string; exit: number };
  assert.equal(jFixed.outcome, "exited");
  assert.equal(jFixed.exit, 255);

  const rOk = runCli(["run-elf", "--unverified", "--elf", okPath, "--json", "--no-compact"]);
  assert.equal(rOk.status, 0, rOk.stdout + rOk.stderr);
  const jOk = JSON.parse(rOk.stdout) as { outcome: string; exit: number; syscalls: { declared: string[] } };
  assert.equal(jOk.outcome, "exited");
  assert.equal(jOk.exit, 42);
  // Frozen legacy baseline: default run-elf profile remains elf-static (27 arm64 names; x86-64 adds dup2 & arch_prctl = 29).
  assert.equal(DEFAULT_SYSCALLS, "elf-static");
  assert.equal(jOk.syscalls.declared.length, 27);
});

test("frozen legacy OS baselines: deriveAllowedSyscalls retains closed safe ceiling and excludes socket/execve", () => {
  const derived = deriveAllowedSyscalls([
    {
      span_id: "env",
      span_kind: "envelope",
      file_offset: 0x1000,
      bytes_hex: "0f 05",
      encoding: "syscall",
      allowed: true,
      side_effect_class: null,
    },
    {
      span_id: "net_site",
      span_kind: "authored",
      file_offset: 0x1010,
      bytes_hex: "0f 05",
      encoding: "syscall",
      allowed: true,
      side_effect_class: null,
      syscall_number: 41,
      syscall_name: "socket",
    },
    {
      span_id: "exec_site",
      span_kind: "authored",
      file_offset: 0x1020,
      bytes_hex: "0f 05",
      encoding: "syscall",
      allowed: true,
      side_effect_class: null,
      syscall_number: 59,
      syscall_name: "execve",
    },
  ]);
  assert.deepEqual(derived, ["read", "write", "exit_group", "rt_sigreturn"]);
});
