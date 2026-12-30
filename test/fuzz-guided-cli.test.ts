import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { parseFuzzArgs } from "../src/host/cli.ts";
import { elfImage } from "./elf-fixture.ts";
import { arm64Elf } from "./emu/arm64-fixture.ts";
import { runCli } from "./harness.ts";

/**
 * Clean ELF program: reads up to 64 bytes from stdin and exits 0.
 *   0: xor eax, eax          31 c0
 *   2: xor edi, edi          31 ff
 *   4: mov esi, 0x402000     be 00 20 40 00
 *   9: mov edx, 64           ba 40 00 00 00
 *  14: syscall               0f 05
 *  16: mov eax, 231          b8 e7 00 00 00
 *  21: xor edi, edi          31 ff
 *  23: syscall               0f 05
 */
const CLEAN_READ_EXIT_HEX = "31c031ffbe00204000ba400000000f05b8e700000031ff0f05";

/**
 * Branching crash ELF program: reads up to 64 bytes from stdin, and faults on a write to
 * read-only code (0x401000) when byte 0 equals 0x41 ('A').
 *   0: xor eax, eax                  31 c0
 *   2: xor edi, edi                  31 ff
 *   4: mov esi, 0x402000             be 00 20 40 00
 *   9: mov edx, 64                   ba 40 00 00 00
 *  14: syscall                       0f 05
 *  16: cmp byte [0x402000], 0x41     80 3c 25 00 20 40 00 41
 *  24: jne +8                        75 08
 *  26: mov byte [0x401000], 0        c6 04 25 00 10 40 00 00
 *  34: mov eax, 231                  b8 e7 00 00 00
 *  39: xor edi, edi                  31 ff
 *  41: syscall                       0f 05
 */
const CRASH_ON_A_HEX =
  "31c031ffbe00204000ba400000000f05" +
  "803c250020400041" +
  "7508" +
  "c604250010400000" +
  "b8e7000000" +
  "31ff" +
  "0f05";

test("parseFuzzArgs validates --guided and --canary-bytes fail-closed", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-fuzz-guided-args-"));
  try {
    const elfPath = join(work, "clean.elf");
    writeFileSync(elfPath, elfImage({ codeHex: CLEAN_READ_EXIT_HEX, dataHex: "00".repeat(64), dataWrite: true }));

    const okRes = parseFuzzArgs(["fuzz", "--elf", elfPath, "--guided", "--canary-bytes", "24"]);
    assert.ok(okRes.options !== null, okRes.detail);
    assert.equal(okRes.options.guided, true);
    assert.equal(okRes.options.canaryBytes, 24);

    // Negative: --canary-bytes without --guided exits 2.
    const noGuided = parseFuzzArgs(["fuzz", "--elf", elfPath, "--canary-bytes", "16"]);
    assert.equal(noGuided.options, null);
    assert.equal(noGuided.status, 2);

    // Negative: out-of-range --canary-bytes exits 2.
    const tooSmall = parseFuzzArgs(["fuzz", "--elf", elfPath, "--guided", "--canary-bytes", "4"]);
    assert.equal(tooSmall.options, null);
    assert.equal(tooSmall.status, 2);

    const tooLarge = parseFuzzArgs(["fuzz", "--elf", elfPath, "--guided", "--canary-bytes", "128"]);
    assert.equal(tooLarge.options, null);
    assert.equal(tooLarge.status, 2);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("CLI: zero fuzz --guided runs coverage-guided fuzzing deterministically and catches crashing ELF inputs", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip("native Linux x86-64 guest-exec required");
    return;
  }
  const work = mkdtempSync(join(tmpdir(), "zerolang-fuzz-guided-cli-"));
  try {
    const cleanElf = join(work, "clean.elf");
    writeFileSync(cleanElf, elfImage({ codeHex: CLEAN_READ_EXIT_HEX, dataHex: "00".repeat(64), dataWrite: true }));

    // 1. Positive: clean ELF passes guided fuzzing deterministically with edge discovery.
    const argsClean = [
      "fuzz", "--elf", cleanElf, "--guided", "--canary-bytes", "16",
      "--iterations", "10", "--seed", "7", "--allow-no-namespaces",
    ];
    const r1 = runCli(argsClean);
    assert.equal(r1.status, 0, r1.stdout + r1.stderr);
    const j1 = JSON.parse(r1.stdout) as {
      ok: boolean;
      crashes: number;
      guided?: {
        enabled: boolean;
        corpusSize: number;
        uniqueEdges: number;
        canaryBytes: number;
        canaryViolationCount: number;
      };
    };
    assert.equal(j1.ok, true);
    assert.equal(j1.crashes, 0);
    assert.equal(j1.guided?.enabled, true);
    assert.equal(j1.guided?.canaryBytes, 16);
    assert.equal(j1.guided?.canaryViolationCount, 0);
    assert.ok((j1.guided?.uniqueEdges ?? 0) >= 1, "guided fuzzing must record discovered coverage edges");
    assert.ok((j1.guided?.corpusSize ?? 0) >= 1, "guided fuzzing must populate corpus");

    const r2 = runCli(argsClean);
    assert.equal(r2.status, 0, r2.stdout + r2.stderr);
    const j2 = JSON.parse(r2.stdout) as typeof j1;
    assert.deepEqual(j2.guided, j1.guided, "same seed must reproduce guided coverage milestones identically");

    // 2. Negative: crashing ELF is caught by guided fuzzing with exit 1 and shrunk input.
    const crashElf = join(work, "crash.elf");
    writeFileSync(crashElf, elfImage({ codeHex: CRASH_ON_A_HEX, dataHex: "00".repeat(64), dataWrite: true }));
    const seedFile = join(work, "seed.bin");
    writeFileSync(seedFile, Buffer.from([0x40])); // 1 byte off from 0x41 -> deterministic byte sweep hits 0x41!

    const rCrash = runCli([
      "fuzz", "--elf", crashElf, "--guided", "--stdin-seed", seedFile,
      "--iterations", "80", "--seed", "1", "--allow-no-namespaces",
    ]);
    assert.equal(rCrash.status, 1, rCrash.stdout + rCrash.stderr);
    const jCrash = JSON.parse(rCrash.stdout) as {
      ok: boolean;
      crashes: number;
      faults: Array<{ input: string; offset: number | null }>;
      guided?: { enabled: boolean; uniqueEdges: number };
    };
    assert.equal(jCrash.ok, false);
    assert.ok(jCrash.crashes >= 1, "guided fuzzing must catch the 0x41 fault");
    assert.equal(jCrash.guided?.enabled, true);
    assert.ok(jCrash.faults[0]?.input.startsWith("41"), `expected shrunk fault input starting with 41, got ${jCrash.faults[0]?.input}`);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("CLI: zero fuzz --guided collects AArch64 emulator instruction and branch coverage across distinct paths", () => {
  // Hand-authored A64 program: reads up to 64 bytes from stdin into [sp..sp+64), branches on
  // len == 0 (`cbz x0`) and byte 0 == 0x42 (`cmp w1, #0x42; b.ne`), faulting at `ldr x2, [x2]` on 'B'.
  const ARM64_CRASH_ON_B =
    "ff0301d1" + // 00: sub sp, sp, #64
    "000080d2" + // 04: movz x0, #0
    "e1030091" + // 08: add x1, sp, #0
    "020880d2" + // 0c: movz x2, #64
    "e80780d2" + // 10: movz x8, #63 (read)
    "010000d4" + // 14: svc #0
    "c00000b4" + // 18: cbz x0, +24 (to 0x30)
    "e1034039" + // 1c: ldrb w1, [sp]
    "3f080171" + // 20: cmp w1, #0x42
    "61000054" + // 24: b.ne +12 (to 0x30)
    "020080d2" + // 28: movz x2, #0
    "420040f9" + // 2c: ldr x2, [x2]
    "000080d2" + // 30: movz x0, #0
    "c80b80d2" + // 34: movz x8, #94 (exit_group)
    "010000d4";  // 38: svc #0
  const work = mkdtempSync(join(tmpdir(), "zerolang-fuzz-guided-arm64-"));
  try {
    const elfPath = join(work, "arm64-branch.elf");
    writeFileSync(elfPath, arm64Elf({ codeHex: ARM64_CRASH_ON_B }));

    // Empty seed hits cbz-taken path; mutated non-empty inputs hit cbz-not-taken + b.ne-taken path
    // (multiple edgeGrowthMilestones + > 10 real AArch64 instruction/branch edges even without crashing).
    const rGuided = runCli([
      "fuzz", "--elf", elfPath, "--guided", "--iterations", "12", "--seed", "7",
    ]);
    assert.ok(rGuided.status === 0 || rGuided.status === 1, rGuided.stdout + rGuided.stderr);
    const jGuided = JSON.parse(rGuided.stdout) as {
      guided?: {
        enabled: boolean;
        corpusSize: number;
        uniqueEdges: number;
        edgeGrowthMilestones: Array<{ iteration: number; uniqueEdges: number }>;
      };
    };
    assert.equal(jGuided.guided?.enabled, true);
    assert.ok(
      (jGuided.guided?.uniqueEdges ?? 0) >= 10,
      `expected >= 10 AArch64 emulator instruction/branch edges, got ${String(jGuided.guided?.uniqueEdges)}`,
    );
    assert.ok(
      (jGuided.guided?.edgeGrowthMilestones.length ?? 0) >= 2,
      `expected >= 2 coverage growth milestones across empty vs non-empty AArch64 paths, got ${JSON.stringify(jGuided.guided?.edgeGrowthMilestones)}`,
    );
    assert.ok(
      (jGuided.guided?.corpusSize ?? 0) >= 2,
      `expected distinct AArch64 paths to grow corpus beyond initial seed, got ${String(jGuided.guided?.corpusSize)}`,
    );
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("CLI: zero fuzz --guided catches non-faulting guest buffer overflow via in-guest RW segment canaries (x86-64 and AArch64)", () => {
  // Hand-authored x86-64 ELF: reads up to 64 bytes into 64-byte RW segment at 0x402000..0x402040,
  // then when rax != 0 writes 0xde to 0x402040 (1 byte past declared p_memsz, still in the same
  // 4096-byte writable page so no SIGSEGV occurs) and exits 0.
  const SILENT_OVERFLOW_X64_HEX =
    "31c031ffbe00204000ba400000000f05" +
    "4885c07408" +
    "c6042540204000de" +
    "b8e700000031ff0f05";

  // Hand-authored AArch64 ELF: same non-faulting 1-byte overflow past 64-byte RW segment at 0x402040.
  const SILENT_OVERFLOW_ARM64_HEX =
    "000080d2" + // movz x0, #0
    "010084d2" + // movz x1, #0x2000
    "0108a0f2" + // movk x1, #0x40, lsl #16 -> x1 = 0x402000
    "020880d2" + // movz x2, #64
    "e80780d2" + // movz x8, #63 (read)
    "010000d4" + // svc #0
    "600000b4" + // cbz x0, +12
    "c31b8052" + // movz w3, #0xde
    "23000139" + // strb w3, [x1, #64] -> 0x402040 (non-faulting 1-byte overflow)
    "000080d2" + // movz x0, #0
    "c80b80d2" + // movz x8, #94 (exit_group)
    "010000d4";  // svc #0

  const work = mkdtempSync(join(tmpdir(), "zerolang-fuzz-guided-canary-"));
  try {
    // 1. AArch64 emulator path (runs on every platform).
    const armElf = join(work, "silent-overflow-arm64.elf");
    writeFileSync(armElf, arm64Elf({ codeHex: SILENT_OVERFLOW_ARM64_HEX, dataHex: "00".repeat(64), dataWrite: true }));
    const armBlind = runCli(["fuzz", "--elf", armElf, "--iterations", "4", "--seed", "3"]);
    assert.equal(armBlind.status, 0, "without --guided, non-faulting sub-page overflow exits 0");

    const armGuided = runCli(["fuzz", "--elf", armElf, "--guided", "--canary-bytes", "16", "--iterations", "6", "--seed", "3"]);
    assert.equal(armGuided.status, 1, armGuided.stdout + armGuided.stderr);
    const jArm = JSON.parse(armGuided.stdout) as {
      ok: boolean;
      code: string;
      faults: Array<{ faultClass: string | null }>;
      guided?: { canaryViolationCount: number; canaryBytes: number };
    };
    assert.equal(jArm.ok, false);
    assert.equal(jArm.code, "fuzz-canary-violation");
    assert.ok((jArm.guided?.canaryViolationCount ?? 0) >= 1, "AArch64 guided canary must catch non-faulting overflow");
    assert.equal(jArm.faults[0]?.faultClass, "canary-overflow");

    // 2. Native Linux x86-64 guest-exec path.
    if (process.platform === "linux" && process.arch === "x64") {
      const x64Elf = join(work, "silent-overflow-x64.elf");
      writeFileSync(x64Elf, elfImage({ codeHex: SILENT_OVERFLOW_X64_HEX, dataHex: "00".repeat(64), dataWrite: true }));
      const x64Blind = runCli(["fuzz", "--elf", x64Elf, "--iterations", "4", "--seed", "3", "--allow-no-namespaces"]);
      assert.equal(x64Blind.status, 0, "without --guided, non-faulting sub-page overflow exits 0");

      const x64Guided = runCli([
        "fuzz", "--elf", x64Elf, "--guided", "--canary-bytes", "16", "--iterations", "6", "--seed", "3", "--allow-no-namespaces",
      ]);
      assert.equal(x64Guided.status, 1, x64Guided.stdout + x64Guided.stderr);
      const jX64 = JSON.parse(x64Guided.stdout) as typeof jArm;
      assert.equal(jX64.ok, false);
      assert.equal(jX64.code, "fuzz-canary-violation");
      assert.ok((jX64.guided?.canaryViolationCount ?? 0) >= 1, "x86-64 guest-exec canary must catch non-faulting overflow");
      assert.equal(jX64.faults[0]?.faultClass, "canary-overflow");

      // 3. Multithreaded Linux x86-64 regression: worker thread exits cleanly via SYS_exit(0)
      //    BEFORE the surviving main thread overwrites the tail canary at 0x402080 without
      //    faulting. Canaries MUST be re-verified when the surviving/leader thread exits.
      const MT_POST_WORKER_OVERFLOW_X64_HEX =
        "31c031ffbe10204000ba100000000f05" +
        "b838000000bf000d0100be7020400031d24531d24531c00f05" +
        "4885c07516" +
        "c704250020400001000000b83c00000031ff0f059090" +
        "f390833c25002040000074f4" +
        "b900100000f390ffc975fa" +
        "c6042580204000de" +
        "b8e700000031ff0f05";
      const mtElf = join(work, "mt-post-worker-overflow-x64.elf");
      writeFileSync(
        mtElf,
        elfImage({ codeHex: MT_POST_WORKER_OVERFLOW_X64_HEX, dataHex: "00".repeat(128), dataWrite: true }),
      );
      const mtBlind = runCli([
        "fuzz", "--elf", mtElf, "--allow-syscalls", "read,write,clone,exit,exit_group",
        "--iterations", "3", "--seed", "1", "--allow-no-namespaces",
      ]);
      assert.equal(mtBlind.status, 0, `without --guided, multithreaded non-faulting overflow exits 0: ${mtBlind.stdout}${mtBlind.stderr}`);

      const mtGuided = runCli([
        "fuzz", "--elf", mtElf, "--guided", "--canary-bytes", "16",
        "--allow-syscalls", "read,write,clone,exit,exit_group",
        "--iterations", "3", "--seed", "1", "--allow-no-namespaces",
      ]);
      assert.equal(mtGuided.status, 1, mtGuided.stdout + mtGuided.stderr);
      const jMt = JSON.parse(mtGuided.stdout) as typeof jArm;
      assert.equal(jMt.ok, false);
      assert.equal(jMt.code, "fuzz-canary-violation");
      assert.ok(
        (jMt.guided?.canaryViolationCount ?? 0) >= 1,
        "multithreaded guest-exec must catch canary overflow occurring after an earlier worker exited cleanly",
      );
      assert.equal(jMt.faults[0]?.faultClass, "canary-overflow");
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
