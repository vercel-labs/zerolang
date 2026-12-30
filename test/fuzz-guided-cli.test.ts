import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { parseFuzzArgs } from "../src/host/cli.ts";
import { elfImage } from "./elf-fixture.ts";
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
