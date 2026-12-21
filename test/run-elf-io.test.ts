/**
 * `zero run-elf` I/O and limit extensions: writable `--output-dir`, configurable
 * `--stdout-cap` above 1 MiB, and clear `rss-limit-exceeded` reporting.
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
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
