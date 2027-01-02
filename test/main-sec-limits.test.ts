import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, statSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { EmuMemory, PERM_R, PERM_W } from "../src/arm64/emu/memory.ts";
import { runArm64LeafEmu } from "../src/arm64/emu/runner.ts";
import { Arm64Cpu } from "../src/arm64/emu/state.ts";
import { Arm64SyscallEnv, parseDeclaredArm64Syscalls } from "../src/arm64/emu/syscall.ts";
import { analyzeHexText } from "../src/hex-index/analyze.ts";
import { searchHexText } from "../src/hex-index/search-cmd.ts";
import { evaluateCasesJson, parseAndValidateSpec } from "../src/experimental/prove/index.ts";
import { formatSource } from "../src/fmt/format.ts";
import { DEFAULT_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { lintSource } from "../src/lint/lint.ts";
import { diagnosticsFor } from "../src/lsp/handlers.ts";
import { verifyStructure } from "../src/verify/bounds.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { verifyElf } from "../src/verify/elf.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { LEAF_PROFILE, profileById } from "../src/verify/isa-profile.ts";
import { verifyProject } from "../src/verify/project-verify.ts";
import { parseHexWithMap } from "../src/verify/source-map.ts";
import { MAX_TRACKED_SPILL_SLOTS } from "../src/verify/stack-slots.ts";

function makeTempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function setReg(cpu: Arm64Cpu, r: number, v: number): void {
  cpu.xLo[r] = v >>> 0;
  cpu.xHi[r] = v < 0 ? 0xffffffff : Math.floor(v / 4294967296) >>> 0;
}

function invokeArm64Syscall(
  env: Arm64SyscallEnv,
  cpu: Arm64Cpu,
  mem: EmuMemory,
  nr: number,
  a0: number,
  a1: number = 0,
  a2: number = 0,
  a3: number = 0,
): number {
  setReg(cpu, 8, nr);
  setReg(cpu, 0, a0);
  setReg(cpu, 1, a1);
  setReg(cpu, 2, a2);
  setReg(cpu, 3, a3);
  env.handleSyscall(cpu, mem);
  return cpu.getRegLo(0, false) | 0;
}

test("limits 1: arm64 emulator O_APPEND writes cannot bypass the 64 MiB file cap via lseek(0)", () => {
  const outDir = makeTempDir("zero-lim-append-");
  try {
    const filePath = join(outDir, "big.bin");
    writeFileSync(filePath, Buffer.alloc(0));
    const cap = 64 * 1024 * 1024;
    truncateSync(filePath, cap - 1);

    const parsed = parseDeclaredArm64Syscalls("elf-static");
    assert.equal(parsed.ok, true);
    if (!parsed.ok) return;
    const env = new Arm64SyscallEnv(parsed.numbers, new Uint8Array(0), 65536, 65536, null, outDir);
    const cpu = new Arm64Cpu();
    const mem = new EmuMemory(4 * 1024 * 1024);
    const bufAddr = 0x20000;
    assert.equal(mem.mapPages(bufAddr, 4096, PERM_R | PERM_W, true), true);

    const pathBytes = new TextEncoder().encode("/output/big.bin\0");
    assert.equal(mem.writeGuestBytes(bufAddr, pathBytes, pathBytes.length), true);
    const dataAddr = bufAddr + 64;
    const payload = new Uint8Array(16).fill(0x41);
    assert.equal(mem.writeGuestBytes(dataAddr, payload, payload.length), true);

    // openat(AT_FDCWD=-100, "/output/big.bin", O_WRONLY|O_APPEND=0x401, 0644)
    const fd = invokeArm64Syscall(env, cpu, mem, 56, -100, bufAddr, 0x401, 0o644);
    assert.ok(fd >= 3, `openat failed: ${String(fd)}`);

    // lseek(fd, 0, SEEK_SET)
    const pos = invokeArm64Syscall(env, cpu, mem, 62, fd, 0, 0);
    assert.equal(pos, 0);

    // write(fd, payload, 16) would grow the file past 64 MiB -> must return -EFBIG (-27).
    const rc = invokeArm64Syscall(env, cpu, mem, 64, fd, dataAddr, 16);
    assert.equal(rc, -27, `O_APPEND write past 64 MiB must fail with -EFBIG (-27), got ${String(rc)}`);
    assert.equal(statSync(filePath).size, cap - 1, "file size must stay below 64 MiB cap");

    // Writing 1 byte (reaching exact 64 MiB) still succeeds.
    const rcOk = invokeArm64Syscall(env, cpu, mem, 64, fd, dataAddr, 1);
    assert.equal(rcOk, 1);
    assert.equal(statSync(filePath).size, cap);

    invokeArm64Syscall(env, cpu, mem, 57, fd);
    env.closeAll();
  } finally {
    rmSync(outDir, { recursive: true, force: true });
  }
});

test("limits 2: arm64 emulator enforces cpuMs budget before wall timeoutMs", () => {
  // Infinite loop: `b .` (`00 00 00 14`)
  const spin = new Uint8Array([0x00, 0x00, 0x00, 0x14]);
  const t0 = Date.now();
  const reply = runArm64LeafEmu({
    code: spin,
    stdin: new Uint8Array(0),
    limits: {
      timeoutMs: 600,
      cpuMs: 30,
      rssBytes: 64 * 1024 * 1024,
      stdoutCap: 65536,
      stderrCap: 65536,
    },
    trace: false,
    maxSteps: 0,
    verified: false,
    requireNamespaces: false,
    breakOffsets: [],
    watchpoints: [],
  });
  const elapsed = Date.now() - t0;
  assert.equal(reply.run.ok, false);
  assert.equal(reply.run.outcome, "cpu-limit", `expected cpu-limit, got ${reply.run.outcome} in ${String(elapsed)}ms`);
  assert.equal(reply.run.signalName, "SIGXCPU");
  assert.ok(elapsed < 350, `cpuMs=30 should stop well before timeoutMs=600 (took ${String(elapsed)}ms)`);
});

test("limits 3: arm64 emulator enforces an aggregate bound across all writable output files", () => {
  const outDir = makeTempDir("zero-lim-agg-out-");
  try {
    const parsed = parseDeclaredArm64Syscalls("elf-static");
    assert.equal(parsed.ok, true);
    if (!parsed.ok) return;
    const env = new Arm64SyscallEnv(parsed.numbers, new Uint8Array(0), 65536, 65536, null, outDir);
    const cpu = new Arm64Cpu();
    const mem = new EmuMemory(4 * 1024 * 1024);
    const base = 0x20000;
    assert.equal(mem.mapPages(base, 4096, PERM_R | PERM_W, true), true);

    const pathA = new TextEncoder().encode("/output/a.bin\0");
    const pathB = new TextEncoder().encode("/output/b.bin\0");
    assert.equal(mem.writeGuestBytes(base, pathA, pathA.length), true);
    assert.equal(mem.writeGuestBytes(base + 64, pathB, pathB.length), true);
    const dataAddr = base + 128;
    assert.equal(mem.writeGuestBytes(dataAddr, new Uint8Array([0x5a]), 1), true);

    const fdA = invokeArm64Syscall(env, cpu, mem, 56, -100, base, 0x241, 0o644);
    const fdB = invokeArm64Syscall(env, cpu, mem, 56, -100, base + 64, 0x241, 0o644);
    assert.ok(fdA >= 3 && fdB >= 3);

    const fortyMiB = 40 * 1024 * 1024;
    // Grow file A to 40 MiB + 1 -> allowed (<= 64 MiB aggregate).
    assert.equal(invokeArm64Syscall(env, cpu, mem, 62, fdA, fortyMiB, 0), fortyMiB);
    assert.equal(invokeArm64Syscall(env, cpu, mem, 64, fdA, dataAddr, 1), 1);

    // Growing file B to 40 MiB + 1 would push aggregate output to 80 MiB + 2 > 64 MiB -> refused (-EFBIG).
    assert.equal(invokeArm64Syscall(env, cpu, mem, 62, fdB, fortyMiB, 0), fortyMiB);
    const rcB = invokeArm64Syscall(env, cpu, mem, 64, fdB, dataAddr, 1);
    assert.equal(rcB, -27, `aggregate output past 64 MiB must fail with -EFBIG (-27), got ${String(rcB)}`);

    invokeArm64Syscall(env, cpu, mem, 57, fdA);
    invokeArm64Syscall(env, cpu, mem, 57, fdB);
    env.closeAll();
  } finally {
    rmSync(outDir, { recursive: true, force: true });
  }
});

function writeU16(buf: Uint8Array, off: number, v: number): void {
  buf[off] = v & 0xff;
  buf[off + 1] = (v >>> 8) & 0xff;
}

function writeU32(buf: Uint8Array, off: number, v: number): void {
  buf[off] = v & 0xff;
  buf[off + 1] = (v >>> 8) & 0xff;
  buf[off + 2] = (v >>> 16) & 0xff;
  buf[off + 3] = (v >>> 24) & 0xff;
}

function writeU64(buf: Uint8Array, off: number, v: number): void {
  writeU32(buf, off, v >>> 0);
  writeU32(buf, off + 4, Math.floor(v / 0x100000000) >>> 0);
}

function writePhdr(
  buf: Uint8Array,
  idx: number,
  type: number,
  flags: number,
  offset: number,
  vaddr: number,
  filesz: number,
  memsz: number,
  align: number,
): void {
  const base = 64 + idx * 56;
  writeU32(buf, base, type);
  writeU32(buf, base + 4, flags);
  writeU64(buf, base + 8, offset);
  writeU64(buf, base + 16, vaddr);
  writeU64(buf, base + 24, vaddr);
  writeU64(buf, base + 32, filesz);
  writeU64(buf, base + 40, memsz);
  writeU64(buf, base + 48, align);
}

test("limits 5: verifyProject extracts ELF read-only regions once instead of per range", () => {
  const dir = makeTempDir("zero-lim-jt-ro-");
  try {
    mkdirSync(join(dir, "tests"), { recursive: true });
    // Build a standalone x86-64 ELF with a 512 KiB RO segment + 16 KiB RX segment holding 256 small ranges.
    const roSize = 512 * 1024;
    const rxOff = roSize;
    const rxSize = 16 * 1024;
    const rxVa = 0x400000 + roSize;
    const buf = new Uint8Array(roSize + rxSize);
    buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
    writeU16(buf, 16, 2); // ET_EXEC
    writeU16(buf, 18, 62); // EM_X86_64
    writeU32(buf, 20, 1);
    writeU64(buf, 24, rxVa);
    writeU64(buf, 32, 64);
    writeU16(buf, 52, 64);
    writeU16(buf, 54, 56);
    writeU16(buf, 56, 3);
    writePhdr(buf, 0, 1, 4, 0, 0x400000, roSize, roSize, 0x1000);
    writePhdr(buf, 1, 1, 5, rxOff, rxVa, rxSize, rxSize, 0x1000);
    writePhdr(buf, 2, 0x6474e551, 6, 0, 0, 0, 0, 16);
    buf.fill(0xcc, rxOff, rxOff + rxSize);

    const ranges: { range_id: string; file_offset: number; capacity: number; used_length: number; allowed_edges: number[] }[] = [];
    for (let i = 0; i < 256; i++) {
      const off = rxOff + i * 64;
      buf.set([0x31, 0xc0, 0xc3], off); // xor eax, eax; ret
      ranges.push({ range_id: "r" + String(i), file_offset: off, capacity: 64, used_length: 3, allowed_edges: [] });
    }
    writeFileSync(join(dir, "app"), buf);
    writeFileSync(join(dir, "intent.md"), "# test\n");
    writeFileSync(join(dir, "tests", "public.json"), JSON.stringify({ schema: "zerolang-tests-v1", cases: [] }) + "\n");
    writeFileSync(
      join(dir, "project.json"),
      JSON.stringify({ schema: "zerolang-project-v1", target: "linux-x86_64", abi: "zerolang-leaf-v1", ranges }, null, 2) + "\n",
    );

    const t0 = Date.now();
    const res = verifyProject({ projectDir: dir, verifierVersion: "0.0.0", layout: "standalone", full: true });
    const elapsed = Date.now() - t0;
    assert.equal(res.ok, true, `${res.code}: ${res.message}`);
    assert.equal(res.verified_ranges, 256);
    // Before hoisting, 256 ranges * 528 KiB JS array copies (>135M pushes) takes multiple seconds;
    // after hoisting once, verifying 256 tiny ranges finishes in well under 500ms.
    assert.ok(elapsed < 500, `verifyProject should not recopy RO segments per range (took ${String(elapsed)}ms)`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("limits 6: prove evaluator meters frame_outside and mem_unchanged_all scans against the shared work budget", () => {
  const bufHex = "00".repeat(1024);
  const casesJson = JSON.stringify({
    cases: [
      {
        name: "big_frame_scan",
        inputs: { n: 1024, buf_hex: bufHex },
        expected: { r: 0, buf_hex: bufHex },
      },
    ],
  });

  for (const pred of [
    { op: "mem_unchanged_all" },
    { op: "frame_outside", ptr: "buf", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "lit", sort: "u64", v: 0 } },
  ]) {
    const specRes = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "buf", kind: "ptr", elem: "u8", access: "readwrite", span_param: "n" },
          { name: "n", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          {
            op: "forall_u64",
            var: "i",
            lo: { op: "lit", sort: "u64", v: 0 },
            hi: { op: "lit", sort: "u64", v: 50 },
            body: pred,
          },
        ],
      }),
      null,
    );
    assert.equal(specRes.ok, true, specRes.ok ? "" : specRes.message);
    if (!specRes.ok) return;
    // Budget 500 steps << 50 * 1024 scanned bytes -> must fail with `concrete-eval-bound`.
    const report = evaluateCasesJson(specRes.spec, casesJson, 500);
    assert.equal(report.ok, false, `${pred.op} must honor shared evaluation work budget`);
    assert.equal(report.cases[0]?.code, "concrete-eval-bound");
  }
});

test("limits 7: hex-index search only builds match contexts up to --limit", () => {
  // 15,000 annotated `nop` lines -> 15,000 matches with `--context 20 --limit 5`.
  const lines: string[] = ["; fn_many:"];
  for (let i = 0; i < 15000; i++) {
    lines.push("90 ; hit_" + String(i));
  }
  lines.push("c3 ; ret");
  const text = lines.join("\n") + "\n";
  const res = searchHexText(text, "many.hex", "linux-x86_64", {
    query: "hit_",
    label: null,
    mnemonic: null,
    bytes: null,
    reg: null,
    syscall: null,
    calls: null,
    calledBy: null,
    comment: null,
    limit: 5,
    context: 20,
  });
  assert.equal(res.ok, true, res.ok ? "" : res.message);
  if (!res.ok) return;
  assert.equal(res.totalMatches, 15000);
  assert.equal(res.returned, 5);
  assert.equal(res.truncated, true);
  assert.equal(res.matches.length, 5);
  assert.equal(res.matches[0]?.context.length, 21);
});

test("limits 8: hex-index label dedup, linter line search, and LSP diagnostic mapping avoid quadratic scaling", () => {
  // 1. Hex index with 6,000 distinct internal labels inside one routine.
  const labelLines: string[] = ["; big_routine:"];
  for (let i = 0; i < 6000; i++) {
    labelLines.push("; .L" + String(i) + ":");
    labelLines.push("90");
  }
  labelLines.push("c3");
  const tIdx0 = Date.now();
  const idxRes = analyzeHexText(labelLines.join("\n") + "\n", "labels.hex", "linux-x86_64");
  const idxMs = Date.now() - tIdx0;
  assert.equal(idxRes.ok, true, idxRes.ok ? "" : idxRes.message);
  if (idxRes.ok) {
    assert.equal(idxRes.analyzed.summary.routines[0]?.internalLabels.length, 5999);
  }

  // 2. Linter on 12,000 annotated `nop` lines.
  const lintLines: string[] = [];
  for (let i = 0; i < 12000; i++) {
    lintLines.push(i.toString(16).padStart(4, "0") + ": 90 ; nop");
  }
  const lintText = lintLines.join("\n") + "\n";
  const parsedMap = parseHexWithMap(lintText, "big-lint.hex");
  assert.equal(parsedMap.ok, true);
  if (parsedMap.ok) {
    const tLint0 = Date.now();
    const lintRes = lintSource(parsedMap.map);
    const lintMs = Date.now() - tLint0;
    assert.equal(lintRes.ok, true);
    assert.ok(lintMs < 500, `lintSource on 12,000 lines should be near-linear (took ${String(lintMs)}ms)`);
  }

  // 3. LSP diagnosticsFor on 4,000 ruler-mismatch diagnostics (wrong rulers on every line).
  const lspLines: string[] = ["0000: 90"];
  for (let i = 1; i <= 4000; i++) {
    lspLines.push("ffff: 90");
  }
  const lspText = lspLines.join("\n") + "\n";
  const tLsp0 = Date.now();
  const diags = diagnosticsFor(lspText, "file:///big-lsp.hex");
  const lspMs = Date.now() - tLsp0;
  assert.ok(diags.length >= 4000, `expected >=4000 diagnostics, got ${String(diags.length)}`);
  assert.ok(lspMs < 500, `diagnosticsFor on 4,000 problems should not split text per diagnostic (took ${String(lspMs)}ms)`);
  assert.ok(idxMs < 1000, `analyzeHexText with 6,000 labels should be near-linear (took ${String(idxMs)}ms)`);
});

test("limits 9: verifyElf rejects overlapping catalog ranges before hashing their bytes", () => {
  const rxOff = 0x1000;
  const rxSize = 512 * 1024;
  const buf = new Uint8Array(rxOff + rxSize);
  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  writeU16(buf, 16, 2);
  writeU16(buf, 18, 62);
  writeU32(buf, 20, 1);
  writeU64(buf, 24, 0x401000);
  writeU64(buf, 32, 64);
  writeU16(buf, 52, 64);
  writeU16(buf, 54, 56);
  writeU16(buf, 56, 3);
  writePhdr(buf, 0, 1, 4, 0, 0x400000, 0x1000, 0x1000, 0x1000);
  writePhdr(buf, 1, 1, 5, rxOff, 0x401000, rxSize, rxSize, 0x1000);
  writePhdr(buf, 2, 0x6474e551, 6, 0, 0, 0, 0, 16);
  buf.fill(0xcc, rxOff, rxOff + rxSize);

  const catalog = [];
  for (let i = 0; i < 400; i++) {
    catalog.push({
      range_id: "cat_" + String(i),
      file_offset: rxOff,
      capacity: rxSize,
      used_length: rxSize,
      verification_mode: "audited_syscall_primitive" as const,
      side_effect_class: "syscall" as const,
    });
  }
  const image = Array.from(buf);
  const t0 = Date.now();
  const res = verifyElf(image, { layout: "standalone", ranges: [], catalog });
  const elapsed = Date.now() - t0;
  assert.equal(res.ok, false);
  assert.equal(res.code, "elf-region");
  assert.ok(elapsed < 250, `overlapping catalog ranges should reject before hashing (took ${String(elapsed)}ms)`);
});

test("limits 10: module-sized 4096-byte frames bound tracked spill slots and avoid full-frame scans", () => {
  // sub rsp, 4096: 48 81 ec 00 10 00 00
  const bytes: number[] = [0x48, 0x81, 0xec, 0x00, 0x10, 0x00, 0x00];
  // Spill rdi into 192 (> MAX_TRACKED_SPILL_SLOTS) distinct 8-byte slots: mov [rsp + disp32], rdi (48 89 bc 24 <disp32>)
  for (let i = 0; i < MAX_TRACKED_SPILL_SLOTS + 64; i++) {
    const disp = i * 8;
    bytes.push(0x48, 0x89, 0xbc, 0x24, disp & 0xff, (disp >>> 8) & 0xff, 0, 0);
  }
  // 500 nops to exercise per-instruction state copying and walk sync
  for (let i = 0; i < 500; i++) {
    bytes.push(0x90);
  }
  // add rsp, 4096: 48 81 c4 00 10 00 00; xor eax, eax: 31 c0; ret: c3
  bytes.push(0x48, 0x81, 0xc4, 0x00, 0x10, 0x00, 0x00, 0x31, 0xc0, 0xc3);

  const decoded = decodeLeaf(bytes);
  assert.equal(decoded.ok, true);
  if (!decoded.ok) return;
  const moduleProfile = profileById("zerolang-module-v1");
  assert.notEqual(moduleProfile, null);
  if (moduleProfile === null) return;
  const res = verifyStructure(decoded.insns, bytes.length, moduleProfile);
  assert.equal(res.ok, true, res.ok ? "" : `${res.code}: ${res.message}`);
  if (!res.ok) return;
  let peakSlots = 0;
  for (const st of res.states) {
    if (st.frame.slots.size > peakSlots) {
      peakSlots = st.frame.slots.size;
    }
  }
  assert.ok(
    peakSlots <= MAX_TRACKED_SPILL_SLOTS,
    `tracked frame slots must stay bounded at <= ${String(MAX_TRACKED_SPILL_SLOTS)} (got ${String(peakSlots)})`,
  );
});

test("limits 11: formatter caps comment alignment column to prevent output inflation", () => {
  // 1 long line of 1,000 `nop` bytes + 2,000 short annotated `nop` lines (~20 KB input).
  // Uncapped alignment pads every short line to column ~3006 -> ~6 MB output (>250x inflation).
  const lines: string[] = [];
  lines.push("0000: " + new Array(1000).fill("90").join(" ") + " ; wide");
  for (let i = 0; i < 2000; i++) {
    lines.push("90 ; short");
  }
  const src = lines.join("\n") + "\n";
  const parsed = parseHexWithMap(src, "inflate.hex");
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const res = formatSource(parsed.map, src);
  assert.equal(res.ok, true, res.ok ? "" : res.message);
  if (!res.ok) return;
  assert.ok(
    res.text.length < src.length * 10 + 256 * 1024,
    `formatted output inflated from ${String(src.length)} to ${String(res.text.length)} bytes`,
  );
  // Verify idempotence on the formatted output.
  const reparsed = parseHexWithMap(res.text, "inflate.hex");
  assert.equal(reparsed.ok, true);
  if (!reparsed.ok) return;
  const second = formatSource(reparsed.map, res.text);
  assert.equal(second.ok, true);
  if (second.ok) {
    assert.equal(second.changed, false);
  }
});

test("limits 12: guest verification and verifyLeaf check leaf size limits before decoding", () => {
  // Oversized buffer starting with an undecodable byte (0xff) must be refused with
  // capacity-overflow before decoding rather than undecodable.
  const hugeInvalidX64 = new Uint8Array(256 * 1024).fill(0xff);
  const replyInvalidX64 = runGuest({
    code: hugeInvalidX64,
    stdin: new Uint8Array(0),
    limits: DEFAULT_LIMITS,
    trace: false,
    maxSteps: 0,
    unverified: false,
    requireNamespaces: false,
    targetArch: "linux-x86_64",
  });
  assert.equal(replyInvalidX64.error, "unverified");
  assert.equal(replyInvalidX64.verification?.code, "capacity-overflow");
  assert.equal(replyInvalidX64.verification?.instructions.length, 0);

  // Oversized buffer of decodable NOPs (0x90) must not be decoded before rejection.
  const hugeNopsX64 = new Uint8Array(256 * 1024).fill(0x90);
  const replyNopsX64 = runGuest({
    code: hugeNopsX64,
    stdin: new Uint8Array(0),
    limits: DEFAULT_LIMITS,
    trace: false,
    maxSteps: 0,
    unverified: false,
    requireNamespaces: false,
    targetArch: "linux-x86_64",
  });
  assert.equal(replyNopsX64.error, "unverified");
  assert.equal(replyNopsX64.verification?.code, "capacity-overflow");
  assert.equal(replyNopsX64.verification?.instructions.length, 0);

  // Same check for linux-aarch64 guest verification.
  const hugeInvalidArm64 = new Uint8Array(256 * 1024).fill(0x00);
  const replyArm64 = runGuest({
    code: hugeInvalidArm64,
    stdin: new Uint8Array(0),
    limits: DEFAULT_LIMITS,
    trace: false,
    maxSteps: 0,
    unverified: false,
    requireNamespaces: false,
    targetArch: "linux-aarch64",
  });
  assert.equal(replyArm64.error, "unverified");
  assert.equal(replyArm64.verification?.code, "capacity-overflow");
  assert.equal(replyArm64.verification?.instructions.length, 0);

  // Direct verifyLeaf must also check profile.maxLeafBytes before decoding.
  const direct = verifyLeaf(new Array(200).fill(0xff), LEAF_PROFILE);
  assert.equal(direct.ok, false);
  assert.equal(direct.code, "capacity-overflow");
  assert.equal(direct.instructions.length, 0);
});

test("limits: arm64 emulator enforces aggregate output inode quota per run", () => {
  const outDir = makeTempDir("zero-lim-inodes-");
  try {
    const parsed = parseDeclaredArm64Syscalls("elf-static");
    assert.equal(parsed.ok, true);
    if (!parsed.ok) return;
    const env = new Arm64SyscallEnv(parsed.numbers, new Uint8Array(0), 65536, 65536, null, outDir);
    const cpu = new Arm64Cpu();
    const mem = new EmuMemory(4 * 1024 * 1024);
    const bufAddr = 0x20000;
    assert.equal(mem.mapPages(bufAddr, 4096, PERM_R | PERM_W, true), true);

    let created = 0;
    let sawEnospc = false;
    for (let i = 0; i < 270; i++) {
      const pathBytes = new TextEncoder().encode(`/output/f${String(i)}\0`);
      assert.equal(mem.writeGuestBytes(bufAddr, pathBytes, pathBytes.length), true);
      // openat(AT_FDCWD=-100, path, O_WRONLY|O_CREAT|O_TRUNC=0x241, 0644)
      const fd = invokeArm64Syscall(env, cpu, mem, 56, -100, bufAddr, 0x241, 0o644);
      if (fd >= 3) {
        created++;
        invokeArm64Syscall(env, cpu, mem, 57, fd);
      } else {
        assert.equal(fd, -28, `expected -ENOSPC (-28) after quota, got ${String(fd)}`);
        sawEnospc = true;
        break;
      }
    }
    env.closeAll();
    assert.equal(sawEnospc, true, "creating >256 files must fail with -ENOSPC");
    assert.equal(created, 256, "exactly 256 created files should be allowed");
  } finally {
    rmSync(outDir, { recursive: true, force: true });
  }
});
