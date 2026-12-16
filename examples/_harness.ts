/**
 * Read-only loader, ELF64 structural checker, dual-decoder cross-checker,
 * and GNU coreutils differential test harness for zerolang example programs.
 *
 * Strictly lab equipment: reads hand-authored hex bytes, parses them verbatim,
 * validates the ELF64 header and instruction stream with two independent decoders
 * (GNU objdump and LLVM llvm-mc --disassemble), and executes the raw bytes.
 * Never assembles, synthesizes, patches, or relocates any byte.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { parseHexInput } from "../src/verify/parse-hex.ts";

export const ELF_HEADER_BYTES = 176; // 64-byte Elf64_Ehdr + 56-byte PT_LOAD + 56-byte PT_GNU_STACK

export type DecodedPair = {
  offset: number;
  length: number;
  bytesHex: string;
  mnemonic: string;
};

export type LoadedExample = {
  binPath: string;
  tempDir: string;
  totalBytes: number;
  headerBytes: number;
  codeBytes: number;
  instructionCount: number;
  oracles: [string, string];
  cleanup: () => void;
};

export type RunResult = {
  status: number | null;
  signal: NodeJS.Signals | null;
  stdout: Buffer;
  stderr: Buffer;
  stdoutText: string;
  stderrText: string;
};

function readU16LE(bytes: readonly number[], off: number): number {
  return (bytes[off] as number) | ((bytes[off + 1] as number) << 8);
}

function readU32LE(bytes: readonly number[], off: number): number {
  return (
    ((bytes[off] as number) |
      ((bytes[off + 1] as number) << 8) |
      ((bytes[off + 2] as number) << 16) |
      ((bytes[off + 3] as number) << 24)) >>>
    0
  );
}

function readU64LE(bytes: readonly number[], off: number): number {
  const lo = readU32LE(bytes, off);
  const hi = readU32LE(bytes, off + 4);
  return hi * 0x1_0000_0000 + lo;
}

export function validateElf64Header(bytes: readonly number[]): void {
  assert.ok(bytes.length > ELF_HEADER_BYTES, `ELF image too small: ${bytes.length} bytes`);
  // ELF magic + ELFCLASS64 + ELFDATA2LSB + EV_CURRENT
  assert.deepEqual(bytes.slice(0, 7), [0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01], "bad ELF64 ident");
  const eType = readU16LE(bytes, 0x10);
  assert.equal(eType, 3, `expected ET_DYN (static PIE, 3), got ${eType}`);
  const eMachine = readU16LE(bytes, 0x12);
  assert.equal(eMachine, 0x3e, `expected EM_X86_64 (0x3e), got ${eMachine}`);
  const eEntry = readU64LE(bytes, 0x18);
  assert.equal(eEntry, ELF_HEADER_BYTES, `expected e_entry=0x${ELF_HEADER_BYTES.toString(16)}, got 0x${eEntry.toString(16)}`);
  const ePhoff = readU64LE(bytes, 0x20);
  assert.equal(ePhoff, 64, "expected e_phoff=64");
  const eEhsize = readU16LE(bytes, 0x34);
  assert.equal(eEhsize, 64, "expected e_ehsize=64");
  const ePhentsize = readU16LE(bytes, 0x36);
  assert.equal(ePhentsize, 56, "expected e_phentsize=56");
  const ePhnum = readU16LE(bytes, 0x38);
  assert.equal(ePhnum, 2, "expected e_phnum=2 (PT_LOAD + PT_GNU_STACK)");

  // Phdr[0]: PT_LOAD, PF_R | PF_X (W^X: strictly no PF_W)
  const p0Type = readU32LE(bytes, 0x40);
  const p0Flags = readU32LE(bytes, 0x44);
  const p0Offset = readU64LE(bytes, 0x48);
  const p0Vaddr = readU64LE(bytes, 0x50);
  const p0Filesz = readU64LE(bytes, 0x60);
  const p0Memsz = readU64LE(bytes, 0x68);
  assert.equal(p0Type, 1, "Phdr[0] must be PT_LOAD");
  assert.equal(p0Flags, 5, "Phdr[0] must be PF_R|PF_X (W^X)");
  assert.equal(p0Offset, 0, "Phdr[0] p_offset must be 0");
  assert.equal(p0Vaddr, 0, "Phdr[0] p_vaddr must be 0");
  assert.equal(p0Filesz, bytes.length, `p_filesz (${p0Filesz}) must equal file length (${bytes.length})`);
  assert.ok(p0Memsz >= p0Filesz, `p_memsz (${p0Memsz}) must be >= p_filesz (${p0Filesz})`);

  // Phdr[1]: PT_GNU_STACK, PF_R | PF_W (non-executable stack)
  const p1Type = readU32LE(bytes, 0x78);
  const p1Flags = readU32LE(bytes, 0x7c);
  assert.equal(p1Type, 0x6474e551, "Phdr[1] must be PT_GNU_STACK");
  assert.equal(p1Flags, 6, "Phdr[1] must be PF_R|PF_W (non-executable stack)");
}

function findCommand(candidates: readonly string[]): string {
  for (const cmd of candidates) {
    const probe = spawnSync(cmd, ["--version"], { encoding: "utf8" });
    if (probe.status === 0) {
      return cmd;
    }
  }
  throw new Error(`none of [${candidates.join(", ")}] found on PATH`);
}

function normalizeMnemonic(raw: string): string {
  const m = raw.toLowerCase();
  const aliases: Record<string, string> = {
    movabs: "mov",
    movsxd: "movsx",
    je: "jz",
    jne: "jnz",
    jb: "jc",
    jnae: "jc",
    jae: "jnc",
    jnb: "jnc",
    ja: "jnbe",
    jbe: "jna",
    jl: "jnge",
    jge: "jnl",
    jg: "jnle",
    jle: "jng",
    cmove: "cmovz",
    cmovne: "cmovnz",
    cmovb: "cmovc",
    cmovnae: "cmovc",
    cmovae: "cmovnc",
    cmovnb: "cmovnc",
    cmova: "cmovnbe",
    cmovbe: "cmovna",
    cmovl: "cmovnge",
    cmovge: "cmovnl",
    cmovg: "cmovnle",
    cmovle: "cmovng",
    sete: "setz",
    setne: "setnz",
    setb: "setc",
    setnae: "setc",
    setae: "setnc",
    setnb: "setnc",
    seta: "setnbe",
    setbe: "setna",
    setl: "setnge",
    setge: "setnl",
    setg: "setnle",
    setle: "setng",
    sal: "shl",
    retn: "ret",
    retq: "ret",
    cltd: "cdq",
    cqto: "cqo",
    repz: "repe",
    repnz: "repne",
  };
  return aliases[m] ?? m;
}

const DISALLOWED_MNEMONICS = new Set([
  "(bad)",
  "bad",
  "int",
  "int3",
  "hlt",
  "ud2",
  "sysenter",
  "rdtsc",
  "lock",
]);

function decodeWithObjdump(codeBytes: readonly number[], tempDir: string): { oracle: string; insns: DecodedPair[] } {
  const objdump = findCommand(["objdump"]);
  const file = join(tempDir, "code.bin");
  writeFileSync(file, Buffer.from(codeBytes));
  const res = spawnSync(objdump, ["-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel", file], {
    encoding: "utf8",
    timeout: 30_000,
  });
  assert.equal(res.status, 0, `objdump failed: ${res.stderr}`);

  const insns: DecodedPair[] = [];
  for (const line of res.stdout.split("\n")) {
    const match = /^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s)+)\s*(\S+)?(.*)$/.exec(line);
    if (match === null) continue;
    const offset = parseInt(match[1] as string, 16);
    const bytes = (match[2] as string).trim().split(/\s+/);
    const mnemonic = (match[3] as string | undefined) ?? "";
    if (mnemonic.length === 0 && insns.length > 0) {
      const prev = insns[insns.length - 1] as DecodedPair;
      if (prev.offset + prev.length === offset) {
        prev.length += bytes.length;
        prev.bytesHex += " " + bytes.join(" ");
        continue;
      }
    }
    insns.push({
      offset,
      length: bytes.length,
      bytesHex: bytes.join(" ").toLowerCase(),
      mnemonic,
    });
  }
  return { oracle: objdump, insns };
}

function decodeWithLlvmMc(codeBytes: readonly number[]): { oracle: string; insns: DecodedPair[] } {
  const llvmMc = findCommand(["llvm-mc", "llvm-mc-21", "llvm-mc-20", "llvm-mc-19", "llvm-mc-18"]);
  const input = codeBytes.map((b) => "0x" + b.toString(16).padStart(2, "0")).join(" ") + "\n";
  const res = spawnSync(
    llvmMc,
    ["--disassemble", "--triple=x86_64", "--output-asm-variant=1", "--show-encoding"],
    {
      input,
      encoding: "utf8",
      timeout: 30_000,
    },
  );
  assert.equal(res.status, 0, `${llvmMc} failed: ${res.stderr}`);
  assert.equal(res.stderr.trim(), "", `${llvmMc} reported decode warnings/errors:\n${res.stderr}`);

  const insns: DecodedPair[] = [];
  let offset = 0;
  for (const line of res.stdout.split("\n")) {
    const encMatch = /^\s*([a-zA-Z0-9_.]+)(?:[\t ].*?)?#\s*encoding:\s*\[([^\]]+)\]\s*$/.exec(line);
    if (encMatch === null) continue;
    const mnemonic = encMatch[1] as string;
    const tokens = (encMatch[2] as string)
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    const len = tokens.length;
    const actualHex: string[] = [];
    for (let j = 0; j < len; j++) {
      const tok = tokens[j] as string;
      const actualByte = codeBytes[offset + j];
      assert.ok(actualByte !== undefined, `llvm-mc overran code buffer at offset 0x${(offset + j).toString(16)}`);
      const actualHexByte = actualByte.toString(16).padStart(2, "0");
      if (/^0x[0-9a-fA-F]{2}$/.test(tok)) {
        assert.equal(tok.slice(2).toLowerCase(), actualHexByte, `llvm-mc byte mismatch at 0x${(offset + j).toString(16)}`);
      } else {
        // Symbolic PC-relative fixup byte (e.g. 'A' for FK_PCRel_1 / FK_PCRel_4)
        assert.ok(/^[A-Z]$/.test(tok), `unexpected encoding token: ${tok}`);
      }
      actualHex.push(actualHexByte);
    }
    insns.push({
      offset,
      length: len,
      bytesHex: actualHex.join(" "),
      mnemonic,
    });
    offset += len;
  }
  return { oracle: llvmMc, insns };
}

export function dualDecodeVerify(codeBytes: readonly number[], tempDir: string): {
  count: number;
  oracles: [string, string];
} {
  const a = decodeWithObjdump(codeBytes, tempDir);
  const b = decodeWithLlvmMc(codeBytes);

  assert.equal(
    a.insns.length,
    b.insns.length,
    `decoder instruction count mismatch: ${a.oracle}=${a.insns.length} vs ${b.oracle}=${b.insns.length}`,
  );
  assert.ok(a.insns.length > 0, "no instructions decoded");

  let cursor = 0;
  for (let i = 0; i < a.insns.length; i++) {
    const ia = a.insns[i] as DecodedPair;
    const ib = b.insns[i] as DecodedPair;
    assert.equal(ia.offset, cursor, `gap in ${a.oracle} at instruction ${i}`);
    assert.equal(ib.offset, cursor, `gap in ${b.oracle} at instruction ${i}`);
    assert.equal(ia.length, ib.length, `length mismatch at offset 0x${cursor.toString(16)}: ${ia.bytesHex} vs ${ib.bytesHex}`);
    assert.equal(ia.bytesHex, ib.bytesHex, `bytes mismatch at offset 0x${cursor.toString(16)}`);

    const ma = normalizeMnemonic(ia.mnemonic);
    const mb = normalizeMnemonic(ib.mnemonic);
    assert.ok(!DISALLOWED_MNEMONICS.has(ma), `disallowed instruction ${ia.mnemonic} at offset 0x${cursor.toString(16)}`);
    assert.ok(!DISALLOWED_MNEMONICS.has(mb), `disallowed instruction ${ib.mnemonic} at offset 0x${cursor.toString(16)}`);
    assert.equal(
      ma,
      mb,
      `mnemonic mismatch at offset 0x${cursor.toString(16)} (${ia.bytesHex}): ${a.oracle}='${ia.mnemonic}' vs ${b.oracle}='${ib.mnemonic}'`,
    );
    cursor += ia.length;
  }
  assert.equal(cursor, codeBytes.length, `decoded ${cursor} bytes, expected ${codeBytes.length}`);
  return { count: a.insns.length, oracles: [a.oracle, b.oracle] };
}

export function loadVerifiedExample(hexPath: string, name: string): LoadedExample {
  const text = readFileSync(hexPath, "utf8");
  const parsed = parseHexInput(text);
  assert.equal(parsed.ok, true, parsed.ok ? "" : `hex parse error: ${parsed.error.message}`);
  const bytes = parsed.bytes;

  validateElf64Header(bytes);
  const codeBytes = bytes.slice(ELF_HEADER_BYTES);
  const tempDir = mkdtempSync(join(tmpdir(), `zerolang-ex-${name}-`));
  try {
    const decoded = dualDecodeVerify(codeBytes, tempDir);
    const binPath = join(tempDir, name);
    writeFileSync(binPath, Buffer.from(bytes));
    chmodSync(binPath, 0o755);
    return {
      binPath,
      tempDir,
      totalBytes: bytes.length,
      headerBytes: ELF_HEADER_BYTES,
      codeBytes: codeBytes.length,
      instructionCount: decoded.count,
      oracles: decoded.oracles,
      cleanup: () => rmSync(tempDir, { recursive: true, force: true }),
    };
  } catch (err) {
    rmSync(tempDir, { recursive: true, force: true });
    throw err;
  }
}

export function gnuBin(tool: string): string {
  if (tool === "rev") {
    return "/usr/bin/rev";
  }
  const gnuPrefixed = `/usr/bin/gnu${tool}`;
  if (existsSync(gnuPrefixed)) {
    return gnuPrefixed;
  }
  return `/usr/bin/${tool}`;
}

export function runBin(
  bin: string,
  args: readonly string[] = [],
  opts: {
    input?: string | Buffer;
    env?: NodeJS.ProcessEnv;
    cwd?: string;
    timeout?: number;
  } = {},
): RunResult {
  const res = spawnSync(bin, args, {
    input: opts.input,
    env: opts.env,
    cwd: opts.cwd,
    timeout: opts.timeout ?? 5000,
    maxBuffer: 16 * 1024 * 1024,
  });
  const stdout = Buffer.isBuffer(res.stdout) ? res.stdout : Buffer.from(res.stdout ?? "");
  const stderr = Buffer.isBuffer(res.stderr) ? res.stderr : Buffer.from(res.stderr ?? "");
  return {
    status: res.status,
    signal: res.signal,
    stdout,
    stderr,
    stdoutText: stdout.toString("utf8"),
    stderrText: stderr.toString("utf8"),
  };
}
