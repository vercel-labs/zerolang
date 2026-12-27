/**
 * Runs the outside AArch64 decoder: `llvm-mc --disassemble -triple=aarch64-linux-gnu`.
 *
 * This module is development and CI tooling. Nothing under `src/` imports it, so the
 * verifier and shipped binary gain zero runtime dependency on LLVM.
 *
 * Set `ZEROLANG_ARM64_THIRD_DECODER` to an explicit `llvm-mc` binary path, or let it
 * locate `llvm-mc` / `llvm-mc-21`..`llvm-mc-18` on `PATH` (or Homebrew LLVM on macOS).
 */
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { toHex } from "../../src/verify/bytes.ts";

export const ARM64_ORACLE_ENV = "ZEROLANG_ARM64_THIRD_DECODER";

export type Arm64OutsideInsn = {
  offset: number;
  length: number;
  bytesHex: string;
  mnemonic: string;
  operands: string;
  /** True when `llvm-mc` emitted `warning: potentially undefined instruction encoding` (SoftFail). */
  potentiallyUndefined: boolean;
};

export type Arm64OutsideCase =
  | { ok: true; insns: Arm64OutsideInsn[] }
  | { ok: false; offset: number; reason: string };

export type Arm64OutsideBatch =
  | { ok: true; version: string; cases: Arm64OutsideCase[] }
  | { ok: false; message: string };

export type Arm64OracleBinary =
  | { ok: true; path: string; version: string }
  | { ok: false; message: string };

const HERE = dirname(fileURLToPath(import.meta.url));
export const ROOT = join(HERE, "..", "..");

const CANDIDATE_BINS: readonly string[] = [
  "llvm-mc",
  "llvm-mc-21",
  "llvm-mc-20",
  "llvm-mc-19",
  "llvm-mc-18",
  "/opt/homebrew/opt/llvm/bin/llvm-mc",
  "/usr/local/opt/llvm/bin/llvm-mc",
];

let cached: Arm64OracleBinary | null = null;

function installHint(): string {
  return [
    "the AArch64 third-decoder oracle needs llvm-mc:",
    "  Debian and Ubuntu: apt-get install llvm",
    "  macOS: brew install llvm",
    `  or set ${ARM64_ORACLE_ENV} to an llvm-mc binary`,
  ].join("\n");
}

function run(
  path: string,
  args: readonly string[],
  input?: string,
): { status: number; stdout: string; stderr: string } {
  const result = spawnSync(path, args, {
    input,
    encoding: "utf8",
    maxBuffer: 256 * 1024 * 1024,
  });
  return {
    status: result.status === null ? -1 : result.status,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

function probeBinary(path: string): string | null {
  const ver = run(path, ["--version"]);
  if (ver.status !== 0) return null;
  // Confirm AArch64 disassembler target is compiled into this llvm-mc build.
  const smoke = run(
    path,
    ["--disassemble", "-triple=aarch64-linux-gnu", "-mattr=+all", "--show-encoding"],
    "0x00 0x00 0x80 0xd2\n",
  );
  if (smoke.status !== 0 || smoke.stdout.indexOf("mov") < 0) return null;
  const line = (ver.stdout + "\n" + ver.stderr)
    .split("\n")
    .find((l) => l.toLowerCase().indexOf("version") >= 0);
  return line !== undefined ? line.trim() : "llvm-mc";
}

export function arm64OracleBinary(): Arm64OracleBinary {
  if (cached !== null) return cached;
  const fromEnv = process.env[ARM64_ORACLE_ENV];
  if (fromEnv !== undefined && fromEnv.length > 0) {
    const version = probeBinary(fromEnv);
    if (version !== null) {
      cached = { ok: true, path: fromEnv, version };
      return cached;
    }
    cached = {
      ok: false,
      message: `${ARM64_ORACLE_ENV}=${fromEnv} is not a runnable AArch64 llvm-mc binary\n${installHint()}`,
    };
    return cached;
  }
  for (const candidate of CANDIDATE_BINS) {
    const version = probeBinary(candidate);
    if (version !== null) {
      cached = { ok: true, path: candidate, version };
      return cached;
    }
  }
  cached = { ok: false, message: installHint() };
  return cached;
}

function formatWordInput(bytes: readonly number[], offset: number): string {
  const b0 = (bytes[offset] as number).toString(16).padStart(2, "0");
  const b1 = (bytes[offset + 1] as number).toString(16).padStart(2, "0");
  const b2 = (bytes[offset + 2] as number).toString(16).padStart(2, "0");
  const b3 = (bytes[offset + 3] as number).toString(16).padStart(2, "0");
  return `0x${b0} 0x${b1} 0x${b2} 0x${b3}`;
}

type ParsedLine = {
  mnemonic: string;
  operands: string;
  encodingHex: string;
};

function parseDisasmStdout(stdout: string): ParsedLine[] {
  const out: ParsedLine[] = [];
  const lines = stdout.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i] as string;
    const encIdx = raw.indexOf("// encoding: [");
    if (encIdx < 0) continue;
    const closeIdx = raw.indexOf("]", encIdx);
    if (closeIdx < 0) continue;
    const encBody = raw.slice(encIdx + "// encoding: [".length, closeIdx).trim();
    const encParts = encBody.split(",");
    const hexParts: string[] = [];
    for (let j = 0; j < encParts.length; j++) {
      const p = (encParts[j] as string).trim();
      const v = Number.parseInt(p, 16);
      if (!Number.isNaN(v)) {
        hexParts.push(v.toString(16).padStart(2, "0"));
      }
    }
    const text = raw.slice(0, encIdx).trim();
    const ws = text.search(/\s/);
    const mnemonic = (ws < 0 ? text : text.slice(0, ws)).toLowerCase();
    const operands = ws < 0 ? "" : text.slice(ws + 1).trim();
    out.push({ mnemonic, operands, encodingHex: hexParts.join(" ") });
  }
  return out;
}

const WARNING_RE = /^<stdin>:(\d+):\d+:\s+warning:\s+(.+)$/;

const BATCH_WORD_CHUNK = 50_000;

/**
 * Disassembles a batch of AArch64 byte sequences via `llvm-mc`. Every sequence must be
 * 4-byte aligned (unaligned sequences immediately return `{ ok: false, reason: "unaligned" }`).
 */
export function disassembleArm64(samples: readonly (readonly number[])[]): Arm64OutsideBatch {
  const bin = arm64OracleBinary();
  if (bin.ok === false) return bin;
  if (samples.length === 0) return { ok: true, version: bin.version, cases: [] };

  // Flatten all aligned 4-byte words across cases so `llvm-mc` runs in large chunks.
  type WordRef = { caseIdx: number; wordIdx: number; offset: number; hex: string; inputLine: string };
  const words: WordRef[] = [];
  const caseWordCounts: number[] = new Array(samples.length).fill(0);
  const unalignedCases = new Set<number>();

  for (let c = 0; c < samples.length; c++) {
    const sample = samples[c] as readonly number[];
    if ((sample.length & 3) !== 0) {
      unalignedCases.add(c);
      continue;
    }
    const count = sample.length >>> 2;
    caseWordCounts[c] = count;
    for (let w = 0; w < count; w++) {
      const off = w * 4;
      const slice = [sample[off] as number, sample[off + 1] as number, sample[off + 2] as number, sample[off + 3] as number];
      words.push({
        caseIdx: c,
        wordIdx: w,
        offset: off,
        hex: toHex(slice),
        inputLine: formatWordInput(sample, off),
      });
    }
  }

  type WordOutcome =
    | { ok: true; insn: Arm64OutsideInsn }
    | { ok: false; reason: string };
  const outcomes: WordOutcome[] = new Array(words.length);

  for (let start = 0; start < words.length; start += BATCH_WORD_CHUNK) {
    const end = Math.min(words.length, start + BATCH_WORD_CHUNK);
    const inputLines: string[] = [];
    for (let i = start; i < end; i++) {
      inputLines.push((words[i] as WordRef).inputLine);
    }
    const res = run(
      bin.path,
      ["--disassemble", "-triple=aarch64-linux-gnu", "-mattr=+all", "--show-encoding"],
      inputLines.join("\n") + "\n",
    );
    if (res.status !== 0 && res.stdout.length === 0 && res.stderr.length === 0) {
      return { ok: false, message: `llvm-mc exited with status ${String(res.status)}` };
    }

    const invalidLineNos = new Set<number>();
    const undefLineNos = new Set<number>();
    const errLines = res.stderr.split("\n");
    for (let i = 0; i < errLines.length; i++) {
      const m = WARNING_RE.exec(errLines[i] as string);
      if (m === null) continue;
      const lineNo = Number.parseInt(m[1] as string, 10);
      const msg = (m[2] as string).toLowerCase();
      if (msg.indexOf("invalid instruction encoding") >= 0) {
        invalidLineNos.add(lineNo);
      } else if (msg.indexOf("potentially undefined") >= 0) {
        undefLineNos.add(lineNo);
      }
    }

    const decodedLines = parseDisasmStdout(res.stdout);
    const expectedDecoded = (end - start) - invalidLineNos.size;
    if (decodedLines.length !== expectedDecoded) {
      return {
        ok: false,
        message: `llvm-mc output count mismatch: expected ${String(expectedDecoded)} decoded words, got ${String(decodedLines.length)}`,
      };
    }
    let outCursor = 0;
    for (let localIdx = 0; localIdx < end - start; localIdx++) {
      const lineNo = localIdx + 1;
      const ref = words[start + localIdx] as WordRef;
      if (invalidLineNos.has(lineNo)) {
        outcomes[start + localIdx] = { ok: false, reason: "invalid-encoding" };
        continue;
      }
      const parsed = decodedLines[outCursor] as ParsedLine;
      outCursor += 1;
      outcomes[start + localIdx] = {
        ok: true,
        insn: {
          offset: ref.offset,
          length: 4,
          bytesHex: ref.hex,
          mnemonic: parsed.mnemonic,
          operands: parsed.operands,
          potentiallyUndefined: undefLineNos.has(lineNo),
        },
      };
    }
  }

  const cases: Arm64OutsideCase[] = new Array(samples.length);
  let cursor = 0;
  for (let c = 0; c < samples.length; c++) {
    if (unalignedCases.has(c)) {
      cases[c] = { ok: false, offset: 0, reason: "unaligned" };
      continue;
    }
    const count = caseWordCounts[c] as number;
    const insns: Arm64OutsideInsn[] = [];
    let failed: { offset: number; reason: string } | null = null;
    for (let w = 0; w < count; w++) {
      const oc = outcomes[cursor + w] as WordOutcome;
      if (oc.ok === false) {
        if (failed === null) {
          failed = { offset: w * 4, reason: oc.reason };
        }
      } else {
        insns.push(oc.insn);
      }
    }
    cursor += count;
    cases[c] = failed !== null ? { ok: false, offset: failed.offset, reason: failed.reason } : { ok: true, insns };
  }

  return { ok: true, version: bin.version, cases };
}
