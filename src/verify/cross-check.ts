/**
 * Independent decoder cross-check.
 *
 * Our decoder is one opinion. `objdump` is a second, independently authored one. The
 * verifier accepts a leaf only when both agree on every instruction start offset,
 * instruction length, and opcode class. A disagreement, a parse failure, or a missing
 * oracle is a rejection. It is never downgraded to a warning.
 *
 * The oracle is read-only: it disassembles bytes. It never assembles, patches, or
 * produces an encoding.
 */
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { sliceHex } from "./bytes.ts";
import type { DecodedInsn } from "./decode-x64.ts";
import { REG8, REG8_NO_REX, REG16, REG32, REG64, normalizeReg } from "./isa-profile.ts";

export type OracleInsn = {
  offset: number;
  length: number;
  bytesHex: string;
  mnemonic: string;
  operands: string;
};

export type OracleOk = { ok: true; oracle: string; insns: OracleInsn[] };
export type OracleFailure = { ok: false; code: string; message: string };

export type Disagreement = {
  offset: number;
  field: "count" | "offset" | "length" | "class" | "operands";
  ours: string | number;
  oracle: string | number;
};

export type CrossCheckResult =
  | { ok: true; oracle: string; checked: number }
  | { ok: false; code: string; message: string; disagreements: Disagreement[] };

const ENV_ORACLE = "ZEROLANG_ORACLE_OBJDUMP";

function oracleCandidates(): string[] {
  const out: string[] = [];
  const fromEnv = process.env[ENV_ORACLE];
  if (fromEnv !== undefined && fromEnv.length > 0) {
    out.push(fromEnv);
  }
  out.push("llvm-objdump");
  out.push("objdump");
  return out;
}

function runOracle(path: string, args: string[]): { status: number; stdout: string; stderr: string } {
  const result = spawnSync(path, args, { encoding: "utf8", timeout: 30_000 });
  return {
    status: result.status === null ? -1 : result.status,
    stdout: result.stdout === null ? "" : result.stdout,
    stderr: result.stderr === null ? "" : result.stderr,
  };
}

export function findOracle(): string | null {
  for (const candidate of oracleCandidates()) {
    const probe = runOracle(candidate, ["--version"]);
    if (probe.status === 0) {
      return candidate;
    }
  }
  return null;
}

function parseObjdump(text: string): OracleInsn[] {
  const insns: OracleInsn[] = [];
  const lines = text.split("\n");
  for (const line of lines) {
    const match = /^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s)+)\s*(\S+)?(.*)$/.exec(line);
    if (match === null) {
      continue;
    }
    const offsetText = match[1] as string;
    const byteText = (match[2] as string).trim();
    const mnemonic = (match[3] as string | undefined) ?? "";
    const operands = (match[4] as string | undefined) ?? "";
    const bytes = byteText.split(/\s+/);
    const offset = parseInt(offsetText, 16);

    // objdump wraps an instruction longer than about seven bytes onto a
    // continuation line that has bytes but no mnemonic.
    if (mnemonic.length === 0 && insns.length > 0) {
      const previous = insns[insns.length - 1] as OracleInsn;
      if (previous.offset + previous.length === offset) {
        previous.length += bytes.length;
        previous.bytesHex = previous.bytesHex + " " + bytes.join(" ");
        continue;
      }
    }

    insns.push({
      offset,
      length: bytes.length,
      bytesHex: bytes.join(" "),
      mnemonic,
      operands: operands.trim(),
    });
  }
  return insns;
}

export function disassembleWithOracle(bytes: readonly number[], oracle: string): OracleOk | OracleFailure {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-oracle-"));
  const file = join(dir, "leaf.bin");
  const buffer = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    buffer[i] = bytes[i] as number;
  }
  writeFileSync(file, buffer);

  const attempts: string[][] = [
    ["-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel", file],
    ["-D", "-b", "binary", "-m", "i386:x86-64", file],
    ["--disassemble-all", "--triple=x86_64", "--arch-name=x86-64", file],
  ];

  let lastError = "";
  for (const args of attempts) {
    const run = runOracle(oracle, args);
    if (run.status !== 0) {
      lastError = run.stderr.trim().length > 0 ? run.stderr.trim() : `exit ${run.status}`;
      continue;
    }
    const insns = parseObjdump(run.stdout);
    if (insns.length === 0) {
      lastError = "oracle produced no instructions";
      continue;
    }
    return { ok: true, oracle, insns };
  }
  return {
    ok: false,
    code: "oracle-failed",
    message: `${oracle} could not disassemble the leaf: ${lastError}`,
  };
}

const CLASS_MNEMONICS: { opClass: string; prefixes: string[] }[] = [
  { opClass: "mov", prefixes: ["mov", "movabs"] },
  { opClass: "movzx", prefixes: ["movzx"] },
  { opClass: "movsx", prefixes: ["movsx", "movsxd"] },
  { opClass: "lea", prefixes: ["lea"] },
  { opClass: "alu", prefixes: ["add", "sub", "and", "or", "xor"] },
  { opClass: "cmp", prefixes: ["cmp"] },
  { opClass: "test", prefixes: ["test"] },
  { opClass: "imul", prefixes: ["imul"] },
  { opClass: "incdec", prefixes: ["inc", "dec"] },
  { opClass: "unary", prefixes: ["not", "neg"] },
  { opClass: "shift", prefixes: ["shl", "sal", "shr", "sar"] },
  { opClass: "setcc", prefixes: ["set"] },
  { opClass: "cmovcc", prefixes: ["cmov"] },
  { opClass: "jmp", prefixes: ["jmp"] },
  { opClass: "jcc", prefixes: ["j"] },
  { opClass: "call", prefixes: ["call"] },
  { opClass: "push", prefixes: ["push"] },
  { opClass: "pop", prefixes: ["pop"] },
  { opClass: "ret", prefixes: ["ret"] },
  { opClass: "nop", prefixes: ["nop", "xchg"] },
];

export function classOfMnemonic(mnemonic: string, opClass: string): string {
  const lower = mnemonic.toLowerCase();
  if (lower.length === 0) {
    return opClass;
  }
  let bestClass = lower;
  let bestLength = 0;
  for (const entry of CLASS_MNEMONICS) {
    if (entry.opClass === "jcc" && opClass === "jmp") {
      continue;
    }
    for (const prefix of entry.prefixes) {
      if (lower.startsWith(prefix) && prefix.length > bestLength) {
        bestClass = entry.opClass;
        bestLength = prefix.length;
      }
    }
  }
  return bestClass;
}

type RegSpelling = { name: string; canonical: string; byte: boolean };

/** Every register name the profile can print, mapped to its identity and byte-ness. */
const REG_SPELLINGS: Map<string, RegSpelling> = registerSpellings();

function registerSpellings(): Map<string, RegSpelling> {
  const out = new Map<string, RegSpelling>();
  const addAll = (names: readonly string[], byte: boolean): void => {
    for (const name of names) {
      out.set(name, { name, canonical: normalizeReg(name), byte });
    }
  };
  addAll(REG64, false);
  addAll(REG32, false);
  addAll(REG16, false);
  addAll(REG8_NO_REX, true);
  addAll(REG8, true);
  return out;
}

/** The register names an oracle's operand text mentions, by spelling, without repeats. */
function oracleRegisters(operands: string): RegSpelling[] {
  const out: RegSpelling[] = [];
  const words = operands.match(/[A-Za-z][A-Za-z0-9]*/g) ?? [];
  for (const word of words) {
    const spelling = REG_SPELLINGS.get(word.toLowerCase());
    if (spelling !== undefined) {
      pushSpelling(out, spelling);
    }
  }
  return out;
}

function pushSpelling(list: RegSpelling[], spelling: RegSpelling): void {
  for (let i = 0; i < list.length; i++) {
    if ((list[i] as RegSpelling).name === spelling.name) {
      return;
    }
  }
  list.push(spelling);
}

/**
 * The registers the decoder names for an instruction, spelled as it found them. A
 * high-byte source keeps its own name here, which is the whole point: `al` and `ah`
 * reach the oracle as different operands.
 */
function decodedOperandRegisters(insn: DecodedInsn): string[] {
  const names: string[] = [];
  if (insn.dstReg !== null) {
    names.push(insn.dstReg);
  }
  if (insn.srcReg !== null) {
    names.push(insn.srcReg);
  }
  if (insn.opName !== "push" && insn.opName !== "pop") {
    for (const access of insn.memAccess) {
      if (access.base !== null) {
        names.push(access.base);
      }
      if (access.index !== null) {
        names.push(access.index);
      }
    }
  }
  if (insn.dstReg === null && insn.srcReg === null) {
    for (const reg of insn.readsRegs) {
      names.push(reg);
    }
  }
  return names;
}

type ByteHalves = { canonical: string; names: string[] };

/** The byte-half names a set of spellings uses, grouped by the register they belong to. */
function byteHalves(spellings: readonly RegSpelling[]): ByteHalves[] {
  const out: ByteHalves[] = [];
  for (let i = 0; i < spellings.length; i++) {
    const spelling = spellings[i] as RegSpelling;
    if (!spelling.byte) {
      continue;
    }
    let entry: ByteHalves | null = null;
    for (let j = 0; j < out.length; j++) {
      const candidate = out[j] as ByteHalves;
      if (candidate.canonical === spelling.canonical) {
        entry = candidate;
      }
    }
    if (entry === null) {
      entry = { canonical: spelling.canonical, names: [] };
      out.push(entry);
    }
    if (entry.names.indexOf(spelling.name) < 0) {
      entry.names.push(spelling.name);
    }
  }
  return out;
}

function canonicalNames(spellings: readonly RegSpelling[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < spellings.length; i++) {
    const canonical = (spellings[i] as RegSpelling).canonical;
    if (out.indexOf(canonical) < 0) {
      out.push(canonical);
    }
  }
  return out;
}

function namesText(names: readonly string[]): string {
  const sorted = names.slice().sort();
  let text = "";
  for (let i = 0; i < sorted.length; i++) {
    text = i === 0 ? (sorted[i] as string) : text + "," + (sorted[i] as string);
  }
  return text;
}

/**
 * Compares the registers the two decoders name. Boundaries and classes cannot see a
 * byte-half mix-up: `cmp al,0` and `cmp ah,0` have the same bytes, length, and class
 * and differ only in which half of rax they name. So every register we name must be
 * one the oracle names, and wherever we both name byte halves of the same register,
 * they must be the same halves.
 */
export function compareOperandRegisters(mine: DecodedInsn, operands: string): string | null {
  const theirs = oracleRegisters(operands);
  const ours: RegSpelling[] = [];
  for (const name of decodedOperandRegisters(mine)) {
    const spelling = REG_SPELLINGS.get(name.toLowerCase());
    if (spelling !== undefined) {
      pushSpelling(ours, spelling);
    }
  }
  const theirCanonical = canonicalNames(theirs);
  const missing: string[] = [];
  for (let i = 0; i < ours.length; i++) {
    const spelling = ours[i] as RegSpelling;
    if (theirCanonical.indexOf(spelling.canonical) < 0 && missing.indexOf(spelling.name) < 0) {
      missing.push(spelling.name);
    }
  }
  if (missing.length > 0) {
    return `ours names ${namesText(missing)}, the oracle's operands (${operands}) do not`;
  }
  const ourBytes = byteHalves(ours);
  const theirBytes = byteHalves(theirs);
  for (let i = 0; i < ourBytes.length; i++) {
    const oursHere = ourBytes[i] as ByteHalves;
    for (let j = 0; j < theirBytes.length; j++) {
      const theirsHere = theirBytes[j] as ByteHalves;
      if (theirsHere.canonical !== oursHere.canonical) {
        continue;
      }
      const oursText = namesText(oursHere.names);
      const theirText = namesText(theirsHere.names);
      if (oursText !== theirText) {
        return `we name ${oursText} of ${oursHere.canonical}, the oracle names ${theirText}`;
      }
    }
  }
  return null;
}

export function compareWithOracle(ours: readonly DecodedInsn[], oracle: readonly OracleInsn[]): Disagreement[] {
  const out: Disagreement[] = [];
  if (ours.length !== oracle.length) {
    out.push({ offset: 0, field: "count", ours: ours.length, oracle: oracle.length });
    return out;
  }
  for (let i = 0; i < ours.length; i++) {
    const mine = ours[i] as DecodedInsn;
    const theirs = oracle[i] as OracleInsn;
    if (mine.offset !== theirs.offset) {
      out.push({ offset: mine.offset, field: "offset", ours: mine.offset, oracle: theirs.offset });
      continue;
    }
    if (mine.length !== theirs.length) {
      out.push({ offset: mine.offset, field: "length", ours: mine.length, oracle: theirs.length });
      continue;
    }
    const theirClass = classOfMnemonic(theirs.mnemonic, mine.opClass);
    if (theirClass !== mine.opClass) {
      out.push({
        offset: mine.offset,
        field: "class",
        ours: mine.opClass,
        oracle: `${theirClass} (${theirs.mnemonic})`,
      });
      continue;
    }
    const operandProblem = compareOperandRegisters(mine, theirs.operands);
    if (operandProblem !== null) {
      out.push({
        offset: mine.offset,
        field: "operands",
        ours: decodedOperandRegisters(mine).join(","),
        oracle: `${operandProblem}; oracle operands: ${theirs.operands}`,
      });
    }
  }
  return out;
}

export function crossCheck(bytes: readonly number[], ours: readonly DecodedInsn[]): CrossCheckResult {
  const oracle = findOracle();
  if (oracle === null) {
    return {
      ok: false,
      code: "oracle-missing",
      message: `no independent decoder found; set ${ENV_ORACLE} or install llvm-objdump/objdump`,
      disagreements: [],
    };
  }
  const disassembled = disassembleWithOracle(bytes, oracle);
  if (disassembled.ok === false) {
    return { ok: false, code: disassembled.code, message: disassembled.message, disagreements: [] };
  }
  const disagreements = compareWithOracle(ours, disassembled.insns);
  if (disagreements.length > 0) {
    const first = disagreements[0] as Disagreement;
    return {
      ok: false,
      code: "decoder-disagreement",
      message: `decoders disagree at offset ${first.offset} on ${first.field}: ours ${first.ours}, oracle ${first.oracle}`,
      disagreements,
    };
  }
  return { ok: true, oracle, checked: ours.length };
}

/** Debugging helper: the bytes an oracle reported for one instruction. */
export function oracleBytesHex(bytes: readonly number[], insn: OracleInsn): string {
  return sliceHex(bytes, insn.offset, insn.offset + insn.length);
}
