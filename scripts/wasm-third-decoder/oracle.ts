/**
 * CI-only outside WebAssembly decoder oracle using pinned `wasm-tools 1.264.0` (Linux only).
 *
 * Nothing under `src/` imports this module, so `zero` gains zero runtime dependency on
 * `wasm-tools`. In CI (`.github/workflows/ci.yml`), the Linux `wasm-crosscheck` job
 * installs `wasm-tools` 1.264.0 and cross-checks our two pure-TypeScript decoders and
 * the WebAssembly corpus against `wasm-tools dump` and `wasm-tools validate`.
 */
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { encodePaddedU32Leb } from "../../src/wasm/slot.ts";
import { WASM_END_BYTE, WASM_MAGIC, WASM_VERSION } from "../../src/wasm/types.ts";

export const WASM_TOOLS_VERSION = "1.264.0";
export const WASM_TOOLS_ENV = "ZEROLANG_WASM_TOOLS";

const HERE = dirname(fileURLToPath(import.meta.url));
export const ROOT = join(HERE, "..", "..");

export type WasmToolsBinary =
  | { ok: true; path: string; version: string }
  | { ok: false; message: string };

export type WasmToolsSection = {
  offset: number;
  name: string;
};

export type WasmToolsInsn = {
  offset: number;
  length: number;
  bytesHex: string;
  opName: string;
  rest: string;
};

export type WasmToolsFunction = {
  funcIndex: number;
  insns: WasmToolsInsn[];
};

export type WasmToolsDumpResult =
  | { ok: true; version: string; sections: WasmToolsSection[]; functions: WasmToolsFunction[] }
  | { ok: false; message: string };

export type WasmToolsValidateResult =
  | { ok: true; version: string }
  | { ok: false; message: string };

let cached: WasmToolsBinary | null = null;

function installHint(): string {
  return [
    `the wasm third-decoder check requires Linux and wasm-tools ${WASM_TOOLS_VERSION}:`,
    `  curl -fsSL https://github.com/bytecodealliance/wasm-tools/releases/download/v${WASM_TOOLS_VERSION}/wasm-tools-${WASM_TOOLS_VERSION}-x86_64-linux.tar.gz | tar -xz`,
    `  or set ${WASM_TOOLS_ENV} to a wasm-tools ${WASM_TOOLS_VERSION} binary`,
  ].join("\n");
}

function run(path: string, args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const result = spawnSync(path, args, { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  return {
    status: result.status === null ? -1 : result.status,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

/** Resolves and verifies pinned `wasm-tools 1.264.0` on Linux. */
export function wasmToolsBinary(): WasmToolsBinary {
  if (cached !== null) {
    return cached;
  }
  if (process.platform !== "linux") {
    cached = {
      ok: false,
      message: `wasm-tools decode check is Linux-only (current platform: ${process.platform})`,
    };
    return cached;
  }
  const fromEnv = process.env[WASM_TOOLS_ENV];
  const candidate = fromEnv !== undefined && fromEnv.length > 0 ? fromEnv : "wasm-tools";
  const probed = run(candidate, ["--version"]);
  if (probed.status !== 0) {
    cached = { ok: false, message: `cannot run ${candidate} --version; ${installHint()}` };
    return cached;
  }
  const first = (probed.stdout.trim().split("\n")[0] ?? "").trim();
  const match = /^wasm-tools\s+([0-9]+\.[0-9]+\.[0-9]+)/.exec(first);
  if (match === null) {
    cached = { ok: false, message: `unexpected wasm-tools --version output: ${first}` };
    return cached;
  }
  const version = match[1] as string;
  if (version !== WASM_TOOLS_VERSION) {
    cached = {
      ok: false,
      message: `expected wasm-tools ${WASM_TOOLS_VERSION}, found ${version}; ${installHint()}`,
    };
    return cached;
  }
  cached = { ok: true, path: candidate, version };
  return cached;
}

const SECTION_LABEL_MAP: Record<string, string> = {
  "custom section": "custom",
  "type section": "type",
  "import section": "import",
  "func section": "function",
  "table section": "table",
  "memory section": "memory",
  "global section": "global",
  "export section": "export",
  "start section": "start",
  "element section": "element",
  "data count section": "data_count",
  "code section": "code",
  "data section": "data",
};

/** Parses `wasm-tools 1.264.0 dump` text into section headers and per-function instruction lists. */
export function parseWasmToolsDump(output: string, version: string): WasmToolsDumpResult {
  const lines = output.split("\n");
  const sections: WasmToolsSection[] = [];
  const functions: WasmToolsFunction[] = [];

  let inFunc = false;
  let seenLocalsHeader = false;
  let remainingLocalBlocks = 0;
  let currentFunc: WasmToolsFunction | null = null;
  let currentInsn: WasmToolsInsn | null = null;

  const flushInsn = (): void => {
    if (currentInsn !== null && currentFunc !== null) {
      currentFunc.insns.push(currentInsn);
      currentInsn = null;
    }
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    if (line.length === 0) continue;

    const funcBanner = /^=+\s+func\s+([0-9]+)\s+=+$/.exec(line.trim());
    if (funcBanner !== null) {
      flushInsn();
      currentFunc = { funcIndex: Number.parseInt(funcBanner[1] as string, 10), insns: [] };
      functions.push(currentFunc);
      inFunc = true;
      seenLocalsHeader = false;
      remainingLocalBlocks = 0;
      continue;
    }

    if (line.startsWith("---")) {
      continue;
    }

    // Continuation bytes line: `      | 02 03 04 05`
    const contMatch = /^\s+\|\s+([0-9a-f]{2}(?:\s+[0-9a-f]{2})*)\s*$/.exec(line);
    if (contMatch !== null) {
      if (currentInsn !== null) {
        const extra = (contMatch[1] as string).trim().split(/\s+/);
        currentInsn.length += extra.length;
        currentInsn.bytesHex = currentInsn.bytesHex + " " + extra.join(" ");
      }
      continue;
    }

    // Main row: ` 0x27 | 41 2a       | i32_const value:42`
    const rowMatch = /^\s*0x([0-9a-f]+)\s*\|\s*([0-9a-f]{2}(?:\s+[0-9a-f]{2})*)\s*\|\s*(.*)$/.exec(line);
    if (rowMatch === null) {
      continue;
    }
    const offset = Number.parseInt(rowMatch[1] as string, 16);
    const byteTokens = (rowMatch[2] as string).trim().split(/\s+/);
    const desc = (rowMatch[3] as string).trim();

    if (desc === "??") {
      return { ok: false, message: `wasm-tools dump reported unknown opcode (??) at offset 0x${offset.toString(16)}` };
    }

    const mappedSection = SECTION_LABEL_MAP[desc];
    if (mappedSection !== undefined) {
      flushInsn();
      inFunc = false;
      currentFunc = null;
      sections.push({ offset, name: mappedSection });
      continue;
    }

    if (inFunc === false || currentFunc === null) {
      continue;
    }

    if (desc === "size of function") {
      continue;
    }
    if (seenLocalsHeader === false) {
      const locMatch = /^([0-9]+)\s+local blocks$/.exec(desc);
      if (locMatch !== null) {
        seenLocalsHeader = true;
        remainingLocalBlocks = Number.parseInt(locMatch[1] as string, 10);
        continue;
      }
    }
    if (remainingLocalBlocks > 0) {
      remainingLocalBlocks -= 1;
      continue;
    }

    flushInsn();
    const spaceIdx = desc.indexOf(" ");
    const opName = spaceIdx < 0 ? desc : desc.slice(0, spaceIdx);
    const rest = spaceIdx < 0 ? "" : desc.slice(spaceIdx + 1).trim();
    currentInsn = {
      offset,
      length: byteTokens.length,
      bytesHex: byteTokens.join(" "),
      opName,
      rest,
    };
  }

  flushInsn();
  return { ok: true, version, sections, functions };
}

/** Runs `wasm-tools 1.264.0 dump` on a complete `.wasm` module. */
export function dumpWasmModule(bytes: readonly number[]): WasmToolsDumpResult {
  const bin = wasmToolsBinary();
  if (bin.ok === false) return bin;
  const dir = mkdtempSync(join(tmpdir(), "wasm-tools-dump-"));
  try {
    const file = join(dir, "mod.wasm");
    writeFileSync(file, Uint8Array.from(bytes));
    const res = run(bin.path, ["dump", file]);
    if (res.status !== 0) {
      return {
        ok: false,
        message: `wasm-tools dump exited ${String(res.status)}: ${(res.stderr || res.stdout).trim()}`,
      };
    }
    return parseWasmToolsDump(res.stdout, bin.version);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Runs `wasm-tools 1.264.0 validate` on a complete `.wasm` module. */
export function validateWasmModule(bytes: readonly number[]): WasmToolsValidateResult {
  const bin = wasmToolsBinary();
  if (bin.ok === false) return bin;
  const dir = mkdtempSync(join(tmpdir(), "wasm-tools-val-"));
  try {
    const file = join(dir, "mod.wasm");
    writeFileSync(file, Uint8Array.from(bytes));
    const res = run(bin.path, ["validate", file]);
    if (res.status !== 0) {
      return {
        ok: false,
        message: `wasm-tools validate failed: ${(res.stderr || res.stdout).trim()}`,
      };
    }
    return { ok: true, version: bin.version };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * Wraps a standalone raw instruction stream (without leading locals or closing `end`) into
 * a minimal `.wasm` module, runs `wasm-tools 1.264.0 dump`, and returns the decoded
 * instructions with offsets rebased to `0`.
 */
export function dumpWasmInstructions(
  bytes: readonly number[],
  requireEnd: boolean = false,
): { ok: true; version: string; insns: WasmToolsInsn[] } | { ok: false; message: string } {
  const body = requireEnd ? [0x00, ...bytes] : [0x00, ...bytes, WASM_END_BYTE];
  const typeP = [0x01, 0x60, 0x00, 0x00];
  const funcP = [0x01, 0x00];
  const encBody = encodePaddedU32Leb(body.length);
  const encType = encodePaddedU32Leb(typeP.length);
  const encFunc = encodePaddedU32Leb(funcP.length);
  if (!encBody.ok || !encType.ok || !encFunc.ok) {
    return { ok: false, message: "failed to encode wrapper LEB128" };
  }
  const codeP = [0x01, ...encBody.bytes, ...body];
  const encCode = encodePaddedU32Leb(codeP.length);
  if (!encCode.ok) {
    return { ok: false, message: "failed to encode code section LEB128" };
  }
  const prefix = [
    ...WASM_MAGIC,
    ...WASM_VERSION,
    0x01, ...encType.bytes, ...typeP,
    0x03, ...encFunc.bytes, ...funcP,
    0x0a, ...encCode.bytes, 0x01, ...encBody.bytes, 0x00,
  ];
  const insnBase = prefix.length;
  const modBytes = requireEnd ? [...prefix, ...bytes] : [...prefix, ...bytes, WASM_END_BYTE];
  const dumped = dumpWasmModule(modBytes);
  if (dumped.ok === false) return dumped;
  if (dumped.functions.length !== 1) {
    return { ok: false, message: `expected 1 wrapper function in dump, got ${String(dumped.functions.length)}` };
  }
  const raw = (dumped.functions[0] as WasmToolsFunction).insns;
  const sliced = requireEnd ? raw : raw.slice(0, raw.length - 1);
  const rebased: WasmToolsInsn[] = [];
  for (let i = 0; i < sliced.length; i++) {
    const insn = sliced[i] as WasmToolsInsn;
    rebased.push({
      offset: insn.offset - insnBase,
      length: insn.length,
      bytesHex: insn.bytesHex,
      opName: insn.opName,
      rest: insn.rest,
    });
  }
  return { ok: true, version: dumped.version, insns: rebased };
}
