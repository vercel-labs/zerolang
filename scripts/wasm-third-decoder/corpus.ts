/**
 * CI-only WebAssembly corpus decode cross-check against pinned `wasm-tools 1.264.0` (Linux only).
 *
 * Checks every `.wasm` artifact in the repository (`catalog/`, `test/`, `docs/`, `examples/`),
 * every materialized module template from `src/wasm/templates.ts` when present, and the
 * built-in Core + Fixed-Width SIMD + padded-slot corpus through:
 *   1. both in-process pure-TypeScript decoders (`decode.ts` and `oracle.ts`),
 *   2. `wasm-tools 1.264.0 dump` (comparing sections, function counts, instruction offsets,
 *      lengths, canonical mnemonics, and immediate operands), and
 *   3. `wasm-tools 1.264.0 validate` for full valid modules.
 *
 *   node scripts/wasm-third-decoder/corpus.ts [--verbose]
 *
 * Exit status: 0 when every corpus item agreed, 1 on a disagreement or validation failure,
 * 2 when `wasm-tools 1.264.0` is unavailable or the host is not Linux.
 */
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { pathToFileURL } from "node:url";

import { crossCheckWasmInstructions, crossCheckWasmModule } from "../../src/wasm/cross-check.ts";
import { decodeWasmInstructions, decodeWasmModule } from "../../src/wasm/decode.ts";
import { encodePaddedU32Leb } from "../../src/wasm/slot.ts";
import { WASM_END_BYTE, WASM_MAGIC, WASM_TRAP_BYTE, WASM_VERSION } from "../../src/wasm/types.ts";
import {
  compareInsnsAgainstWasmTools,
  compareModuleAgainstWasmTools,
  type WasmThirdDisagreement,
} from "./compare.ts";
import {
  ROOT,
  dumpWasmInstructions,
  dumpWasmModule,
  validateWasmModule,
  wasmToolsBinary,
} from "./oracle.ts";

export type WasmCorpusItem = {
  source: string;
  kind: "module" | "instructions";
  bytes: number[];
  validate: boolean;
  memory64?: boolean;
  threads?: boolean;
};

const RESERVED_FD = new Set<number>([
  0x9a, 0xa2, 0xa5, 0xa6, 0xaf, 0xb0, 0xb2, 0xb3, 0xb4, 0xbb,
  0xc2, 0xc5, 0xc6, 0xcf, 0xd0, 0xd2, 0xd3, 0xd4, 0xe2, 0xee,
]);

function uleb(v: number): number[] {
  const out: number[] = [];
  let n = v >>> 0;
  do {
    let b = n & 0x7f;
    n = n >>> 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return out;
}

function padded(v: number): number[] {
  const enc = encodePaddedU32Leb(v);
  if (enc.ok === false) throw new Error(enc.message);
  return enc.bytes;
}

function sec(id: number, payload: readonly number[]): number[] {
  return [id, ...padded(payload.length), ...payload];
}

function utf8(s: string): number[] {
  const b = Buffer.from(s, "utf8");
  const out: number[] = [b.length];
  for (let i = 0; i < b.length; i++) out.push(b[i] as number);
  return out;
}

function walkWasmFiles(dir: string, out: WasmCorpusItem[]): void {
  if (existsSync(dir) === false) return;
  for (const entry of readdirSync(dir)) {
    if (entry === "node_modules" || entry === ".next" || entry === "dist") continue;
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) {
      walkWasmFiles(path, out);
      continue;
    }
    if (path.endsWith(".wasm")) {
      const bytes: number[] = [];
      for (const byte of readFileSync(path)) bytes.push(byte);
      const rel = relative(ROOT, path);
      out.push({
        source: rel,
        kind: "module",
        bytes,
        validate: true,
        memory64: rel.endsWith("64.wasm") || rel.includes("-wasm64"),
        threads: rel.endsWith("-threads.wasm") || rel.includes("-threads.") || rel.includes("/threads-") || rel.startsWith("threads-"),
      });
    }
  }
}

/** Builds the complete Core + 0xfc instruction corpus stream. */
export function buildCoreOpcodeCorpus(): number[] {
  const bytes: number[] = [
    0x00, 0x01,
    0x02, 0x40, 0x03, 0x7f, 0x04, 0x00, 0x0c, 0x01, 0x05, 0x0d, 0x00,
    0x0e, 0x02, 0x00, 0x01, 0x02,
    0x0b, 0x0b, 0x0b,
    0x0f,
    0x10, 0x03,
    0x11, 0x02, 0x01,
    0x1a, 0x1b, 0x1c, 0x01, 0x7e, 0x1c, 0x02, 0x7f, 0x7d,
    0x20, 0x00, 0x21, 0x01, 0x22, 0x02, 0x23, 0x00, 0x24, 0x01, 0x25, 0x00, 0x26, 0x01,
    0x3f, 0x00, 0x40, 0x00,
    0x41, 0x00, 0x41, 0x7f, 0x41, 0xff, 0xff, 0xff, 0xff, 0x07, 0x41, 0x80, 0x80, 0x80, 0x80, 0x78,
    0x42, 0x00, 0x42, 0x7f,
    0x42, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00,
    0x42, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f,
    0x43, 0x00, 0x00, 0x00, 0x80, 0x43, 0x01, 0x00, 0xc0, 0x7f,
    0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
    0x44, 0xef, 0xbe, 0xad, 0xde, 0x00, 0x00, 0xf8, 0x7f,
    0xd0, 0x70, 0xd0, 0x6f, 0xd1, 0xd2, 0x04,
  ];
  for (let op = 0x28; op <= 0x3e; op++) bytes.push(op, 0x02, 0x04);
  for (let op = 0x45; op <= 0xc4; op++) bytes.push(op);
  for (let sub = 0; sub <= 7; sub++) bytes.push(0xfc, sub);
  bytes.push(0xfc, 8, 0x01, 0x00);
  bytes.push(0xfc, 9, 0x01);
  bytes.push(0xfc, 10, 0x00, 0x00);
  bytes.push(0xfc, 11, 0x00);
  bytes.push(0xfc, 12, 0x02, 0x00);
  bytes.push(0xfc, 13, 0x02);
  bytes.push(0xfc, 14, 0x01, 0x00);
  bytes.push(0xfc, 15, 0x00);
  bytes.push(0xfc, 16, 0x00);
  bytes.push(0xfc, 17, 0x00);
  return bytes;
}

/** Builds a stream exercising all 236 valid Fixed-Width SIMD (`0xfd`) opcodes. */
export function buildSimdOpcodeCorpus(): number[] {
  const bytes: number[] = [];
  for (let op = 0; op <= 255; op++) {
    if (RESERVED_FD.has(op)) continue;
    bytes.push(0xfd, ...uleb(op));
    if ((op >= 0x00 && op <= 0x0b) || op === 0x5c || op === 0x5d) {
      bytes.push(0x00, 0x10);
    } else if (op === 0x0c) {
      for (let k = 0; k < 16; k++) bytes.push(k);
    } else if (op === 0x0d) {
      for (let k = 0; k < 16; k++) bytes.push((k * 2) % 32);
    } else if (op >= 0x15 && op <= 0x22) {
      bytes.push(0x01);
    } else if (op >= 0x54 && op <= 0x5b) {
      bytes.push(0x00, 0x08, 0x01);
    }
  }
  return bytes;
}

/** Builds a valid padded-LEB128 module with fixed 256-byte and 8192-byte slots and 0x00 slack. */
export function buildPaddedSlotCorpusModule(): number[] {
  const cap0 = 256;
  const used0 = [0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0f];
  const body0 = new Array<number>(cap0).fill(WASM_TRAP_BYTE);
  for (let i = 0; i < used0.length; i++) body0[i] = used0[i] as number;
  body0[cap0 - 1] = WASM_END_BYTE;

  const cap1 = 8192;
  const body1 = new Array<number>(cap1).fill(WASM_TRAP_BYTE);
  body1[cap1 - 1] = WASM_END_BYTE;

  const typeP = [0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f];
  const funcP = [0x02, 0x00, 0x00];
  const memP = [0x01, 0x01, 0x01, 0x01];
  const expP = [0x02, ...utf8("memory"), 0x02, 0x00, ...utf8("add"), 0x00, 0x00];
  const codeP = [0x02, ...padded(cap0), ...body0, ...padded(cap1), ...body1];
  return [
    ...WASM_MAGIC,
    ...WASM_VERSION,
    ...sec(1, typeP),
    ...sec(3, funcP),
    ...sec(5, memP),
    ...sec(7, expP),
    ...sec(10, codeP),
  ];
}

/** Builds a valid Memory64 (wasm64) module exercising u64 limits, >4 GiB memarg offset, SIMD, bulk fill, and i64 data offset. */
export function buildWasm64CorpusModule(): number[] {
  const sec = (id: number, payload: readonly number[]): number[] => [id, ...padded(payload.length), ...payload];
  const utf8 = (s: string): number[] => {
    const b = Array.from(Buffer.from(s, "utf8"));
    return [...uleb(b.length), ...b];
  };
  // Type 0: (i64) -> (i64), Type 1: (i64, i32, i64) -> ()
  const typeP = [
    0x02,
    0x60, 0x01, 0x7e, 0x01, 0x7e,
    0x60, 0x03, 0x7e, 0x7f, 0x7e, 0x00,
  ];
  const funcP = [0x02, 0x00, 0x01];
  // Memory 0: flags=0x05 (memory64 + max), min=1, max=16
  const memP = [0x01, 0x05, 0x01, 0x10];
  const expP = [0x02, ...utf8("memory"), 0x02, 0x00, ...utf8("load64"), 0x00, 0x00];
  // Func 0: local.get 0; i64.load align=0 offset=0x1_0000_0000 (80 80 80 80 10); drop; memory.size 0; end
  const body0 = [
    0x00,
    0x20, 0x00,
    0x29, 0x00, 0x80, 0x80, 0x80, 0x80, 0x10,
    0x1a,
    0x3f, 0x00,
    WASM_END_BYTE,
  ];
  // Func 1: local.get 0; local.get 1; local.get 2; memory.fill 0; end
  const body1 = [
    0x00,
    0x20, 0x00,
    0x20, 0x01,
    0x20, 0x02,
    0xfc, 0x0b, 0x00,
    WASM_END_BYTE,
  ];
  const codeP = [0x02, ...padded(body0.length), ...body0, ...padded(body1.length), ...body1];
  // Active data segment at i64.const 16
  const dataP = [0x01, 0x00, 0x42, 0x10, WASM_END_BYTE, 0x03, 0x41, 0x42, 0x43];
  return [
    ...WASM_MAGIC,
    ...WASM_VERSION,
    ...sec(1, typeP),
    ...sec(3, funcP),
    ...sec(5, memP),
    ...sec(7, expP),
    ...sec(10, codeP),
    ...sec(11, dataP),
  ];
}

/** Builds a valid WebAssembly Threads module exercising shared memory (`0x03` or `0x07`), all 67 `0xfe` opcodes, and a non-minimal 5-byte LEB128 sub-opcode. */
export function buildWasmThreadsCorpusModule(memory64: boolean): number[] {
  const sec = (id: number, payload: readonly number[]): number[] => [id, ...padded(payload.length), ...payload];
  const utf8 = (s: string): number[] => {
    const b = Array.from(Buffer.from(s, "utf8"));
    return [...uleb(b.length), ...b];
  };
  const typeP = [0x01, 0x60, 0x00, 0x00];
  const funcP = [0x01, 0x00];
  // Memory 0: flags=0x03 (wasm32 shared+max) or 0x07 (wasm64 shared+max), min=1, max=4
  const memP = [0x01, memory64 ? 0x07 : 0x03, 0x01, 0x04];
  const expP = [0x02, ...utf8("memory"), 0x02, 0x00, ...utf8("atomics67"), 0x00, 0x00];
  const insns: number[] = [];
  // 0x00 notify (a2), 0x01 wait32 (a2), 0x02 wait64 (a3), 0x03 atomic.fence (reserved 0x00)
  // Include a non-minimal 5-byte LEB128 encoding for sub-opcode 0x03 (83 80 80 80 00) as well.
  const offBytes = memory64 ? [0x80, 0x80, 0x80, 0x80, 0x10] : [0x10]; // >4 GiB offset on wasm64
  insns.push(
    0x00, 0xfe, 0x00, 0x02, ...offBytes,
    0x00, 0xfe, 0x01, 0x02, 0x00,
    0x00, 0xfe, 0x02, 0x03, 0x00,
    0x00, 0xfe, 0x03, 0x00,
    0x00, 0xfe, 0x83, 0x80, 0x80, 0x80, 0x00, 0x00,
  );
  const slotAligns: readonly number[] = [2, 3, 0, 1, 0, 1, 2];
  for (let base = 0x10; base <= 0x48; base += 7) {
    for (let k = 0; k < 7; k++) {
      insns.push(0x00, 0xfe, base + k, slotAligns[k] as number, 0x00);
    }
  }
  insns.push(0x00, WASM_END_BYTE);
  const body = [0x00, ...insns];
  const codeP = [0x01, ...padded(body.length), ...body];
  return [
    ...WASM_MAGIC,
    ...WASM_VERSION,
    ...sec(1, typeP),
    ...sec(3, funcP),
    ...sec(5, memP),
    ...sec(7, expP),
    ...sec(10, codeP),
  ];
}

/** Collects `.wasm` files from the tree, templates if present, and built-in Core+SIMD corpus items. */
export function buildWasmMultiMemoryCorpusModule(): number[] {
  // 2 memories: mem0 [1..2], mem1 [1..2]; DataCount=1; exercises multi-memory scalar, SIMD,
  // lane, bulk copy/fill/init, memory.size/grow, and active data on mem1.
  const bodyInsns = [
    // i32.load mem=1 align=2 offset=4
    0x41, 0x00, 0x28, 0x42, 0x01, 0x04, 0x1a,
    // i32.store mem=1 align=2 offset=8
    0x41, 0x00, 0x41, 0x2a, 0x36, 0x42, 0x01, 0x08,
    // v128.load mem=1 align=4 offset=16; v128.store mem=0 align=4 offset=0
    0x41, 0x00, 0x41, 0x00, 0xfd, 0x00, 0x44, 0x01, 0x10, 0xfd, 0x0b, 0x04, 0x00,
    // v128.load32_lane mem=1 align=2 offset=0 lane=1; drop
    0x41, 0x00, 0xfd, 0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfd, 0x56, 0x42, 0x01, 0x00, 0x01, 0x1a,
    // memory.copy dst=0 src=1
    0x41, 0x00, 0x41, 0x00, 0x41, 0x10, 0xfc, 0x0a, 0x00, 0x01,
    // memory.fill mem=1
    0x41, 0x00, 0x41, 0x00, 0x41, 0x08, 0xfc, 0x0b, 0x01,
    // memory.init data=0 mem=1
    0x41, 0x00, 0x41, 0x00, 0x41, 0x02, 0xfc, 0x08, 0x00, 0x01,
    // memory.size 1; memory.grow 1; drop
    0x3f, 0x01, 0x1a, 0x41, 0x00, 0x40, 0x01, 0x1a,
    // return 0
    0x41, 0x00,
  ];
  const body = [0x00, ...bodyInsns, WASM_END_BYTE];
  return [
    ...WASM_MAGIC,
    ...WASM_VERSION,
    ...sec(1, [0x01, 0x60, 0x00, 0x01, 0x7f]),
    ...sec(3, [0x01, 0x00]),
    ...sec(5, [0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02]),
    ...sec(7, [0x01, ...utf8("mm"), 0x00, 0x00]),
    ...sec(12, [0x01]),
    ...sec(10, [0x01, ...padded(body.length), ...body]),
    ...sec(11, [0x01, 0x01, 0x02, 0xaa, 0xbb]),
  ];
}

export async function collectWasmCorpus(): Promise<WasmCorpusItem[]> {
  const items: WasmCorpusItem[] = [];
  for (const sub of ["catalog", "test", "docs", "examples"]) {
    walkWasmFiles(join(ROOT, sub), items);
  }
  items.sort((a, b) => (a.source < b.source ? -1 : a.source > b.source ? 1 : 0));

  // Automatically pick up module templates from src/wasm/templates.ts when present.
  const templatesPath = join(ROOT, "src", "wasm", "templates.ts");
  if (existsSync(templatesPath)) {
    const mod = (await import(pathToFileURL(templatesPath).href)) as {
      WASM_TEMPLATES?: readonly { name: string; target?: string }[];
      materializeWasmTemplate?: (tpl: { name: string; target?: string }) => { ok: true; bytes: number[] } | { ok: false; message: string };
    };
    if (Array.isArray(mod.WASM_TEMPLATES) && typeof mod.materializeWasmTemplate === "function") {
      for (const tpl of mod.WASM_TEMPLATES) {
        const mat = mod.materializeWasmTemplate(tpl);
        if (mat.ok) {
          const isMemory64 = typeof tpl.target === "string" && tpl.target.startsWith("wasm64-");
          const isThreads = typeof tpl.target === "string" && tpl.target.endsWith("-threads");
          items.push({
            source: `template:${tpl.name}`,
            kind: "module",
            bytes: mat.bytes,
            validate: true,
            memory64: isMemory64,
            threads: isThreads,
          });
        }
      }
    }
  }

  items.push(
    { source: "builtin:core-opcodes", kind: "instructions", bytes: buildCoreOpcodeCorpus(), validate: false },
    { source: "builtin:simd-opcodes", kind: "instructions", bytes: buildSimdOpcodeCorpus(), validate: false },
    { source: "builtin:padded-slots-module", kind: "module", bytes: buildPaddedSlotCorpusModule(), validate: true },
    { source: "builtin:wasm64-module", kind: "module", bytes: buildWasm64CorpusModule(), validate: true, memory64: true },
    { source: "builtin:wasm32-threads-module", kind: "module", bytes: buildWasmThreadsCorpusModule(false), validate: true, memory64: false, threads: true },
    { source: "builtin:wasm64-threads-module", kind: "module", bytes: buildWasmThreadsCorpusModule(true), validate: true, memory64: true, threads: true },
    { source: "builtin:wasm32-multi-memory-module", kind: "module", bytes: buildWasmMultiMemoryCorpusModule(), validate: true },
  );
  return items;
}

export type WasmCorpusRunResult = {
  items: number;
  instructionsChecked: number;
  validatedModules: number;
  disagreements: WasmThirdDisagreement[];
  version: string;
};

export async function runWasmCorpusCheck(
  items: readonly WasmCorpusItem[],
  verbose: boolean = false,
): Promise<{ ok: true; summary: WasmCorpusRunResult } | { ok: false; message: string }> {
  const bin = wasmToolsBinary();
  if (bin.ok === false) {
    return { ok: false, message: bin.message };
  }

  const disagreements: WasmThirdDisagreement[] = [];
  let instructionsChecked = 0;
  let validatedModules = 0;

  for (const item of items) {
    if (item.kind === "module") {
      const decOpts = { memory64: item.memory64 === true, threads: item.threads === true };
      const primary = decodeWasmModule(item.bytes, decOpts);
      if (primary.ok === false) {
        disagreements.push({
          source: item.source,
          offset: primary.offset,
          field: "outside-rejects",
          ours: `refused(${primary.code})`,
          outside: "not-run",
          message: `${item.source}: primary decoder refused corpus module: ${primary.message}`,
        });
        continue;
      }
      const inProc = crossCheckWasmModule(item.bytes, primary.module, decOpts);
      if (inProc.ok === false) {
        disagreements.push({
          source: item.source,
          offset: 0,
          field: "outside-rejects",
          ours: "in-process-disagreement",
          outside: inProc.message,
          message: `${item.source}: in-process decoders disagreed: ${inProc.message}`,
        });
        continue;
      }
      const dumped = dumpWasmModule(item.bytes);
      if (dumped.ok === false) {
        disagreements.push({
          source: item.source,
          offset: 0,
          field: "outside-rejects",
          ours: "accepted",
          outside: dumped.message,
          message: `${item.source}: wasm-tools dump rejected module our decoders accepted: ${dumped.message}`,
        });
        continue;
      }
      const diffs = compareModuleAgainstWasmTools(item.source, primary.module, dumped);
      for (const d of diffs) disagreements.push(d);
      instructionsChecked += inProc.checkedInstructions;

      if (item.validate) {
        const val = validateWasmModule(item.bytes);
        if (val.ok === false) {
          disagreements.push({
            source: item.source,
            offset: 0,
            field: "outside-rejects",
            ours: "valid-corpus-module",
            outside: val.message,
            message: `${item.source}: ${val.message}`,
          });
        } else {
          validatedModules += 1;
        }
      }
      if (verbose && diffs.length === 0) {
        process.stdout.write(`ok ${item.source} (${String(inProc.checkedInstructions)} insns)\n`);
      }
    } else {
      const primary = decodeWasmInstructions(item.bytes);
      if (primary.ok === false) {
        disagreements.push({
          source: item.source,
          offset: primary.offset,
          field: "outside-rejects",
          ours: `refused(${primary.code})`,
          outside: "not-run",
          message: `${item.source}: primary decoder refused corpus stream: ${primary.message}`,
        });
        continue;
      }
      const inProc = crossCheckWasmInstructions(item.bytes, primary.insns);
      if (inProc.ok === false) {
        disagreements.push({
          source: item.source,
          offset: 0,
          field: "outside-rejects",
          ours: "in-process-disagreement",
          outside: inProc.message,
          message: `${item.source}: in-process decoders disagreed: ${inProc.message}`,
        });
        continue;
      }
      const dumped = dumpWasmInstructions(item.bytes);
      if (dumped.ok === false) {
        disagreements.push({
          source: item.source,
          offset: 0,
          field: "outside-rejects",
          ours: `accepted(${String(primary.insns.length)} insns)`,
          outside: dumped.message,
          message: `${item.source}: wasm-tools dump rejected stream our decoders accepted: ${dumped.message}`,
        });
        continue;
      }
      const diffs = compareInsnsAgainstWasmTools(item.source, primary.insns, dumped.insns);
      for (const d of diffs) disagreements.push(d);
      instructionsChecked += primary.insns.length;
      if (verbose && diffs.length === 0) {
        process.stdout.write(`ok ${item.source} (${String(primary.insns.length)} insns)\n`);
      }
    }
  }

  return {
    ok: true,
    summary: {
      items: items.length,
      instructionsChecked,
      validatedModules,
      disagreements,
      version: bin.version,
    },
  };
}

export async function main(): Promise<void> {
  const verbose = process.argv.indexOf("--verbose") >= 0;
  const items = await collectWasmCorpus();
  const result = await runWasmCorpusCheck(items, verbose);
  if (result.ok === false) {
    process.stderr.write(`wasm-third-decoder corpus: ${result.message}\n`);
    process.exit(2);
  }
  const { summary } = result;
  for (const d of summary.disagreements) {
    process.stdout.write(`DISAGREEMENT ${d.message}\n`);
  }
  process.stdout.write(
    `wasm-third-decoder corpus: ${String(summary.items)} corpus items, ` +
      `${String(summary.instructionsChecked)} instructions checked, ` +
      `${String(summary.validatedModules)} modules validated, ` +
      `${String(summary.disagreements.length)} disagreements, ` +
      `wasm-tools ${summary.version}\n`,
  );
  process.exit(summary.disagreements.length === 0 ? 0 : 1);
}

if (import.meta.main) {
  await main();
}
