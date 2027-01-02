/**
 * Static whole-module closed-world immutability proof for WebAssembly multi-memory `#1`
 * (read-only table memory, default cap `256 KiB` = 4 pages).
 *
 * Precedent:
 *  - W3C WebAssembly Core 3.0 Multi-Memory isolation semantics (module-private linear memories
 *    are unreachable by the host unless imported or exported).
 *  - Closed-world static effect analysis (Nielson, Nielson & Hankin, *Principles of Program
 *    Analysis*, Ch. 5): every function body in the decoded `WasmDecodedModule` AST is scanned
 *    fail-closed so all local, intra-module callee, bulk, SIMD, atomic, and host write paths
 *    to memory `#1` are ruled out.
 *
 * Requirements for a verified read-only memory `#1`:
 *  - Memory `#1` must exist (`totalMemories >= 2`), be strictly non-shared, have an explicit
 *    bounded max limit (`<= maxPages`, default 4 pages = 256 KiB) with `min <= max`, and be
 *    32-bit unless `options.memory64 === true`.
 *  - Memory `#1` must be module-owned (not imported): because WebAssembly assigns imported
 *    memories starting at index `0`, an imported memory `#1` always coexists with imported
 *    memory `#0`, and two imported memories (even with distinct import names) can be bound
 *    to the same host `WebAssembly.Memory` instance.
 *  - Memory `#1` must never be exported (unless `attestedReadOnlyExportMem1: true`).
 *  - Every function body in `mod.codes` is scanned over the decoded AST: any scalar, SIMD, or
 *    atomic store/RMW/wait/notify, `memory.grow`, `memory.fill`, `memory.init`, or `memory.copy`
 *    with destination `memIdx === 1`, or any out-of-range `memIdx >= totalMemories`, fails closed.
 *  - Any host import declaring a write span to memory `#1`, or any unmodeled host import /
 *    imported-table `call_indirect` when memory `#1` is imported or exported, fails closed
 *    (`wasm-rodata-mem1-host-write`).
 */
import { decodeWasmModule, type WasmDecodedModule } from "./decode.ts";
import { findBrowserHostImport, type BrowserHostImportSpec } from "./host-imports.ts";
import {
  WASM64_SAFE_MAX_PAGES,
  WASM_PAGE_BYTES,
  type WasmFeatureSet,
  type WasmLimits,
} from "./types.ts";
import { WASI_PREVIEW1_MODULE, findWasiImport } from "./wasi.ts";

export const WASM_RODATA_MEM1_MAX_PAGES = 4; // 4 * 65536 = 262,144 B (256 KiB)

export type WasmRoMem1ProofOptions = {
  /** Maximum permitted explicit max limit in pages for memory `#1` (defaults to `4` = 256 KiB). */
  readonly maxPages?: number;
  /** Allow 64-bit Memory64 limits/offsets when proving memory `#1` (defaults to `false`). */
  readonly memory64?: boolean;
  /** Allow decoding `0xfe` atomic opcodes in raw-byte mode (defaults to `true`). */
  readonly threads?: boolean;
  /** Opt-in WebAssembly extension authorizations (`tail-call`, `relaxed-simd`, `wide-arithmetic`). */
  readonly features?: WasmFeatureSet;
  /** Explicit operator attestation that an imported memory `#1` is immutable after instantiation. */
  readonly attestedImmutableMem1?: boolean;
  /** Explicit operator attestation that an exported memory `#1` is exposed strictly read-only. */
  readonly attestedReadOnlyExportMem1?: boolean;
  /** Operator-attested browser host import manifests checked for memory `#1` write freedom. */
  readonly hostImports?: readonly BrowserHostImportSpec[];
};

export type WasmRoMem1ProofOk = {
  readonly ok: true;
  readonly mem1MinPages: number;
  readonly mem1MaxPages: number;
  readonly functionsScanned: number;
  readonly mem1Loads: number;
  readonly mem1CopySources: number;
  readonly mem1ImportedAttested?: boolean;
  readonly mem1ExportedRoAttested?: boolean;
};

export type WasmRoMem1ProofResult =
  | WasmRoMem1ProofOk
  | {
      readonly ok: false;
      readonly code: string;
      readonly offset: number;
      readonly message: string;
    };

function fail(code: string, offset: number, message: string): WasmRoMem1ProofResult {
  return { ok: false, code, offset, message };
}

function byteAtRaw(bytes: readonly number[] | Uint8Array, idx: number): number {
  return bytes instanceof Uint8Array ? (bytes[idx] as number) : (bytes[idx] as number);
}

/** Detects whether a raw module binary contains a duplicate non-custom section ID. */
function hasDuplicateNonCustomSection(bytes: readonly number[] | Uint8Array): boolean {
  if (bytes.length < 8) return false;
  const seen = new Set<number>();
  let pos = 8;
  while (pos < bytes.length) {
    const id = byteAtRaw(bytes, pos);
    pos += 1;
    if (id !== 0) {
      if (seen.has(id)) return true;
      seen.add(id);
    }
    // Read u32 LEB128 section payload length.
    let len = 0;
    let shift = 0;
    let ok = false;
    for (let i = 0; i < 5 && pos < bytes.length; i++) {
      const b = byteAtRaw(bytes, pos);
      pos += 1;
      len += (b & 0x7f) * Math.pow(2, shift);
      if ((b & 0x80) === 0) {
        ok = true;
        break;
      }
      shift += 7;
    }
    if (!ok || pos + len > bytes.length) return false;
    pos += len;
  }
  return false;
}

/**
 * Verifies statically over a decoded `WasmDecodedModule` AST that multi-memory `#1` is
 * non-shared, bounded (`<= maxPages`, default 4 pages = 256 KiB), non-imported (or
 * immutable-attested), non-exported (or RO-attested), and free of all local, callee, bulk,
 * SIMD, atomic, and host writes after instantiation.
 */
export function verifyDecodedWasmReadOnlyMemory1(
  mod: WasmDecodedModule,
  options?: WasmRoMem1ProofOptions,
): WasmRoMem1ProofResult {
  const maxPagesCap = options?.maxPages ?? WASM_RODATA_MEM1_MAX_PAGES;
  const allowMem64 = options?.memory64 === true;
  const attestedImmutableMem1 = options?.attestedImmutableMem1 === true;
  const attestedReadOnlyExportMem1 = options?.attestedReadOnlyExportMem1 === true;
  const hostImports = options?.hostImports;

  let importedMemories = 0;
  let importedTables = 0;
  const allMemories: WasmLimits[] = [];

  for (let i = 0; i < mod.imports.length; i++) {
    const imp = mod.imports[i]!;
    if (imp.desc.kind === "memory") {
      importedMemories += 1;
      allMemories.push(imp.desc.memoryType.limits);
    } else if (imp.desc.kind === "table") {
      importedTables += 1;
    }
  }
  for (let i = 0; i < mod.memories.length; i++) {
    allMemories.push(mod.memories[i]!.limits);
  }

  const totalMemories = allMemories.length;
  if (totalMemories < 2) {
    return fail(
      "wasm-rodata-mem1-missing",
      0,
      `expected at least 2 memories (mem0 linear + mem1 read-only table), found ${String(totalMemories)}`,
    );
  }

  const mem1IsImported = importedMemories >= 2;
  if (mem1IsImported) {
    return fail(
      "wasm-rodata-mem1-imported",
      0,
      attestedImmutableMem1
        ? "read-only memory #1 cannot be imported alongside another imported memory (distinct host memory imports can alias the same WebAssembly.Memory)"
        : "read-only memory #1 must be module-owned, not imported",
    );
  }

  const mem1 = allMemories[1]!;
  if (mem1.shared === true) {
    return fail("wasm-rodata-mem1-invalid-flags", 0, "read-only memory #1 must be non-shared");
  }
  if (mem1.memory64 === true && !allowMem64) {
    return fail("wasm-rodata-mem1-invalid-flags", 0, "read-only memory #1 must be non-shared 32-bit memory");
  }
  if (
    mem1.max === null ||
    (mem1.minHi ?? 0) !== 0 ||
    (mem1.maxHi ?? 0) !== 0 ||
    mem1.max > maxPagesCap ||
    mem1.min > mem1.max
  ) {
    return fail(
      "wasm-rodata-mem1-limit",
      0,
      `read-only memory #1 must declare explicit max <= ${String(maxPagesCap)} pages (${String(maxPagesCap * 64)} KiB)`,
    );
  }

  let mem1IsExported = false;
  let mem1ExportedAsMemory = false;
  for (let i = 0; i < mod.exports.length; i++) {
    const exp = mod.exports[i]!;
    if (exp.kind === "memory" && exp.index === 1) {
      mem1IsExported = true;
      if (exp.name === "memory") {
        mem1ExportedAsMemory = true;
      }
    }
  }
  if (mem1IsExported && !attestedReadOnlyExportMem1) {
    return fail("wasm-rodata-mem1-exported", 0, "read-only memory #1 must not be exported (host could mutate it)");
  }

  // Host-write freedom: check every imported function against host/WASI write capabilities.
  const hostCanReachMem1 = mem1IsImported || mem1IsExported;
  for (let i = 0; i < mod.imports.length; i++) {
    const imp = mod.imports[i]!;
    if (imp.desc.kind !== "func") continue;
    const hostSpec = findBrowserHostImport(hostImports, imp.module, imp.name);
    if (hostSpec !== null) {
      if (hostSpec.reentry === "may_reenter") {
        return fail(
          "wasm-rodata-mem1-host-write",
          0,
          `host import ${imp.module}.${imp.name} may re-enter module and cannot be proved free of memory #1 writes`,
        );
      }
      if (hostSpec.memoryEffect === "write_declared") {
        for (let si = 0; si < hostSpec.declaredSpans.length; si++) {
          const sp = hostSpec.declaredSpans[si]!;
          if (sp.access === "write" && (sp.memIdx ?? 0) === 1) {
            return fail(
              "wasm-rodata-mem1-host-write",
              0,
              `host import ${imp.module}.${imp.name} declares a write span on read-only memory #1`,
            );
          }
        }
      }
      continue;
    }
    const isWasi = imp.module === WASI_PREVIEW1_MODULE && findWasiImport(imp.name) !== null;
    if (isWasi) {
      if (mem1ExportedAsMemory) {
        return fail(
          "wasm-rodata-mem1-host-write",
          0,
          `WASI import ${imp.module}.${imp.name} targets export "memory", which aliases read-only memory #1`,
        );
      }
      continue;
    }
    if (hostCanReachMem1) {
      return fail(
        "wasm-rodata-mem1-host-write",
        0,
        `unmodeled host import ${imp.module}.${imp.name} could mutate ${mem1IsImported ? "imported" : "exported"} read-only memory #1`,
      );
    }
  }

  let functionsScanned = 0;
  let mem1Loads = 0;
  let mem1CopySources = 0;

  // Closed-world scan over every defined function body (covers all local and intra-module callee sites).
  for (let fi = 0; fi < mod.codes.length; fi++) {
    const body = mod.codes[fi]!;
    functionsScanned += 1;

    for (let k = 0; k < body.insns.length; k++) {
      const insn = body.insns[k]!;
      const op = insn.opcode;
      const sub = insn.subOpcode;
      const imm = insn.imm;
      const opOff = insn.offset;

      // Indirect call through an imported table can invoke an unmodeled host function holding mem #1.
      if ((op === 0x11 || op === 0x13) && imm.kind === "call_indirect") {
        if (hostCanReachMem1 && imm.tableIndex < importedTables) {
          return fail(
            "wasm-rodata-mem1-host-write",
            opOff,
            `${insn.mnemonic} at 0x${opOff.toString(16)} through imported table ${String(imm.tableIndex)} could invoke a host writer on read-only memory #1`,
          );
        }
        continue;
      }

      // Scalar memory loads (0x28..0x35).
      if (op >= 0x28 && op <= 0x35) {
        if (imm.kind !== "memarg") {
          return fail("wasm-rodata-unsupported-op", opOff, `expected memarg immediate for ${insn.mnemonic}`);
        }
        if (imm.memIdx >= totalMemories) {
          return fail("wasm-rodata-mem-oob", opOff, `invalid memidx ${String(imm.memIdx)}`);
        }
        if (imm.memIdx === 1) mem1Loads += 1;
        continue;
      }

      // Scalar memory stores (0x36..0x3e).
      if (op >= 0x36 && op <= 0x3e) {
        if (imm.kind !== "memarg") {
          return fail("wasm-rodata-unsupported-op", opOff, `expected memarg immediate for ${insn.mnemonic}`);
        }
        if (imm.memIdx >= totalMemories) {
          return fail("wasm-rodata-mem-oob", opOff, `invalid memidx ${String(imm.memIdx)}`);
        }
        if (imm.memIdx === 1) {
          return fail(
            "wasm-rodata-mem1-store",
            opOff,
            `store ${insn.mnemonic} at 0x${opOff.toString(16)} writes to read-only memory #1`,
          );
        }
        continue;
      }

      // memory.size (0x3f).
      if (op === 0x3f) {
        if (imm.kind !== "mem_zero") {
          return fail("wasm-rodata-unsupported-op", opOff, "expected mem_zero immediate for memory.size");
        }
        if (imm.memIdx >= totalMemories) {
          return fail("wasm-rodata-mem-oob", opOff, `invalid memory.size memidx ${String(imm.memIdx)}`);
        }
        continue;
      }

      // memory.grow (0x40).
      if (op === 0x40) {
        if (imm.kind !== "mem_zero") {
          return fail("wasm-rodata-unsupported-op", opOff, "expected mem_zero immediate for memory.grow");
        }
        if (imm.memIdx >= totalMemories) {
          return fail("wasm-rodata-mem-oob", opOff, `invalid memory.grow memidx ${String(imm.memIdx)}`);
        }
        if (imm.memIdx === 1) {
          return fail(
            "wasm-rodata-mem1-grow",
            opOff,
            `memory.grow at 0x${opOff.toString(16)} mutates read-only memory #1`,
          );
        }
        continue;
      }

      // Bulk memory / saturating-trunc / table / wide-arithmetic prefix 0xfc.
      if (op === 0xfc) {
        if (sub === 8) {
          if (imm.kind !== "mem_init") {
            return fail("wasm-rodata-unsupported-op", opOff, "expected mem_init immediate for memory.init");
          }
          if (imm.memIdx >= totalMemories) {
            return fail("wasm-rodata-mem-oob", opOff, `invalid memory.init memidx ${String(imm.memIdx)}`);
          }
          if (imm.memIdx === 1) {
            return fail(
              "wasm-rodata-mem1-bulk-write",
              opOff,
              `memory.init at 0x${opOff.toString(16)} writes to read-only memory #1`,
            );
          }
          continue;
        }
        if (sub === 10) {
          if (imm.kind !== "mem_copy") {
            return fail("wasm-rodata-unsupported-op", opOff, "expected mem_copy immediate for memory.copy");
          }
          if (imm.dstMemIdx >= totalMemories || imm.srcMemIdx >= totalMemories) {
            return fail(
              "wasm-rodata-mem-oob",
              opOff,
              `invalid memory.copy memidx dst=${String(imm.dstMemIdx)} src=${String(imm.srcMemIdx)}`,
            );
          }
          if (imm.dstMemIdx === 1) {
            return fail(
              "wasm-rodata-mem1-bulk-write",
              opOff,
              `memory.copy at 0x${opOff.toString(16)} targets read-only memory #1 as destination`,
            );
          }
          if (imm.srcMemIdx === 1) mem1CopySources += 1;
          continue;
        }
        if (sub === 11) {
          if (imm.kind !== "mem_zero") {
            return fail("wasm-rodata-unsupported-op", opOff, "expected mem_zero immediate for memory.fill");
          }
          if (imm.memIdx >= totalMemories) {
            return fail("wasm-rodata-mem-oob", opOff, `invalid memory.fill memidx ${String(imm.memIdx)}`);
          }
          if (imm.memIdx === 1) {
            return fail(
              "wasm-rodata-mem1-bulk-write",
              opOff,
              `memory.fill at 0x${opOff.toString(16)} writes to read-only memory #1`,
            );
          }
          continue;
        }
        // All other decoded 0xfc opcodes (trunc_sat, data.drop, table ops, wide arithmetic) do not write memory.
        if (
          imm.kind === "memarg" ||
          imm.kind === "memarg_lane" ||
          imm.kind === "mem_zero" ||
          imm.kind === "mem_copy" ||
          imm.kind === "mem_init"
        ) {
          return fail("wasm-rodata-unsupported-op", opOff, `unclassified memory op ${insn.mnemonic} at 0x${opOff.toString(16)}`);
        }
        continue;
      }

      // SIMD prefix 0xfd: allow all non-memory SIMD ops and mem1 loads; refuse any mem1 store.
      if (op === 0xfd) {
        if (sub !== null && ((sub >= 0x00 && sub <= 0x0a) || sub === 0x5c || sub === 0x5d || (sub >= 0x54 && sub <= 0x57))) {
          if (imm.kind !== "memarg" && imm.kind !== "memarg_lane") {
            return fail("wasm-rodata-unsupported-op", opOff, `expected memarg immediate for ${insn.mnemonic}`);
          }
          if (imm.memIdx >= totalMemories) {
            return fail("wasm-rodata-mem-oob", opOff, `invalid ${insn.mnemonic} memidx ${String(imm.memIdx)}`);
          }
          if (imm.memIdx === 1) mem1Loads += 1;
          continue;
        }
        if (sub === 0x0b || (sub !== null && sub >= 0x58 && sub <= 0x5b)) {
          if (imm.kind !== "memarg" && imm.kind !== "memarg_lane") {
            return fail("wasm-rodata-unsupported-op", opOff, `expected memarg immediate for ${insn.mnemonic}`);
          }
          if (imm.memIdx >= totalMemories) {
            return fail("wasm-rodata-mem-oob", opOff, `invalid ${insn.mnemonic} memidx ${String(imm.memIdx)}`);
          }
          if (imm.memIdx === 1) {
            return fail(
              "wasm-rodata-mem1-store",
              opOff,
              `${insn.mnemonic} at 0x${opOff.toString(16)} writes to read-only memory #1`,
            );
          }
          continue;
        }
        if (
          imm.kind === "memarg" ||
          imm.kind === "memarg_lane" ||
          imm.kind === "mem_zero" ||
          imm.kind === "mem_copy" ||
          imm.kind === "mem_init"
        ) {
          return fail("wasm-rodata-unsupported-op", opOff, `unclassified SIMD memory op ${insn.mnemonic} at 0x${opOff.toString(16)}`);
        }
        continue;
      }

      // Atomics prefix 0xfe: allow atomic.fence and atomic loads (0x10..0x16); refuse notify/wait/store/RMW on mem1.
      if (op === 0xfe) {
        if (sub === 0x03) continue;
        if (imm.kind !== "memarg" || sub === null) {
          return fail("wasm-rodata-unsupported-op", opOff, `expected memarg immediate for atomic ${insn.mnemonic}`);
        }
        if (imm.memIdx >= totalMemories) {
          return fail("wasm-rodata-mem-oob", opOff, `invalid atomic memidx ${String(imm.memIdx)}`);
        }
        if (imm.memIdx === 1) {
          if (sub >= 0x10 && sub <= 0x16) {
            mem1Loads += 1;
          } else {
            return fail(
              "wasm-rodata-mem1-atomic-write",
              opOff,
              `atomic op ${insn.mnemonic} (0xfe 0x${sub.toString(16)}) at 0x${opOff.toString(16)} is forbidden on read-only memory #1`,
            );
          }
        }
        continue;
      }

      // Fail closed if any future/unclassified opcode carries a memory immediate.
      if (
        imm.kind === "memarg" ||
        imm.kind === "memarg_lane" ||
        imm.kind === "mem_zero" ||
        imm.kind === "mem_copy" ||
        imm.kind === "mem_init"
      ) {
        return fail("wasm-rodata-unsupported-op", opOff, `unclassified memory op ${insn.mnemonic} at 0x${opOff.toString(16)}`);
      }
    }
  }

  return {
    ok: true,
    mem1MinPages: mem1.min,
    mem1MaxPages: mem1.max,
    functionsScanned,
    mem1Loads,
    mem1CopySources,
    mem1ImportedAttested: mem1IsImported ? true : undefined,
    mem1ExportedRoAttested: mem1IsExported ? true : undefined,
  };
}

/**
 * Verifies statically that a raw WebAssembly binary declares a bounded, non-shared,
 * read-only memory `#1` and contains ZERO local, callee, bulk, SIMD, atomic, or host writes
 * to memory `#1` after instantiation.
 *
 * Decodes through the primary fail-closed decoder (`decodeWasmModule`) and delegates to
 * `verifyDecodedWasmReadOnlyMemory1`.
 */
export function verifyWasmReadOnlyMemory1(
  bytes: readonly number[] | Uint8Array,
  options?: WasmRoMem1ProofOptions,
): WasmRoMem1ProofResult {
  if (bytes.length < 8) {
    return fail("wasm-invalid-header", 0, "input is not a valid WebAssembly v1 binary module");
  }
  const decoded = decodeWasmModule(bytes, {
    simd: true,
    memory64: options?.memory64 ?? false,
    threads: options?.threads ?? true,
    features: options?.features,
    skipBytesHex: true,
  });
  if (decoded.ok === false) {
    if (decoded.code === "wasm-bad-magic" || decoded.code === "wasm-bad-version") {
      return fail("wasm-invalid-header", decoded.offset, decoded.message);
    }
    if (decoded.code === "wasm-section-order" && hasDuplicateNonCustomSection(bytes)) {
      return fail("wasm-duplicate-section", decoded.offset, decoded.message);
    }
    if (decoded.code === "wasm-unknown-opcode") {
      return fail("wasm-rodata-unsupported-op", decoded.offset, decoded.message);
    }
    return fail(decoded.code, decoded.offset, decoded.message);
  }
  return verifyDecodedWasmReadOnlyMemory1(decoded.module, options);
}

export type WasmPureActiveDataOptions = {
  /** Explicit operator attestation that an exported memory holding active data is exposed strictly read-only. */
  readonly attestedReadOnlyExport?: boolean;
  /** Explicit operator attestation that an imported memory holding active data is immutable. */
  readonly attestedImmutableImport?: boolean;
  /** Optional operator-attested browser host import manifests (omitted = refuse all host function imports). */
  readonly hostImports?: readonly BrowserHostImportSpec[];
};

export type WasmPureActiveDataResult =
  | {
      readonly ok: true;
      readonly activeSegments: number;
      readonly memoriesChecked: readonly number[];
    }
  | {
      readonly ok: false;
      readonly code: string;
      readonly offset: number;
      readonly message: string;
    };

/**
 * Closed-world immutability proof for active data segments in `pure` WebAssembly modules.
 *
 * Admits active data segments ONLY when every memory targeted by an active data segment is:
 *  - non-shared,
 *  - non-imported (or explicitly `attestedImmutableImport` with at most one imported memory),
 *  - non-exported (or explicitly `attestedReadOnlyExport`),
 *  - initialized at a static constant offset wholly within `[0, minBytes]`, and
 *  - statically free of all local, intra-module callee, bulk, SIMD, atomic, and host stores.
 */
export function verifyPureActiveDataImmutability(
  mod: WasmDecodedModule,
  options?: WasmPureActiveDataOptions,
): WasmPureActiveDataResult {
  let activeCount = 0;
  for (let i = 0; i < mod.data.length; i++) {
    if (mod.data[i]!.mode === "active") activeCount += 1;
  }
  if (activeCount === 0) {
    return { ok: true, activeSegments: 0, memoriesChecked: [] };
  }

  const attestedRoExport = options?.attestedReadOnlyExport === true;
  const attestedImmutableImport = options?.attestedImmutableImport === true;
  const hostImports = options?.hostImports;

  let importedMemories = 0;
  let importedTables = 0;
  const allMemories: WasmLimits[] = [];
  for (let i = 0; i < mod.imports.length; i++) {
    const imp = mod.imports[i]!;
    if (imp.desc.kind === "memory") {
      importedMemories += 1;
      allMemories.push(imp.desc.memoryType.limits);
    } else if (imp.desc.kind === "table") {
      importedTables += 1;
    }
  }
  for (let i = 0; i < mod.memories.length; i++) {
    allMemories.push(mod.memories[i]!.limits);
  }
  const totalMemories = allMemories.length;

  const exportedMemories = new Set<number>();
  for (let i = 0; i < mod.exports.length; i++) {
    const exp = mod.exports[i]!;
    if (exp.kind === "memory") {
      exportedMemories.add(exp.index);
    }
  }

  const activeMemSet = new Set<number>();
  for (let i = 0; i < mod.data.length; i++) {
    const seg = mod.data[i]!;
    if (seg.mode !== "active") continue;
    const memIdx = seg.memoryIndex ?? 0;
    if (memIdx < 0 || memIdx >= totalMemories) {
      return {
        ok: false,
        code: "wasm-pure-active-data-mem-oob",
        offset: seg.dataOffset,
        message: `active data segment ${String(i)} targets undeclared memory #${String(memIdx)}`,
      };
    }
    const mem = allMemories[memIdx]!;
    if (mem.shared === true) {
      return {
        ok: false,
        code: "wasm-pure-active-data-shared",
        offset: seg.dataOffset,
        message: `active data segment ${String(i)} targets shared memory #${String(memIdx)} and cannot be proved immutable in a pure module`,
      };
    }
    const isImported = memIdx < importedMemories;
    if (isImported) {
      if (!attestedImmutableImport) {
        return {
          ok: false,
          code: "wasm-pure-active-data-imported",
          offset: seg.dataOffset,
          message: `active data segment ${String(i)} targets imported memory #${String(memIdx)} without immutable-import attestation`,
        };
      }
      if (importedMemories >= 2) {
        return {
          ok: false,
          code: "wasm-pure-active-data-imported",
          offset: seg.dataOffset,
          message: `active data segment ${String(i)} targets imported memory #${String(memIdx)} alongside other imported memories (host imports may alias)`,
        };
      }
    }
    if (exportedMemories.has(memIdx) && !attestedRoExport) {
      return {
        ok: false,
        code: "wasm-pure-active-data-exported",
        offset: seg.dataOffset,
        message: `active data segment ${String(i)} targets exported memory #${String(memIdx)} without read-only export attestation`,
      };
    }

    const expr = seg.offsetExpr;
    if (expr === null || expr.length !== 2 || expr[1]!.opcode !== 0x0b) {
      return {
        ok: false,
        code: "wasm-pure-active-data-offset",
        offset: seg.dataOffset,
        message: `active data segment ${String(i)} must use a constant offset expression`,
      };
    }
    const first = expr[0]!;
    let segStart = -1;
    if (mem.memory64 === true) {
      if (first.opcode !== 0x42 || first.imm.kind !== "i64" || (first.imm.hi >>> 0) > 0x001fffff) {
        return {
          ok: false,
          code: "wasm-pure-active-data-offset",
          offset: seg.dataOffset,
          message: `active data segment ${String(i)} on memory64 #${String(memIdx)} requires a safe i64.const offset`,
        };
      }
      segStart = (first.imm.hi >>> 0) * 4294967296 + (first.imm.lo >>> 0);
    } else {
      if (first.opcode !== 0x41 || first.imm.kind !== "i32") {
        return {
          ok: false,
          code: "wasm-pure-active-data-offset",
          offset: seg.dataOffset,
          message: `active data segment ${String(i)} on memory #${String(memIdx)} requires an i32.const offset`,
        };
      }
      segStart = first.imm.value >>> 0;
    }
    if ((mem.minHi ?? 0) !== 0 || mem.min > WASM64_SAFE_MAX_PAGES) {
      return {
        ok: false,
        code: "wasm-pure-active-data-oob",
        offset: seg.dataOffset,
        message: `active data segment ${String(i)} memory #${String(memIdx)} min size exceeds safe integer bound`,
      };
    }
    const minBytes = mem.min * WASM_PAGE_BYTES;
    if (seg.dataLength > minBytes || segStart > minBytes - seg.dataLength) {
      return {
        ok: false,
        code: "wasm-pure-active-data-oob",
        offset: seg.dataOffset,
        message: `active data segment ${String(i)} [${String(segStart)}, +${String(seg.dataLength)}) exceeds memory #${String(memIdx)} min size (${String(minBytes)} bytes)`,
      };
    }
    activeMemSet.add(memIdx);
  }

  // Host-write freedom: every imported function must either be absent or proven non-writing on all active memories.
  for (let i = 0; i < mod.imports.length; i++) {
    const imp = mod.imports[i]!;
    if (imp.desc.kind !== "func") continue;
    const hostSpec = hostImports !== undefined ? findBrowserHostImport(hostImports, imp.module, imp.name) : null;
    if (hostSpec === null) {
      return {
        ok: false,
        code: "wasm-pure-active-data-host-write",
        offset: 0,
        message: `imported function ${imp.module}.${imp.name} cannot be proved free of writes to active data memory in a pure module`,
      };
    }
    if (hostSpec.reentry === "may_reenter") {
      return {
        ok: false,
        code: "wasm-pure-active-data-host-write",
        offset: 0,
        message: `host import ${imp.module}.${imp.name} may re-enter module and cannot be proved free of active data writes`,
      };
    }
    if (hostSpec.memoryEffect === "write_declared") {
      for (let si = 0; si < hostSpec.declaredSpans.length; si++) {
        const sp = hostSpec.declaredSpans[si]!;
        const targetMem = sp.memIdx ?? 0;
        if (sp.access === "write" && activeMemSet.has(targetMem)) {
          return {
            ok: false,
            code: "wasm-pure-active-data-host-write",
            offset: 0,
            message: `host import ${imp.module}.${imp.name} declares a write span on active data memory #${String(targetMem)}`,
          };
        }
      }
    }
  }

  // Closed-world scan over every function body in the module (covers all local, callee, and start-function paths).
  for (let fi = 0; fi < mod.codes.length; fi++) {
    const body = mod.codes[fi]!;
    for (let k = 0; k < body.insns.length; k++) {
      const insn = body.insns[k]!;
      const op = insn.opcode;
      const sub = insn.subOpcode;
      const imm = insn.imm;
      const opOff = insn.offset;

      if ((op === 0x11 || op === 0x13) && imm.kind === "call_indirect") {
        if (imm.tableIndex < importedTables) {
          return {
            ok: false,
            code: "wasm-pure-active-data-host-write",
            offset: opOff,
            message: `${insn.mnemonic} through imported table ${String(imm.tableIndex)} could invoke a host writer on active data memory`,
          };
        }
        continue;
      }

      if (op >= 0x28 && op <= 0x35) continue; // scalar loads
      if (op === 0x3f) continue; // memory.size

      if (op >= 0x36 && op <= 0x3e) {
        if (imm.kind !== "memarg") {
          return { ok: false, code: "wasm-pure-active-data-unsupported-op", offset: opOff, message: `expected memarg immediate for ${insn.mnemonic}` };
        }
        if (activeMemSet.has(imm.memIdx)) {
          return {
            ok: false,
            code: "wasm-pure-active-data-store",
            offset: opOff,
            message: `store ${insn.mnemonic} in function ${String(body.funcIndex)} writes to active data memory #${String(imm.memIdx)}`,
          };
        }
        continue;
      }

      if (op === 0x40) {
        if (imm.kind !== "mem_zero") {
          return { ok: false, code: "wasm-pure-active-data-unsupported-op", offset: opOff, message: "expected mem_zero immediate for memory.grow" };
        }
        if (activeMemSet.has(imm.memIdx)) {
          return {
            ok: false,
            code: "wasm-pure-active-data-grow",
            offset: opOff,
            message: `memory.grow in function ${String(body.funcIndex)} mutates active data memory #${String(imm.memIdx)}`,
          };
        }
        continue;
      }

      if (op === 0xfc) {
        if (sub === 8 && imm.kind === "mem_init") {
          if (activeMemSet.has(imm.memIdx)) {
            return {
              ok: false,
              code: "wasm-pure-active-data-bulk-write",
              offset: opOff,
              message: `memory.init in function ${String(body.funcIndex)} writes to active data memory #${String(imm.memIdx)}`,
            };
          }
          continue;
        }
        if (sub === 10 && imm.kind === "mem_copy") {
          if (activeMemSet.has(imm.dstMemIdx)) {
            return {
              ok: false,
              code: "wasm-pure-active-data-bulk-write",
              offset: opOff,
              message: `memory.copy in function ${String(body.funcIndex)} targets active data memory #${String(imm.dstMemIdx)}`,
            };
          }
          continue;
        }
        if (sub === 11 && imm.kind === "mem_zero") {
          if (activeMemSet.has(imm.memIdx)) {
            return {
              ok: false,
              code: "wasm-pure-active-data-bulk-write",
              offset: opOff,
              message: `memory.fill in function ${String(body.funcIndex)} writes to active data memory #${String(imm.memIdx)}`,
            };
          }
          continue;
        }
        if (
          imm.kind === "memarg" ||
          imm.kind === "memarg_lane" ||
          imm.kind === "mem_zero" ||
          imm.kind === "mem_copy" ||
          imm.kind === "mem_init"
        ) {
          return {
            ok: false,
            code: "wasm-pure-active-data-unsupported-op",
            offset: opOff,
            message: `unclassified memory op ${insn.mnemonic} in function ${String(body.funcIndex)}`,
          };
        }
        continue;
      }

      if (op === 0xfd) {
        if (sub !== null && ((sub >= 0x00 && sub <= 0x0a) || sub === 0x5c || sub === 0x5d || (sub >= 0x54 && sub <= 0x57))) {
          continue; // SIMD loads
        }
        if (sub === 0x0b || (sub !== null && sub >= 0x58 && sub <= 0x5b)) {
          if (imm.kind !== "memarg" && imm.kind !== "memarg_lane") {
            return { ok: false, code: "wasm-pure-active-data-unsupported-op", offset: opOff, message: `expected memarg immediate for ${insn.mnemonic}` };
          }
          if (activeMemSet.has(imm.memIdx)) {
            return {
              ok: false,
              code: "wasm-pure-active-data-store",
              offset: opOff,
              message: `${insn.mnemonic} in function ${String(body.funcIndex)} writes to active data memory #${String(imm.memIdx)}`,
            };
          }
          continue;
        }
        if (
          imm.kind === "memarg" ||
          imm.kind === "memarg_lane" ||
          imm.kind === "mem_zero" ||
          imm.kind === "mem_copy" ||
          imm.kind === "mem_init"
        ) {
          return {
            ok: false,
            code: "wasm-pure-active-data-unsupported-op",
            offset: opOff,
            message: `unclassified SIMD memory op ${insn.mnemonic} in function ${String(body.funcIndex)}`,
          };
        }
        continue;
      }

      if (op === 0xfe) {
        if (sub === 0x03) continue; // atomic.fence
        if (imm.kind !== "memarg" || sub === null) {
          return { ok: false, code: "wasm-pure-active-data-unsupported-op", offset: opOff, message: `expected memarg immediate for atomic ${insn.mnemonic}` };
        }
        if (activeMemSet.has(imm.memIdx) && !(sub >= 0x10 && sub <= 0x16)) {
          return {
            ok: false,
            code: "wasm-pure-active-data-atomic-write",
            offset: opOff,
            message: `atomic op ${insn.mnemonic} in function ${String(body.funcIndex)} writes to active data memory #${String(imm.memIdx)}`,
          };
        }
        continue;
      }

      if (
        imm.kind === "memarg" ||
        imm.kind === "memarg_lane" ||
        imm.kind === "mem_zero" ||
        imm.kind === "mem_copy" ||
        imm.kind === "mem_init"
      ) {
        return {
          ok: false,
          code: "wasm-pure-active-data-unsupported-op",
          offset: opOff,
          message: `unclassified memory op ${insn.mnemonic} in function ${String(body.funcIndex)}`,
        };
      }
    }
  }

  const memoriesChecked: number[] = [];
  activeMemSet.forEach((m) => memoriesChecked.push(m));
  memoriesChecked.sort((a, b) => a - b);
  return { ok: true, activeSegments: activeCount, memoriesChecked };
}
