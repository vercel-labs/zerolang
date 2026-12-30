/**
 * Static whole-module proof that WebAssembly multi-memory `#1` is strictly store-free
 * (read-only table memory up to `256 KiB` = 4 pages).
 *
 * Unlike mutable linear memory `#0`, memory `#1` is proved statically immutable after
 * instantiation:
 *  - Memory `#1` must be module-owned (not imported), non-shared, 32-bit, with an explicit
 *    max limit `<= 4` pages (`256 KiB`), and NEVER exported.
 *  - Every function body in the module is scanned fail-closed: any scalar/SIMD/atomic store,
 *    `memory.grow`, `memory.fill`, `memory.init`, or `memory.copy` with destination `memidx === 1`
 *    is refused (`wasm-rodata-mem1-*`).
 *  - Any unknown opcode, malformed LEB128, or out-of-range `memidx > 1` fails closed.
 */

export const WASM_RODATA_MEM1_MAX_PAGES = 4; // 4 * 65536 = 262,144 B (256 KiB)

export type WasmRoMem1ProofOk = {
  readonly ok: true;
  readonly mem1MinPages: number;
  readonly mem1MaxPages: number;
  readonly functionsScanned: number;
  readonly mem1Loads: number;
  readonly mem1CopySources: number;
};

export type WasmRoMem1ProofResult =
  | WasmRoMem1ProofOk
  | {
      readonly ok: false;
      readonly code: string;
      readonly offset: number;
      readonly message: string;
    };

type Cursor = {
  readonly bytes: readonly number[];
  pos: number;
  readonly end: number;
};

function readByte(c: Cursor): number | null {
  if (c.pos >= c.end) return null;
  const b = c.bytes[c.pos]!;
  c.pos += 1;
  return b;
}

function readU32Leb(c: Cursor): number | null {
  let result = 0;
  let shift = 0;
  for (let i = 0; i < 5; i++) {
    const b = readByte(c);
    if (b === null) return null;
    result += (b & 0x7f) * Math.pow(2, shift);
    if ((b & 0x80) === 0) {
      if (i === 4 && (b & 0xf0) !== 0) return null;
      return result;
    }
    shift += 7;
  }
  return null;
}

function skipSignedLeb(c: Cursor, maxBytes: number): boolean {
  for (let i = 0; i < maxBytes; i++) {
    const b = readByte(c);
    if (b === null) return false;
    if ((b & 0x80) === 0) return true;
  }
  return false;
}

/** Closed 1-byte reference types (`funcref`, `externref`); refuses multi-byte GC/typed-ref encodings fail-closed. */
function readClosedRefType(c: Cursor): boolean {
  const b = readByte(c);
  return b === 0x70 || b === 0x6f;
}

/** Closed 1-byte core/SIMD/reference value types; refuses multi-byte GC/typed-ref (`0x63`/`0x64`) fail-closed. */
function readClosedValType(c: Cursor): boolean {
  const b = readByte(c);
  return (
    b === 0x7f || // i32
    b === 0x7e || // i64
    b === 0x7d || // f32
    b === 0x7c || // f64
    b === 0x7b || // v128
    b === 0x70 || // funcref
    b === 0x6f    // externref
  );
}

/** Reads a blocktype (`0x40` void, closed 1-byte valtype, or non-negative `s33` type index). */
function readClosedBlockType(c: Cursor): boolean {
  if (c.pos >= c.end) return false;
  const first = c.bytes[c.pos]!;
  if (
    first === 0x40 ||
    first === 0x7f ||
    first === 0x7e ||
    first === 0x7d ||
    first === 0x7c ||
    first === 0x7b ||
    first === 0x70 ||
    first === 0x6f
  ) {
    c.pos += 1;
    return true;
  }
  // Multi-byte typed-ref blocktypes (`0x63`/`0x64`) or negative non-valtype encodings must fail closed.
  if (first === 0x63 || first === 0x64) return false;
  // Non-negative s33 type index: decode up to 5 bytes and require sign bit clear on final byte.
  let shift = 0;
  for (let i = 0; i < 5; i++) {
    const b = readByte(c);
    if (b === null) return false;
    if ((b & 0x80) === 0) {
      if ((b & 0x40) !== 0) return false; // negative s33 is not a valid type index
      if (i === 4 && (b & 0x7e) !== 0) return false; // exceeds 32-bit type index
      return true;
    }
    shift += 7;
    if (shift > 28) return false;
  }
  return false;
}

function readMemArg(c: Cursor): { readonly align: number; readonly memIdx: number; readonly offset: number } | null {
  const alignFlags = readU32Leb(c);
  if (alignFlags === null || (alignFlags & ~0x7f) !== 0) return null;
  let memIdx = 0;
  if ((alignFlags & 0x40) !== 0) {
    const m = readU32Leb(c);
    if (m === null) return null;
    memIdx = m;
  }
  const offset = readU32Leb(c);
  if (offset === null) return null;
  return { align: alignFlags & 0x3f, memIdx, offset };
}

function fail(code: string, offset: number, message: string): WasmRoMem1ProofResult {
  return { ok: false, code, offset, message };
}

/**
 * Verifies statically that a raw WebAssembly binary declares a module-owned, unexported,
 * bounded (`<= 4` pages = `256 KiB`) memory `#1` and contains ZERO instructions that can
 * mutate memory `#1` after instantiation.
 */
export function verifyWasmReadOnlyMemory1(bytes: readonly number[]): WasmRoMem1ProofResult {
  if (
    bytes.length < 8 ||
    bytes[0] !== 0x00 ||
    bytes[1] !== 0x61 ||
    bytes[2] !== 0x73 ||
    bytes[3] !== 0x6d ||
    bytes[4] !== 0x01 ||
    bytes[5] !== 0x00 ||
    bytes[6] !== 0x00 ||
    bytes[7] !== 0x00
  ) {
    return fail("wasm-invalid-header", 0, "input is not a valid WebAssembly v1 binary module");
  }

  let importedMemories = 0;
  const declaredMemories: { readonly min: number; readonly max: number | null; readonly shared: boolean; readonly mem64: boolean }[] = [];
  const exportedMemoryIndices: number[] = [];
  let codeSection: { readonly start: number; readonly end: number } | null = null;
  const seenNonCustomSections = new Set<number>();

  const top: Cursor = { bytes, pos: 8, end: bytes.length };
  while (top.pos < top.end) {
    const secStart = top.pos;
    const secId = readByte(top);
    if (secId === null) return fail("wasm-truncated", secStart, "truncated section header");
    if (secId !== 0) {
      if (seenNonCustomSections.has(secId)) {
        return fail("wasm-duplicate-section", secStart, `duplicate non-custom section ${String(secId)}`);
      }
      seenNonCustomSections.add(secId);
    }
    const secLen = readU32Leb(top);
    if (secLen === null || top.pos + secLen > top.end) {
      return fail("wasm-truncated", secStart, `truncated section ${String(secId)}`);
    }
    const secEnd = top.pos + secLen;
    const sc: Cursor = { bytes, pos: top.pos, end: secEnd };

    if (secId === 2) {
      // Import section: count imported memories so memory #1 cannot be imported.
      const count = readU32Leb(sc);
      if (count === null) return fail("wasm-truncated", sc.pos, "truncated import section");
      for (let i = 0; i < count; i++) {
        const modLen = readU32Leb(sc);
        if (modLen === null || sc.pos + modLen > sc.end) return fail("wasm-truncated", sc.pos, "truncated import module");
        sc.pos += modLen;
        const nameLen = readU32Leb(sc);
        if (nameLen === null || sc.pos + nameLen > sc.end) return fail("wasm-truncated", sc.pos, "truncated import name");
        sc.pos += nameLen;
        const kind = readByte(sc);
        if (kind === null) return fail("wasm-truncated", sc.pos, "truncated import kind");
        if (kind === 0x00) {
          if (readU32Leb(sc) === null) return fail("wasm-truncated", sc.pos, "truncated func import");
        } else if (kind === 0x01) {
          // table: closed reftype + limits
          const rtOff = sc.pos;
          if (!readClosedRefType(sc)) {
            return fail("wasm-rodata-unsupported-valtype", rtOff, "unsupported or typed-reference table import reftype");
          }
          const fl = readByte(sc);
          if (fl === null || (fl & ~0x01) !== 0 || readU32Leb(sc) === null) {
            return fail("wasm-invalid-import", sc.pos, "invalid or truncated table import limits");
          }
          if ((fl & 0x01) !== 0 && readU32Leb(sc) === null) return fail("wasm-truncated", sc.pos, "truncated table max");
        } else if (kind === 0x02) {
          importedMemories += 1;
          const fl = readByte(sc);
          if (fl === null || (fl & ~0x03) !== 0 || readU32Leb(sc) === null) {
            return fail("wasm-invalid-import", sc.pos, "invalid, memory64, or truncated memory import");
          }
          if ((fl & 0x01) !== 0 && readU32Leb(sc) === null) return fail("wasm-truncated", sc.pos, "truncated memory import max");
        } else if (kind === 0x03) {
          const vtOff = sc.pos;
          if (!readClosedValType(sc)) {
            return fail("wasm-rodata-unsupported-valtype", vtOff, "unsupported or typed-reference global import valtype");
          }
          const mut = readByte(sc);
          if (mut !== 0x00 && mut !== 0x01) {
            return fail("wasm-invalid-import", sc.pos, "invalid global import mutability flag");
          }
        } else if (kind === 0x04) {
          const attr = readByte(sc);
          if (attr !== 0x00 || readU32Leb(sc) === null) {
            return fail("wasm-invalid-import", sc.pos, "invalid or truncated tag import");
          }
        } else {
          return fail("wasm-invalid-import", sc.pos, `unsupported import descriptor 0x${kind.toString(16)}`);
        }
      }
      if (sc.pos !== sc.end) {
        return fail("wasm-invalid-import", sc.pos, "trailing bytes in import section");
      }
    } else if (secId === 5) {
      // Memory section.
      const count = readU32Leb(sc);
      if (count === null) return fail("wasm-truncated", sc.pos, "truncated memory section");
      for (let i = 0; i < count; i++) {
        const fl = readByte(sc);
        if (fl === null || (fl & ~0x03) !== 0) {
          return fail("wasm-rodata-mem1-invalid-flags", sc.pos, "invalid or memory64 memory flags");
        }
        const min = readU32Leb(sc);
        if (min === null) return fail("wasm-truncated", sc.pos, "truncated memory min");
        const hasMax = (fl & 0x01) !== 0;
        const max = hasMax ? readU32Leb(sc) : null;
        if (hasMax && max === null) return fail("wasm-truncated", sc.pos, "truncated memory max");
        declaredMemories.push({
          min,
          max,
          shared: (fl & 0x02) !== 0,
          mem64: (fl & 0x04) !== 0,
        });
      }
      if (sc.pos !== sc.end) {
        return fail("wasm-truncated", sc.pos, "trailing bytes in memory section");
      }
    } else if (secId === 7) {
      // Export section: memory #1 must NOT be exported.
      const count = readU32Leb(sc);
      if (count === null) return fail("wasm-truncated", sc.pos, "truncated export section");
      for (let i = 0; i < count; i++) {
        const nameLen = readU32Leb(sc);
        if (nameLen === null || sc.pos + nameLen > sc.end) return fail("wasm-truncated", sc.pos, "truncated export name");
        sc.pos += nameLen;
        const kind = readByte(sc);
        const idx = readU32Leb(sc);
        if (kind === null || idx === null) return fail("wasm-truncated", sc.pos, "truncated export entry");
        if (kind === 0x02) exportedMemoryIndices.push(idx);
      }
      if (sc.pos !== sc.end) {
        return fail("wasm-truncated", sc.pos, "trailing bytes in export section");
      }
    } else if (secId === 10) {
      codeSection = { start: top.pos, end: secEnd };
    }

    top.pos = secEnd;
  }

  const totalMemories = importedMemories + declaredMemories.length;
  if (totalMemories !== 2) {
    return fail(
      "wasm-rodata-mem1-missing",
      0,
      `expected exactly 2 memories (mem0 linear + mem1 read-only table), found ${String(totalMemories)}`,
    );
  }
  if (importedMemories >= 2) {
    return fail("wasm-rodata-mem1-imported", 0, "read-only memory #1 must be module-owned, not imported");
  }
  const mem1 = declaredMemories[1 - importedMemories]!;
  if (mem1.shared || mem1.mem64) {
    return fail("wasm-rodata-mem1-invalid-flags", 0, "read-only memory #1 must be non-shared 32-bit memory");
  }
  if (mem1.max === null || mem1.max > WASM_RODATA_MEM1_MAX_PAGES || mem1.min > mem1.max) {
    return fail(
      "wasm-rodata-mem1-limit",
      0,
      `read-only memory #1 must declare explicit max <= ${String(WASM_RODATA_MEM1_MAX_PAGES)} pages (256 KiB)`,
    );
  }
  if (exportedMemoryIndices.indexOf(1) >= 0) {
    return fail("wasm-rodata-mem1-exported", 0, "read-only memory #1 must not be exported (host could mutate it)");
  }

  let functionsScanned = 0;
  let mem1Loads = 0;
  let mem1CopySources = 0;

  if (codeSection !== null) {
    const cc: Cursor = { bytes, pos: codeSection.start, end: codeSection.end };
    const funcCount = readU32Leb(cc);
    if (funcCount === null) return fail("wasm-truncated", cc.pos, "truncated code section");

    for (let fi = 0; fi < funcCount; fi++) {
      const bodyLen = readU32Leb(cc);
      if (bodyLen === null || cc.pos + bodyLen > cc.end) {
        return fail("wasm-truncated", cc.pos, `truncated function body ${String(fi)}`);
      }
      const bc: Cursor = { bytes, pos: cc.pos, end: cc.pos + bodyLen };
      cc.pos += bodyLen;
      functionsScanned += 1;

      // Validate local declarations strictly against the closed 1-byte valtype allowlist.
      const localDeclCount = readU32Leb(bc);
      if (localDeclCount === null) return fail("wasm-truncated", bc.pos, "truncated locals");
      for (let li = 0; li < localDeclCount; li++) {
        if (readU32Leb(bc) === null) {
          return fail("wasm-truncated", bc.pos, "truncated local count");
        }
        const vtOff = bc.pos;
        if (!readClosedValType(bc)) {
          return fail("wasm-rodata-unsupported-valtype", vtOff, "unsupported or typed-reference local valtype");
        }
      }

      while (bc.pos < bc.end) {
        const opOff = bc.pos;
        const op = readByte(bc);
        if (op === null) return fail("wasm-truncated", opOff, "truncated instruction");

        // Control flow & block types.
        if (op === 0x00 || op === 0x01 || op === 0x05 || op === 0x0b || op === 0x0f || op === 0x1a || op === 0x1b) {
          continue;
        }
        if (op === 0x02 || op === 0x03 || op === 0x04) {
          if (!readClosedBlockType(bc)) return fail("wasm-rodata-unsupported-valtype", opOff, "unsupported or truncated blocktype");
          continue;
        }
        if (op === 0x0c || op === 0x0d || op === 0x10 || (op >= 0x20 && op <= 0x24)) {
          if (readU32Leb(bc) === null) return fail("wasm-truncated", opOff, "truncated index immediate");
          continue;
        }
        if (op === 0x0e) {
          const n = readU32Leb(bc);
          if (n === null) return fail("wasm-truncated", opOff, "truncated br_table");
          for (let ti = 0; ti <= n; ti++) {
            if (readU32Leb(bc) === null) return fail("wasm-truncated", opOff, "truncated br_table target");
          }
          continue;
        }
        if (op === 0x11) {
          if (readU32Leb(bc) === null || readU32Leb(bc) === null) return fail("wasm-truncated", opOff, "truncated call_indirect");
          continue;
        }
        if (op === 0x1c) {
          const n = readU32Leb(bc);
          if (n === null) return fail("wasm-truncated", opOff, "truncated select_t");
          for (let si = 0; si < n; si++) {
            const vtOff = bc.pos;
            if (!readClosedValType(bc)) {
              return fail("wasm-rodata-unsupported-valtype", vtOff, "unsupported or typed-reference select_t valtype");
            }
          }
          continue;
        }

        // Memory loads (0x28..0x35): reads from mem0 or mem1 allowed!
        if (op >= 0x28 && op <= 0x35) {
          const ma = readMemArg(bc);
          if (ma === null) return fail("wasm-truncated", opOff, "truncated load memarg");
          if (ma.memIdx > 1) return fail("wasm-rodata-mem-oob", opOff, `invalid memidx ${String(ma.memIdx)}`);
          if (ma.memIdx === 1) mem1Loads += 1;
          continue;
        }

        // Memory stores (0x36..0x3e): ANY store to mem1 MUST FAIL CLOSED!
        if (op >= 0x36 && op <= 0x3e) {
          const ma = readMemArg(bc);
          if (ma === null) return fail("wasm-truncated", opOff, "truncated store memarg");
          if (ma.memIdx > 1) return fail("wasm-rodata-mem-oob", opOff, `invalid memidx ${String(ma.memIdx)}`);
          if (ma.memIdx === 1) {
            return fail(
              "wasm-rodata-mem1-store",
              opOff,
              `store opcode 0x${op.toString(16)} at 0x${opOff.toString(16)} writes to read-only memory #1`,
            );
          }
          continue;
        }

        // memory.size (0x3f) / memory.grow (0x40).
        if (op === 0x3f) {
          const memIdx = readU32Leb(bc);
          if (memIdx === null || memIdx > 1) return fail("wasm-rodata-mem-oob", opOff, "invalid memory.size memidx");
          continue;
        }
        if (op === 0x40) {
          const memIdx = readU32Leb(bc);
          if (memIdx === null || memIdx > 1) return fail("wasm-rodata-mem-oob", opOff, "invalid memory.grow memidx");
          if (memIdx === 1) {
            return fail(
              "wasm-rodata-mem1-grow",
              opOff,
              `memory.grow at 0x${opOff.toString(16)} mutates read-only memory #1`,
            );
          }
          continue;
        }

        // Constants.
        if (op === 0x41) {
          if (!skipSignedLeb(bc, 5)) return fail("wasm-truncated", opOff, "truncated i32.const");
          continue;
        }
        if (op === 0x42) {
          if (!skipSignedLeb(bc, 10)) return fail("wasm-truncated", opOff, "truncated i64.const");
          continue;
        }
        if (op === 0x43) {
          if (bc.pos + 4 > bc.end) return fail("wasm-truncated", opOff, "truncated f32.const");
          bc.pos += 4;
          continue;
        }
        if (op === 0x44) {
          if (bc.pos + 8 > bc.end) return fail("wasm-truncated", opOff, "truncated f64.const");
          bc.pos += 8;
          continue;
        }

        // Numeric scalar ops (0x45..0xc4) take zero immediates.
        if (op >= 0x45 && op <= 0xc4) {
          continue;
        }

        // Bulk memory / sat-trunc prefix 0xfc.
        if (op === 0xfc) {
          const sub = readU32Leb(bc);
          if (sub === null) return fail("wasm-truncated", opOff, "truncated 0xfc sub-opcode");
          if (sub <= 7) {
            continue; // saturating float-to-int truncations
          }
          if (sub === 8) {
            // memory.init dataidx memidx
            const dataIdx = readU32Leb(bc);
            const memIdx = readU32Leb(bc);
            if (dataIdx === null || memIdx === null) return fail("wasm-truncated", opOff, "truncated memory.init");
            if (memIdx > 1) return fail("wasm-rodata-mem-oob", opOff, "invalid memory.init memidx");
            if (memIdx === 1) {
              return fail(
                "wasm-rodata-mem1-bulk-write",
                opOff,
                `memory.init at 0x${opOff.toString(16)} writes to read-only memory #1`,
              );
            }
            continue;
          }
          if (sub === 9) {
            if (readU32Leb(bc) === null) return fail("wasm-truncated", opOff, "truncated data.drop");
            continue;
          }
          if (sub === 10) {
            // memory.copy dst_memidx src_memidx
            const dstMem = readU32Leb(bc);
            const srcMem = readU32Leb(bc);
            if (dstMem === null || srcMem === null) return fail("wasm-truncated", opOff, "truncated memory.copy");
            if (dstMem > 1 || srcMem > 1) return fail("wasm-rodata-mem-oob", opOff, "invalid memory.copy memidx");
            if (dstMem === 1) {
              return fail(
                "wasm-rodata-mem1-bulk-write",
                opOff,
                `memory.copy at 0x${opOff.toString(16)} targets read-only memory #1 as destination`,
              );
            }
            if (srcMem === 1) mem1CopySources += 1;
            continue;
          }
          if (sub === 11) {
            // memory.fill memidx
            const memIdx = readU32Leb(bc);
            if (memIdx === null || memIdx > 1) return fail("wasm-rodata-mem-oob", opOff, "invalid memory.fill memidx");
            if (memIdx === 1) {
              return fail(
                "wasm-rodata-mem1-bulk-write",
                opOff,
                `memory.fill at 0x${opOff.toString(16)} writes to read-only memory #1`,
              );
            }
            continue;
          }
          return fail("wasm-rodata-unsupported-op", opOff, `unsupported 0xfc sub-opcode ${String(sub)}`);
        }

        // SIMD prefix 0xfd: check v128 stores and lane stores against mem1.
        if (op === 0xfd) {
          const sub = readU32Leb(bc);
          if (sub === null) return fail("wasm-truncated", opOff, "truncated 0xfd sub-opcode");
          if ((sub >= 0x00 && sub <= 0x0a) || sub === 0x5c || sub === 0x5d) {
            const ma = readMemArg(bc);
            if (ma === null) return fail("wasm-truncated", opOff, "truncated v128 load memarg");
            if (ma.memIdx === 1) mem1Loads += 1;
            continue;
          }
          if (sub === 0x0b) {
            const ma = readMemArg(bc);
            if (ma === null) return fail("wasm-truncated", opOff, "truncated v128.store memarg");
            if (ma.memIdx === 1) {
              return fail("wasm-rodata-mem1-store", opOff, `v128.store at 0x${opOff.toString(16)} writes to read-only memory #1`);
            }
            continue;
          }
          if (sub >= 0x54 && sub <= 0x5b) {
            const ma = readMemArg(bc);
            const lane = readByte(bc);
            if (ma === null || lane === null) return fail("wasm-truncated", opOff, "truncated v128 lane memop");
            if (sub >= 0x58) {
              if (ma.memIdx === 1) {
                return fail("wasm-rodata-mem1-store", opOff, `v128.store_lane at 0x${opOff.toString(16)} writes to read-only memory #1`);
              }
            } else if (ma.memIdx === 1) {
              mem1Loads += 1;
            }
            continue;
          }
          return fail("wasm-rodata-unsupported-op", opOff, `unsupported 0xfd sub-opcode 0x${sub.toString(16)}`);
        }

        // Atomics prefix 0xfe: allow only known atomic loads (0x10..0x16) on mem1;
        // refuse notify/wait, atomic stores/RMWs (0x17..0x4e), and unknown sub-opcodes fail-closed.
        if (op === 0xfe) {
          const sub = readU32Leb(bc);
          if (sub === null) return fail("wasm-truncated", opOff, "truncated 0xfe sub-opcode");
          if (sub === 0x03) {
            if (readByte(bc) === null) return fail("wasm-truncated", opOff, "truncated atomic.fence");
            continue;
          }
          if (sub > 0x4e || (sub > 0x02 && sub < 0x10)) {
            return fail("wasm-rodata-unsupported-op", opOff, `unsupported atomic sub-opcode 0xfe 0x${sub.toString(16)}`);
          }
          const ma = readMemArg(bc);
          if (ma === null) return fail("wasm-truncated", opOff, "truncated atomic memarg");
          if (ma.memIdx > 1) return fail("wasm-rodata-mem-oob", opOff, `invalid atomic memidx ${String(ma.memIdx)}`);
          if (ma.memIdx === 1 && (sub <= 0x02 || (sub >= 0x17 && sub <= 0x4e))) {
            return fail(
              "wasm-rodata-mem1-atomic-write",
              opOff,
              `atomic op 0xfe 0x${sub.toString(16)} at 0x${opOff.toString(16)} is forbidden on read-only memory #1`,
            );
          }
          if (ma.memIdx === 1) mem1Loads += 1;
          continue;
        }

        return fail("wasm-rodata-unsupported-op", opOff, `unsupported opcode 0x${op.toString(16)} at 0x${opOff.toString(16)}`);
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
  };
}
