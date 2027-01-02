/**
 * Compares what our decoder says about a byte string with what the outside decoder
 * says about it.
 *
 * A disagreement is reported only when our decoder accepts the bytes. A refusal on our
 * side is a decision the decoder or the leaf profile already made, and the third decoder
 * cannot overturn it. For every instruction our decoder accepts, these must match the
 * outside decoder:
 *
 *   - the number of instructions, and each instruction's start and length;
 *   - the opcode class, through the same mnemonic mapping the verifier's own
 *     cross-check uses;
 *   - every explicit operand: register identity and width (including which byte half
 *     of a register an instruction names), memory base, index, scale, displacement
 *     and width, and immediate values our decoder states;
 *   - the absolute target of a direct branch.
 *
 * Wide 64-bit immediates are preserved as exact `(immediateLo, immediateHi)` 32-bit
 * halves and compared bit-for-bit against the outside decoder's unsigned 64-bit value.
 */
import { toHex } from "../../src/verify/bytes.ts";
import type { DecodedInsn, MemAccess } from "../../src/verify/decode-x64.ts";
import { REG_K, REG_XMM, REG_XMM_EXT, normalizeReg } from "../../src/verify/isa-profile.ts";
import { classifyZydisMnemonic } from "./mnemonic-map.ts";
import type { OracleInsn, OracleOperand } from "./oracle.ts";

export type Field =
  | "instruction-count"
  | "offset"
  | "length"
  | "opcode"
  | "operand-count"
  | "operand"
  | "target"
  | "outside-rejects";

export type Disagreement = {
  hex: string;
  offset: number;
  field: Field;
  ours: string;
  outside: string;
  message: string;
};

export type OurOperand =
  | { kind: "register"; name: string; canonical: string; bits: number; highByte: boolean }
  | { kind: "memory"; base: string | null; index: string | null; scale: number; disp: number; bits: number }
  | { kind: "immediate"; value: number | null; lo?: number; hi?: number };

const HIGH_BYTES: readonly string[] = ["ah", "ch", "dh", "bh"];

function registerOperand(name: string, bits: number): OurOperand {
  return {
    kind: "register",
    name,
    canonical: normalizeReg(name),
    bits,
    highByte: HIGH_BYTES.indexOf(name) >= 0,
  };
}

function memoryOperand(access: MemAccess): OurOperand {
  return {
    kind: "memory",
    base: access.ripRelative ? "rip" : access.base,
    index: access.index,
    scale: access.scale,
    disp: access.disp,
    bits: access.width * 8,
  };
}

/**
 * The explicit operands our decoder reports for an instruction, in Intel order.
 *
 * Register-only and memory-only instructions need no special case, because the
 * decoder already records the destination register or the destination memory
 * operand first. Push and pop report their register through the read and write sets;
 * a shift by CL reports CL only in the read set, and a 64-bit `mov` preserves its
 * exact 64-bit immediate in `(immediateLo, immediateHi)`.
 */
export function ourOperands(insn: DecodedInsn): OurOperand[] {
  if (
    insn.opClass === "nop" ||
    insn.opClass === "barrier" ||
    insn.opClass === "ret" ||
    insn.opClass === "flags" ||
    insn.opClass === "string" ||
    insn.opClass === "leave" ||
    insn.opClass === "cbw"
  ) {
    return [];
  }
  // Direct branches are compared by target, and their only operand is that target.
  if (insn.opClass === "jmp" || insn.opClass === "jcc" || (insn.opClass === "call" && insn.branchTarget !== null)) {
    return [];
  }
  if (insn.opClass === "push") {
    if (insn.memAccess.length > 1) {
      return [memoryOperand(insn.memAccess[0] as MemAccess)];
    }
    if (insn.immediate !== null) {
      return [{ kind: "immediate", value: insn.immediate }];
    }
    return insn.readsRegs.length > 0 ? [registerOperand(insn.readsRegs[0] as string, 64)] : [];
  }
  if (insn.opClass === "pop") {
    if (insn.memAccess.length > 1) {
      return [memoryOperand(insn.memAccess[0] as MemAccess)];
    }
    return insn.writesRegs.length > 0 ? [registerOperand(insn.writesRegs[0] as string, 64)] : [];
  }

  const out: OurOperand[] = [];
  if (insn.dstReg !== null) {
    out.push(registerOperand(insn.dstReg, insn.opWidth));
    // Masked EVEX forms carry the selected opmask (`k1`..`k7`); Zydis lists it
    // directly after the destination operand.
    if (insn.evexMask !== undefined && insn.evexMask >= 1 && insn.evexMask <= 7) {
      out.push(registerOperand("k" + String(insn.evexMask), 64));
    } else {
      const maskedEvex =
        (insn.opName === "vpcmpeqb" || insn.opName === "vpcmpub" || insn.opName === "vpcmpb") &&
        REG_K.indexOf(insn.dstReg) >= 0;
      const maskedVecEvex =
        (insn.opName === "vpshufb" || insn.opName === "vpgatherdd") && insn.opClass.startsWith("evex_");
      if (maskedEvex || maskedVecEvex) {
        for (let i = 0; i < insn.readsRegs.length; i++) {
          const rr = insn.readsRegs[i] as string;
          if (REG_K.indexOf(rr) >= 0) {
            out.push(registerOperand(rr, 64));
            break;
          }
        }
      }
    }
    if (insn.opName === "mulx" && insn.ctrlReg !== undefined && insn.ctrlReg !== null) {
      out.push(registerOperand(insn.ctrlReg, insn.opWidth));
    }
    if (insn.srcReg !== null) {
      const src1Width =
        insn.srcReg.startsWith("zmm")
          ? 512
          : insn.srcReg.startsWith("ymm")
            ? 256
            : insn.srcWidth;
      out.push(registerOperand(insn.srcReg, src1Width));
      if (insn.srcReg2 !== null) {
        out.push(registerOperand(insn.srcReg2, insn.srcWidth));
      } else if (insn.memAccess.length > 0) {
        out.push(memoryOperand(insn.memAccess[0] as MemAccess));
      }
      if (
        (insn.opName === "vblendvps" || insn.opName === "vblendvpd" || insn.opName === "vpblendvb") &&
        insn.ctrlReg !== undefined &&
        insn.ctrlReg !== null
      ) {
        out.push(registerOperand(insn.ctrlReg, insn.opWidth));
      }
    } else {
      // The r/m operand takes the place after the destination: it is the memory source of
      // a three-operand form, and the second register comes after it.
      if (insn.memAccess.length > 0) {
        out.push(memoryOperand(insn.memAccess[0] as MemAccess));
      }
      if (insn.srcReg2 !== null) {
        out.push(registerOperand(insn.srcReg2, insn.srcWidth));
      }
    }
  } else if (insn.opName === "vptest") {
    if (insn.srcReg !== null) {
      out.push(registerOperand(insn.srcReg, insn.opWidth));
    }
    if (insn.srcReg2 !== null) {
      out.push(registerOperand(insn.srcReg2, insn.srcWidth));
    } else if (insn.memAccess.length > 0) {
      out.push(memoryOperand(insn.memAccess[0] as MemAccess));
    }
  } else if (insn.memAccess.length > 0) {
    out.push(memoryOperand(insn.memAccess[0] as MemAccess));
    if (insn.evexMask !== undefined && insn.evexMask >= 1 && insn.evexMask <= 7) {
      out.push(registerOperand("k" + String(insn.evexMask), 64));
    }
    if (insn.srcReg !== null) {
      out.push(registerOperand(insn.srcReg, insn.srcWidth));
    }
  } else if (insn.srcReg !== null) {
    out.push(registerOperand(insn.srcReg, insn.srcWidth));
  }

  const wideImmediate =
    insn.opClass === "mov" &&
    insn.dstReg !== null &&
    insn.srcReg === null &&
    insn.memAccess.length === 0 &&
    insn.opWidth === 64;
  if (insn.immediateLo !== null && insn.immediateHi !== null) {
    out.push({ kind: "immediate", value: insn.immediate, lo: insn.immediateLo, hi: insn.immediateHi });
  } else if (insn.immediate !== null) {
    out.push({ kind: "immediate", value: insn.immediate });
  } else if (wideImmediate) {
    // `mov r64, imm64`: fallback if a synthetic DecodedInsn omits `(immediateLo, immediateHi)`.
    out.push({ kind: "immediate", value: null });
  } else if (insn.opClass === "shift") {
    // A shift whose count is not an immediate reads CL.
    out.push(registerOperand("cl", 8));
  }
  return out;
}

function signed64(value: number): bigint {
  return BigInt(Math.trunc(value)) & 0xffffffffffffffffn;
}

function describeOurOperand(operand: OurOperand): string {
  if (operand.kind === "register") {
    return `${operand.name} (${operand.bits} bits)`;
  }
  if (operand.kind === "memory") {
    const base = operand.base === null ? "no base" : operand.base;
    const index = operand.index === null ? "" : `+${operand.index}*${operand.scale}`;
    return `[${base}${index}${operand.disp >= 0 ? "+" : ""}${operand.disp}] (${operand.bits} bits)`;
  }
  if (operand.lo !== undefined && operand.hi !== undefined) {
    return `immediate 0x${(operand.hi >>> 0).toString(16).padStart(8, "0")}${(operand.lo >>> 0).toString(16).padStart(8, "0")}`;
  }
  return operand.value === null ? "an unstated immediate" : `immediate ${operand.value}`;
}

function describeOutsideOperand(operand: OracleOperand): string {
  if (operand.kind === "register") {
    return `${operand.name} (${operand.bits} bits)`;
  }
  if (operand.kind === "memory") {
    const base = operand.base === null ? "no base" : operand.base;
    const index = operand.index === null ? "" : `+${operand.index}*${operand.scale}`;
    return `[${base}${index}${operand.disp >= 0 ? "+" : ""}${operand.disp}] (${operand.bits} bits)`;
  }
  if (operand.kind === "immediate") {
    return `immediate ${operand.signed}`;
  }
  return "another operand kind";
}

/** Why one operand differs, or null when the two agree. */
function operandProblem(ours: OurOperand, outside: OracleOperand, ignoreMemoryWidth: boolean): string | null {
  if (ours.kind === "register") {
    if (outside.kind !== "register") {
      return `we name the register ${ours.name}, the outside decoder names ${describeOutsideOperand(outside)}`;
    }
    if (normalizeReg(outside.name) !== ours.canonical) {
      return `we name ${ours.name}, the outside decoder names ${outside.name}`;
    }
    if (outside.bits !== ours.bits) {
      // Our decoder always reports an XMM register at its architectural 128-bit width,
      // while Zydis reports the accessed lane width (32, 64, or 128 bits) for scalar and
      // half-vector SSE forms. Memory operand widths and GPR widths still match exactly.
      const xmmLaneMatch =
        (REG_XMM.indexOf(ours.canonical) >= 0 || REG_XMM_EXT.indexOf(ours.canonical) >= 0) &&
        ((ours.bits === 128 && (outside.bits === 16 || outside.bits === 32 || outside.bits === 64 || outside.bits === 128)) ||
          (outside.bits === 128 && (ours.bits === 8 || ours.bits === 16 || ours.bits === 32 || ours.bits === 64)));
      if (!xmmLaneMatch) {
        return `we name ${ours.name} at ${ours.bits} bits, the outside decoder names it at ${outside.bits} bits`;
      }
    }
    if (outside.highByte !== ours.highByte) {
      return `we name ${ours.name}, the outside decoder names ${outside.name}`;
    }
    return null;
  }
  if (ours.kind === "memory") {
    if (outside.kind !== "memory") {
      return `we name memory ${describeOurOperand(ours)}, the outside decoder names ${describeOutsideOperand(outside)}`;
    }
    if ((outside.base === null ? null : normalizeReg(outside.base)) !==
        (ours.base === null ? null : normalizeReg(ours.base))) {
      return `we use base ${ours.base ?? "none"}, the outside decoder uses ${outside.base ?? "none"}`;
    }
    if ((outside.index === null ? null : normalizeReg(outside.index)) !==
        (ours.index === null ? null : normalizeReg(ours.index))) {
      return `we use index ${ours.index ?? "none"}, the outside decoder uses ${outside.index ?? "none"}`;
    }
    if (outside.scale !== ours.scale && ours.index !== null && outside.index !== null) {
      return `we scale the index by ${ours.scale}, the outside decoder scales it by ${outside.scale}`;
    }
    if (outside.disp !== ours.disp) {
      return `we use displacement ${ours.disp}, the outside decoder uses ${outside.disp}`;
    }
    if (outside.bits !== ours.bits && !ignoreMemoryWidth) {
      return `we use a ${ours.bits}-bit memory operand, the outside decoder uses ${outside.bits} bits`;
    }
    return null;
  }
  if (ours.lo !== undefined && ours.hi !== undefined) {
    if (outside.kind !== "immediate") {
      return `we name ${describeOurOperand(ours)}, the outside decoder names ${describeOutsideOperand(outside)}`;
    }
    const oursUnsigned = (BigInt(ours.hi >>> 0) << 32n) | BigInt(ours.lo >>> 0);
    if (oursUnsigned !== outside.unsigned) {
      return `we name ${describeOurOperand(ours)}, the outside decoder names ${outside.signed} (0x${outside.unsigned.toString(16).padStart(16, "0")})`;
    }
    return null;
  }
  if (ours.value === null) {
    return null;
  }
  if (outside.kind !== "immediate") {
    return `we name immediate ${ours.value}, the outside decoder names ${describeOutsideOperand(outside)}`;
  }
  if (signed64(ours.value) !== outside.unsigned) {
    return `we name immediate ${ours.value}, the outside decoder names ${outside.signed}`;
  }
  return null;
}

function countText(count: number, one: string, many: string): string {
  return `${count} ${count === 1 ? one : many}`;
}

function hexAt(bytes: readonly number[], offset: number, length: number): string {
  return toHex(bytes.slice(offset, offset + length));
}

/**
 * Our operand list with the operands the outside decoder models as implicit removed.
 *
 * Zydis leaves three groups of operands out of its visible list even though the bytes
 * name them: the accumulator of an accumulator form (`add al, 1` lists only the
 * immediate), the shift count (`shl bh, 1` and `shl al, cl` list only the destination),
 * and the ModRM register of the multi-byte `nop`. We name all of them. The removal is
 * narrow and checked: the operand is dropped only when it is exactly the operand those
 * instruction groups hide, so a genuine extra or misplaced operand still shows.
 */
function alignOperands(
  bytes: readonly number[],
  mine: DecodedInsn,
  ourList: readonly OurOperand[],
  theirList: readonly OracleOperand[],
): OurOperand[] {
  if (mine.opClass === "nop" || (mine.opClass === "jmp" || mine.opClass === "jcc")) {
    return [];
  }
  const aligned = ourList.slice();
  // An EVEX form without an opmask still names k0 in the outside decoder's operand list,
  // because the mask field is part of the encoding. We state a mask only when the
  // encoding selects one, so the k0 entry is not ours to name. It is placed back so the
  // operands after it are compared in position.
  if (theirList[1] !== undefined && theirList[1].kind === "register" && theirList[1].name === "k0") {
    const ours = aligned[1];
    const weNameMask = ours !== undefined && ours.kind === "register" && ours.canonical === "k0";
    if (!weNameMask) {
      aligned.splice(1, 0, { kind: "register", name: "k0", canonical: "k0", bits: 64, highByte: false });
    }
  }
  if (mine.opClass === "shift" && aligned.length === theirList.length + 1) {
    const last = aligned[aligned.length - 1] as OurOperand;
    const isCount =
      (last.kind === "immediate" && last.value === 1) ||
      (last.kind === "register" && last.canonical === "rcx" && last.bits === 8);
    if (isCount) {
      aligned.pop();
    }
  }
  const isAccumulatorForm =
    mine.opClass === "alu" || mine.opClass === "adc" || mine.opClass === "sbb" || mine.opClass === "cmp" || mine.opClass === "test";
  if (isAccumulatorForm && aligned.length === theirList.length + 1) {
    const first = aligned[0] as OurOperand;
    const firstOutside = theirList[0];
    const isAccumulator =
      first.kind === "register" && first.canonical === "rax" && first.bits === mine.opWidth;
    if (isAccumulator && firstOutside !== undefined && firstOutside.kind === "immediate") {
      aligned.shift();
    }
  }
  // 90+rd is `xchg` with the accumulator, and the outside decoder may hide the
  // accumulator there. The same opcode 90 without REX.B is `nop`, which no list reaches.
  if (mine.opClass === "xchg" && aligned.length === theirList.length + 1) {
    const opByte = bytes[opcodeOffset(bytes, mine.offset)];
    if (opByte !== undefined && opByte >= 0x90 && opByte <= 0x97) {
      const first = aligned[0] as OurOperand;
      const last = aligned[aligned.length - 1] as OurOperand;
      if (first.kind === "register" && first.canonical === "rax") {
        aligned.shift();
      } else if (last.kind === "register" && last.canonical === "rax") {
        aligned.pop();
      }
    }
  }
  return aligned;
}

function isEvexEncoding(bytes: readonly number[], offset: number): boolean {
  let pos = offset;
  while (pos < bytes.length) {
    const byte = bytes[pos] as number;
    if (byte === 0x64 || byte === 0x65 || byte === 0x67 || byte === 0x26 || byte === 0x2e || byte === 0x36 || byte === 0x3e) {
      pos += 1;
      continue;
    }
    return byte === 0x62;
  }
  return false;
}

/** The opcode byte after any legacy and REX prefixes. */
function opcodeOffset(bytes: readonly number[], offset: number): number {
  let pos = offset;
  while (pos < bytes.length) {
    const byte = bytes[pos] as number;
    if (byte === 0x66 || byte === 0x67 || byte === 0x2e || byte === 0xf3 || byte === 0xf2 || byte === 0xf0 || (byte >= 0x40 && byte <= 0x4f)) {
      pos += 1;
      continue;
    }
    break;
  }
  return pos;
}

/**
 * `lea` names an address, not a memory access. The outside decoder reports the whole
 * address as a memory operand and sizes it by the address size, where we report the
 * destination width; the operand comparison that follows skips that width for a `lea`.
 * The registers the address uses must still match.
 */
function leaAddressProblem(mine: DecodedInsn, theirList: readonly OracleOperand[]): string | null {
  const memory = theirList[1];
  if (memory === undefined || memory.kind !== "memory") {
    return null;
  }
  const outsideNames: string[] = [];
  for (const name of [memory.base, memory.index]) {
    if (name !== null && name !== "rip") {
      outsideNames.push(normalizeReg(name));
    }
  }
  outsideNames.sort();
  const ours = mine.readsRegs.slice().sort();
  if (outsideNames.join(",") !== ours.join(",")) {
    return `the address uses [${outsideNames.join(",")}] for the outside decoder and [${ours.join(",")}] for us`;
  }
  return null;
}

function instructionText(insn: DecodedInsn): string {
  const operands = ourOperands(insn).map(describeOurOperand);
  return `${insn.opName}${operands.length === 0 ? "" : " " + operands.join(", ")}`;
}

function outsideText(insn: OracleInsn): string {
  const operands = insn.operands.map(describeOutsideOperand);
  return `${insn.mnemonic}${operands.length === 0 ? "" : " " + operands.join(", ")}`;
}

/**
 * The disagreement for bytes our decoder accepts and the outside decoder refuses.
 * It has its own field so a refusal is not reported as a length or operand mismatch.
 */
export function outsideRejected(bytes: readonly number[], ours: readonly DecodedInsn[]): Disagreement {
  const hex = toHex(bytes);
  return {
    hex,
    offset: 0,
    field: "outside-rejects",
    ours: String(ours.length),
    outside: "0",
    message: `we decode ${countText(ours.length, "instruction", "instructions")} ` +
      `(${ours.map(instructionText).join("; ")}), the outside decoder rejects the bytes`,
  };
}

/**
 * Every difference between our decode of `bytes` and the outside decode, for the
 * instructions our decoder accepted. An empty list means the two agree.
 */
export function compareAgainstOutside(
  bytes: readonly number[],
  ours: readonly DecodedInsn[],
  outside: readonly OracleInsn[],
): Disagreement[] {
  const hex = toHex(bytes);
  const out: Disagreement[] = [];
  if (ours.length !== outside.length) {
    out.push({
      hex,
      offset: 0,
      field: "instruction-count",
      ours: String(ours.length),
      outside: String(outside.length),
      message: `we decode ${countText(ours.length, "instruction", "instructions")}, ` +
        `the outside decoder decodes ${outside.length}`,
    });
    return out;
  }

  for (let i = 0; i < ours.length; i++) {
    const mine = ours[i] as DecodedInsn;
    const theirs = outside[i] as OracleInsn;
    if (mine.offset !== theirs.offset) {
      out.push({
        hex,
        offset: mine.offset,
        field: "offset",
        ours: String(mine.offset),
        outside: String(theirs.offset),
        message: `instruction ${i} starts at ${mine.offset} for us and ${theirs.offset} outside`,
      });
      continue;
    }
    if (mine.length !== theirs.length) {
      out.push({
        hex,
        offset: mine.offset,
        field: "length",
        ours: String(mine.length),
        outside: String(theirs.length),
        message: `at offset ${mine.offset} (${hexAt(bytes, mine.offset, Math.max(mine.length, theirs.length))}) ` +
          `we read ${mine.length} bytes (${instructionText(mine)}), the outside decoder reads ${theirs.length} ` +
          `(${outsideText(theirs)})`,
      });
      continue;
    }

    const expectedClass =
      mine.opClass === "jmp_indirect"
        ? "jmp"
        : mine.opClass === "call_indirect"
          ? "call"
          : mine.opClass;
    const isEvex = isEvexEncoding(bytes, mine.offset);
    const hasXmm = theirs.operands.some((op) => op.kind === "register" && op.name.toLowerCase().startsWith("xmm"));
    const theirClass = classifyZydisMnemonic(theirs.mnemonic, isEvex, hasXmm);
    if (theirClass !== expectedClass) {
      out.push({
        hex,
        offset: mine.offset,
        field: "opcode",
        ours: mine.opClass,
        outside: `${theirClass} (${theirs.mnemonic})`,
        message: `at offset ${mine.offset} (${hexAt(bytes, mine.offset, mine.length)}) we read a ${mine.opName}, ` +
          `the outside decoder reads ${theirClass} (${theirs.mnemonic})`,
      });
      continue;
    }

    if (mine.opClass === "nop") {
      continue;
    }

    if (mine.opClass === "jmp" || mine.opClass === "jcc" || (mine.opClass === "call" && mine.branchTarget !== null)) {
      const target = theirs.operands[0];
      const theirTarget =
        target !== undefined && target.kind === "immediate" ? theirs.offset + theirs.length + target.signed : null;
      if (mine.branchTarget !== theirTarget) {
        out.push({
          hex,
          offset: mine.offset,
          field: "target",
          ours: String(mine.branchTarget),
          outside: String(theirTarget),
          message: `at offset ${mine.offset} we branch to ${mine.branchTarget}, the outside decoder to ${theirTarget}`,
        });
      }
      continue;
    }

    const ourList = alignOperands(bytes, mine, ourOperands(mine), theirs.operands);
    const theirList = theirs.operands;
    if (mine.opClass === "lea") {
      const problem = leaAddressProblem(mine, theirList);
      if (problem !== null) {
        out.push({
          hex,
          offset: mine.offset,
          field: "operand",
          ours: instructionText(mine),
          outside: outsideText(theirs),
          message: `at offset ${mine.offset} (${hexAt(bytes, mine.offset, mine.length)}) ${problem}`,
        });
        continue;
      }
    }
    const shared = Math.min(ourList.length, theirList.length);
    for (let j = 0; j < shared; j++) {
      // A `lea` operand is an address: the outside decoder reports the address size
      // (64 bits in long mode) where we report the destination width the profile tracks.
      const problem = operandProblem(ourList[j] as OurOperand, theirList[j] as OracleOperand, mine.opClass === "lea");
      if (problem !== null) {
        out.push({
          hex,
          offset: mine.offset,
          field: "operand",
          ours: describeOurOperand(ourList[j] as OurOperand),
          outside: describeOutsideOperand(theirList[j] as OracleOperand),
          message: `at offset ${mine.offset} (${hexAt(bytes, mine.offset, mine.length)}) operand ${j + 1}: ${problem}`,
        });
      }
    }
    const comparedOperands = ourList.length;
    const leaAddress =
      mine.opClass === "lea" && theirList.length === 2 && theirList[1] !== undefined && theirList[1].kind === "memory";
    if (!leaAddress && comparedOperands !== theirList.length) {
      out.push({
        hex,
        offset: mine.offset,
        field: "operand-count",
        ours: String(comparedOperands),
        outside: String(theirList.length),
        message: `at offset ${mine.offset} (${hexAt(bytes, mine.offset, mine.length)}) we name ` +
          `${comparedOperands} operands (${instructionText(mine)}), the outside decoder names ` +
          `${theirList.length} (${outsideText(theirs)})`,
      });
    }
  }
  return out;
}
