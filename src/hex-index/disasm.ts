/**
 * Structured, operand-bearing disassembly formatter for `zero index --with-disasm` and
 * `zero slice --with-disasm`.
 *
 * Renders exact decoded register widths (exposing REX.W / REX.R / REX.B / REX.X / VEX / EVEX
 * selections), memory operands, immediates, resolved branch targets, and WebAssembly immediates
 * directly from `DecodedInsn` / `WasmInsn` with zero external disassembler dependency.
 */
import type { ArchDescriptor } from "../arch/descriptor.ts";
import type { DecodedInsn, MemAccess, OperandWidth, SubRegKind } from "../arch/insn.ts";
import type { WasmInsn } from "../wasm/decode.ts";

const X64_LOW8: ReadonlyMap<string, string> = new Map<string, string>([
  ["rax", "al"], ["rcx", "cl"], ["rdx", "dl"], ["rbx", "bl"],
  ["rsp", "spl"], ["rbp", "bpl"], ["rsi", "sil"], ["rdi", "dil"],
  ["r8", "r8b"], ["r9", "r9b"], ["r10", "r10b"], ["r11", "r11b"],
  ["r12", "r12b"], ["r13", "r13b"], ["r14", "r14b"], ["r15", "r15b"],
]);

const X64_HIGH8: ReadonlyMap<string, string> = new Map<string, string>([
  ["rax", "ah"], ["rcx", "ch"], ["rdx", "dh"], ["rbx", "bh"],
]);

const X64_LOW16: ReadonlyMap<string, string> = new Map<string, string>([
  ["rax", "ax"], ["rcx", "cx"], ["rdx", "dx"], ["rbx", "bx"],
  ["rsp", "sp"], ["rbp", "bp"], ["rsi", "si"], ["rdi", "di"],
  ["r8", "r8w"], ["r9", "r9w"], ["r10", "r10w"], ["r11", "r11w"],
  ["r12", "r12w"], ["r13", "r13w"], ["r14", "r14w"], ["r15", "r15w"],
]);

const X64_LOW32: ReadonlyMap<string, string> = new Map<string, string>([
  ["rax", "eax"], ["rcx", "ecx"], ["rdx", "edx"], ["rbx", "ebx"],
  ["rsp", "esp"], ["rbp", "ebp"], ["rsi", "esi"], ["rdi", "edi"],
  ["r8", "r8d"], ["r9", "r9d"], ["r10", "r10d"], ["r11", "r11d"],
  ["r12", "r12d"], ["r13", "r13d"], ["r14", "r14d"], ["r15", "r15d"],
]);

function formatX64Reg(reg: string, sub: SubRegKind | null, width: OperandWidth): string {
  if (
    reg.startsWith("xmm") ||
    reg.startsWith("ymm") ||
    reg.startsWith("zmm") ||
    reg.startsWith("k") ||
    reg === "rip"
  ) {
    return reg;
  }
  if (sub === "high8") return X64_HIGH8.get(reg) ?? reg;
  if (sub === "low8" || (sub === null && width === 8)) return X64_LOW8.get(reg) ?? reg;
  if (sub === "low16" || (sub === null && width === 16)) return X64_LOW16.get(reg) ?? reg;
  if (sub === "low32" || (sub === null && width === 32)) return X64_LOW32.get(reg) ?? reg;
  return reg;
}

function formatArm64Reg(reg: string, width: OperandWidth): string {
  if (reg === "sp") return "sp";
  if (reg === "xzr") return width <= 32 ? "wzr" : "xzr";
  if (reg.startsWith("x") && width <= 32) {
    return "w" + reg.slice(1);
  }
  if (reg.startsWith("v")) {
    if (width === 32) return "s" + reg.slice(1);
    if (width === 64) return "d" + reg.slice(1);
    if (width === 128) return "v" + reg.slice(1);
  }
  return reg;
}

function formatRegForArch(
  arch: ArchDescriptor,
  reg: string,
  sub: SubRegKind | null,
  width: OperandWidth,
): string {
  return arch.id === "linux-aarch64" ? formatArm64Reg(reg, width) : formatX64Reg(reg, sub, width);
}

function formatImmValue(n: number): string {
  if (n >= -15 && n <= 15) return String(n);
  if (n < 0) return "-0x" + (-n).toString(16);
  return "0x" + n.toString(16);
}

function formatImm64Hex(lo: number, hi: number): string {
  return (
    "0x" +
    (hi >>> 0).toString(16).padStart(8, "0") +
    (lo >>> 0).toString(16).padStart(8, "0")
  );
}

function x64PtrSizeName(widthBytes: number): string {
  if (widthBytes === 1) return "byte ptr ";
  if (widthBytes === 2) return "word ptr ";
  if (widthBytes === 4) return "dword ptr ";
  if (widthBytes === 8) return "qword ptr ";
  if (widthBytes === 16) return "xmmword ptr ";
  if (widthBytes === 32) return "ymmword ptr ";
  if (widthBytes === 64) return "zmmword ptr ";
  return "";
}

function formatX64Mem(mem: MemAccess, includeSize: boolean, addr32: boolean): string {
  const parts: string[] = [];
  if (mem.ripRelative) {
    parts.push("rip");
  } else if (mem.base !== null) {
    parts.push(addr32 ? (X64_LOW32.get(mem.base) ?? mem.base) : mem.base);
  }
  if (mem.index !== null) {
    const idxName = addr32 ? (X64_LOW32.get(mem.index) ?? mem.index) : mem.index;
    const term = mem.scale > 1 ? idxName + "*" + String(mem.scale) : idxName;
    if (parts.length > 0) parts.push("+" + term);
    else parts.push(term);
  }
  if (mem.disp !== 0 || parts.length === 0) {
    if (mem.disp < 0) {
      parts.push("-" + formatImmValue(-mem.disp));
    } else if (parts.length > 0) {
      parts.push("+" + formatImmValue(mem.disp));
    } else {
      parts.push(formatImmValue(mem.disp));
    }
  }
  const prefix = includeSize ? x64PtrSizeName(mem.width) : "";
  return prefix + "[" + parts.join("") + "]";
}

function formatArm64Mem(mem: MemAccess, insn: DecodedInsn): string {
  const base = mem.base ?? "sp";
  if (mem.index !== null) {
    const idx = mem.indexSigned32 ? formatArm64Reg(mem.index, 32) : mem.index;
    const shiftStr = mem.scale > 1 ? ", lsl #" + String(Math.round(Math.log2(mem.scale))) : "";
    return "[" + base + ", " + idx + shiftStr + "]";
  }
  if (insn.writeback === "post") {
    const upd = insn.immediate !== null ? insn.immediate : mem.disp;
    return upd !== 0 ? "[" + base + "], #" + formatImmValue(upd) : "[" + base + "]";
  }
  if (mem.disp !== 0) {
    const body = "[" + base + ", #" + formatImmValue(mem.disp) + "]";
    return insn.writeback === "pre" ? body + "!" : body;
  }
  return "[" + base + "]";
}

function isX64ImplicitStackMem(insn: DecodedInsn): boolean {
  return (
    insn.opName === "push" ||
    insn.opName === "pop" ||
    insn.opName === "call" ||
    insn.opName === "ret" ||
    insn.opName === "leave"
  );
}

/**
 * Formats a decoded native x86-64 or AArch64 instruction with full decoded operands.
 */
export function formatNativeDisasm(
  arch: ArchDescriptor,
  insn: DecodedInsn,
  mnemonic: string,
  resolvedBranchTarget: number | null,
): string {
  const prefix = insn.lockPrefix ? "lock " : "";
  const evexSuffix =
    insn.evexMask !== undefined && insn.evexMask > 0
      ? "{k" + String(insn.evexMask) + "}" + (insn.evexZeroing === true ? "{z}" : "")
      : "";

  // Branch & call instructions with resolved offset target
  if (
    resolvedBranchTarget !== null &&
    (insn.branchKind === "jmp" || insn.branchKind === "jcc" || insn.branchKind === "call")
  ) {
    if (arch.id === "linux-aarch64" && (insn.opName === "cbz" || insn.opName === "cbnz") && insn.srcReg !== null) {
      return prefix + mnemonic + " " + formatArm64Reg(insn.srcReg, insn.opWidth) + ", 0x" + resolvedBranchTarget.toString(16);
    }
    if (
      arch.id === "linux-aarch64" &&
      (insn.opName === "tbz" || insn.opName === "tbnz") &&
      insn.srcReg !== null &&
      insn.immediate !== null
    ) {
      return (
        prefix +
        mnemonic +
        " " +
        formatArm64Reg(insn.srcReg, insn.opWidth) +
        ", #" +
        String(insn.immediate) +
        ", 0x" +
        resolvedBranchTarget.toString(16)
      );
    }
    return prefix + mnemonic + " 0x" + resolvedBranchTarget.toString(16);
  }

  // Zero-operand instructions
  if (
    insn.dstReg === null &&
    insn.srcReg === null &&
    insn.srcReg2 === null &&
    insn.immediate === null &&
    insn.memAccess.length === 0
  ) {
    return prefix + mnemonic;
  }

  // Indirect branch/call via register or memory
  if (insn.branchKind === "jmp" || insn.branchKind === "call") {
    if (insn.memAccess.length > 0 && !isX64ImplicitStackMem(insn)) {
      const m = insn.memAccess[0]!;
      return prefix + mnemonic + " " + (arch.id === "linux-aarch64" ? formatArm64Mem(m, insn) : formatX64Mem(m, true, insn.addr32 === true));
    }
    if (insn.srcReg !== null) {
      return prefix + mnemonic + " " + formatRegForArch(arch, insn.srcReg, insn.srcSubReg, insn.srcWidth);
    }
    if (insn.dstReg !== null) {
      return prefix + mnemonic + " " + formatRegForArch(arch, insn.dstReg, insn.dstSubReg, insn.opWidth);
    }
  }

  if (arch.id === "linux-x86_64") {
    return formatX64Disasm(arch, insn, prefix + mnemonic, evexSuffix);
  }
  return formatArm64Disasm(arch, insn, prefix + mnemonic);
}

function formatX64Disasm(
  arch: ArchDescriptor,
  insn: DecodedInsn,
  head: string,
  evexSuffix: string,
): string {
  const addr32 = insn.addr32 === true;
  const op = insn.opName;

  // `push` / `pop`
  if (op === "push") {
    if (insn.memAccess.length > 1) {
      // `push [mem]` has both memory read and stack write
      for (let i = 0; i < insn.memAccess.length; i++) {
        if (insn.memAccess[i]!.kind === "read") {
          return head + " " + formatX64Mem(insn.memAccess[i]!, true, addr32);
        }
      }
    }
    if (insn.srcReg !== null) return head + " " + formatX64Reg(insn.srcReg, insn.srcSubReg, insn.opWidth);
    if (insn.readsRegs.length > 0) {
      for (let i = 0; i < insn.readsRegs.length; i++) {
        if (insn.readsRegs[i] !== "rsp") return head + " " + formatX64Reg(insn.readsRegs[i]!, null, insn.opWidth);
      }
      if (insn.immediate === null && insn.readsRegs.indexOf("rsp") >= 0) {
        return head + " rsp";
      }
    }
    if (insn.immediate !== null) return head + " " + formatImmValue(insn.immediate);
    return head;
  }
  if (op === "pop") {
    if (insn.dstReg !== null) return head + " " + formatX64Reg(insn.dstReg, insn.dstSubReg, insn.opWidth);
    return head;
  }
  if (op === "ret") {
    return insn.immediate !== null && insn.immediate !== 0 ? head + " " + formatImmValue(insn.immediate) : head;
  }
  if (op === "lea" && insn.dstReg !== null && insn.memAccess.length > 0) {
    return (
      head +
      " " +
      formatX64Reg(insn.dstReg, insn.dstSubReg, insn.opWidth) +
      ", " +
      formatX64Mem(insn.memAccess[0]!, false, addr32)
    );
  }

  const ops: string[] = [];
  const hasExplicitMem = insn.memAccess.length > 0 && !isX64ImplicitStackMem(insn);
  const explicitMem = hasExplicitMem ? insn.memAccess[0]! : null;
  const memIsDst = explicitMem !== null && (explicitMem.kind === "write" || explicitMem.kind === "readwrite");

  // Destination operand
  if (memIsDst && explicitMem !== null) {
    ops.push(formatX64Mem(explicitMem, insn.dstReg === null && insn.srcReg === null, addr32));
  } else if (insn.dstReg !== null) {
    ops.push(formatX64Reg(insn.dstReg, insn.dstSubReg, insn.opWidth) + evexSuffix);
  }

  // First source operand (or memory source)
  if (!memIsDst && explicitMem !== null) {
    const showSize = insn.dstReg === null || insn.opClass === "movzx" || insn.opClass === "movsx";
    const isVexOrEvex =
      insn.formKey !== undefined &&
      (insn.formKey.startsWith("vex:") || insn.formKey.startsWith("evex:"));
    if (insn.dstReg === null) {
      // Memory-first form without a register destination (`cmp [rdi], eax`, `test [rdi], eax`)
      ops.push(formatX64Mem(explicitMem, showSize, addr32));
      if (insn.srcReg !== null) {
        ops.push(formatX64Reg(insn.srcReg, insn.srcSubReg, insn.srcWidth));
      }
    } else {
      if (insn.srcReg !== null && (isVexOrEvex || insn.srcReg !== insn.dstReg)) {
        // Three-operand VEX/EVEX form with explicit first source + mem (`vpxor xmm0, xmm0, [rdi]`)
        ops.push(formatX64Reg(insn.srcReg, insn.srcSubReg, insn.srcWidth));
      }
      ops.push(formatX64Mem(explicitMem, showSize, addr32));
    }
  } else if (insn.srcReg !== null) {
    ops.push(formatX64Reg(insn.srcReg, insn.srcSubReg, insn.srcWidth));
  }

  // Second source register (3-operand VEX/EVEX/BMI)
  if (insn.srcReg2 !== null) {
    ops.push(formatX64Reg(insn.srcReg2, null, insn.srcWidth));
  }

  // Shift count / BMI control register
  if (insn.ctrlReg !== undefined && insn.ctrlReg !== null) {
    ops.push(formatX64Reg(insn.ctrlReg, null, insn.opWidth));
  } else if (insn.shiftCountKind === "reg") {
    ops.push("cl");
  } else if (insn.shiftCountKind === "one") {
    ops.push("1");
  }

  // Immediate operand
  if (insn.immediate !== null && insn.shiftCountKind !== "one") {
    const immVal =
      insn.immediateU32 !== null && insn.opWidth === 32 && op === "mov"
        ? insn.immediateU32
        : insn.immediate;
    ops.push(formatImmValue(immVal));
  } else if (insn.immediateLo !== null && insn.immediateHi !== null && insn.shiftCountKind !== "one") {
    ops.push(formatImm64Hex(insn.immediateLo, insn.immediateHi));
  }

  // For `cmp`/`test` where decoder puts both regs in `dstReg`+`srcReg` or `readsRegs`
  if (ops.length === 0 && insn.readsRegs.length > 0) {
    for (let i = 0; i < insn.readsRegs.length; i++) {
      ops.push(formatRegForArch(arch, insn.readsRegs[i]!, null, insn.opWidth));
    }
  }

  return ops.length > 0 ? head + " " + ops.join(", ") : head;
}

function formatArm64Disasm(
  _arch: ArchDescriptor,
  insn: DecodedInsn,
  head: string,
): string {
  const ops: string[] = [];
  const mem = insn.memAccess.length > 0 ? insn.memAccess[0]! : null;

  if (insn.opName === "ret" && (insn.srcReg === null || insn.srcReg === "x30")) {
    return head;
  }

  if (insn.opName === "stp" || insn.opName === "ldp") {
    if (insn.opName === "ldp") {
      if (insn.dstReg !== null) ops.push(formatArm64Reg(insn.dstReg, insn.opWidth));
      if (insn.srcReg2 !== null) ops.push(formatArm64Reg(insn.srcReg2, insn.opWidth));
    } else {
      if (insn.srcReg !== null) ops.push(formatArm64Reg(insn.srcReg, insn.opWidth));
      if (insn.srcReg2 !== null) ops.push(formatArm64Reg(insn.srcReg2, insn.opWidth));
    }
    if (mem !== null) ops.push(formatArm64Mem(mem, insn));
    return ops.length > 0 ? head + " " + ops.join(", ") : head;
  }

  if (mem !== null && mem.kind === "write") {
    // Store: `str xSrc, [base, #disp]`
    if (insn.srcReg !== null) ops.push(formatArm64Reg(insn.srcReg, insn.opWidth));
    ops.push(formatArm64Mem(mem, insn));
    return head + " " + ops.join(", ");
  }

  if (insn.dstReg !== null) ops.push(formatArm64Reg(insn.dstReg, insn.opWidth));
  if (mem !== null) {
    ops.push(formatArm64Mem(mem, insn));
    return head + " " + ops.join(", ");
  }

  if (insn.srcReg !== null) ops.push(formatArm64Reg(insn.srcReg, insn.srcWidth));
  if (insn.srcReg2 !== null) {
    let s2 = formatArm64Reg(insn.srcReg2, insn.srcWidth);
    if (insn.src2Modifier !== undefined && insn.src2Modifier !== null) {
      if (insn.src2Modifier.kind === "shift") {
        s2 += ", " + insn.src2Modifier.shift + " #" + String(insn.src2Modifier.amount);
      } else {
        s2 += ", " + insn.src2Modifier.extend + (insn.src2Modifier.amount > 0 ? " #" + String(insn.src2Modifier.amount) : "");
      }
    }
    ops.push(s2);
  }
  if (insn.srcReg3 !== undefined && insn.srcReg3 !== null) {
    ops.push(formatArm64Reg(insn.srcReg3, insn.srcWidth));
  }
  if (insn.immediate !== null) {
    ops.push("#" + formatImmValue(insn.immediate));
  } else if (insn.immediateLo !== null && insn.immediateHi !== null) {
    ops.push("#" + formatImm64Hex(insn.immediateLo, insn.immediateHi));
  }
  if (insn.bitfieldLsb !== undefined && insn.bitfieldWidth !== undefined) {
    if (insn.opName === "movk" || insn.opName === "movz" || insn.opName === "movn") {
      if (insn.bitfieldLsb > 0) {
        ops.push("lsl #" + String(insn.bitfieldLsb));
      }
    } else {
      ops.push("#" + String(insn.bitfieldLsb));
      ops.push("#" + String(insn.bitfieldWidth));
    }
  }
  if (insn.opName === "csel" || insn.opName === "csinc" || insn.opName === "csinv" || insn.opName === "csneg") {
    if (insn.condition !== null) ops.push(insn.condition);
  }
  return ops.length > 0 ? head + " " + ops.join(", ") : head;
}

const F32_BUF = new ArrayBuffer(4);
const F32_VIEW = new DataView(F32_BUF);
const F64_BUF = new ArrayBuffer(8);
const F64_VIEW = new DataView(F64_BUF);

function formatF32Bits(bits: number): string {
  F32_VIEW.setUint32(0, bits >>> 0, true);
  const val = F32_VIEW.getFloat32(0, true);
  if (Number.isNaN(val)) return "nan:0x" + (bits >>> 0).toString(16).padStart(8, "0");
  if (Object.is(val, -0)) return "-0";
  return String(val);
}

function formatF64Bits(lo: number, hi: number): string {
  F64_VIEW.setUint32(0, lo >>> 0, true);
  F64_VIEW.setUint32(4, hi >>> 0, true);
  const val = F64_VIEW.getFloat64(0, true);
  if (Number.isNaN(val)) {
    return (
      "nan:0x" +
      (hi >>> 0).toString(16).padStart(8, "0") +
      (lo >>> 0).toString(16).padStart(8, "0")
    );
  }
  if (Object.is(val, -0)) return "-0";
  return String(val);
}

function formatMemArgOffset(offset: number, offsetHi: number): string {
  if (offsetHi === 0) {
    return offset !== 0 ? " offset=" + String(offset) : "";
  }
  return " offset=0x" + (offsetHi >>> 0).toString(16) + (offset >>> 0).toString(16).padStart(8, "0");
}

/**
 * Formats a decoded WebAssembly instruction with its immediate operand(s) exhaustively across
 * every `WasmImmediate` variant (scalar, float, memory, bulk, reference, SIMD v128/shuffle/lane).
 */
export function formatWasmDisasm(insn: WasmInsn): string {
  const imm = insn.imm;
  switch (imm.kind) {
    case "none":
      return insn.mnemonic;
    case "mem_zero":
      return imm.memIdx === 0 ? insn.mnemonic : insn.mnemonic + " " + String(imm.memIdx);
    case "mem_copy":
      return imm.dstMemIdx === 0 && imm.srcMemIdx === 0
        ? insn.mnemonic
        : insn.mnemonic + " " + String(imm.dstMemIdx) + " " + String(imm.srcMemIdx);
    case "u32":
      return insn.mnemonic + " " + String(imm.value);
    case "i32":
      return insn.mnemonic + " " + String(imm.value);
    case "i64": {
      const hi = imm.hi;
      const lo = imm.lo >>> 0;
      if (hi === 0) return insn.mnemonic + " " + String(lo);
      if (hi === -1 && lo >= 0x80000000) return insn.mnemonic + " " + String(lo - 4294967296);
      return insn.mnemonic + " 0x" + (hi >>> 0).toString(16).padStart(8, "0") + lo.toString(16).padStart(8, "0");
    }
    case "f32":
      return insn.mnemonic + " " + formatF32Bits(imm.bits);
    case "f64":
      return insn.mnemonic + " " + formatF64Bits(imm.lo, imm.hi);
    case "memarg":
      return (
        insn.mnemonic +
        (imm.memIdx === 0 ? "" : " mem=" + String(imm.memIdx)) +
        formatMemArgOffset(imm.offset, imm.offsetHi) +
        " align=" +
        String(imm.align)
      );
    case "memarg_lane":
      return (
        insn.mnemonic +
        (imm.memIdx === 0 ? "" : " mem=" + String(imm.memIdx)) +
        formatMemArgOffset(imm.offset, imm.offsetHi) +
        " align=" +
        String(imm.align) +
        " lane=" +
        String(imm.lane)
      );
    case "mem_init":
      return imm.memIdx === 0
        ? insn.mnemonic + " " + String(imm.dataIndex)
        : insn.mnemonic + " " + String(imm.dataIndex) + " " + String(imm.memIdx);
    case "u32_pair":
      return insn.mnemonic + " " + String(imm.first) + " " + String(imm.second);
    case "call_indirect":
      return insn.mnemonic + " type=" + String(imm.typeIndex) + " table=" + String(imm.tableIndex);
    case "br_table":
      return insn.mnemonic + " [" + imm.targets.join(",") + "] default=" + String(imm.defaultTarget);
    case "select_typed":
      return imm.valTypes.length > 0 ? insn.mnemonic + " " + imm.valTypes.join(" ") : insn.mnemonic;
    case "reftype":
      return insn.mnemonic + " " + imm.refType;
    case "blocktype":
      if (imm.blockType.kind === "valtype") return insn.mnemonic + " (result " + imm.blockType.valType + ")";
      if (imm.blockType.kind === "typeidx") return insn.mnemonic + " (type " + String(imm.blockType.typeIndex) + ")";
      return insn.mnemonic;
    case "v128": {
      let hex = "0x";
      for (let i = 0; i < imm.bytes.length; i++) {
        hex += (imm.bytes[i] as number).toString(16).padStart(2, "0");
      }
      return insn.mnemonic + " " + hex;
    }
    case "shuffle":
      return insn.mnemonic + " " + imm.lanes.join(" ");
    case "lane":
      return insn.mnemonic + " " + String(imm.lane);
  }
}
