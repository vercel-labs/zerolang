/**
 * Compares what `decode-arm64.ts` says about an AArch64 byte sequence with what `llvm-mc`
 * says about it.
 *
 * Only sequences accepted by `decode-arm64.ts` are compared. For every instruction
 * accepted by `decode-arm64.ts`, the comparator checks:
 *   - outside validity (rejecting both hard invalid encodings and LLVM `SoftFail`
 *     `potentially undefined instruction encoding` warnings);
 *   - instruction count, offset, and 4-byte length;
 *   - canonical opcode class (via `classOfArm64Mnemonic` plus documented LLVM alias
 *     equivalences such as `b.cs`/`b.hs`, `b.cc`/`b.lo`, `mov` vs `orr`/`add`/`movz`/`movn`,
 *     and `stadd*`/`ldadd*` with `xzr`/`wzr`);
 *   - explicit register operands (via `compareArm64OperandRegisters`, normalizing LLVM
 *     aliases where `xzr`/`wzr` is elided in `mov`/`cmp`/`cmn`/`tst`/`neg`/`mvn`/`cset`);
 *   - PC-relative branch/address target offsets (`b`, `bl`, `b.cc`, `cbz`, `cbnz`, `tbz`,
 *     `tbnz`, `adr`, `adrp`).
 */
import { toHex } from "../../src/verify/bytes.ts";
import type { DecodedInsn } from "../../src/verify/decode-x64.ts";
import { arm64NormalizeReg } from "../../src/verify/isa-arm64.ts";
import {
  classifyLlvmArm64Mnemonic,
  compareLlvmArm64OperandRegisters,
  type Arm64OracleText,
} from "./mnemonic-map.ts";
import type { Arm64OutsideInsn } from "./oracle.ts";

export type Arm64Field =
  | "outside-rejects"
  | "potentially-undefined"
  | "instruction-count"
  | "offset"
  | "length"
  | "opcode"
  | "operand"
  | "target";

export type Arm64Disagreement = {
  hex: string;
  offset: number;
  field: Arm64Field;
  ours: string;
  outside: string;
  message: string;
};

/**
 * Normalizes LLVM-MC canonical condition aliases and operand spellings before class and
 * register comparison:
 *   - `b.cs` -> `b.hs`, `b.cc` -> `b.lo` (identical A64 condition codes);
 *   - `fp` -> `x29`, `lr` -> `x30` (LLVM sometimes prints AAPCS64 aliases);
 *   - `movi vN.2d, #0x...` / `fmov` / `cset` / `cinc` / `cinv` / `cneg`.
 */
function normalizeLlvmMnemonic(mnemonic: string): string {
  const m = mnemonic.toLowerCase();
  if (m === "b.cs") return "b.hs";
  if (m === "b.cc") return "b.lo";
  if (m === "lslv") return "lsl";
  if (m === "lsrv") return "lsr";
  if (m === "asrv") return "asr";
  if (m === "rorv") return "ror";
  if (m === "sbfm" || m === "ubfm" || m === "bfm") return "ubfx";
  if (m === "not") return "mvn";
  if (m === "rev64") return "rev64";
  return m;
}

function normalizeLlvmOperands(operands: string): string {
  return operands
    .replace(/\bfp\b/gi, "x29")
    .replace(/\blr\b/gi, "x30");
}

function classesAgree(ours: DecodedInsn, outsideClass: string, outsideMnem: string): boolean {
  if (ours.opClass === outsideClass) return true;
  // LLVM prints `add rd, sp, #0` as `mov rd, sp`, `orr rd, xzr, rm` as `mov rd, rm`,
  // `orr rd, xzr, #imm` as `mov rd, #imm`, `movz`/`movn` as `mov`, `sub rd, xzr, rm` as `neg`,
  // `orn rd, xzr, rm` as `mvn`, `subs xzr, rn, rm` as `cmp`, `adds xzr, rn, rm` as `cmn`,
  // `ands xzr, rn, rm` as `tst`, `csinc rd, xzr, xzr, inv(cond)` as `cset`, etc.
  if (ours.opClass === "alu" && (outsideClass === "mov" || outsideClass === "unary" || outsideClass === "cmp" || outsideClass === "test")) {
    return true;
  }
  if (ours.opClass === "mov" && outsideClass === "alu") return true;
  if (ours.opClass === "unary" && outsideClass === "alu") return true;
  if (ours.opClass === "cmp" && outsideClass === "alu") return true;
  if (ours.opClass === "test" && outsideClass === "alu") return true;
  if (ours.opClass === "bitfield" && (outsideClass === "shift" || outsideClass === "movzx" || outsideClass === "movsx" || outsideClass === "rotate")) {
    return true;
  }
  if ((ours.opClass === "shift" || ours.opClass === "movzx" || ours.opClass === "movsx" || ours.opClass === "rotate") && outsideClass === "bitfield") {
    return true;
  }
  if (ours.opClass === "neon_bitwise" && outsideClass === "neon_mov" && outsideMnem === "mov") return true;
  if (ours.opClass === "neon_mov" && outsideClass === "neon_bitwise" && (outsideMnem === "orr" || outsideMnem === "mov")) return true;
  if (ours.opClass === "neon_mov" && outsideClass === "neon_shuffle" && outsideMnem === "dup") return true;
  if (ours.opClass === "neon_shuffle" && outsideClass === "neon_mov" && outsideMnem === "mov") return true;
  // `mul`/`madd`/`umull`/`smull` share 3-source multiply space (LLVM aliases `madd rd, rn, rm, xzr` -> `mul`).
  if ((ours.opClass === "imul" || ours.opClass === "mul") && (outsideClass === "imul" || outsideClass === "mul")) {
    return true;
  }
  // `sbfm`/`ubfm` aliases `asr`/`lsr`/`lsl`/`sxt*`/`uxt*`.
  if (ours.opClass === "neon_arith" && outsideClass === "neon_pairwise" && outsideMnem === "addp") return true;
  // `hint` / `nop` / `bti` / `pac` / `barrier` share system hint encodings on older/newer extensions.
  if (ours.opClass === "bti" && outsideMnem === "hint") return true;
  if (ours.opClass === "pac" && outsideMnem === "hint") return true;
  if (ours.opClass === "barrier" && (outsideMnem === "ssbb" || outsideMnem === "pssbb" || outsideMnem === "dfb" || outsideMnem === "dsb")) {
    return true;
  }
  return false;
}

/**
 * Extracts explicit non-zero registers from `llvm-mc` operands, ignoring elided `xzr`/`wzr`
 * differences caused by canonical A64 aliases (`cmp` elides `xzr`, `mov` elides `xzr`,
 * `cset` elides `xzr`, `stadd` elides `xzr`, `ret` elides `x30`).
 */
function registersCompatibleWithLlvm(mine: DecodedInsn, outside: Arm64OutsideInsn): string | null {
  const normMnem = normalizeLlvmMnemonic(outside.mnemonic);
  const normOps = normalizeLlvmOperands(outside.operands);
  const oracleLike: Arm64OracleText = {
    offset: outside.offset,
    length: outside.length,
    bytesHex: outside.bytesHex,
    mnemonic: normMnem,
    operands: normOps,
  };
  const strictErr = compareLlvmArm64OperandRegisters(mine, oracleLike);
  if (strictErr === null) return null;

  // Allow differences solely due to elided `xzr`/`wzr` (canonical A64 alias omission)
  // or `bti` / `mrs` / `dmb` / `dsb` / `isb` system-register tokens or SIMD lane vs vector prefix (`d0` vs `v0`).
  const collectCanonical = (names: readonly string[]): string[] => {
    const out: string[] = [];
    for (let i = 0; i < names.length; i++) {
      const c = arm64NormalizeReg(names[i] as string);
      if (c === "xzr") continue;
      if (out.indexOf(c) < 0) out.push(c);
    }
    out.sort();
    return out;
  };

  const ourNames: string[] = [];
  if (mine.dstReg !== null) ourNames.push(mine.dstReg);
  if (mine.srcReg !== null) ourNames.push(mine.srcReg);
  if (mine.srcReg2 !== null) ourNames.push(mine.srcReg2);
  for (let i = 0; i < mine.memAccess.length; i++) {
    const m = mine.memAccess[i]!;
    if (m.base !== null) ourNames.push(m.base);
    if (m.index !== null) ourNames.push(m.index);
  }
  for (let i = 0; i < mine.readsRegs.length; i++) ourNames.push(mine.readsRegs[i] as string);
  for (let i = 0; i < mine.writesRegs.length; i++) {
    const w = mine.writesRegs[i] as string;
    if ((mine.opClass === "call" || mine.opClass === "call_indirect") && w === "x30") continue;
    ourNames.push(w);
  }

  // Extract register tokens from LLVM operands (skipping dot-prefixed lane suffixes and sysreg names).
  const llvmRegs: string[] = [];
  if (normMnem === "ret" && normOps.trim() === "") {
    llvmRegs.push("x30");
  } else if (
    normMnem === "paciasp" ||
    normMnem === "autiasp" ||
    normMnem === "pacibsp" ||
    normMnem === "autibsp" ||
    normMnem === "retaa" ||
    normMnem === "retab"
  ) {
    llvmRegs.push("x30", "sp");
  } else if (normMnem === "xpaclri") {
    llvmRegs.push("x30");
  } else if (
    normMnem !== "bti" &&
    normMnem !== "dmb" &&
    normMnem !== "dsb" &&
    normMnem !== "isb" &&
    normMnem !== "ssbb" &&
    normMnem !== "pssbb" &&
    normMnem !== "dfb" &&
    normMnem !== "clrex"
  ) {
    // Expand LLVM vector register range syntax `{ v0.16b - v3.16b }` if present.
    const expanded = normOps.replace(
      /v(\d+)\.[0-9a-z]+\s*-\s*v(\d+)\.[0-9a-z]+/gi,
      (_m, aStr, bStr) => {
        const a = Number.parseInt(aStr as string, 10);
        const b = Number.parseInt(bStr as string, 10);
        const list: string[] = [];
        let cur = a;
        for (let k = 0; k < 4; k++) {
          list.push(`v${String(cur)}`);
          if (cur === b) break;
          cur = (cur + 1) & 31;
        }
        return list.join(", ");
      },
    );
    const re = /(^|[^._0-9a-zA-Z])(x(?:[0-9]|[12][0-9]|30)|w(?:[0-9]|[12][0-9]|30)|sp|wsp|xzr|wzr|[vqdsbh](?:[0-9]|[12][0-9]|3[01]))(?![0-9a-zA-Z_])/gi;
    let m: RegExpExecArray | null;
    while ((m = re.exec(expanded)) !== null) {
      llvmRegs.push((m[2] as string).toLowerCase());
    }
  }

  const ourCanon = collectCanonical(ourNames);
  const theirCanon = collectCanonical(llvmRegs);
  if (ourCanon.join(",") !== theirCanon.join(",")) {
    return `ours [${ourCanon.join(",")}], llvm-mc [${theirCanon.join(",")}] (${outside.mnemonic} ${outside.operands})`;
  }

  // Preserve exact GPR width/spelling (`wN` vs `xN`, `wsp` vs `sp`) on every explicit
  // non-zero GPR operand; only elided `xzr`/`wzr` and SIMD prefixes (`vN` vs `q/d/s/h/bN`)
  // are relaxed by this fallback.
  const isNonZeroGpr = (name: string): boolean => {
    const lower = name.toLowerCase();
    return lower === "sp" || lower === "wsp" || /^x([0-9]|[12][0-9]|30)$/.test(lower) || /^w([0-9]|[12][0-9]|30)$/.test(lower);
  };
  const explicitOurGprs: string[] = [];
  const addExplicitGpr = (r: string | null): void => {
    if (r !== null && isNonZeroGpr(r) && explicitOurGprs.indexOf(r.toLowerCase()) < 0) {
      explicitOurGprs.push(r.toLowerCase());
    }
  };
  addExplicitGpr(mine.dstReg);
  addExplicitGpr(mine.srcReg);
  addExplicitGpr(mine.srcReg2);
  for (let i = 0; i < mine.memAccess.length; i++) {
    const m = mine.memAccess[i]!;
    addExplicitGpr(m.base);
    addExplicitGpr(m.index);
  }
  const theirGprs: string[] = [];
  for (let i = 0; i < llvmRegs.length; i++) {
    const r = llvmRegs[i] as string;
    if (isNonZeroGpr(r) && theirGprs.indexOf(r) < 0) {
      theirGprs.push(r);
    }
  }
  explicitOurGprs.sort();
  theirGprs.sort();
  if (explicitOurGprs.join(",") !== theirGprs.join(",")) {
    return `GPR width/spelling mismatch: ours [${explicitOurGprs.join(",")}], llvm-mc [${theirGprs.join(",")}] (${outside.mnemonic} ${outside.operands})`;
  }
  return null;
}

/** Parses LLVM-MC's PC-relative branch or `adr`/`adrp` immediate (`#0x...` or `#-16` or `#16`) from operand text. */
function parseLlvmRelImm(mnemonic: string, operands: string): number | null {
  const m = mnemonic.toLowerCase();
  const isPcRel =
    m === "b" ||
    m === "bl" ||
    m.startsWith("b.") ||
    m === "cbz" ||
    m === "cbnz" ||
    m === "tbz" ||
    m === "tbnz" ||
    m === "adr" ||
    m === "adrp";
  if (!isPcRel) return null;
  const parts = operands.split(",");
  const last = (parts[parts.length - 1] ?? "").trim();
  const match = /^#(-?0x[0-9a-fA-F]+|-?\d+)$/.exec(last);
  if (match === null) return null;
  const raw = match[1] as string;
  const value = raw.startsWith("-0x")
    ? -Number.parseInt(raw.slice(3), 16)
    : raw.startsWith("0x")
      ? Number.parseInt(raw.slice(2), 16)
      : Number.parseInt(raw, 10);
  return Number.isSafeInteger(value) ? value : null;
}

export function arm64OutsideRejected(
  bytes: readonly number[],
  ours: readonly DecodedInsn[],
  offset: number,
  reason: string,
): Arm64Disagreement {
  const hex = toHex(bytes);
  return {
    hex,
    offset,
    field: "outside-rejects",
    ours: `${String(ours.length)} instruction(s)`,
    outside: `rejected (${reason})`,
    message: `${hex}: decode-arm64 accepted ${String(ours.length)} instruction(s), llvm-mc rejected at offset ${String(offset)} (${reason})`,
  };
}

export function compareAgainstArm64Outside(
  bytes: readonly number[],
  ours: readonly DecodedInsn[],
  outside: readonly Arm64OutsideInsn[],
): Arm64Disagreement[] {
  const hex = toHex(bytes);
  const out: Arm64Disagreement[] = [];

  if (ours.length !== outside.length) {
    out.push({
      hex,
      offset: 0,
      field: "instruction-count",
      ours: String(ours.length),
      outside: String(outside.length),
      message: `${hex}: decode-arm64 read ${String(ours.length)} instruction(s), llvm-mc read ${String(outside.length)}`,
    });
    return out;
  }

  for (let i = 0; i < ours.length; i++) {
    const mine = ours[i] as DecodedInsn;
    const theirs = outside[i] as Arm64OutsideInsn;

    if (theirs.potentiallyUndefined) {
      out.push({
        hex,
        offset: mine.offset,
        field: "potentially-undefined",
        ours: `${mine.opClass} (${mine.opName})`,
        outside: `potentially undefined (${theirs.mnemonic} ${theirs.operands})`,
        message: `${hex} at offset ${String(mine.offset)}: decode-arm64 accepted ${mine.opName}, llvm-mc flagged potentially undefined (${theirs.mnemonic} ${theirs.operands})`,
      });
      continue;
    }

    if (mine.offset !== theirs.offset) {
      out.push({
        hex,
        offset: mine.offset,
        field: "offset",
        ours: String(mine.offset),
        outside: String(theirs.offset),
        message: `${hex}: offset mismatch ${String(mine.offset)} vs ${String(theirs.offset)}`,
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
        message: `${hex} at offset ${String(mine.offset)}: length mismatch ${String(mine.length)} vs ${String(theirs.length)}`,
      });
      continue;
    }

    const normMnem = normalizeLlvmMnemonic(theirs.mnemonic);
    const normOps = normalizeLlvmOperands(theirs.operands);
    const theirClass = classifyLlvmArm64Mnemonic(normMnem, normOps);
    if (!classesAgree(mine, theirClass, normMnem)) {
      out.push({
        hex,
        offset: mine.offset,
        field: "opcode",
        ours: `${mine.opClass} (${mine.opName})`,
        outside: `${theirClass} (${theirs.mnemonic} ${theirs.operands})`,
        message: `${hex} at offset ${String(mine.offset)}: opcode class ours ${mine.opClass} (${mine.opName}), llvm-mc ${theirClass} (${theirs.mnemonic} ${theirs.operands})`,
      });
      continue;
    }

    const regDiff = registersCompatibleWithLlvm(mine, theirs);
    if (regDiff !== null) {
      out.push({
        hex,
        offset: mine.offset,
        field: "operand",
        ours: `${mine.opName} dst=${String(mine.dstReg)} src=${String(mine.srcReg)} src2=${String(mine.srcReg2)}`,
        outside: `${theirs.mnemonic} ${theirs.operands}`,
        message: `${hex} at offset ${String(mine.offset)}: operand mismatch: ${regDiff}`,
      });
      continue;
    }

    if (mine.branchTarget !== null) {
      const rel = parseLlvmRelImm(normMnem, normOps);
      if (rel !== null) {
        const expectedTarget = mine.offset + rel;
        if (mine.branchTarget !== expectedTarget) {
          out.push({
            hex,
            offset: mine.offset,
            field: "target",
            ours: String(mine.branchTarget),
            outside: String(expectedTarget),
            message: `${hex} at offset ${String(mine.offset)}: branch target ours ${String(mine.branchTarget)}, llvm-mc ${String(expectedTarget)}`,
          });
        }
      }
    } else if (mine.opClass === "adr") {
      const rel = parseLlvmRelImm(normMnem, normOps);
      if (rel === null || mine.immediate !== rel) {
        out.push({
          hex,
          offset: mine.offset,
          field: "target",
          ours: String(mine.immediate),
          outside: String(rel),
          message: `${hex} at offset ${String(mine.offset)}: ${mine.opName} displacement ours ${String(mine.immediate)}, llvm-mc ${String(rel)}`,
        });
      }
    }
  }

  return out;
}
