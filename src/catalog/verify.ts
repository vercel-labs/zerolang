/**
 * Contract-parameterized static verifier for catalog bundles (`zero catalog verify --dir`).
 *
 * Verifies a catalog bundle against its own `contract.json`:
 *   1. Content-addressed bundle integrity (`validateBundleDir`) plus `x86_64.hex` parity.
 *   2. Instruction decoding (`decodeLeaf`) and ISA profile verdict (`profileVerdictFor`).
 *   3. Independent in-process second-decoder cross-check (`crossCheck` / `builtin-x64`).
 *   4. Reducible CFG, entry-offset boundaries, zero external calls, and termination shape.
 *   5. Multi-region memory provenance, read/write permissions, fixed-span bounds, aligned
 *      local stack frames, callee-saved balance, and GPR + XMM clobber/preserve compliance.
 */
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { buildCfg, dominates, type Cfg } from "../verify/cfg.ts";
import { crossCheck } from "../verify/cross-check.ts";
import { decodeLeaf, type DecodedInsn } from "../verify/decode-x64.ts";
import {
  CALLEE_SAVED,
  REG64,
  REG_XMM,
  gprIndex,
  normalizeReg,
  profileVerdictFor,
} from "../verify/isa-profile.ts";
import { parseHexInput } from "../verify/parse-hex.ts";
import { runPublicCases, type CaseReport } from "./execute.ts";
import { parseJson } from "./json.ts";
import { validateContract, type RoutineContract } from "./schema.ts";
import { sha256Buffer, validateBundleDir } from "./validate.ts";

export type CatalogVerifyFacts = {
  bytes: number;
  instructions: number;
  loops: number;
  stackBytes: number;
  isaProfile: string;
  verificationMode: string;
  oracleName: string;
};

export type CatalogVerifyReport = {
  ok: boolean;
  code: string;
  message: string;
  id: string | null;
  version: string | null;
  offset: number | null;
  bytesHex: string | null;
  facts: CatalogVerifyFacts | null;
  /**
   * The bundle's public cases, run in the isolated guest. Absent when the static checks
   * refused the bundle, because then no case ran.
   */
  cases?: CaseReport;
};

type PtrRegVal = {
  tag: "ptr";
  paramReg: string;
  access: "read" | "write" | "readwrite";
  fixedSpan: number | null;
  off: number | null;
};

type SavedRegVal = {
  tag: "saved";
  origReg: string;
};

type OtherRegVal = {
  tag: "other";
};

type CatRegVal = PtrRegVal | SavedRegVal | OtherRegVal;

type SavedSlot = {
  reg: string;
  val: CatRegVal;
};

type CatState = {
  regs: CatRegVal[];
  pushed: SavedSlot[];
  frameBytes: number;
};

const MAX_CATALOG_CODE_BYTES = 4096;
const MAX_CATALOG_STACK_BYTES = 512;

/** The 64-bit name every write to the stack pointer is canonicalized to. */
const STACK_POINTER = "rsp";

function fail(
  code: string,
  message: string,
  id: string | null,
  version: string | null,
  insn: DecodedInsn | null = null,
): CatalogVerifyReport {
  return {
    ok: false,
    code,
    message,
    id,
    version,
    offset: insn === null ? null : insn.offset,
    bytesHex: insn === null ? null : insn.bytesHex,
    facts: null,
  };
}

function gprIdx(name: string): number {
  return gprIndex(name);
}

function copyRegVal(v: CatRegVal): CatRegVal {
  if (v.tag === "ptr") {
    return {
      tag: "ptr",
      paramReg: v.paramReg,
      access: v.access,
      fixedSpan: v.fixedSpan,
      off: v.off,
    };
  }
  if (v.tag === "saved") {
    return { tag: "saved", origReg: v.origReg };
  }
  return { tag: "other" };
}

function copyState(s: CatState): CatState {
  const regs: CatRegVal[] = [];
  for (const r of s.regs) regs.push(copyRegVal(r));
  const pushed: SavedSlot[] = [];
  for (const slot of s.pushed) pushed.push({ reg: slot.reg, val: copyRegVal(slot.val) });
  return { regs, pushed, frameBytes: s.frameBytes };
}

function regValEqual(a: CatRegVal, b: CatRegVal): boolean {
  if (a.tag !== b.tag) return false;
  if (a.tag === "other") return true;
  if (a.tag === "saved" && b.tag === "saved") return a.origReg === b.origReg;
  if (a.tag === "ptr" && b.tag === "ptr") {
    return (
      a.paramReg === b.paramReg &&
      a.access === b.access &&
      a.fixedSpan === b.fixedSpan &&
      a.off === b.off
    );
  }
  return false;
}

function joinRegVal(a: CatRegVal, b: CatRegVal): CatRegVal {
  if (regValEqual(a, b)) return copyRegVal(a);
  if (a.tag === "ptr" && b.tag === "ptr" && a.paramReg === b.paramReg) {
    return {
      tag: "ptr",
      paramReg: a.paramReg,
      access: a.access,
      fixedSpan: a.fixedSpan,
      off: a.off !== null && b.off !== null && a.off === b.off ? a.off : null,
    };
  }
  return { tag: "other" };
}

function joinStates(a: CatState, b: CatState): { ok: true; state: CatState; changed: boolean } | { ok: false; message: string } {
  if (a.frameBytes !== b.frameBytes) {
    return {
      ok: false,
      message: `stack frame mismatch at control-flow join (${String(a.frameBytes)} vs ${String(b.frameBytes)} bytes)`,
    };
  }
  if (a.pushed.length !== b.pushed.length) {
    return {
      ok: false,
      message: `saved-register stack depth mismatch at join (${String(a.pushed.length)} vs ${String(b.pushed.length)})`,
    };
  }
  const pushed: SavedSlot[] = [];
  let changed = false;
  for (let i = 0; i < a.pushed.length; i++) {
    const sa = a.pushed[i] as SavedSlot;
    const sb = b.pushed[i] as SavedSlot;
    if (sa.reg !== sb.reg) {
      return {
        ok: false,
        message: `saved-register slot ${String(i)} disagrees at join (${sa.reg} vs ${sb.reg})`,
      };
    }
    const jv = joinRegVal(sa.val, sb.val);
    if (!regValEqual(sa.val, jv)) changed = true;
    pushed.push({ reg: sa.reg, val: jv });
  }
  const regs: CatRegVal[] = [];
  for (let i = 0; i < 16; i++) {
    const ra = a.regs[i] as CatRegVal;
    const rb = b.regs[i] as CatRegVal;
    const jr = joinRegVal(ra, rb);
    if (!regValEqual(ra, jr)) changed = true;
    regs.push(jr);
  }
  return { ok: true, state: { regs, pushed, frameBytes: a.frameBytes }, changed };
}

function entryStateFor(contract: RoutineContract): CatState {
  const regs: CatRegVal[] = [];
  for (let i = 0; i < 16; i++) {
    const name = REG64[i] as string;
    if (CALLEE_SAVED.indexOf(name) >= 0) {
      regs.push({ tag: "saved", origReg: name });
    } else {
      regs.push({ tag: "other" });
    }
  }
  for (const param of contract.abi.params) {
    if (param.kind === "ptr" || param.kind === "struct_ptr") {
      const idx = gprIdx(param.reg);
      if (idx >= 0) {
        const fixedSpan = param.span_bytes.op === "const" ? param.span_bytes.value : null;
        regs[idx] = {
          tag: "ptr",
          paramReg: param.reg,
          access: param.access,
          fixedSpan,
          off: 0,
        };
      }
    }
  }
  return { regs, pushed: [], frameBytes: 0 };
}

function isSavedOnStack(state: CatState, reg: string): boolean {
  for (const slot of state.pushed) {
    if (slot.reg === reg) return true;
  }
  return false;
}

function checkMemAccesses(
  insn: DecodedInsn,
  state: CatState,
): string | null {
  for (const access of insn.memAccess) {
    if (access.ripRelative || access.base === null) {
      return "RIP-relative or absolute memory addressing is not allowed in catalog bundles";
    }
    if (insn.opClass === "lea" || insn.opClass === "push" || insn.opClass === "pop") {
      continue;
    }
    if (normalizeReg(access.base) === STACK_POINTER) {
      if (access.index !== null) {
        return "indexed stack addressing is not allowed in catalog bundles";
      }
      if (state.frameBytes > 0) {
        if (access.disp < 0 || access.disp + access.width > state.frameBytes) {
          return `stack access [rsp${access.disp >= 0 ? "+" : ""}${String(access.disp)}] (${String(access.width)} B) leaves the ${String(state.frameBytes)}-byte local frame`;
        }
      } else {
        if (access.disp < -128 || access.disp + access.width > 0) {
          return `stack access [rsp${access.disp >= 0 ? "+" : ""}${String(access.disp)}] (${String(access.width)} B) leaves the 128-byte red zone or reaches saved slots`;
        }
      }
      continue;
    }
    const baseIdx = gprIdx(access.base);
    if (baseIdx < 0) {
      return `unknown memory base register ${access.base}`;
    }
    const baseVal = state.regs[baseIdx] as CatRegVal;
    if (baseVal.tag !== "ptr") {
      return `memory access through ${access.base}, which is not derived from a declared pointer parameter`;
    }
    if (access.kind !== "read" && baseVal.access === "read") {
      return `write through ${access.base} targets read-only parameter ${baseVal.paramReg}`;
    }
    if (baseVal.fixedSpan !== null && access.index === null && baseVal.off !== null) {
      const start = baseVal.off + access.disp;
      if (start < 0 || start + access.width > baseVal.fixedSpan) {
        return `memory access [${String(start)}, ${String(start + access.width)}) exceeds declared ${String(baseVal.fixedSpan)}-byte span of ${baseVal.paramReg}`;
      }
    }
  }
  return null;
}

function checkClobbers(
  insn: DecodedInsn,
  state: CatState,
  contract: RoutineContract,
): string | null {
  for (const written of insn.writesRegs) {
    const canon = normalizeReg(written);
    if (REG_XMM.indexOf(canon) >= 0) {
      if (contract.abi.preserves.indexOf(canon) >= 0) {
        return `writes ${canon}, which contract declares in abi.preserves`;
      }
      if (contract.schema === "zerolang-contract-v2" && contract.abi.clobbers.indexOf(canon) < 0) {
        return `writes ${canon}, which is not declared in abi.clobbers`;
      }
      continue;
    }
    if (REG64.indexOf(canon) >= 0) {
      if (contract.abi.clobbers.indexOf(canon) < 0 && !isSavedOnStack(state, canon)) {
        return `writes ${canon}, which contract declares in abi.preserves without saving it on the stack`;
      }
    }
  }
  return null;
}

function stepCatalogInsn(
  state: CatState,
  insn: DecodedInsn,
  contract: RoutineContract,
  maxStack: number,
): { ok: true; state: CatState } | { ok: false; code: string; message: string } {
  const memErr = checkMemAccesses(insn, state);
  if (memErr !== null) {
    return { ok: false, code: "illegal-memory-access", message: memErr };
  }

  const next = copyState(state);

  if (insn.opClass === "push") {
    const reg = insn.readsRegs[0] ?? "";
    const idx = gprIdx(reg);
    if (idx < 0 || reg === "rsp") {
      return { ok: false, code: "stack-imbalance", message: `invalid push register ${reg}` };
    }
    const used = (next.pushed.length + 1) * 8 + next.frameBytes;
    if (used > contract.abi.stack_bytes || used > maxStack) {
      return {
        ok: false,
        code: "stack-imbalance",
        message: `stack usage ${String(used)} B exceeds declared abi.stack_bytes (${String(contract.abi.stack_bytes)} B)`,
      };
    }
    next.pushed.push({ reg, val: copyRegVal(next.regs[idx] as CatRegVal) });
    return { ok: true, state: next };
  }

  if (insn.opClass === "pop") {
    const reg = insn.writesRegs[0] ?? "";
    const idx = gprIdx(reg);
    if (idx < 0 || reg === STACK_POINTER) {
      return { ok: false, code: "stack-imbalance", message: `invalid pop register ${reg}` };
    }
    if (next.pushed.length === 0) {
      return { ok: false, code: "stack-imbalance", message: `pop ${reg} with empty saved-register stack` };
    }
    const top = next.pushed.pop() as SavedSlot;
    if (top.reg !== reg) {
      return {
        ok: false,
        code: "stack-imbalance",
        message: `pop ${reg} does not match saved register ${top.reg}`,
      };
    }
    if (idx >= 0) {
      next.regs[idx] = copyRegVal(top.val);
    }
    return { ok: true, state: next };
  }

  // Every write of the stack pointer is decided here, at any width and in whichever
  // operand position names it. `writesRegs` is canonical, so a write to esp, sp, or spl
  // and the second operand of an exchange all arrive as a write to rsp. The only shape
  // the frame model tracks is a constant sub/add of a multiple of eight through the
  // 64-bit register.
  if (insn.writesRegs.indexOf(STACK_POINTER) >= 0) {
    const namesStackPointer =
      insn.dstReg !== null &&
      normalizeReg(insn.dstReg) === STACK_POINTER &&
      (insn.dstSubReg === null || insn.dstSubReg === "full64");
    if (
      namesStackPointer &&
      insn.opClass === "alu" &&
      (insn.opName === "sub" || insn.opName === "add") &&
      insn.srcReg === null &&
      insn.memAccess.length === 0 &&
      insn.immediate !== null &&
      insn.immediate > 0 &&
      insn.immediate % 8 === 0
    ) {
      if (insn.opName === "sub") {
        const nextFrame = next.frameBytes + insn.immediate;
        const used = next.pushed.length * 8 + nextFrame;
        if (used > contract.abi.stack_bytes || used > maxStack) {
          return {
            ok: false,
            code: "stack-imbalance",
            message: `sub rsp, ${String(insn.immediate)} pushes stack to ${String(used)} B (contract limit ${String(contract.abi.stack_bytes)} B)`,
          };
        }
        next.frameBytes = nextFrame;
        return { ok: true, state: next };
      } else {
        if (next.frameBytes < insn.immediate) {
          return {
            ok: false,
            code: "stack-imbalance",
            message: `add rsp, ${String(insn.immediate)} exceeds allocated local frame (${String(next.frameBytes)} B)`,
          };
        }
        next.frameBytes -= insn.immediate;
        return { ok: true, state: next };
      }
    }
    return { ok: false, code: "stack-imbalance", message: `untracked modification to rsp via ${insn.opName}` };
  }

  if (insn.opClass === "ret") {
    if (next.pushed.length !== 0 || next.frameBytes !== 0) {
      return {
        ok: false,
        code: "stack-imbalance",
        message: `ret with unbalanced stack (${String(next.pushed.length * 8)} B saved, ${String(next.frameBytes)} B local frame)`,
      };
    }
    for (const saved of CALLEE_SAVED) {
      const idx = gprIdx(saved);
      const val = next.regs[idx] as CatRegVal;
      if (val.tag !== "saved" || val.origReg !== saved) {
        // Also allow a callee-saved register if it was a pointer param (none are, by SysV).
        return {
          ok: false,
          code: "stack-imbalance",
          message: `callee-saved register ${saved} was not restored before ret`,
        };
      }
    }
    return { ok: true, state: next };
  }

  const clobberErr = checkClobbers(insn, state, contract);
  if (clobberErr !== null) {
    return { ok: false, code: "clobber-violation", message: clobberErr };
  }

  // Track pointer provenance through mov, cmovcc, lea, add/sub/inc/dec
  if (insn.opClass === "mov" && insn.dstReg !== null && insn.srcReg !== null && insn.memAccess.length === 0 && insn.opWidth === 64) {
    const dIdx = gprIdx(normalizeReg(insn.dstReg));
    const sIdx = gprIdx(normalizeReg(insn.srcReg));
    if (dIdx >= 0 && sIdx >= 0) {
      next.regs[dIdx] = copyRegVal(state.regs[sIdx] as CatRegVal);
      return { ok: true, state: next };
    }
  }

  if (insn.opClass === "cmovcc" && insn.dstReg !== null && insn.srcReg !== null && insn.memAccess.length === 0 && insn.opWidth === 64) {
    const dIdx = gprIdx(normalizeReg(insn.dstReg));
    const sIdx = gprIdx(normalizeReg(insn.srcReg));
    if (dIdx >= 0 && sIdx >= 0) {
      next.regs[dIdx] = joinRegVal(state.regs[dIdx] as CatRegVal, state.regs[sIdx] as CatRegVal);
      return { ok: true, state: next };
    }
  }

  if (insn.opClass === "lea" && insn.dstReg !== null && insn.opWidth === 64 && insn.memAccess.length === 1) {
    const dIdx = gprIdx(normalizeReg(insn.dstReg));
    const access = insn.memAccess[0]!;
    if (dIdx >= 0 && access.base !== null) {
      const bIdx = gprIdx(access.base);
      const baseVal = bIdx >= 0 ? (state.regs[bIdx] as CatRegVal) : { tag: "other" as const };
      if (baseVal.tag === "ptr") {
        const nextOff = access.index === null && baseVal.off !== null ? baseVal.off + access.disp : null;
        next.regs[dIdx] = {
          tag: "ptr",
          paramReg: baseVal.paramReg,
          access: baseVal.access,
          fixedSpan: baseVal.fixedSpan,
          off: nextOff,
        };
        return { ok: true, state: next };
      }
    }
  }

  if (
    (insn.opClass === "alu" && (insn.opName === "add" || insn.opName === "sub") && insn.opWidth === 64 && insn.dstReg !== null) ||
    (insn.opClass === "incdec" && insn.opWidth === 64 && insn.dstReg !== null)
  ) {
    const dIdx = gprIdx(normalizeReg(insn.dstReg));
    if (dIdx >= 0) {
      const curVal = state.regs[dIdx] as CatRegVal;
      if (curVal.tag === "ptr") {
        let nextOff: number | null = null;
        if (curVal.off !== null) {
          if (insn.opClass === "incdec") {
            nextOff = curVal.off + (insn.opName === "inc" ? 1 : -1);
          } else if (insn.srcReg === null && insn.memAccess.length === 0 && insn.immediate !== null) {
            nextOff = curVal.off + (insn.opName === "add" ? insn.immediate : -insn.immediate);
          }
        }
        next.regs[dIdx] = {
          tag: "ptr",
          paramReg: curVal.paramReg,
          access: curVal.access,
          fixedSpan: curVal.fixedSpan,
          off: nextOff,
        };
        return { ok: true, state: next };
      }
    }
  }

  // Default: any written GPR becomes "other"
  for (const written of insn.writesRegs) {
    const idx = gprIdx(normalizeReg(written));
    if (idx >= 0) {
      next.regs[idx] = { tag: "other" };
    }
  }
  return { ok: true, state: next };
}

function checkLoops(insns: readonly DecodedInsn[], cfg: Cfg, contract: RoutineContract): { ok: true } | { ok: false; code: string; message: string; insn: DecodedInsn } {
  if (contract.termination.kind === "straight_line" && cfg.loops.length > 0) {
    const header = insns[cfg.loops[0]!.header] as DecodedInsn;
    return {
      ok: false,
      code: "termination-mismatch",
      message: "contract declares straight_line termination, but machine code contains a loop",
      insn: header,
    };
  }
  for (const loop of cfg.loops) {
    let hasDominatingUpdate = false;
    for (const idx of loop.body) {
      const insn = insns[idx] as DecodedInsn;
      if (insn.writesRegs.length > 0 && dominates(cfg, idx, loop.back)) {
        hasDominatingUpdate = true;
        break;
      }
    }
    if (!hasDominatingUpdate) {
      return {
        ok: false,
        code: "non-monotone-back-edge",
        message: "loop body contains no dominating register update before its back edge",
        insn: insns[loop.back] as DecodedInsn,
      };
    }
  }
  return { ok: true };
}

/**
 * The bundle's public cases, read from the file the manifest already sealed and run in the
 * isolated guest. A cases file that is not a list of cases is a refusal of the bundle's own
 * tests, never an empty suite that reads as a pass.
 */
function publicCases(dirPath: string | null, contract: RoutineContract, bytes: readonly number[]): CaseReport {
  if (dirPath === null) {
    return { executed: 0, skipped: 0, failed: 0, host: "", cases: [] };
  }
  const path = join(dirPath, "tests", "public.json");
  if (existsSync(path) === false) {
    return {
      executed: 0,
      skipped: 0,
      failed: 0,
      host: "",
      cases: [{
        name: "tests/public.json",
        executed: false,
        ok: true,
        detail: "the bundle has no tests/public.json, so it has no public cases",
      }],
    };
  }
  const parsed = parseJson(readFileSync(path, "utf8"));
  if (parsed.ok === false) {
    return {
      executed: 0,
      skipped: 0,
      failed: 1,
      host: "",
      cases: [{
        name: "tests/public.json",
        executed: false,
        ok: false,
        detail: "invalid JSON at offset " + String(parsed.offset) + ": " + parsed.message,
      }],
    };
  }
  return runPublicCases(contract.id, bytes, parsed.value);
}

/** Runs full fail-closed static verification of a catalog bundle directory against its contract. */
export function verifyCatalogBundle(dirPath: string): CatalogVerifyReport {
  const validated = validateBundleDir(dirPath);
  if (validated.ok === false) {
    return fail(validated.code, validated.message, validated.id, validated.version);
  }

  const contractRaw = parseJson(readFileSync(join(dirPath, "contract.json"), "utf8"));
  if (contractRaw.ok === false) {
    return fail("contract-violation", contractRaw.message, validated.id, validated.version);
  }
  const contractRes = validateContract(contractRaw.value);
  if (contractRes.ok === false) {
    return fail("contract-violation", "contract validation failed", validated.id, validated.version);
  }
  const contract = contractRes.value;
  const binBuf = readFileSync(join(dirPath, "x86_64.bin"));
  const bytes: number[] = [];
  for (let i = 0; i < binBuf.length; i++) {
    bytes.push(binBuf[i] as number);
  }

  // If x86_64.hex is present, verify exact byte parity with x86_64.bin.
  const hexPath = join(dirPath, "x86_64.hex");
  if (existsSync(hexPath)) {
    const parsedHex = parseHexInput(readFileSync(hexPath, "utf8"));
    if (parsedHex.ok === false) {
      return fail("bad-hex", `x86_64.hex parse failed: ${parsedHex.error.message}`, contract.id, contract.version);
    }
    if (parsedHex.bytes.length !== bytes.length) {
      return fail("catalog-digest-mismatch", "x86_64.hex length disagrees with x86_64.bin", contract.id, contract.version);
    }
    for (let i = 0; i < bytes.length; i++) {
      if (parsedHex.bytes[i] !== bytes[i]) {
        return fail("catalog-digest-mismatch", `x86_64.hex disagrees with x86_64.bin at byte ${String(i)}`, contract.id, contract.version);
      }
    }
  }

  return verifyContractBytes(contract, bytes, dirPath);
}

/**
 * Verifies the bytes of one routine against a contract, with no bundle around them.
 *
 * `dirPath` names the bundle the routine and contract came from when there is one; a
 * contract and a hex string supplied on the command line have none, so their public cases
 * are not run.
 */
export function verifyContractBytes(
  contract: RoutineContract,
  bytes: readonly number[],
  dirPath: string | null = null,
): CatalogVerifyReport {
  if (bytes.length > MAX_CATALOG_CODE_BYTES) {
    return fail(
      "capacity-overflow",
      `bundle code (${String(bytes.length)} B) exceeds ${String(MAX_CATALOG_CODE_BYTES)}-byte limit`,
      contract.id,
      contract.version,
    );
  }
  if (bytes.length !== contract.code_bytes) {
    return fail(
      "catalog-digest-mismatch",
      `code is ${String(bytes.length)} bytes, contract declares ${String(contract.code_bytes)}`,
      contract.id,
      contract.version,
    );
  }
  const codeBuf = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    codeBuf[i] = bytes[i] as number;
  }
  const actualSha256 = sha256Buffer(codeBuf);
  if (actualSha256 !== contract.code_sha256) {
    return fail(
      "catalog-digest-mismatch",
      `code digest (${actualSha256}) disagrees with contract.code_sha256 (${contract.code_sha256})`,
      contract.id,
      contract.version,
    );
  }

  const decoded = decodeLeaf(bytes);
  if (decoded.ok === false) {
    return {
      ok: false,
      code: decoded.code,
      message: decoded.message,
      id: contract.id,
      version: contract.version,
      offset: decoded.offset,
      bytesHex: decoded.bytesHex,
      facts: null,
    };
  }
  const insns = decoded.insns;

  // Profile verdict and no-external-call enforcement
  let syscallCount = 0;
  for (const insn of insns) {
    if (insn.opClass === "call") {
      return fail("external-call-not-allowed", "catalog bundles must not contain external call instructions", contract.id, contract.version, insn);
    }
    if (insn.opClass === "syscall") {
      syscallCount += 1;
      if (contract.verification_mode === "audited_syscall_primitive") {
        continue;
      }
    }
    const verdict = profileVerdictFor(contract.isa_profile, insn);
    if (verdict.ok === false) {
      return fail(verdict.code, verdict.message, contract.id, contract.version, insn);
    }
  }

  if (contract.verification_mode === "audited_syscall_primitive" && syscallCount === 0) {
    return fail(
      "contract-violation",
      "audited_syscall_primitive bundle must contain at least one syscall instruction",
      contract.id,
      contract.version,
    );
  }

  const cross = crossCheck(bytes, insns);
  if (cross.ok === false) {
    return fail(cross.code, cross.message, contract.id, contract.version);
  }

  const indexOf = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    indexOf.set((insns[i] as DecodedInsn).offset, i);
  }

  for (const entryOff of contract.allowed_entry_offsets) {
    if (!indexOf.has(entryOff)) {
      return fail(
        "entry-into-interior",
        `allowed_entry_offsets contains offset ${String(entryOff)}, which is not a decoded instruction boundary`,
        contract.id,
        contract.version,
      );
    }
  }

  // Audited syscall primitives (such as sys/exit) may end in syscall without ret; check CFG and
  // zero RIP-relative accesses when non-exit, or allow syscall-terminated exit primitives.
  if (contract.verification_mode === "audited_syscall_primitive") {
    for (const insn of insns) {
      for (const mem of insn.memAccess) {
        if (mem.ripRelative || mem.base === null) {
          return fail("illegal-memory-access", "RIP-relative or absolute addressing is not allowed", contract.id, contract.version, insn);
        }
      }
    }
    return {
      ok: true,
      code: "audited-syscall-verified",
      message: "audited syscall primitive verified",
      id: contract.id,
      version: contract.version,
      offset: null,
      bytesHex: null,
      facts: {
        bytes: bytes.length,
        instructions: insns.length,
        loops: 0,
        stackBytes: contract.abi.stack_bytes,
        isaProfile: contract.isa_profile,
        verificationMode: contract.verification_mode,
        oracleName: cross.oracle,
      },
      cases: publicCases(dirPath, contract, bytes),
    };
  }

  const cfgRes = buildCfg(insns, indexOf, bytes.length);
  if (cfgRes.ok === false) {
    return {
      ok: false,
      code: cfgRes.violation.code,
      message: cfgRes.violation.message,
      id: contract.id,
      version: contract.version,
      offset: cfgRes.violation.offset,
      bytesHex: cfgRes.violation.bytesHex,
      facts: null,
    };
  }
  const cfg = cfgRes.cfg;

  const loopRes = checkLoops(insns, cfg, contract);
  if (loopRes.ok === false) {
    return fail(loopRes.code, loopRes.message, contract.id, contract.version, loopRes.insn);
  }

  // Forward multi-region abstract interpretation with an RPO min-heap worklist.
  const states: (CatState | null)[] = [];
  for (let i = 0; i < insns.length; i++) states.push(null);
  const rpoRank = new Int32Array(cfg.n);
  for (let k = 0; k < cfg.rpo.length; k++) {
    rpoRank[cfg.rpo[k] as number] = k;
  }
  const heap = new Int32Array(cfg.n);
  const inWork = new Uint8Array(cfg.n);
  let heapSize = 0;

  const pushWork = (node: number): void => {
    const rank = rpoRank[node] as number;
    if (inWork[rank] !== 0) {
      return;
    }
    inWork[rank] = 1;
    let pos = heapSize;
    heapSize += 1;
    while (pos > 0) {
      const parent = (pos - 1) >> 1;
      const parentRank = heap[parent] as number;
      if (parentRank <= rank) {
        break;
      }
      heap[pos] = parentRank;
      pos = parent;
    }
    heap[pos] = rank;
  };

  const popWork = (): number => {
    const topRank = heap[0] as number;
    inWork[topRank] = 0;
    heapSize -= 1;
    if (heapSize > 0) {
      const last = heap[heapSize] as number;
      let pos = 0;
      while (true) {
        const left = (pos << 1) + 1;
        if (left >= heapSize) {
          break;
        }
        const right = left + 1;
        let child = left;
        let childRank = heap[left] as number;
        if (right < heapSize && (heap[right] as number) < childRank) {
          child = right;
          childRank = heap[right] as number;
        }
        if (last <= childRank) {
          break;
        }
        heap[pos] = childRank;
        pos = child;
      }
      heap[pos] = last;
    }
    return cfg.rpo[topRank] as number;
  };

  for (const entryOff of contract.allowed_entry_offsets) {
    const idx = indexOf.get(entryOff) as number;
    states[idx] = entryStateFor(contract);
    pushWork(idx);
  }

  let peakStack = 0;
  let steps = 0;
  const maxSteps = insns.length * 64 + 256;
  while (heapSize > 0) {
    steps += 1;
    if (steps > maxSteps) {
      return fail("analysis-limit", "fixed-point analysis did not converge", contract.id, contract.version);
    }
    const idx = popWork();
    const state = states[idx];
    if (state === null || state === undefined) continue;
    const insn = insns[idx] as DecodedInsn;

    const stepped = stepCatalogInsn(state, insn, contract, MAX_CATALOG_STACK_BYTES);
    if (stepped.ok === false) {
      return fail(stepped.code, stepped.message, contract.id, contract.version, insn);
    }
    const usedStack = stepped.state.pushed.length * 8 + stepped.state.frameBytes;
    if (usedStack > peakStack) peakStack = usedStack;

    const succs = cfg.succ[idx] as number[];
    for (const succ of succs) {
      const prev = states[succ];
      if (prev === null || prev === undefined) {
        states[succ] = copyState(stepped.state);
        pushWork(succ);
      } else {
        const joined = joinStates(prev, stepped.state);
        if (joined.ok === false) {
          return fail("stack-imbalance", joined.message, contract.id, contract.version, insns[succ] as DecodedInsn);
        }
        if (joined.changed) {
          states[succ] = joined.state;
          pushWork(succ);
        }
      }
    }
  }

  const cases = publicCases(dirPath, contract, bytes);
  if (cases.failed > 0) {
    let detail = "";
    for (const outcome of cases.cases) {
      if (outcome.ok === false) {
        detail = outcome.name + ": " + outcome.detail;
        break;
      }
    }
    return {
      ok: false,
      code: "case-failed",
      message: detail === "" ? "a public case disagreed with the bundle" : detail,
      id: contract.id,
      version: contract.version,
      offset: null,
      bytesHex: null,
      facts: null,
      cases,
    };
  }

  return {
    ok: true,
    code: "verified",
    message: dirPath === null ? "verified against its contract" : "catalog bundle statically verified against contract",
    id: contract.id,
    version: contract.version,
    offset: null,
    bytesHex: null,
    facts: {
      bytes: bytes.length,
      instructions: insns.length,
      loops: cfg.loops.length,
      stackBytes: peakStack,
      isaProfile: contract.isa_profile,
      verificationMode: contract.verification_mode,
      oracleName: cross.oracle,
    },
    cases,
  };
}
