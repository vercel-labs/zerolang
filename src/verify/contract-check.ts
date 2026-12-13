/**
 * Callee contract-conformance verifier (`verifyRoutineAgainstContract`).
 *
 * Proves that a byte-native catalog routine (or an edited `catalog-fork` copy) actually
 * satisfies its declared `contract.json`:
 *   1. enforces `immutable-syscall-range` if a fork attempts to modify an audited syscall;
 *   2. dual-decodes the bytes (self-contained: no external calls);
 *   3. seeds the abstract interpreter from `contract.abi.params` (multi-region pointers,
 *      read/write permissions, fixed capacities, symbolic length bounds, integer ranges);
 *   4. certifies CFG reducibility, loop termination, memory bounds, stack ceiling,
 *      preserved registers, return postconditions, and (for audited syscall primitives)
 *      exact pinned Linux x86_64 syscall numbers and W^X `mmap` flags.
 */
import { createHash } from "node:crypto";

import type { IntLimit, RoutineContract, SideEffectClass } from "../catalog/schema.ts";
import { checkAccess, type LeafFacts, type Violation } from "./bounds.ts";
import { toHex } from "./bytes.ts";
import { buildCfg } from "./cfg.ts";
import { crossCheck, type Disagreement } from "./cross-check.ts";
import { decodeLeaf, type DecodedInsn } from "./decode-x64.ts";
import {
  MAX_TRACKED,
  intVal,
  isInt,
  isPtr,
  regionPtrVal,
  regIndex,
  topVal,
  type FlowState,
  type PtrBase,
  type PtrVal,
  type RegVal,
} from "./domain.ts";
import { CALLEE_SAVED, LEAF_PROFILE, normalizeReg, type LeafProfile } from "./isa-profile.ts";
import { certifyLoops } from "./loops.ts";
import { solveFlow } from "./transfer.ts";

export type RoutineVerifyOptions = {
  isFork?: boolean;
};

export type RoutineVerifyResult = {
  ok: boolean;
  code: string;
  message: string;
  origin: "catalog" | "catalog-fork";
  id: string;
  version: string;
  sha256: string;
  bytes: number;
  facts: LeafFacts | null;
  oracle: {
    used: boolean;
    name: string | null;
    checked: number;
  };
  offset: number | null;
  bytesHex: string | null;
  violatedInvariant: string | null;
  disagreements: Disagreement[];
};

const MAX_ROUTINE_BYTES = 4096;

function sha256Bytes(bytes: readonly number[]): string {
  const buf = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    buf[i] = bytes[i] as number;
  }
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

function evalLimit(limit: IntLimit, maxInputBytes: number): number {
  if (typeof limit === "number") {
    return limit;
  }
  if (limit === "profile.max_input_bytes" || limit === "profile.max_copy_bytes") {
    return maxInputBytes;
  }
  return MAX_TRACKED;
}

function expectedSyscallNr(effect: SideEffectClass): number | null {
  if (effect === "syscall:read") return 0;
  if (effect === "syscall:write") return 1;
  if (effect === "syscall:exit") return 231;
  if (effect === "syscall:mmap_rw") return 9;
  return null;
}

function makeFail(
  base: RoutineVerifyResult,
  code: string,
  message: string,
  invariant: string,
  insn: DecodedInsn | null,
): RoutineVerifyResult {
  return {
    ...base,
    ok: false,
    code,
    message,
    offset: insn === null ? 0 : insn.offset,
    bytesHex: insn === null ? "" : insn.bytesHex,
    violatedInvariant: invariant,
  };
}

export function verifyRoutineAgainstContract(
  bytes: readonly number[],
  contract: RoutineContract,
  options?: RoutineVerifyOptions,
): RoutineVerifyResult {
  const isFork = options?.isFork === true;
  const origin: "catalog" | "catalog-fork" = isFork ? "catalog-fork" : "catalog";
  const actualSha = sha256Bytes(bytes);

  const base: RoutineVerifyResult = {
    ok: false,
    code: "rejected",
    message: "",
    origin,
    id: contract.id,
    version: contract.version,
    sha256: actualSha,
    bytes: bytes.length,
    facts: null,
    oracle: { used: false, name: null, checked: 0 },
    offset: null,
    bytesHex: null,
    violatedInvariant: null,
    disagreements: [],
  };

  // 1. Non-forkable syscall boundary enforcement.
  if (isFork && contract.verification_mode === "audited_syscall_primitive") {
    return makeFail(
      base,
      "immutable-syscall-range",
      `cannot fork audited syscall primitive ${contract.id}@${contract.version}`,
      "immutable syscall primitive",
      null,
    );
  }

  // 2. Unmodified catalog digest & length check.
  if (!isFork) {
    if (bytes.length !== contract.code_bytes || actualSha !== contract.code_sha256) {
      return makeFail(
        base,
        "catalog-digest-mismatch",
        `routine bytes (${String(bytes.length)} B, ${actualSha}) disagree with contract (${String(contract.code_bytes)} B, ${contract.code_sha256})`,
        "catalog digest",
        null,
      );
    }
  }

  if (bytes.length === 0) {
    return makeFail(base, "undecodable", "routine contains no bytes", "decoding", null);
  }
  if (bytes.length > MAX_ROUTINE_BYTES) {
    return makeFail(
      base,
      "capacity-overflow",
      `routine is ${String(bytes.length)} bytes; maximum verifiable catalog routine size is ${String(MAX_ROUTINE_BYTES)}`,
      "routine size",
      null,
    );
  }

  // 3. Decode (strictly position-independent; syscall only for audited_syscall_primitive).
  const isSyscallPrimitive = contract.verification_mode === "audited_syscall_primitive";
  const syscallTerminates = isSyscallPrimitive && contract.memory.side_effect_class === "syscall:exit";
  const decoded = decodeLeaf(bytes, { allowSyscall: isSyscallPrimitive, syscallTerminates });
  if (decoded.ok === false) {
    return {
      ...base,
      code: decoded.code,
      message: decoded.message,
      offset: decoded.offset,
      bytesHex: decoded.bytesHex,
      violatedInvariant: "decoding",
    };
  }
  const insns = decoded.insns;

  // Catalog routines must be strictly self-contained (zero external calls -> zero linker/relocs).
  for (const insn of insns) {
    if (insn.opClass === "call") {
      return makeFail(
        base,
        "opcode-not-allowed",
        "catalog routines must be self-contained with no external call instructions",
        "position independence",
        insn,
      );
    }
  }

  // 4. Build CFG and check allowed_entry_offsets lie on decoded instruction boundaries.
  const indexOf = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    indexOf.set((insns[i] as DecodedInsn).offset, i);
  }
  for (const entryOff of contract.allowed_entry_offsets) {
    if (!indexOf.has(entryOff)) {
      return makeFail(
        base,
        "entry-into-interior",
        `declared allowed_entry_offsets entry +${String(entryOff)} is not an instruction boundary`,
        "entry boundary",
        null,
      );
    }
  }

  const built = buildCfg(insns, indexOf, bytes.length);
  if (built.ok === false) {
    const v: Violation = built.violation;
    return {
      ...base,
      code: v.code,
      message: v.message,
      offset: v.offset,
      bytesHex: v.bytesHex,
      violatedInvariant: v.violatedInvariant,
    };
  }
  const cfg = built.cfg;

  // 5. Seed entry FlowState directly from contract.abi.params.
  const routineProfile: LeafProfile = {
    ...LEAF_PROFILE,
    id: contract.isa_profile,
    maxLeafBytes: MAX_ROUTINE_BYTES,
    maxStackBytes: Math.max(64, contract.abi.stack_bytes + 8),
    inputPointerReg: "",
    inputLengthReg: "",
  };

  let primaryLenReg: string | null = null;
  for (const param of contract.abi.params) {
    if ((param.kind === "ptr" || param.kind === "struct_ptr") && param.span_bytes.op === "param") {
      if (primaryLenReg === null) {
        primaryLenReg = param.span_bytes.reg;
      }
    }
  }

  let entryLenLo = 0;
  let entryLenHi = routineProfile.maxInputBytes;
  if (primaryLenReg !== null) {
    for (const param of contract.abi.params) {
      if (param.kind === "int" && param.reg === primaryLenReg) {
        entryLenLo = Math.max(0, param.min);
        entryLenHi = Math.min(evalLimit(param.max, routineProfile.maxInputBytes), routineProfile.maxInputBytes);
      }
    }
  }

  const initial: FlowState = {
    regs: [],
    lenLo: entryLenLo,
    lenHi: entryLenHi,
    stack: [],
    flags: null,
  };
  for (let i = 0; i < 16; i++) {
    initial.regs.push(topVal());
  }
  for (const saved of CALLEE_SAVED) {
    initial.regs[regIndex(saved)] = { tag: "saved", origReg: saved };
  }

  const excludedLoopRegs: string[] = [];
  const entryPtrByReg = new Map<string, PtrVal>();
  let nextSlot = 1;
  for (const param of contract.abi.params) {
    const idx = regIndex(param.reg);
    if (param.kind === "int") {
      const maxVal = evalLimit(param.max, routineProfile.maxInputBytes);
      if (param.reg === primaryLenReg) {
        initial.regs[idx] = intVal(entryLenLo, entryLenHi, 0, 0);
        excludedLoopRegs.push(param.reg);
      } else if (param.min >= 0 && maxVal <= MAX_TRACKED && param.min <= maxVal) {
        initial.regs[idx] = intVal(param.min, maxVal, null, null);
      } else {
        initial.regs[idx] = topVal();
      }
    } else {
      const slot = nextSlot;
      nextSlot += 1;
      const baseRegion: PtrBase = param.regions[0] as PtrBase;
      const writable = param.access !== "read";
      let fixedCap: number | null = null;
      let lenSlot: number | null = null;
      if (param.span_bytes.op === "const") {
        fixedCap = param.span_bytes.value;
      } else if (param.span_bytes.op === "param" && param.span_bytes.reg === primaryLenReg) {
        lenSlot = 0;
      }
      const pv = regionPtrVal(baseRegion, slot, writable, param.nullable, 0, 0, null, fixedCap, lenSlot);
      initial.regs[idx] = pv;
      entryPtrByReg.set(param.reg, pv);
      excludedLoopRegs.push(param.reg);
    }
  }

  // 6. Solve abstract interpretation.
  const flow = solveFlow(insns, cfg, routineProfile, null, initial);
  if (flow.ok === false) {
    const v = flow.violation;
    return {
      ...base,
      code: v.code,
      message: v.message,
      offset: v.offset,
      bytesHex: v.bytesHex,
      violatedInvariant: v.violatedInvariant,
    };
  }
  const states = flow.states;

  // 7. Loop termination certification + termination kind conformance.
  const certified = certifyLoops(insns, cfg, states, routineProfile, null, excludedLoopRegs);
  if (certified.ok === false) {
    const v = certified.violation;
    return {
      ...base,
      code: v.code,
      message: v.message,
      offset: v.offset,
      bytesHex: v.bytesHex,
      violatedInvariant: v.violatedInvariant,
    };
  }
  if (contract.termination.kind === "straight_line" && certified.loops > 0) {
    return makeFail(
      base,
      "contract-violation",
      `contract declares straight_line termination, but routine contains ${String(certified.loops)} loop(s)`,
      "termination conformance",
      insns[0] as DecodedInsn,
    );
  }

  // 8. Check memory bounds, stack ceiling, preserved registers, syscall invariants, and return postconditions.
  let maxStackBytes = 0;
  let branches = 0;
  let syscallCount = 0;
  const calleeSavedUsed = new Set<string>();

  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    const state = states[i] as FlowState;
    const frameBytes = state.stack.length * 8;
    if (frameBytes > maxStackBytes) {
      maxStackBytes = frameBytes;
    }
    if (frameBytes > contract.abi.stack_bytes) {
      return makeFail(
        base,
        "contract-violation",
        `routine uses ${String(frameBytes)} stack bytes, exceeding contract stack_bytes (${String(contract.abi.stack_bytes)})`,
        "stack conformance",
        insn,
      );
    }
    if (insn.branchTarget !== null) {
      branches += 1;
    }

    for (const written of insn.writesRegs) {
      const reg = normalizeReg(written);
      if (CALLEE_SAVED.indexOf(reg) >= 0) {
        calleeSavedUsed.add(reg);
      } else if (reg !== "rsp" && contract.abi.preserves.indexOf(reg) >= 0) {
        return makeFail(
          base,
          "contract-violation",
          `instruction modifies ${reg}, which contract.abi.preserves promises to leave unchanged`,
          "preserved registers",
          insn,
        );
      }
    }

    if (insn.opClass === "syscall") {
      syscallCount += 1;
      const expectedNr = expectedSyscallNr(contract.memory.side_effect_class);
      const raxVal = state.regs[regIndex("rax")] as RegVal;
      if (expectedNr === null || !isInt(raxVal) || raxVal.lo !== expectedNr || raxVal.hi !== expectedNr) {
        return makeFail(
          base,
          "contract-violation",
          `syscall instruction does not prove exact Linux syscall number eax=${String(expectedNr ?? -1)} for ${contract.memory.side_effect_class}`,
          "syscall number",
          insn,
        );
      }
      if (contract.memory.side_effect_class === "syscall:mmap_rw") {
        const protVal = state.regs[regIndex("rdx")] as RegVal;
        const flagsVal = state.regs[regIndex("r10")] as RegVal;
        if (!isInt(protVal) || protVal.lo !== 3 || protVal.hi !== 3) {
          return makeFail(
            base,
            "contract-violation",
            "syscall:mmap_rw must statically prove rdx == 3 (PROT_READ|PROT_WRITE, never PROT_EXEC)",
            "W^X mmap policy",
            insn,
          );
        }
        if (!isInt(flagsVal) || flagsVal.lo !== 0x22 || flagsVal.hi !== 0x22) {
          return makeFail(
            base,
            "contract-violation",
            "syscall:mmap_rw must statically prove r10 == 0x22 (MAP_PRIVATE|MAP_ANONYMOUS)",
            "anonymous mmap policy",
            insn,
          );
        }
      }
    }

    if (insn.memAccess.length > 0 && insn.opName !== "push" && insn.opName !== "pop" && insn.opName !== "lea") {
      const problem = checkAccess(insn, state, routineProfile);
      if (problem !== null) {
        return makeFail(base, problem.code, problem.message, "memory access", insn);
      }
    }

    if (insn.opName === "ret") {
      for (const ret of contract.abi.returns) {
        const val = state.regs[regIndex(ret.reg)] as RegVal;
        if (ret.kind === "ptr_alias") {
          const expected = entryPtrByReg.get(ret.same_as_param);
          if (
            expected === undefined ||
            !isPtr(val) ||
            val.base !== expected.base ||
            val.slot !== expected.slot ||
            val.offLo !== 0 ||
            val.offHi !== 0
          ) {
            return makeFail(
              base,
              "contract-violation",
              `return ${ret.reg} does not preserve ptr_alias of parameter ${ret.same_as_param}`,
              "return postcondition",
              insn,
            );
          }
        } else if (ret.kind === "int") {
          const narrowUpper = typeof ret.max === "number" && ret.max < MAX_TRACKED;
          if (ret.min >= 0 && narrowUpper) {
            if (!isInt(val) || val.lo < ret.min || val.hi > (ret.max as number)) {
              return makeFail(
                base,
                "contract-violation",
                `return ${ret.reg} is not proven within declared range [${String(ret.min)}, ${String(ret.max)}]`,
                "return postcondition",
                insn,
              );
            }
          }
          if (ret.max_param !== undefined && ret.max_param === primaryLenReg) {
            const bounded =
              isInt(val) &&
              ((val.maxMinusLen !== null && val.maxMinusLen <= 0) || val.hi <= state.lenLo);
            if (!bounded) {
              return makeFail(
                base,
                "contract-violation",
                `return ${ret.reg} is not proven <= max_param ${ret.max_param}`,
                "return postcondition",
                insn,
              );
            }
          }
        }
      }
    }
  }

  if (isSyscallPrimitive && syscallCount !== 1) {
    return makeFail(
      base,
      "contract-violation",
      `audited_syscall_primitive must contain exactly 1 syscall instruction (found ${String(syscallCount)})`,
      "syscall count",
      insns[0] as DecodedInsn,
    );
  }

  // 9. Confirm decode against independent external oracle (`objdump` / `llvm-objdump`).
  const cross = crossCheck(bytes, insns);
  if (cross.ok === false) {
    return {
      ...base,
      code: cross.code,
      message: cross.message,
      disagreements: cross.disagreements,
      violatedInvariant: "decoder cross-check",
    };
  }

  const facts: LeafFacts = {
    bytes: bytes.length,
    instructions: insns.length,
    loops: certified.loops,
    stackBytes: maxStackBytes,
    calleeSavedUsed: Array.from(calleeSavedUsed).sort(),
    branches,
    calls: 0,
  };

  return {
    ...base,
    ok: true,
    code: "verified",
    message: isFork ? "catalog fork conforms to contract" : "catalog routine verified against contract",
    facts,
    oracle: { used: true, name: cross.oracle, checked: cross.checked },
  };
}

export { toHex };
