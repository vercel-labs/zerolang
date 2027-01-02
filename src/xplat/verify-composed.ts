/**
 * Composed portable core verifier (`verifyComposedCore`) — reuses `zero catalog verify`
 * (`verifyContractBytes` in `src/catalog/verify.ts`) for placed `zerolang-contract-v2`
 * catalog routines and checks O(1) call-site preconditions inside Phase 3 `verifyWriteSafety`.
 *
 * Strictly isolated under `src/xplat/` and statically typed for `scriptc --strict`.
 */
import type { DecodedInsn } from "../arch/insn.ts";
import { parseJson } from "../catalog/json.ts";
import {
  isPureScalarStructParam,
  validateContract,
  type RoutineContract,
} from "../catalog/schema.ts";
import { verifyContractBytes } from "../catalog/verify.ts";
import { decodeArm64Leaf } from "../verify/decode-arm64.ts";
import { decodeLeaf } from "../verify/decode-x64.ts";
import { maySetDirectionFlagInsn } from "../verify/x64-string-bounds.ts";
import {
  cpuLevelRank,
  minCpuLevelForProfile,
  scanArm64RequiredFeatures,
  scanX64RequiredIsaBytes,
  x64LevelToFeatureMask,
} from "../verify/isa-policy.ts";

import { HOST_APP_INFO_LAYOUT, XPLAT_GUI_V1_LAYOUT, hasAppV1Profile } from "./app-v1.ts";
import { HOST_CONTEXT_LAYOUT, XPLAT_112K_LAYOUT } from "./host-abi.ts";
import type { CoreEntryMode } from "./receipt.ts";
import type { IsaId } from "./targets.ts";
import {
  MAX_PORTABLE_PLACED_SLICE_INSNS,
  minPossibleInsnCount,
  resolvePortableCpuLevel,
  verifyCore,
  type PlacedCoreRange,
  type PortableCpuLevel,
} from "./verify-core.ts";
import { isConditionalMemoryStore, verifyWriteSafety } from "./write-safety.ts";

export type ComposedPlacement = {
  readonly rangeStart: number;
  readonly rangeEnd: number;
  readonly entryOffset: number;
  readonly contract: RoutineContract;
};

export type VerifyComposedCoreOptions = {
  readonly isa: IsaId;
  readonly bytes: readonly number[];
  readonly allowedHostSlots: readonly string[];
  readonly activeProfiles?: readonly string[];
  readonly placements?: readonly ComposedPlacement[];
  readonly entryMode?: CoreEntryMode;
  readonly maxStackBytes?: number;
  readonly cpuLevel?: string;
  readonly strictReadSafety?: boolean;
  readonly contextBytes?: number;
  readonly layout?: string;
  readonly rodataBytes?: readonly number[] | Uint8Array;
  readonly actualRodataBytes?: number;
  readonly rodataOffsetFromCore?: number;
  readonly rodataLimitBytes?: number;
};

export type VerifyComposedCoreSuccess = {
  readonly ok: true;
  readonly isa: IsaId;
  readonly cpuLevel: PortableCpuLevel;
  readonly placementsChecked: number;
  readonly storesChecked: number;
  readonly readsChecked: number;
  readonly hostBuffersChecked: number;
  readonly contractCallsChecked: number;
  readonly maxStackBytes: number;
  readonly readSafety: "strict-all-reads" | "unchecked";
};

export type VerifyComposedCoreFailure = {
  readonly ok: false;
  readonly code: string;
  readonly offset: number;
  readonly message: string;
};

export type VerifyComposedCoreResult = VerifyComposedCoreSuccess | VerifyComposedCoreFailure;

function fail(code: string, offset: number, message: string): VerifyComposedCoreFailure {
  return { ok: false, code, offset, message };
}

function isPortableSideEffectClass(cls: string): boolean {
  // Refuse `stateful_arena` (arena_v1 descriptors contain embedded cursor/end pointers not proved by authored code).
  return cls === "pure" || cls === "mem_write";
}

function isKnownGprRegName(isa: IsaId, name: string): boolean {
  const lc = name.toLowerCase();
  if (isa === "x86_64") {
    return (
      lc === "rax" || lc === "rbx" || lc === "rcx" || lc === "rdx" ||
      lc === "rsi" || lc === "rdi" || lc === "rbp" || lc === "rsp" ||
      lc === "r8" || lc === "r9" || lc === "r10" || lc === "r11" ||
      lc === "r12" || lc === "r13" || lc === "r14" || lc === "r15" ||
      lc === "eax" || lc === "ebx" || lc === "ecx" || lc === "edx" ||
      lc === "esi" || lc === "edi" || lc === "ebp" || lc === "esp"
    );
  }
  return /^([xw])([0-9]|[12][0-9]|30|zr)$/.test(lc) || lc === "sp" || lc === "lr" || lc === "fp";
}

function normSliceReg(isa: IsaId, raw: string): string {
  const lc = raw.toLowerCase();
  if (isa === "x86_64") {
    if (lc === "eax" || lc === "ax" || lc === "al" || lc === "ah") return "rax";
    if (lc === "ebx" || lc === "bx" || lc === "bl" || lc === "bh") return "rbx";
    if (lc === "ecx" || lc === "cx" || lc === "cl" || lc === "ch") return "rcx";
    if (lc === "edx" || lc === "dx" || lc === "dl" || lc === "dh") return "rdx";
    if (lc === "esi" || lc === "si" || lc === "sil") return "rsi";
    if (lc === "edi" || lc === "di" || lc === "dil") return "rdi";
    if (lc === "ebp" || lc === "bp" || lc === "bpl") return "rbp";
    if (lc === "esp" || lc === "sp" || lc === "spl") return "rsp";
    const m = /^r(8|9|1[0-5])[dwb]$/.exec(lc);
    if (m !== null) return "r" + m[1]!;
    return lc;
  }
  if (lc === "wzr" || lc === "xzr") return "xzr";
  if (lc === "sp" || lc === "wsp") return "sp";
  if (lc.startsWith("w")) {
    const n = Number.parseInt(lc.slice(1), 10);
    if (Number.isInteger(n) && n >= 0 && n <= 30) return "x" + String(n);
  }
  return lc;
}

type SliceRegProv =
  | { readonly kind: "non_stack" }
  | { readonly kind: "stack"; readonly lo: number; readonly hi: number }
  | { readonly kind: "maybe_stack" };

type SliceStackState = {
  readonly depth: number;
  readonly initBytes: Set<number>;
  readonly regs: Map<string, SliceRegProv>;
};

function joinProv(a: SliceRegProv, b: SliceRegProv): SliceRegProv {
  if (a.kind === "non_stack" && b.kind === "non_stack") return a;
  if (a.kind === "stack" && b.kind === "stack") {
    return { kind: "stack", lo: Math.min(a.lo, b.lo), hi: Math.max(a.hi, b.hi) };
  }
  return { kind: "maybe_stack" };
}

function provEqual(a: SliceRegProv, b: SliceRegProv): boolean {
  if (a.kind !== b.kind) return false;
  if (a.kind === "stack" && b.kind === "stack") return a.lo === b.lo && a.hi === b.hi;
  return true;
}

/**
 * Finding #6: Strict catalog-local stack initialization verifier executed on every placed catalog
 * routine when `verifyComposedCore(..., { strictReadSafety: true })` is requested.
 *
 * Tracks exact local stack depth, definite initialized stack bytes (intersection at CFG joins),
 * and register stack-pointer provenance (`stack(lo..hi)`, `non_stack`, or `maybe_stack`).
 * Fails closed on any read of uninitialized local stack bytes or any ambiguous `maybe_stack` read.
 */
function verifyCatalogSliceStrictStackInit(
  isa: IsaId,
  insns: readonly DecodedInsn[],
  baseOffset: number,
): VerifyComposedCoreFailure | null {
  if (insns.length === 0) return null;
  const spReg = isa === "x86_64" ? "rsp" : "sp";
  const idxByOff = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    idxByOff.set(insns[i]!.offset, i);
  }

  const initRegs = new Map<string, SliceRegProv>();
  initRegs.set(spReg, { kind: "stack", lo: 0, hi: 0 });
  const states = new Map<number, SliceStackState>();
  states.set(0, { depth: 0, initBytes: new Set<number>(), regs: initRegs });

  const worklist: number[] = [0];
  let steps = 0;
  const MAX_STEPS = insns.length * 32 + 256;

  function evalAddrProv(
    st: SliceStackState,
    base: string | null,
    index: string | null,
    disp: number,
    ripRel: boolean,
    depthForBase: number,
  ): SliceRegProv {
    if (ripRel) return { kind: "non_stack" };
    let p: SliceRegProv = { kind: "non_stack" };
    if (base !== null) {
      const nb = normSliceReg(isa, base);
      if (nb === spReg) {
        p = { kind: "stack", lo: -depthForBase + disp, hi: -depthForBase + disp };
      } else {
        const bp = st.regs.get(nb) ?? { kind: "non_stack" };
        if (bp.kind === "stack") {
          p = { kind: "stack", lo: bp.lo + disp, hi: bp.hi + disp };
        } else if (bp.kind === "maybe_stack") {
          return { kind: "maybe_stack" };
        }
      }
    }
    if (index !== null) {
      const ni = normSliceReg(isa, index);
      const ip = st.regs.get(ni) ?? { kind: "non_stack" };
      if (p.kind === "stack") {
        return { kind: "stack", lo: Number.NEGATIVE_INFINITY, hi: Number.POSITIVE_INFINITY };
      }
      if (ip.kind !== "non_stack") {
        return { kind: "maybe_stack" };
      }
    }
    return p;
  }

  while (worklist.length > 0) {
    steps += 1;
    if (steps > MAX_STEPS) {
      return fail(
        "composed-uninitialized-catalog-stack-read",
        baseOffset,
        "strict catalog-local stack initialization fixpoint exceeded iteration ceiling",
      );
    }
    const idx = worklist.shift()!;
    const insn = insns[idx]!;
    const st = states.get(idx)!;
    const at = baseOffset + insn.offset;

    let nextDepth = st.depth;
    if (insn.stackDelta !== 0) {
      nextDepth = st.depth - insn.stackDelta;
    } else if (isa === "x86_64" && insn.opClass === "push") {
      nextDepth = st.depth + 8;
    } else if (isa === "x86_64" && insn.opClass === "pop") {
      nextDepth = st.depth - 8;
    } else if (
      (insn.opName === "sub" || insn.opName === "add") &&
      insn.memAccess.length === 0 &&
      insn.dstReg !== null &&
      normSliceReg(isa, insn.dstReg) === spReg &&
      insn.immediate !== null
    ) {
      nextDepth = insn.opName === "sub" ? st.depth + insn.immediate : st.depth - insn.immediate;
    }
    if (nextDepth < 0 || !Number.isInteger(nextDepth)) {
      return fail(
        "composed-uninitialized-catalog-stack-read",
        at,
        `placed catalog routine has invalid stack depth (${String(nextDepth)}) at '${insn.opName}'`,
      );
    }

    const nextInit = new Set<number>(st.initBytes);
    const nextRegs = new Map<string, SliceRegProv>(st.regs);

    // x86-64 POP reads [rsp, rsp+8) = [-st.depth, -st.depth + 8) BEFORE incrementing RSP.
    if (isa === "x86_64" && insn.opClass === "pop") {
      if (st.depth < 8) {
        return fail(
          "composed-uninitialized-catalog-stack-read",
          at,
          `placed catalog routine pop reads outside local stack frame`,
        );
      }
      for (let off = -st.depth; off < -st.depth + 8; off++) {
        if (!st.initBytes.has(off)) {
          return fail(
            "composed-uninitialized-catalog-stack-read",
            at,
            `placed catalog routine pop reads uninitialized local stack byte at offset ${String(off)}`,
          );
        }
      }
    }

    // Check every explicit/implicit memory read BEFORE applying writes.
    // `lea` is a pure address calculation (never dereferences memory), and x86-64 `pop`'s
    // implicit pre-increment `[rsp, rsp + 8)` source read was already verified above.
    const isX64Pop = isa === "x86_64" && insn.opClass === "pop";
    const isX64Push = isa === "x86_64" && insn.opClass === "push";
    const addrBaseDepth = isX64Pop ? nextDepth : st.depth;
    const activeCheckDepth =
      isX64Pop || (isa === "aarch64" && insn.writeback === "pre" && insn.memAccess.some((m) => m.base === "sp"))
        ? nextDepth
        : st.depth;

    if (insn.opName !== "lea") {
      for (let m = 0; m < insn.memAccess.length; m++) {
        const ma = insn.memAccess[m]!;
        if (isX64Pop && ma.kind === "read") continue;
        if (ma.kind === "read" || ma.kind === "readwrite") {
          const prov = evalAddrProv(st, ma.base, ma.index, ma.disp, ma.ripRelative, addrBaseDepth);
          if (prov.kind === "maybe_stack") {
            return fail(
              "composed-uninitialized-catalog-stack-read",
              at,
              `placed catalog routine read '${insn.opName}' uses ambiguous stack/non-stack pointer`,
            );
          }
          if (prov.kind === "stack") {
            if (!Number.isFinite(prov.lo) || !Number.isFinite(prov.hi) || prov.lo < -activeCheckDepth || prov.hi + ma.width > 0) {
              return fail(
                "composed-uninitialized-catalog-stack-read",
                at,
                `placed catalog routine stack read '${insn.opName}' has unproved local stack bounds`,
              );
            }
            for (let off = prov.lo; off < prov.hi + ma.width; off++) {
              if (!st.initBytes.has(off)) {
                return fail(
                  "composed-uninitialized-catalog-stack-read",
                  at,
                  `placed catalog routine '${insn.opName}' reads uninitialized local stack byte at offset ${String(off)}`,
                );
              }
            }
          }
        }
      }
    }

    // Apply writes to initialized stack bytes.
    if (isX64Push) {
      for (let off = -nextDepth; off < -nextDepth + 8; off++) {
        nextInit.add(off);
      }
    }
    if (!isConditionalMemoryStore(insn)) {
      for (let m = 0; m < insn.memAccess.length; m++) {
        const ma = insn.memAccess[m]!;
        if (ma.kind === "write" || ma.kind === "readwrite") {
          const prov = evalAddrProv(st, ma.base, ma.index, ma.disp, ma.ripRelative, addrBaseDepth);
          if (prov.kind === "stack" && Number.isFinite(prov.lo) && prov.lo === prov.hi && prov.lo >= -activeCheckDepth && prov.lo + ma.width <= 0) {
            for (let off = prov.lo; off < prov.lo + ma.width; off++) {
              nextInit.add(off);
            }
          }
        }
      }
    }

    // Drop initialized bytes below SP when the stack shrinks.
    if (nextDepth < st.depth) {
      for (const off of Array.from(nextInit)) {
        if (off < -nextDepth) nextInit.delete(off);
      }
    }

    // Update register stack-pointer provenance.
    for (let w = 0; w < insn.writesRegs.length; w++) {
      const dst = normSliceReg(isa, insn.writesRegs[w]!);
      if (dst === spReg || dst === "xzr") continue;
      const op = insn.opName;
      if (op === "lea" && insn.memAccess.length === 1) {
        const ma = insn.memAccess[0]!;
        nextRegs.set(dst, evalAddrProv(st, ma.base, ma.index, ma.disp, ma.ripRelative, st.depth));
      } else if ((op === "mov" || op === "movzx" || op === "movsx") && insn.memAccess.length === 0 && insn.srcReg !== null) {
        const src = normSliceReg(isa, insn.srcReg);
        if (src === spReg) {
          nextRegs.set(dst, { kind: "stack", lo: -st.depth, hi: -st.depth });
        } else {
          nextRegs.set(dst, st.regs.get(src) ?? { kind: "non_stack" });
        }
      } else if ((op === "add" || op === "sub") && insn.memAccess.length === 0 && insn.srcReg !== null && insn.immediate !== null) {
        const src = normSliceReg(isa, insn.srcReg);
        const spv = src === spReg ? ({ kind: "stack", lo: -st.depth, hi: -st.depth } as const) : (st.regs.get(src) ?? { kind: "non_stack" });
        if (spv.kind === "stack") {
          const delta = op === "add" ? insn.immediate : -insn.immediate;
          nextRegs.set(dst, { kind: "stack", lo: spv.lo + delta, hi: spv.hi + delta });
        } else {
          nextRegs.set(dst, spv);
        }
      } else if (insn.memAccess.some((m) => m.kind === "read")) {
        // A load from stack could reload a spilled stack pointer -> conservative maybe_stack if loaded from stack.
        const fromStack = insn.memAccess.some((m) => {
          if (m.kind !== "read") return false;
          const p = evalAddrProv(st, m.base, m.index, m.disp, m.ripRelative, addrBaseDepth);
          return p.kind !== "non_stack";
        });
        nextRegs.set(dst, fromStack ? { kind: "maybe_stack" } : { kind: "non_stack" });
      } else if (insn.opClass === "pop") {
        // Popped register could be a restored saved register or spilled stack pointer; track non_stack only if callee-saved? Conservative: non_stack for scalar/saved, unless used as base.
        nextRegs.set(dst, { kind: "non_stack" });
      } else {
        // Any arithmetic on a stack pointer keeps stack provenance conservatively as unknown stack offset.
        const readsStack = insn.readsRegs.some((r) => {
          const nr = normSliceReg(isa, r);
          if (nr === spReg) return true;
          const pv = st.regs.get(nr);
          return pv !== undefined && pv.kind !== "non_stack";
        });
        nextRegs.set(dst, readsStack && op !== "xor" ? { kind: "maybe_stack" } : { kind: "non_stack" });
      }
    }
    nextRegs.set(spReg, { kind: "stack", lo: -nextDepth, hi: -nextDepth });

    const succs: number[] = [];
    if (insn.opClass === "ret") {
      // Terminal return.
    } else if (insn.opClass === "jmp") {
      if (insn.branchTarget !== null) {
        const ti = idxByOff.get(insn.branchTarget);
        if (ti !== undefined) succs.push(ti);
      }
    } else if (insn.opClass === "jcc") {
      if (insn.branchTarget !== null) {
        const ti = idxByOff.get(insn.branchTarget);
        if (ti !== undefined) succs.push(ti);
      }
      if (idx + 1 < insns.length) succs.push(idx + 1);
    } else {
      if (idx + 1 < insns.length) succs.push(idx + 1);
    }

    for (let si = 0; si < succs.length; si++) {
      const sIdx = succs[si]!;
      const prev = states.get(sIdx);
      if (prev === undefined) {
        states.set(sIdx, {
          depth: nextDepth,
          initBytes: new Set<number>(nextInit),
          regs: new Map<string, SliceRegProv>(nextRegs),
        });
        worklist.push(sIdx);
      } else {
        if (prev.depth !== nextDepth) {
          return fail(
            "composed-uninitialized-catalog-stack-read",
            baseOffset + insns[sIdx]!.offset,
            `placed catalog routine has mismatched stack depths (${String(prev.depth)} vs ${String(nextDepth)}) at join`,
          );
        }
        let changed = false;
        for (const off of Array.from(prev.initBytes)) {
          if (!nextInit.has(off)) {
            prev.initBytes.delete(off);
            changed = true;
          }
        }
        const allKeys = new Set<string>([...prev.regs.keys(), ...nextRegs.keys()]);
        for (const k of allKeys) {
          const pv = prev.regs.get(k) ?? { kind: "non_stack" };
          const nv = nextRegs.get(k) ?? { kind: "non_stack" };
          const jv = joinProv(pv, nv);
          if (!provEqual(pv, jv)) {
            prev.regs.set(k, jv);
            changed = true;
          }
        }
        if (changed) worklist.push(sIdx);
      }
    }
  }
  for (let idx = 0; idx < insns.length; idx++) {
    if (!states.has(idx) && insns[idx]!.opClass !== "nop") {
      return fail(
        "composed-uninitialized-catalog-stack-read",
        baseOffset + insns[idx]!.offset,
        `placed catalog routine instruction '${insns[idx]!.opName}' at 0x${insns[idx]!.offset.toString(16)} was never reached during strict stack-init analysis`,
      );
    }
  }
  return null;
}

function validatePortableContractSubset(
  contract: RoutineContract,
  isa: IsaId,
  declaredPolicyRank: number,
  declaredPortableLevel: PortableCpuLevel,
  offset: number,
): { readonly ok: true; readonly contract: RoutineContract } | VerifyComposedCoreFailure {
  const expectedTarget = isa === "x86_64" ? "linux-x86_64" : "linux-aarch64";
  if (contract.target !== expectedTarget) {
    return fail(
      "composed-target-mismatch",
      offset,
      `placed routine '${contract.id}@${contract.version}' targets '${contract.target}', expected '${expectedTarget}'`,
    );
  }
  let serialized = "";
  try {
    serialized = JSON.stringify(contract);
  } catch {
    return fail(
      "composed-unsupported-contract",
      offset,
      `placed routine '${contract.id}@${contract.version}' contract could not be serialized for schema validation`,
    );
  }
  const parsedJson = parseJson(serialized);
  if (!parsedJson.ok) {
    return fail(
      "composed-unsupported-contract",
      offset,
      `placed routine '${contract.id}@${contract.version}' failed contract JSON parse: ${parsedJson.message}`,
    );
  }
  const schemaRes = validateContract(parsedJson.value);
  if (!schemaRes.ok) {
    const first = schemaRes.errors[0];
    const detail = first !== undefined ? `${first.path}: ${first.message}` : "schema validation failed";
    return fail(
      "composed-unsupported-contract",
      offset,
      `placed routine '${contract.id}@${contract.version}' failed contract schema validation (${detail})`,
    );
  }
  const validatedContract = schemaRes.value;
  if (!Array.isArray(validatedContract.allowed_entry_offsets) || !validatedContract.allowed_entry_offsets.includes(0)) {
    return fail(
      "composed-unsupported-contract",
      offset,
      `placed routine '${validatedContract.id}@${validatedContract.version}' must declare offset 0 in allowed_entry_offsets`,
    );
  }
  if (!isPortableSideEffectClass(validatedContract.memory.side_effect_class)) {
    return fail(
      validatedContract.memory.side_effect_class === "stateful_arena"
        ? "composed-unsupported-contract"
        : "composed-syscall-contract-forbidden",
      offset,
      `placed routine '${validatedContract.id}@${validatedContract.version}' declares disallowed side_effect_class '${validatedContract.memory.side_effect_class}'`,
    );
  }
  if (validatedContract.verification_mode !== "self_verified") {
    return fail(
      "composed-unsupported-contract",
      offset,
      `placed routine '${validatedContract.id}@${validatedContract.version}' has verification_mode '${validatedContract.verification_mode}' (only 'self_verified' is allowed)`,
    );
  }
  if (!validatedContract.memory.writes_only_declared_params) {
    return fail(
      "composed-unsupported-contract",
      offset,
      `placed routine '${validatedContract.id}@${validatedContract.version}' does not guarantee writes_only_declared_params`,
    );
  }
  if (validatedContract.termination.kind !== "straight_line" && validatedContract.termination.kind !== "bounded_loop") {
    return fail(
      "composed-unsupported-contract",
      offset,
      `placed routine '${validatedContract.id}@${validatedContract.version}' declares unsupported termination kind`,
    );
  }
  const requiredCalleeSaved =
    isa === "x86_64"
      ? ["rbx", "rbp", "r12", "r13", "r14", "r15"]
      : ["x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29"];
  const preservedSet = new Set<string>(validatedContract.abi.preserves.map((r) => r.toLowerCase()));
  for (let i = 0; i < requiredCalleeSaved.length; i++) {
    const req = requiredCalleeSaved[i]!;
    if (!preservedSet.has(req)) {
      return fail(
        "composed-unsupported-contract",
        offset,
        `placed routine '${validatedContract.id}@${validatedContract.version}' does not preserve callee-saved register '${req}'`,
      );
    }
  }
  const reqLevel = minCpuLevelForProfile(validatedContract.isa_profile);
  if (cpuLevelRank(reqLevel) > declaredPolicyRank) {
    return fail(
      "composed-cpu-level-exceeded",
      offset,
      `placed routine '${validatedContract.id}@${validatedContract.version}' profile '${validatedContract.isa_profile}' requires ${reqLevel} (exceeds ${declaredPortableLevel})`,
    );
  }
  const declaredParamRegs = new Set<string>(validatedContract.abi.params.map((p) => normSliceReg(isa, p.reg)));
  const declaredPtrRegs = new Set<string>();
  for (let i = 0; i < validatedContract.abi.params.length; i++) {
    const p = validatedContract.abi.params[i]!;
    const pNormReg = normSliceReg(isa, p.reg);
    if (pNormReg === "rsp" || pNormReg === "sp") {
      return fail(
        "composed-unsupported-contract",
        offset,
        `placed routine '${validatedContract.id}@${validatedContract.version}' declares forbidden stack-register parameter '${p.reg}'`,
      );
    }
    const pNormName = normSliceReg(isa, p.name);
    if (
      (isKnownGprRegName(isa, p.name) && pNormName !== pNormReg) ||
      (declaredParamRegs.has(pNormName) && pNormName !== pNormReg)
    ) {
      return fail(
        "composed-unsupported-contract",
        offset,
        `placed routine '${validatedContract.id}@${validatedContract.version}' parameter name '${p.name}' on '${p.reg}' shadows another register name`,
      );
    }
    if (p.kind === "struct_ptr" && !isPureScalarStructParam(p)) {
      return fail(
        "composed-unsupported-contract",
        offset,
        `placed routine '${validatedContract.id}@${validatedContract.version}' uses struct_ptr param '${p.name}' of type '${p.struct_type}' (arena_v1 / non-scalar descriptor pointers unsupported in portable composed mode)`,
      );
    }
    if (p.kind === "ptr") {
      declaredPtrRegs.add(pNormReg);
      if (p.exact_rodata_digest !== undefined) {
        return fail(
          "composed-unsupported-contract",
          offset,
          `placed routine '${validatedContract.id}@${validatedContract.version}' requires exact_rodata_digest on param '${p.name}' (unsupported in portable composed mode)`,
        );
      }
    }
  }
  for (let ri = 0; ri < validatedContract.abi.returns.length; ri++) {
    const r = validatedContract.abi.returns[ri]!;
    const rNormReg = normSliceReg(isa, r.reg);
    if (rNormReg === "rsp" || rNormReg === "sp") {
      return fail(
        "composed-unsupported-contract",
        offset,
        `placed routine '${validatedContract.id}@${validatedContract.version}' declares forbidden stack-register return '${r.reg}'`,
      );
    }
    if (r.kind === "ptr_alias" && !declaredPtrRegs.has(normSliceReg(isa, r.same_as_param))) {
      return fail(
        "composed-unsupported-contract",
        offset,
        `placed routine '${validatedContract.id}@${validatedContract.version}' ptr_alias '${r.same_as_param}' does not reference a declared ptr parameter register`,
      );
    }
  }
  return { ok: true, contract: validatedContract };
}

/**
 * Verifies an authored portable core composed with zero or more verbatim placed catalog routines.
 *
 * Every placed routine is cryptographically verified via `verifyContractBytes` (`src/catalog/verify.ts`,
 * zero duplicated contract verifier), checked against portable ISA/CPU/side-effect constraints, and
 * summarized in O(1) at every caller site inside `verifyWriteSafety`.
 */
export function verifyComposedCore(opts: VerifyComposedCoreOptions): VerifyComposedCoreResult {
  const cpuRes = resolvePortableCpuLevel(opts.isa, opts.cpuLevel);
  if (!cpuRes.ok) {
    return fail(cpuRes.code, 0, cpuRes.message);
  }
  const declaredPortableLevel = cpuRes.portableLevel;
  const declaredPolicyRank = cpuLevelRank(cpuRes.policyLevel);
  const entryMode: CoreEntryMode = opts.entryMode ?? "core-program";
  const strictReadSafety = opts.strictReadSafety === true;
  const isAppV1 = hasAppV1Profile(opts.activeProfiles);
  const contextBytes =
    opts.contextBytes ??
    (isAppV1
      ? HOST_APP_INFO_LAYOUT.baseOffset + HOST_APP_INFO_LAYOUT.sizeBytes
      : HOST_CONTEXT_LAYOUT.sizeBytes);
  const actualRodataBytes =
    opts.actualRodataBytes ??
    (isAppV1 ? XPLAT_GUI_V1_LAYOUT.rodataMaxBytes : XPLAT_112K_LAYOUT.rodataBytes);

  const rawPlacements = opts.placements ?? [];
  const placedRanges: PlacedCoreRange[] = [];
  const placedContracts = new Map<number, RoutineContract>();

  if (rawPlacements.length > 0) {
    const sorted = rawPlacements.slice().sort((a, b) => a.rangeStart - b.rangeStart);
    let prevEnd = 0;
    for (let i = 0; i < sorted.length; i++) {
      const p = sorted[i]!;
      if (
        !Number.isInteger(p.rangeStart) ||
        !Number.isInteger(p.rangeEnd) ||
        !Number.isInteger(p.entryOffset) ||
        p.rangeStart <= 0 ||
        p.rangeEnd <= p.rangeStart ||
        p.rangeEnd > opts.bytes.length ||
        p.entryOffset !== p.rangeStart ||
        p.rangeStart < prevEnd
      ) {
        return fail(
          "composed-invalid-placement",
          Math.max(0, p.rangeStart),
          `invalid or overlapping placement [0x${p.rangeStart.toString(16)}, 0x${p.rangeEnd.toString(16)}) for '${p.contract.id}@${p.contract.version}'`,
        );
      }
      prevEnd = p.rangeEnd;

      const subsetRes = validatePortableContractSubset(
        p.contract,
        opts.isa,
        declaredPolicyRank,
        declaredPortableLevel,
        p.rangeStart,
      );
      if (!subsetRes.ok) return subsetRes;
      const contract = subsetRes.contract;

      const slice = opts.bytes.slice(p.rangeStart, p.rangeEnd);
      // Lockstep hardware-feature scan on every placed catalog routine (fail-closed!) so optional
      // ISA features disallowed at `declaredPortableLevel` cannot slip past `verifyCore`.
      if (opts.isa === "x86_64") {
        const x64Scan = scanX64RequiredIsaBytes(slice, false);
        if (!x64Scan.ok) {
          return fail(
            "composed-cpu-feature-disallowed",
            p.rangeStart + x64Scan.offset,
            `placed routine '${contract.id}@${contract.version}' failed x86-64 ISA scan: ${x64Scan.message}`,
          );
        }
        if (cpuLevelRank(x64Scan.level) > declaredPolicyRank) {
          return fail(
            "composed-cpu-level-exceeded",
            p.rangeStart,
            `placed routine '${contract.id}@${contract.version}' requires ${x64Scan.level} (exceeds ${declaredPortableLevel})`,
          );
        }
        const allowedFeatMask = x64LevelToFeatureMask(cpuRes.policyLevel);
        const extraFeats = (x64Scan.featuresMask & ~allowedFeatMask) >>> 0;
        if (extraFeats !== 0) {
          return fail(
            "composed-cpu-feature-disallowed",
            p.rangeStart,
            `placed routine '${contract.id}@${contract.version}' requires optional x86-64 feature mask 0x${extraFeats.toString(16)} disallowed at ${declaredPortableLevel}`,
          );
        }
      } else {
        const armScan = scanArm64RequiredFeatures(slice, true);
        if (!armScan.ok || armScan.featuresMask !== 0) {
          return fail(
            "composed-cpu-feature-disallowed",
            p.rangeStart + (armScan.ok ? 0 : armScan.offset),
            armScan.ok
              ? `placed routine '${contract.id}@${contract.version}' requires optional AArch64 HWCAP mask 0x${armScan.featuresMask.toString(16)} disallowed at ${declaredPortableLevel}`
              : armScan.message,
          );
        }
      }

      // Enforce portable xplat runtime invariants on every placed slice (no raw syscalls, atomics,
      // segment prefixes, DF=1 `std`, x86-64 below-SP red-zone accesses, AArch64 `x18`, or nested calls).
      if (minPossibleInsnCount(opts.isa, slice.length) > MAX_PORTABLE_PLACED_SLICE_INSNS) {
        return fail(
          "instruction-budget-exceeded",
          p.rangeStart,
          `placed routine '${contract.id}@${contract.version}' (${String(slice.length)} B) exceeds ${String(MAX_PORTABLE_PLACED_SLICE_INSNS)}-instruction slice budget`,
        );
      }
      const decSlice =
        opts.isa === "x86_64"
          ? decodeLeaf(slice, MAX_PORTABLE_PLACED_SLICE_INSNS)
          : decodeArm64Leaf(slice, MAX_PORTABLE_PLACED_SLICE_INSNS);
      if (!decSlice.ok) {
        return fail(decSlice.code, p.rangeStart + decSlice.offset, decSlice.message);
      }
      for (let k = 0; k < decSlice.insns.length; k++) {
        const insn = decSlice.insns[k]!;
        const at = p.rangeStart + insn.offset;
        if (insn.opClass === "syscall" || insn.opName === "syscall" || insn.opName === "svc") {
          return fail("composed-syscall-forbidden", at, `placed routine contains raw ${insn.opName}`);
        }
        if (insn.segPrefix !== undefined) {
          return fail("composed-segment-prefix-forbidden", at, `placed routine contains segment prefix '${insn.segPrefix}:'`);
        }
        if (insn.opClass === "call" || insn.opClass === "jmp_indirect") {
          return fail("composed-nested-call-forbidden", at, `placed routine contains '${insn.opName}' disallowed in leaf composed placement`);
        }
        if (opts.isa === "x86_64") {
          if (maySetDirectionFlagInsn(insn)) {
            return fail("composed-df-forbidden", at, `placed routine contains ${insn.opName} (DF!=0)`);
          }
          if (insn.opClass !== "push") {
            for (let m = 0; m < insn.memAccess.length; m++) {
              const ma = insn.memAccess[m]!;
              if (!ma.ripRelative && ma.base === "rsp" && ma.disp < 0) {
                return fail("composed-red-zone-forbidden", at, `placed routine accesses x86-64 red zone [rsp${String(ma.disp)}]`);
              }
            }
          }
        } else {
          for (let r = 0; r < insn.readsRegs.length; r++) {
            const rn = insn.readsRegs[r]!;
            if (rn === "x18" || rn === "w18") {
              return fail("composed-platform-reg-forbidden", at, "placed routine reads platform register x18/w18");
            }
          }
          for (let r = 0; r < insn.writesRegs.length; r++) {
            const rn = insn.writesRegs[r]!;
            if (rn === "x18" || rn === "w18") {
              return fail("composed-platform-reg-forbidden", at, "placed routine writes platform register x18/w18");
            }
          }
        }
      }

      const catReport = verifyContractBytes(contract, slice);
      if (!catReport.ok) {
        return fail(
          catReport.code,
          p.rangeStart + (catReport.offset ?? 0),
          `placed catalog routine '${contract.id}@${contract.version}' failed catalog verification: ${catReport.message}`,
        );
      }

      if (strictReadSafety) {
        const strictStackErr = verifyCatalogSliceStrictStackInit(opts.isa, decSlice.insns, p.rangeStart);
        if (strictStackErr !== null) return strictStackErr;
      }

      placedRanges.push({
        rangeStart: p.rangeStart,
        rangeEnd: p.rangeEnd,
        entryOffset: p.entryOffset,
        stackBytes: contract.abi.stack_bytes,
        preserves: contract.abi.preserves,
      });
      placedContracts.set(p.entryOffset, contract);
    }
  }

  const coreRes = verifyCore({
    isa: opts.isa,
    bytes: opts.bytes,
    allowedHostSlots: opts.allowedHostSlots,
    activeProfiles: opts.activeProfiles,
    entryMode,
    maxStackBytes: opts.maxStackBytes,
    cpuLevel: declaredPortableLevel,
    layout: opts.layout,
    rodataBytes: opts.rodataBytes,
    rodataOffsetFromCore: opts.rodataOffsetFromCore,
    deferCalleeSpillCheck: entryMode !== "leaf",
    placedRanges: placedRanges.length > 0 ? placedRanges : undefined,
  });
  if (!coreRes.ok) {
    return fail(coreRes.code, coreRes.offset, coreRes.message);
  }

  const wsRes = verifyWriteSafety({
    isa: opts.isa,
    bytes: opts.bytes,
    allowedHostSlots: opts.allowedHostSlots,
    activeProfiles: opts.activeProfiles,
    entryMode,
    maxStackBytes: opts.maxStackBytes,
    cpuLevel: declaredPortableLevel,
    layout: opts.layout,
    rodataBytes: opts.rodataBytes,
    placedRanges: placedRanges.length > 0 ? placedRanges : undefined,
    placedContracts: placedContracts.size > 0 ? placedContracts : undefined,
    strictReadSafety,
    contextBytes,
    actualRodataBytes,
    rodataOffsetFromCore: opts.rodataOffsetFromCore,
    rodataLimitBytes: opts.rodataLimitBytes,
  });
  if (!wsRes.ok) {
    return fail(wsRes.code, wsRes.offset, wsRes.message);
  }

  return {
    ok: true,
    isa: opts.isa,
    cpuLevel: declaredPortableLevel,
    placementsChecked: placedRanges.length,
    storesChecked: wsRes.storesChecked,
    readsChecked: wsRes.readsChecked,
    hostBuffersChecked: wsRes.hostBuffersChecked,
    contractCallsChecked: wsRes.contractCallsChecked,
    maxStackBytes: coreRes.maxStackBytes,
    readSafety: strictReadSafety ? "strict-all-reads" : "unchecked",
  };
}
