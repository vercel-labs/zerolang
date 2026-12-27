/**
 * Pinned direct call-target table builder for verifying foreign ELF64 symbols that make
 * direct intra-image calls (`call rel32` on x86-64, `bl` on AArch64).
 *
 * Every resolved callee is verified fail-closed via `inferContract` under the active
 * `LeafProfile` before its entry virtual address, SHA-256 code digest, and verified
 * `RoutineContract` are added to the `CallContext`. Unresolved targets, cycles, or
 * unverified callees fail closed.
 */
import type { ArchDescriptor } from "../arch/descriptor.ts";
import { decodeForArch } from "../arch/dispatch.ts";
import type { CallContext, CallTarget } from "../verify/calls.ts";
import type { ForeignAbiVerifyContext } from "../verify/domain.ts";
import { inferContract } from "../verify/infer-contract.ts";
import type { LeafProfile } from "../verify/isa-profile.ts";
import type { JumpTableContext } from "../verify/jump-tables.ts";
import {
  resolveElfSymbol,
  type ElfSymbolEntry,
  type ParsedForeignElf,
  type ResolvedElfSymbol,
} from "./elf-symbols.ts";

export const MAX_FOREIGN_LEAF_BYTES = 65536;
export const MAX_ELF_CALL_TARGETS = 32;
export const MAX_ELF_CALL_DEPTH = 4;

export type PinnedElfCallTarget = {
  symbol: string;
  vaddr: number;
  size: number;
  code_sha256: string;
  verified: true;
};

export type BuildPinnedElfCallTableResult =
  | {
      ok: true;
      callCtx: CallContext;
      pinnedTargets: PinnedElfCallTarget[];
    }
  | {
      ok: false;
      code: string;
      message: string;
    };

function contractIdForSymbol(symbol: string, vaddr: number): string {
  const cleaned = symbol.toLowerCase().replace(/[^a-z0-9_]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 48);
  const name = cleaned.length > 0 && /^[a-z]/.test(cleaned) ? cleaned : "fn_" + vaddr.toString(16);
  return "foreign/" + name;
}

function findUniqueExecutableSymbolByVa(
  parsed: ParsedForeignElf,
  targetVa: number,
): ElfSymbolEntry | null {
  let match: ElfSymbolEntry | null = null;
  for (let i = 0; i < parsed.symbols.length; i++) {
    const s = parsed.symbols[i]!;
    if (s.executable && s.size > 0 && s.vaddr === targetVa) {
      if (match !== null && (match.fileOffset !== s.fileOffset || match.size !== s.size)) {
        return null;
      }
      if (match === null || s.name.length > 0) {
        match = s;
      }
    }
  }
  return match;
}

function stripCallerEntryAssumptions(
  abiCtx: ForeignAbiVerifyContext | null | undefined,
): ForeignAbiVerifyContext | null {
  if (abiCtx === undefined || abiCtx === null) return null;
  return {
    abiId: abiCtx.abiId,
    target: abiCtx.target,
    signatureId: null,
    preservedRegs: abiCtx.preservedRegs,
    entryStackResidue: abiCtx.entryStackResidue,
    requireXmm15ZeroAtRet: abiCtx.requireXmm15ZeroAtRet,
    callerStack: null,
  };
}

function collectDirectCallTargetVas(
  arch: ArchDescriptor,
  codeBytes: readonly number[],
  callerVa: number,
  maxTargets: number,
): { ok: true; vas: number[] } | { ok: false; code: string; message: string } {
  const dec = decodeForArch(arch, codeBytes, MAX_FOREIGN_LEAF_BYTES);
  if (dec.ok === false) {
    return { ok: false, code: dec.code, message: dec.message };
  }
  const seen = new Set<number>();
  const vas: number[] = [];
  for (let i = 0; i < dec.insns.length; i++) {
    const insn = dec.insns[i]!;
    if (insn.opClass === "call" && insn.branchTarget !== null) {
      const targetVa = callerVa + insn.branchTarget;
      // Direct self-call or intra-function call is recursive / non-leaf and must fail closed.
      if (targetVa >= callerVa && targetVa < callerVa + codeBytes.length) {
        return {
          ok: false,
          code: "elf-call-cycle",
          message: `direct self/intra-function call to 0x${targetVa.toString(16)} inside 0x${callerVa.toString(16)}`,
        };
      }
      if (!seen.has(targetVa)) {
        if (vas.length >= maxTargets) {
          return {
            ok: false,
            code: "elf-call-target-limit",
            message: `direct call target count exceeds ${String(maxTargets)}-symbol limit`,
          };
        }
        seen.add(targetVa);
        vas.push(targetVa);
      }
    } else if (insn.opClass === "jmp" && insn.branchTarget !== null) {
      const targetVa = callerVa + insn.branchTarget;
      // Cross-symbol tail jump (outside the caller's own byte span) targets another callee symbol.
      if (targetVa < callerVa || targetVa >= callerVa + codeBytes.length) {
        if (!seen.has(targetVa)) {
          if (vas.length >= maxTargets) {
            return {
              ok: false,
              code: "elf-call-target-limit",
              message: `direct call target count exceeds ${String(maxTargets)}-symbol limit`,
            };
          }
          seen.add(targetVa);
          vas.push(targetVa);
        }
      }
    }
  }
  return { ok: true, vas };
}

/**
 * Builds a cryptographically pinned, verified `CallContext` for `rootSym` inside `parsed`.
 *
 * - `mode === "auto"`: discovers every direct call target VA inside `rootSym` (and transitively
 *   up to `MAX_ELF_CALL_DEPTH`), resolves each to a unique executable symbol in `parsed`, and
 *   proves each callee fail-closed with `inferContract`.
 * - `mode` array of symbol names: resolves and proves each explicitly listed symbol.
 */
export function buildPinnedElfCallTable(
  elfBytes: Uint8Array,
  parsed: ParsedForeignElf,
  rootSym: ResolvedElfSymbol,
  options: {
    mode: "auto" | readonly string[];
    profile: LeafProfile;
    arch: ArchDescriptor;
    abiCtx?: ForeignAbiVerifyContext | null;
    maxDepth?: number;
    maxTargets?: number;
  },
): BuildPinnedElfCallTableResult {
  const maxDepth = options.maxDepth ?? MAX_ELF_CALL_DEPTH;
  const maxTargets = options.maxTargets ?? MAX_ELF_CALL_TARGETS;
  const verifiedTargets = new Map<number, CallTarget>();
  const pinnedList: PinnedElfCallTarget[] = [];
  const activeStack = new Set<number>();
  activeStack.add(rootSym.vaddr);

  const verifyCallee = (
    symEntry: ElfSymbolEntry,
    depth: number,
  ): { ok: true; target: CallTarget } | { ok: false; code: string; message: string } => {
    const existing = verifiedTargets.get(symEntry.vaddr);
    if (existing !== undefined) {
      return { ok: true, target: existing };
    }
    if (activeStack.has(symEntry.vaddr)) {
      return {
        ok: false,
        code: "elf-call-cycle",
        message: `direct call recursion cycle through symbol "${symEntry.name}" (0x${symEntry.vaddr.toString(16)})`,
      };
    }
    if (depth > maxDepth) {
      return {
        ok: false,
        code: "elf-call-depth-exceeded",
        message: `direct call depth exceeds ${String(maxDepth)} at symbol "${symEntry.name}"`,
      };
    }
    if (verifiedTargets.size >= maxTargets) {
      return {
        ok: false,
        code: "elf-call-target-limit",
        message: `direct call target count exceeds ${String(maxTargets)}-symbol limit`,
      };
    }

    const res = resolveElfSymbol(elfBytes, parsed, symEntry.name, symEntry.vaddr);
    if (res.ok === false) {
      return { ok: false, code: res.code, message: `callee "${symEntry.name}": ${res.message}` };
    }
    const callee = res.resolved;
    if (callee.codeBytes.length > options.profile.maxLeafBytes) {
      return {
        ok: false,
        code: "capacity-overflow",
        message:
          `callee "${callee.symbol}" is ${String(callee.codeBytes.length)} bytes, past the ` +
          `${String(options.profile.maxLeafBytes)}-byte bound`,
      };
    }

    activeStack.add(callee.vaddr);
    const calleeTargets: CallTarget[] = [];
    const calleeNames: string[] = [];

    if (options.mode === "auto") {
      const subVas = collectDirectCallTargetVas(options.arch, callee.codeBytes, callee.vaddr, maxTargets);
      if (subVas.ok === false) {
        activeStack.delete(callee.vaddr);
        return { ok: false, code: subVas.code, message: `callee "${callee.symbol}": ${subVas.message}` };
      }
      for (let i = 0; i < subVas.vas.length; i++) {
        const va = subVas.vas[i]!;
        const subSym = findUniqueExecutableSymbolByVa(parsed, va);
        if (subSym === null) {
          activeStack.delete(callee.vaddr);
          return {
            ok: false,
            code: "elf-call-target-unresolved",
            message: `callee "${callee.symbol}" calls unresolved target VA 0x${va.toString(16)}`,
          };
        }
        const subVerified = verifyCallee(subSym, depth + 1);
        if (subVerified.ok === false) {
          activeStack.delete(callee.vaddr);
          return subVerified;
        }
        calleeTargets.push(subVerified.target);
        calleeNames.push(subVerified.target.rangeId);
      }
    }

    const subCallCtx: CallContext | null =
      calleeTargets.length > 0
        ? {
            callerRangeId: callee.symbol,
            callerVa: callee.vaddr,
            targets: calleeTargets,
          }
        : null;
    const subJtCtx: JumpTableContext = {
      codeVa: callee.vaddr,
      roRegions: callee.roRegions,
      isPie: callee.elfType === "ET_DYN",
    };
    const inferred = inferContract(callee.codeBytes, {
      id: contractIdForSymbol(callee.symbol, callee.vaddr),
      profile: options.profile,
      callCtx: subCallCtx,
      jumpTableCtx: subJtCtx,
      abiCtx: stripCallerEntryAssumptions(options.abiCtx),
    });
    activeStack.delete(callee.vaddr);

    if (inferred.ok === false) {
      return {
        ok: false,
        code: "elf-call-target-unverified",
        message: `callee "${callee.symbol}" failed verification (${inferred.code}): ${inferred.message}`,
      };
    }

    const ct: CallTarget = {
      rangeId: callee.symbol,
      entryVa: callee.vaddr,
      allowedOffsets: [0],
      contract: inferred.contract,
      callees: calleeNames,
    };
    verifiedTargets.set(callee.vaddr, ct);
    pinnedList.push({
      symbol: callee.symbol,
      vaddr: callee.vaddr,
      size: callee.size,
      code_sha256: callee.codeSha256,
      verified: true,
    });
    return { ok: true, target: ct };
  };

  const rootTargets: CallTarget[] = [];
  if (options.mode === "auto") {
    const rootVas = collectDirectCallTargetVas(options.arch, rootSym.codeBytes, rootSym.vaddr, maxTargets);
    if (rootVas.ok === false) {
      return rootVas;
    }
    for (let i = 0; i < rootVas.vas.length; i++) {
      const va = rootVas.vas[i]!;
      const sym = findUniqueExecutableSymbolByVa(parsed, va);
      if (sym === null) {
        return {
          ok: false,
          code: "elf-call-target-unresolved",
          message: `symbol "${rootSym.symbol}" calls unresolved target VA 0x${va.toString(16)}`,
        };
      }
      const v = verifyCallee(sym, 1);
      if (v.ok === false) return v;
      rootTargets.push(v.target);
    }
  } else {
    if (options.mode.length > maxTargets) {
      return {
        ok: false,
        code: "elf-call-target-limit",
        message: `--elf-calls lists ${String(options.mode.length)} symbols, past the ${String(maxTargets)}-symbol limit`,
      };
    }
    for (let i = 0; i < options.mode.length; i++) {
      const name = options.mode[i] as string;
      const res = resolveElfSymbol(elfBytes, parsed, name, null);
      if (res.ok === false) {
        return { ok: false, code: "elf-call-target-unresolved", message: `--elf-calls "${name}": ${res.message}` };
      }
      const symEntry = findUniqueExecutableSymbolByVa(parsed, res.resolved.vaddr);
      if (symEntry === null) {
        return {
          ok: false,
          code: "elf-call-target-unresolved",
          message: `--elf-calls "${name}" (0x${res.resolved.vaddr.toString(16)}) is not a unique executable symbol`,
        };
      }
      const v = verifyCallee(symEntry, 1);
      if (v.ok === false) return v;
      rootTargets.push(v.target);
    }
  }

  return {
    ok: true,
    callCtx: {
      callerRangeId: rootSym.symbol,
      callerVa: rootSym.vaddr,
      targets: rootTargets,
    },
    pinnedTargets: pinnedList,
  };
}
