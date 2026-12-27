/**
 * Fixed-slot callee closure verifier (`zerolang-closure-v1`): decodes every slot's
 * verbatim bytes, enforces declared DAG call edges, and discharges compositional
 * contracts via `verifyLeaf` with `CallContext` on `linux-x86_64` and `linux-aarch64`.
 */
import { join, resolve } from "node:path";

import { archById, type ArchId } from "../arch/descriptor.ts";
import { decodeForArch, profileByIdForArch } from "../arch/dispatch.ts";
import type { CallContext, CallTarget } from "../verify/calls.ts";
import { verifyLeaf } from "../verify/index.ts";
import { parseHexInput } from "../verify/parse-hex.ts";
import {
  CLOSURE_FILENAME,
  CLOSURE_SCHEMA,
  MAX_CLOSURE_BYTES,
  MAX_CLOSURE_EDGES,
  MAX_CLOSURE_SLOTS,
  validateClosureManifest,
  type ClosureEdgeSpec,
  type ClosureManifest,
  type ClosureSlotSpec,
} from "./closure-schema.ts";
import { parseJson } from "./json.ts";
import { validateContract, type RoutineContract } from "./schema.ts";
import { readContainedRegularFile, sha256Buffer, validateBundleDir } from "./validate.ts";

export {
  CLOSURE_FILENAME,
  CLOSURE_SCHEMA,
  MAX_CLOSURE_BYTES,
  MAX_CLOSURE_EDGES,
  MAX_CLOSURE_SLOTS,
  validateClosureManifest,
  type ClosureEdgeSpec,
  type ClosureManifest,
  type ClosureSlotSpec,
};

export type ClosureVerifyReport =
  | {
      readonly ok: true;
      readonly id: string;
      readonly version: string;
      readonly target: ArchId;
      readonly total_bytes: number;
      readonly slots_verified: number;
      readonly edges_verified: number;
      readonly decoded_call_sites: number;
    }
  | {
      readonly ok: false;
      readonly code: string;
      readonly slot_id: string | null;
      readonly message: string;
    };

/**
 * Verifies a sealed `kind: "set"` catalog bundle carrying `closure.json` (`zerolang-closure-v1`).
 */
export function verifyClosureBundle(bundleDir: string): ClosureVerifyReport {
  const absDir = resolve(bundleDir);
  const val = validateBundleDir(absDir);
  if (!val.ok) {
    const first = val.errors[0];
    return {
      ok: false,
      code: "bundle-invalid",
      slot_id: null,
      message: first !== undefined ? `${first.path}: ${first.message}` : "bundle validation failed",
    };
  }

  const closureLoaded = readContainedRegularFile(absDir, join(absDir, CLOSURE_FILENAME));
  if (closureLoaded.ok === false) {
    return { ok: false, code: "closure-missing", slot_id: null, message: closureLoaded.message };
  }
  const closureParsed = parseJson(closureLoaded.data.toString("utf8"));
  if (!closureParsed.ok) {
    return { ok: false, code: "closure-invalid", slot_id: null, message: closureParsed.message };
  }
  const closureCheck = validateClosureManifest(closureParsed.value);
  if (!closureCheck.ok) {
    const first = closureCheck.errors[0]!;
    const code = first.message.startsWith("closure-cycle") ? "closure-cycle" : "closure-invalid";
    return { ok: false, code, slot_id: null, message: `${first.path}: ${first.message}` };
  }
  const closure = closureCheck.value;
  const arch = archById(closure.target)!;

  const declaredOuts = new Map<string, Set<string>>();
  for (let i = 0; i < closure.slots.length; i++) {
    declaredOuts.set(closure.slots[i]!.slot_id, new Set<string>());
  }
  for (let i = 0; i < closure.edges.length; i++) {
    const e = closure.edges[i]!;
    declaredOuts.get(e.from)!.add(e.to);
  }

  type LoadedSlot = {
    readonly spec: ClosureSlotSpec;
    readonly contract: RoutineContract;
    readonly bytes: number[];
    readonly entryVa: number;
  };
  const loadedSlots: LoadedSlot[] = [];
  const allTargets: CallTarget[] = [];

  for (let i = 0; i < closure.slots.length; i++) {
    const slot = closure.slots[i]!;
    const cLoaded = readContainedRegularFile(absDir, join(absDir, slot.contract));
    if (cLoaded.ok === false) {
      return { ok: false, code: "bundle-invalid", slot_id: slot.slot_id, message: cLoaded.message };
    }
    const cParsed = parseJson(cLoaded.data.toString("utf8"));
    if (!cParsed.ok) {
      return { ok: false, code: "contract-invalid", slot_id: slot.slot_id, message: cParsed.message };
    }
    const cCheck = validateContract(cParsed.value);
    if (!cCheck.ok) {
      const first = cCheck.errors[0]!;
      return {
        ok: false,
        code: "contract-invalid",
        slot_id: slot.slot_id,
        message: `${slot.contract}.${first.path}: ${first.message}`,
      };
    }
    const contract = cCheck.value;
    if (contract.target !== closure.target) {
      return {
        ok: false,
        code: "closure-target-mismatch",
        slot_id: slot.slot_id,
        message: `slot ${slot.slot_id} contract targets ${contract.target}, closure targets ${closure.target}`,
      };
    }
    if (contract.allowed_entry_offsets.length !== 1 || contract.allowed_entry_offsets[0] !== 0) {
      return {
        ok: false,
        code: "closure-alternate-entry-disallowed",
        slot_id: slot.slot_id,
        message: `slot ${slot.slot_id} contract must declare allowed_entry_offsets: [0]`,
      };
    }
    if (contract.rodata !== null) {
      return {
        ok: false,
        code: "closure-rodata-unsealed",
        slot_id: slot.slot_id,
        message: `slot ${slot.slot_id} contract declares rodata, which is not bound to sealed closure bytes`,
      };
    }

    const hLoaded = readContainedRegularFile(absDir, join(absDir, slot.code_hex));
    if (hLoaded.ok === false) {
      return { ok: false, code: "bundle-invalid", slot_id: slot.slot_id, message: hLoaded.message };
    }
    const parsedHex = parseHexInput(hLoaded.data.toString("utf8"));
    if (parsedHex.ok === false) {
      return { ok: false, code: "hex-invalid", slot_id: slot.slot_id, message: parsedHex.error.message };
    }
    const bytes = parsedHex.bytes;
    if (bytes.length > slot.capacity) {
      return {
        ok: false,
        code: "capacity-overflow",
        slot_id: slot.slot_id,
        message: `slot ${slot.slot_id} code (${String(bytes.length)} B) exceeds fixed capacity (${String(slot.capacity)} B)`,
      };
    }
    if (bytes.length !== contract.code_bytes) {
      return {
        ok: false,
        code: "catalog-digest-mismatch",
        slot_id: slot.slot_id,
        message: `slot ${slot.slot_id} code is ${String(bytes.length)} B, contract declares ${String(contract.code_bytes)} B`,
      };
    }
    const actualSha = sha256Buffer(Buffer.from(bytes));
    if (actualSha !== contract.code_sha256) {
      return {
        ok: false,
        code: "catalog-digest-mismatch",
        slot_id: slot.slot_id,
        message: `slot ${slot.slot_id} code digest (${actualSha}) disagrees with contract (${contract.code_sha256})`,
      };
    }

    const entryVa = closure.base_va + slot.offset;
    loadedSlots.push({ spec: slot, contract, bytes, entryVa });
    allTargets.push({
      rangeId: slot.slot_id,
      entryVa,
      allowedOffsets: slot.entry_offsets,
      contract,
      callees: Array.from(declaredOuts.get(slot.slot_id)!).sort(),
    });
  }

  let decodedCallSites = 0;
  for (let i = 0; i < loadedSlots.length; i++) {
    const ls = loadedSlots[i]!;
    const decoded = decodeForArch(arch, ls.bytes);
    if (decoded.ok === false) {
      return {
        ok: false,
        code: decoded.code,
        slot_id: ls.spec.slot_id,
        message: `slot ${ls.spec.slot_id} decode failed: ${decoded.message}`,
      };
    }

    const allowedCallees = declaredOuts.get(ls.spec.slot_id)!;
    for (let ii = 0; ii < decoded.insns.length; ii++) {
      const insn = decoded.insns[ii]!;
      const isCall = insn.branchKind === "call";
      const isCrossSlotBranch =
        insn.branchKind !== null &&
        insn.branchKind !== "ret" &&
        (insn.branchTarget === null || insn.branchTarget < 0 || insn.branchTarget >= ls.bytes.length);
      if (!isCall && !isCrossSlotBranch) continue;
      if (insn.branchTarget === null) {
        return {
          ok: false,
          code: "indirect-call-disallowed",
          slot_id: ls.spec.slot_id,
          message: `slot ${ls.spec.slot_id} contains an indirect control transfer at 0x${insn.offset.toString(16)}`,
        };
      }
      decodedCallSites += 1;
      const targetVa = ls.entryVa + insn.branchTarget;
      let hitSlot: LoadedSlot | null = null;
      for (let si = 0; si < loadedSlots.length; si++) {
        const cand = loadedSlots[si]!;
        if (targetVa >= cand.entryVa && targetVa < cand.entryVa + cand.spec.capacity) {
          hitSlot = cand;
          break;
        }
      }
      if (hitSlot === null) {
        return {
          ok: false,
          code: "call-target-unknown",
          slot_id: ls.spec.slot_id,
          message: `slot ${ls.spec.slot_id} transfer at 0x${insn.offset.toString(16)} targets 0x${targetVa.toString(16)} outside all closure slots`,
        };
      }
      if (!allowedCallees.has(hitSlot.spec.slot_id)) {
        return {
          ok: false,
          code: "closure-undeclared-edge",
          slot_id: ls.spec.slot_id,
          message: `slot ${ls.spec.slot_id} transfers to ${hitSlot.spec.slot_id} at 0x${insn.offset.toString(16)}, which is not declared in closure.edges`,
        };
      }
      const entryOff = targetVa - hitSlot.entryVa;
      if (entryOff !== 0 || hitSlot.spec.entry_offsets.indexOf(entryOff) < 0) {
        return {
          ok: false,
          code: "entry-into-interior",
          slot_id: ls.spec.slot_id,
          message: `slot ${ls.spec.slot_id} transfers to ${hitSlot.spec.slot_id}+0x${entryOff.toString(16)}, which is not an allowed entry_offset`,
        };
      }
    }

    const slotProfile = profileByIdForArch(arch, ls.contract.isa_profile);
    if (slotProfile === null) {
      return {
        ok: false,
        code: "capability-denied",
        slot_id: ls.spec.slot_id,
        message: `slot ${ls.spec.slot_id} declares unknown ISA profile "${ls.contract.isa_profile}"`,
      };
    }
    const callCtx: CallContext = {
      callerRangeId: ls.spec.slot_id,
      callerVa: ls.entryVa,
      targets: allTargets,
    };
    const ver = verifyLeaf(ls.bytes, slotProfile, callCtx, ls.contract);
    if (!ver.ok) {
      return {
        ok: false,
        code: ver.code,
        slot_id: ls.spec.slot_id,
        message: `slot ${ls.spec.slot_id}: ${ver.message}`,
      };
    }
    if (ver.facts === null || ver.facts.stackBytes > ls.contract.abi.stack_bytes) {
      const measured = ver.facts === null ? "unknown" : String(ver.facts.stackBytes);
      return {
        ok: false,
        code: "stack-budget-exceeded",
        slot_id: ls.spec.slot_id,
        message: `slot ${ls.spec.slot_id} measured stack usage (${measured} B) exceeds declared abi.stack_bytes (${String(ls.contract.abi.stack_bytes)} B)`,
      };
    }
  }

  return {
    ok: true,
    id: closure.id,
    version: closure.version,
    target: closure.target,
    total_bytes: closure.total_bytes,
    slots_verified: loadedSlots.length,
    edges_verified: closure.edges.length,
    decoded_call_sites: decodedCallSites,
  };
}
