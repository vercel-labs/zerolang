/**
 * Fixed-slot callee closure verifier (`zerolang-closure-v1`): decodes every slot's
 * verbatim bytes, enforces declared DAG call edges, and discharges compositional
 * contracts via `verifyLeaf` with `CallContext` on `linux-x86_64` and `linux-aarch64`.
 */
import { lstatSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";

import { archById, type ArchId } from "../arch/descriptor.ts";
import { decodeForArch, profileByIdForArch } from "../arch/dispatch.ts";
import type { CallContext, CallTarget } from "../verify/calls.ts";
import { verifyLeaf } from "../verify/index.ts";
import { discoverJumpTables, type JumpTableContext } from "../verify/jump-tables.ts";
import { parseHexInput } from "../verify/parse-hex.ts";
import {
  CLOSURE_FILENAME,
  CLOSURE_SCHEMA,
  MAX_CANONICAL_USER_VA_END,
  MAX_CLOSURE_BYTES,
  MAX_CLOSURE_EDGES,
  MAX_CLOSURE_SLOTS,
  MAX_CLOSURE_SLOT_CONTRACT_BYTES,
  MAX_CLOSURE_SLOT_HEX_BYTES,
  validateClosureManifest,
  type ClosureEdgeSpec,
  type ClosureManifest,
  type ClosureSlotSpec,
} from "./closure-schema.ts";
import { parseJson } from "./json.ts";
import { validateContract, validateManifest, type RoutineContract } from "./schema.ts";
import { computeBundleDigest, readContainedRegularFile, sha256Buffer, validateBundleDir } from "./validate.ts";

export {
  CLOSURE_FILENAME,
  CLOSURE_SCHEMA,
  MAX_CLOSURE_BYTES,
  MAX_CLOSURE_EDGES,
  MAX_CLOSURE_SLOTS,
  MAX_CLOSURE_SLOT_CONTRACT_BYTES,
  MAX_CLOSURE_SLOT_HEX_BYTES,
  validateClosureManifest,
  type ClosureEdgeSpec,
  type ClosureManifest,
  type ClosureSlotSpec,
};

export type ClosureVerifyOk = {
  readonly ok: true;
  readonly id: string;
  readonly version: string;
  readonly target: ArchId;
  readonly total_bytes: number;
  readonly slots_verified: number;
  readonly edges_verified: number;
  readonly decoded_call_sites: number;
};

export type ClosureVerifyReport =
  | ClosureVerifyOk
  | {
      readonly ok: false;
      readonly code: string;
      readonly slot_id: string | null;
      readonly message: string;
    };

function hexInt(n: number): string {
  const digits = "0123456789abcdef";
  if (!Number.isSafeInteger(n) || n < 0) return String(n);
  if (n === 0) return "0";
  let v = n;
  let out = "";
  while (v > 0) {
    out = digits.charAt(v % 16) + out;
    v = Math.floor(v / 16);
  }
  return out;
}

function readSealedFile(
  absDir: string,
  relPath: string,
  sealedDigests: ReadonlyMap<string, string>,
): { ok: true; data: Buffer } | { ok: false; code: string; message: string } {
  const expected = sealedDigests.get(relPath);
  if (expected === undefined) {
    return { ok: false, code: "bundle-invalid", message: `${relPath} is not sealed in manifest.json` };
  }
  const loaded = readContainedRegularFile(absDir, join(absDir, relPath));
  if (loaded.ok === false) {
    return { ok: false, code: "bundle-invalid", message: loaded.message };
  }
  const actual = sha256Buffer(loaded.data);
  if (actual !== expected) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message: `${relPath} digest (${actual}) disagrees with sealed manifest (${expected})`,
    };
  }
  return { ok: true, data: loaded.data };
}

/**
 * Verifies a sealed `kind: "set"` catalog bundle carrying `closure.json` (`zerolang-closure-v1`).
 */
export function verifyClosureBundle(bundleDir: string): ClosureVerifyReport {
  const absDir = resolve(bundleDir);
  let rootReal: string;
  try {
    const dirSt = lstatSync(absDir);
    if (dirSt.isSymbolicLink() || !dirSt.isDirectory()) {
      return {
        ok: false,
        code: "bundle-invalid",
        slot_id: null,
        message: "closure bundle directory must be a non-symlink directory",
      };
    }
    rootReal = realpathSync(absDir);
  } catch (error) {
    return {
      ok: false,
      code: "bundle-invalid",
      slot_id: null,
      message: (error as Error).message,
    };
  }
  const val = validateBundleDir(rootReal);
  if (!val.ok || val.bundleDigest === null) {
    const first = val.errors[0];
    return {
      ok: false,
      code: "bundle-invalid",
      slot_id: null,
      message: first !== undefined ? `${first.path}: ${first.message}` : "bundle validation failed",
    };
  }

  const manifestLoaded = readContainedRegularFile(rootReal, join(rootReal, "manifest.json"));
  if (manifestLoaded.ok === false) {
    return { ok: false, code: "bundle-invalid", slot_id: null, message: manifestLoaded.message };
  }
  const manifestParsed = parseJson(manifestLoaded.data.toString("utf8"));
  if (!manifestParsed.ok) {
    return { ok: false, code: "bundle-invalid", slot_id: null, message: manifestParsed.message };
  }
  const manifestCheck = validateManifest(manifestParsed.value);
  if (!manifestCheck.ok) {
    const first = manifestCheck.errors[0]!;
    return { ok: false, code: "bundle-invalid", slot_id: null, message: `${first.path}: ${first.message}` };
  }
  const manifest = manifestCheck.value;
  if (manifest.schema !== "zerolang-manifest-v2" || manifest.kind !== "set") {
    return {
      ok: false,
      code: "bundle-invalid",
      slot_id: null,
      message: 'closure.json requires a zerolang-manifest-v2 bundle with kind "set"',
    };
  }
  const manifestDigest = computeBundleDigest(manifest.files, manifest.kind);
  if (manifestDigest !== val.bundleDigest) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      slot_id: null,
      message: "manifest.json changed after bundle validation",
    };
  }
  const sealedDigests = new Map<string, string>();
  for (let i = 0; i < manifest.files.length; i++) {
    const entry = manifest.files[i]!;
    sealedDigests.set(entry.path, entry.sha256);
  }

  const closureLoaded = readSealedFile(rootReal, CLOSURE_FILENAME, sealedDigests);
  if (closureLoaded.ok === false) {
    return {
      ok: false,
      code: closureLoaded.code === "catalog-digest-mismatch" ? "catalog-digest-mismatch" : "closure-missing",
      slot_id: null,
      message: closureLoaded.message,
    };
  }
  if (closureLoaded.data.length > MAX_CLOSURE_BYTES) {
    return {
      ok: false,
      code: "closure-invalid",
      slot_id: null,
      message: `${CLOSURE_FILENAME} (${String(closureLoaded.data.length)} B) exceeds ${String(MAX_CLOSURE_BYTES)} B cap`,
    };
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
  if (closure.id !== manifest.id || closure.version !== manifest.version) {
    return {
      ok: false,
      code: "closure-invalid",
      slot_id: null,
      message: `closure identity (${closure.id}@${closure.version}) disagrees with manifest (${manifest.id}@${manifest.version})`,
    };
  }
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
    readonly jumpTableCtx: JumpTableContext | null;
  };
  type PlacedClosureRodata = {
    readonly slotId: string;
    readonly va: number;
    readonly bytes: number;
    readonly sha256: string;
  };
  const loadedSlots: LoadedSlot[] = [];
  const placedRodata: PlacedClosureRodata[] = [];
  const allTargets: CallTarget[] = [];

  for (let i = 0; i < closure.slots.length; i++) {
    const slot = closure.slots[i]!;
    const cLoaded = readSealedFile(rootReal, slot.contract, sealedDigests);
    if (cLoaded.ok === false) {
      return { ok: false, code: cLoaded.code, slot_id: slot.slot_id, message: cLoaded.message };
    }
    if (cLoaded.data.length > MAX_CLOSURE_SLOT_CONTRACT_BYTES) {
      return {
        ok: false,
        code: "contract-invalid",
        slot_id: slot.slot_id,
        message: `${slot.contract} (${String(cLoaded.data.length)} B) exceeds ${String(MAX_CLOSURE_SLOT_CONTRACT_BYTES)} B cap`,
      };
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
    if (contract.verification_mode !== "self_verified") {
      return {
        ok: false,
        code: "closure-unverified-slot",
        slot_id: slot.slot_id,
        message: `slot ${slot.slot_id} contract must declare verification_mode "self_verified"`,
      };
    }
    const entryVa = closure.base_va + slot.offset;
    let slotJumpTableCtx: JumpTableContext | null = null;
    if (contract.rodata !== null) {
      if (slot.rodata_hex === undefined) {
        return {
          ok: false,
          code: "closure-rodata-unsealed",
          slot_id: slot.slot_id,
          message: `slot ${slot.slot_id} contract declares rodata, which is not bound to sealed closure bytes`,
        };
      }
      const rLoaded = readSealedFile(rootReal, slot.rodata_hex, sealedDigests);
      if (rLoaded.ok === false) {
        return { ok: false, code: rLoaded.code, slot_id: slot.slot_id, message: rLoaded.message };
      }
      if (rLoaded.data.length > MAX_CLOSURE_SLOT_HEX_BYTES) {
        return {
          ok: false,
          code: "hex-invalid",
          slot_id: slot.slot_id,
          message: `${slot.rodata_hex} (${String(rLoaded.data.length)} B) exceeds ${String(MAX_CLOSURE_SLOT_HEX_BYTES)} B cap`,
        };
      }
      const parsedRo = parseHexInput(rLoaded.data.toString("utf8"));
      if (parsedRo.ok === false) {
        return { ok: false, code: "hex-invalid", slot_id: slot.slot_id, message: parsedRo.error.message };
      }
      const roBytes = parsedRo.bytes;
      if (roBytes.length !== contract.rodata.bytes) {
        return {
          ok: false,
          code: "catalog-digest-mismatch",
          slot_id: slot.slot_id,
          message: `slot ${slot.slot_id} rodata is ${String(roBytes.length)} B, contract declares ${String(contract.rodata.bytes)} B`,
        };
      }
      const actualRoSha = sha256Buffer(Buffer.from(roBytes));
      if (actualRoSha !== contract.rodata.sha256) {
        return {
          ok: false,
          code: "catalog-digest-mismatch",
          slot_id: slot.slot_id,
          message: `slot ${slot.slot_id} rodata digest (${actualRoSha}) disagrees with contract (${contract.rodata.sha256})`,
        };
      }
      let rodataVa: number;
      if (slot.rodata_va !== undefined && contract.rodata.pc_rel_offset !== undefined) {
        const expectedVa = entryVa + contract.rodata.pc_rel_offset;
        if (slot.rodata_va !== expectedVa) {
          return {
            ok: false,
            code: "catalog-rodata-mismatch",
            slot_id: slot.slot_id,
            message: `slot ${slot.slot_id} rodata_va 0x${hexInt(slot.rodata_va)} disagrees with entryVa + pc_rel_offset 0x${hexInt(expectedVa)}`,
          };
        }
        rodataVa = slot.rodata_va;
      } else if (slot.rodata_va !== undefined) {
        rodataVa = slot.rodata_va;
      } else if (contract.rodata.pc_rel_offset !== undefined) {
        rodataVa = entryVa + contract.rodata.pc_rel_offset;
      } else {
        return {
          ok: false,
          code: "closure-rodata-unsealed",
          slot_id: slot.slot_id,
          message: `slot ${slot.slot_id} declares rodata without a fixed placement (rodata_va or contract.rodata.pc_rel_offset)`,
        };
      }
      const roEnd = rodataVa + roBytes.length;
      if (rodataVa < 0x1000 || roEnd > MAX_CANONICAL_USER_VA_END) {
        return {
          ok: false,
          code: "catalog-rodata-mismatch",
          slot_id: slot.slot_id,
          message: `slot ${slot.slot_id} rodata VA range [0x${hexInt(rodataVa)}, 0x${hexInt(roEnd)}) exceeds canonical user-space bounds`,
        };
      }
      if (rodataVa % contract.rodata.align !== 0) {
        return {
          ok: false,
          code: "catalog-rodata-mismatch",
          slot_id: slot.slot_id,
          message: `slot ${slot.slot_id} rodata VA 0x${hexInt(rodataVa)} is not aligned to ${String(contract.rodata.align)} bytes`,
        };
      }
      const codeStart = closure.base_va;
      const codeEnd = closure.base_va + closure.total_bytes;
      if (rodataVa < codeEnd && roEnd > codeStart) {
        return {
          ok: false,
          code: "catalog-rodata-mismatch",
          slot_id: slot.slot_id,
          message: `slot ${slot.slot_id} rodata VA range [0x${hexInt(rodataVa)}, 0x${hexInt(roEnd)}) overlaps executable closure code [0x${hexInt(codeStart)}, 0x${hexInt(codeEnd)})`,
        };
      }
      for (let pi = 0; pi < placedRodata.length; pi++) {
        const prev = placedRodata[pi]!;
        const prevEnd = prev.va + prev.bytes;
        if (rodataVa < prevEnd && roEnd > prev.va) {
          if (rodataVa !== prev.va || roBytes.length !== prev.bytes || actualRoSha !== prev.sha256) {
            return {
              ok: false,
              code: "catalog-rodata-mismatch",
              slot_id: slot.slot_id,
              message: `slot ${slot.slot_id} rodata VA range overlaps slot ${prev.slotId} with conflicting bytes`,
            };
          }
        }
      }
      placedRodata.push({ slotId: slot.slot_id, va: rodataVa, bytes: roBytes.length, sha256: actualRoSha });
      slotJumpTableCtx = {
        codeVa: entryVa,
        roRegions: [{ va: rodataVa, bytes: roBytes, align: contract.rodata.align }],
        isPie: true,
        isPageFixedVa: false,
      };
    } else if (slot.rodata_hex !== undefined) {
      return {
        ok: false,
        code: "closure-invalid",
        slot_id: slot.slot_id,
        message: `slot ${slot.slot_id} specifies rodata_hex, but its contract declares rodata: null`,
      };
    }

    const hLoaded = readSealedFile(rootReal, slot.code_hex, sealedDigests);
    if (hLoaded.ok === false) {
      return { ok: false, code: hLoaded.code, slot_id: slot.slot_id, message: hLoaded.message };
    }
    if (hLoaded.data.length > MAX_CLOSURE_SLOT_HEX_BYTES) {
      return {
        ok: false,
        code: "hex-invalid",
        slot_id: slot.slot_id,
        message: `${slot.code_hex} (${String(hLoaded.data.length)} B) exceeds ${String(MAX_CLOSURE_SLOT_HEX_BYTES)} B cap`,
      };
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

    loadedSlots.push({ spec: slot, contract, bytes, entryVa, jumpTableCtx: slotJumpTableCtx });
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

    const indexOf = new Map<number, number>();
    let hasIndirectJump = false;
    for (let ii = 0; ii < decoded.insns.length; ii++) {
      const insn = decoded.insns[ii]!;
      indexOf.set(insn.offset, ii);
      if (insn.opClass === "jmp_indirect") {
        hasIndirectJump = true;
      }
    }
    if (hasIndirectJump) {
      if (ls.jumpTableCtx === null) {
        return {
          ok: false,
          code: "indirect-call-disallowed",
          slot_id: ls.spec.slot_id,
          message: `slot ${ls.spec.slot_id} contains an indirect jump without sealed closure rodata`,
        };
      }
      const discoveredJt = discoverJumpTables(decoded.insns, indexOf, ls.bytes.length, ls.jumpTableCtx, arch);
      if (discoveredJt.ok === false) {
        return {
          ok: false,
          code: discoveredJt.violation.code,
          slot_id: ls.spec.slot_id,
          message: `slot ${ls.spec.slot_id}: ${discoveredJt.violation.message}`,
        };
      }
    }

    const allowedCallees = declaredOuts.get(ls.spec.slot_id)!;
    for (let ii = 0; ii < decoded.insns.length; ii++) {
      const insn = decoded.insns[ii]!;
      // Certified intra-slot jump tables were discovered above and are post-flow verified in `verifyLeaf`.
      if (insn.opClass === "jmp_indirect") continue;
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
          message: `slot ${ls.spec.slot_id} contains an indirect control transfer at 0x${hexInt(insn.offset)}`,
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
          message: `slot ${ls.spec.slot_id} transfer at 0x${hexInt(insn.offset)} targets 0x${hexInt(targetVa)} outside all closure slots`,
        };
      }
      if (!allowedCallees.has(hitSlot.spec.slot_id)) {
        return {
          ok: false,
          code: "closure-undeclared-edge",
          slot_id: ls.spec.slot_id,
          message: `slot ${ls.spec.slot_id} transfers to ${hitSlot.spec.slot_id} at 0x${hexInt(insn.offset)}, which is not declared in closure.edges`,
        };
      }
      if (!isCall) {
        return {
          ok: false,
          code: "closure-non-call-cross-slot",
          slot_id: ls.spec.slot_id,
          message: `slot ${ls.spec.slot_id} performs a non-call cross-slot branch to ${hitSlot.spec.slot_id} at 0x${hexInt(insn.offset)}`,
        };
      }
      const entryOff = targetVa - hitSlot.entryVa;
      if (entryOff !== 0 || hitSlot.spec.entry_offsets.indexOf(entryOff) < 0) {
        return {
          ok: false,
          code: "entry-into-interior",
          slot_id: ls.spec.slot_id,
          message: `slot ${ls.spec.slot_id} transfers to ${hitSlot.spec.slot_id}+0x${hexInt(entryOff)}, which is not an allowed entry_offset`,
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
    const ver = verifyLeaf(
      ls.bytes,
      slotProfile,
      callCtx,
      ls.contract,
      null,
      "bytes",
      null,
      ls.jumpTableCtx,
    );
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
