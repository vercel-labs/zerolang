/**
 * Closed types for x86-64 side-channel verification (constant time and secret erasure).
 */
import type { CtModelId } from "../../../arch/targets.ts";
import type { CallContext } from "../../../verify/calls.ts";
import type { CertifiedJumpTable } from "../../../verify/jump-tables.ts";
import type { ProofHints } from "../hints.ts";
import type { RoutineSpec, SpecByteSpanRef, SpecSecrets } from "../types.ts";
import type { WasmCtModelId } from "./tables-wasm32.ts";

export type { CtModelId };

export type LatencyVerdict = "fixed_all" | "fixed_public_ctrl" | "variable";

/** Bit indices for individual x86-64 status flags. */
export const FLAG_IDX_CF = 0;
export const FLAG_IDX_ZF = 1;
export const FLAG_IDX_SF = 2;
export const FLAG_IDX_OF = 3;
export const FLAG_IDX_PF = 4;
export const FLAG_IDX_AF = 5;
export const FLAG_COUNT = 6;

export const FLAG_BIT_CF = 1;
export const FLAG_BIT_ZF = 2;
export const FLAG_BIT_SF = 4;
export const FLAG_BIT_OF = 8;
export const FLAG_BIT_PF = 16;
export const FLAG_BIT_AF = 32;
export const FLAG_BIT_ALL = 63;

export const FLAG_NAMES: readonly string[] = ["cf", "zf", "sf", "of", "pf", "af"];

/** 4-lane bitmask constants for x86-64 GPR subregisters. */
export const LANE_LOW8 = 0x1;
export const LANE_HIGH8 = 0x2;
export const LANE_LOW16 = 0x3;
export const LANE_LOW32 = 0x7;
export const LANE_FULL64 = 0xf;

/** 3-lane bitmask constants for x86-64 vector registers (xmm/ymm/zmm). */
export const VEC_LANE_128 = 0x1;
export const VEC_LANE_256 = 0x3;
export const VEC_LANE_512 = 0x7;

export type FlagSpec = {
  /** Bitmask of status flags read as inputs by this instruction. */
  readMask: number;
  /** Bitmask of status flags deterministically defined from this instruction's result. */
  definedMask: number;
  /** Bitmask of status flags left architecturally undefined (join old taint with output taint). */
  undefinedMask: number;
  /** Bitmask of status flags preserved unchanged (keep old taint). */
  preservedMask: number;
};

export type ImplicitRegRef = {
  reg: string;
  lanes: number;
  clearsUpper32: boolean;
};

export type ImplicitOpSpec = {
  implicitReads: readonly ImplicitRegRef[];
  implicitWrites: readonly ImplicitRegRef[];
  /** True when the instruction also reads its explicit destination/rm operand. */
  readsExplicitRm: boolean;
  /** True when the instruction clears upper vector lanes 1..2 on registers 0..15. */
  clearsUpperVec0To15: boolean;
};

export type Tier2EraseObligation = {
  ptr: string;
  offBytes: SpecByteSpanRef;
  lenBytes: SpecByteSpanRef;
};

export type DeclassifiedEntry = {
  target: string;
  reason: string;
};

export type SideChannelViolation = {
  ok: false;
  code: string;
  offset: number;
  bytesHex: string;
  opName: string;
  violatedInvariant: string;
  detail: string;
  message: string;
};

export type SideChannelSuccess = {
  ok: true;
  model: CtModelId;
  assumedCpuFeature: string;
  doitmListRevision?: string | null;
  cpuTimingModeAttested: false;
  hostJitErasureUnverified?: boolean;
  latencyTableSha256: string;
  transferTablesSha256: string;
  declassified: DeclassifiedEntry[];
  erasedRegsChecked: number;
  erasedStackBytes: number;
  erasedMemorySpans: number;
  tier2EraseObligations: Tier2EraseObligation[];
};

export type SideChannelResult = SideChannelSuccess | SideChannelViolation;

/**
 * Content-addressed side-channel summary of a verified callee routine, used to check
 * direct calls and tail calls without re-analyzing the callee's machine code.
 */
export type CalleeSideChannelSummary = {
  rangeId: string;
  /**
   * The offset inside the range this summary was proved for. A proof starts at the entry it
   * was run from, so a summary of the range's own entry (`0`, the default when the field is
   * absent) says nothing about an interior offset a call may enter at.
   */
  entryOffset?: number;
  codeSha256: string;
  model: CtModelId;
  latencyTableSha256: string;
  transferTablesSha256: string;
  secrets: SpecSecrets | null;
  constantTime: boolean;
  secretErasure: SecretErasureStatus;
  declassified: readonly DeclassifiedEntry[];
};

/** Optional interprocedural and jump-table context for `verifySideChannelX64` and `verifySideChannelArm64`. */
export type SideChannelCallOptions = {
  callCtx?: CallContext | null;
  calleeSummaries?: readonly CalleeSideChannelSummary[];
  jumpTargets?: ReadonlyMap<number, readonly number[]> | null;
  /**
   * Post-flow certified jump tables (`CertifiedJumpTable` from `jump-tables.ts`).
   * Required on AArch64 so `checkDecodedArm64DitPreserved` and `verifySideChannelArm64`
   * agree on the exact closed-world target set of every `br xN` dispatch.
   */
  certifiedJumpTables?: readonly CertifiedJumpTable[] | null;
};

/**
 * Content-addressed side-channel summary of a verified WebAssembly callee function,
 * keyed by `funcIndex` and pinned by the callee body's SHA-256 and timing-model digests.
 */
export type WasmCalleeSideChannelSummary = {
  funcIndex: number;
  /** `"sha256:..."` of the callee's transitive direct-call closure (type signatures + code bodies). */
  bodySha256: string;
  /** Optional explicit transitive-closure digest alias (checked against the same closure hash when set). */
  closureSha256?: string;
  model: WasmCtModelId;
  latencyTableSha256: string;
  transferTablesSha256: string;
  /** Verified callee specification carrying param/return/output/erase classifications. */
  spec: RoutineSpec;
  /** Optional proof hints used when verifying the callee (for reordered bindings). */
  hints?: ProofHints | null;
  constantTime: boolean;
  secretErasure: SecretErasureStatus;
  declassified: readonly DeclassifiedEntry[];
  /** Optional transitive callee function indices used to enforce call-graph acyclicity. */
  callees?: readonly number[];
};

/** Optional interprocedural callee summaries for `verifySideChannelWasm*`. */
export type WasmSideChannelCallOptions = {
  calleeSummaries?: readonly WasmCalleeSideChannelSummary[];
};

export type SecretErasureStatus = "proved" | "pending" | "failed";

export type SideChannelReceipt = {
  checked: boolean;
  ok?: boolean;
  skipped_by_mode?: boolean;
  model?: CtModelId;
  assumed_cpu_feature?: string;
  doitm_list_revision?: string | null;
  cpu_timing_mode_attested?: false;
  host_jit_erasure_unverified?: boolean;
  latency_table_sha256?: string;
  transfer_tables_sha256?: string;
  constant_time?: boolean;
  secret_erasure?: SecretErasureStatus;
  declassified?: DeclassifiedEntry[];
  erased_regs_checked?: number;
  erased_stack_bytes?: number;
  erased_memory_spans?: number;
};
