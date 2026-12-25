/**
 * Canonical foreign-binary symbol subject and domain-separated identity digest.
 *
 * One `ForeignSymbolSubject` flows across static verification, contract inference,
 * proving, host re-verification, receipts, and versioned foreign coverage maps so
 * verification assumptions never drift between consumers.
 *
 * Uses zero `BigInt` and erasable TypeScript so Node 24 and `scriptc --strict` agree.
 */
import { createHash } from "node:crypto";

export const FOREIGN_SUBJECT_SCHEMA = "zerolang-foreign-subject-v1";

export type ForeignTargetId = "linux-x86_64" | "linux-aarch64";
export type ForeignElfType = "ET_EXEC" | "ET_DYN";

export type ForeignSymbolRange = {
  symbol: string;
  vaddr: number;
  file_offset: number;
  size: number;
};

export type ForeignRoRegionDigest = {
  va: number;
  size: number;
  sha256: string;
};

export type ForeignCalleeRef = {
  target_va: number;
  symbol: string | null;
  contract_sha256: string;
};

export type ForeignSymbolSubjectInput = {
  elf_sha256: string;
  target: ForeignTargetId;
  elf_type: ForeignElfType;
  selected_ranges: readonly ForeignSymbolRange[];
  profile_id: string;
  abi_id: string;
  signature_id: string | null;
  caller_stack_bytes: number;
  contract_sha256: string | null;
  ro_regions: readonly ForeignRoRegionDigest[];
  reloc_audit_digest: string;
  verified_callees: readonly ForeignCalleeRef[];
  proof_receipt_sha256?: string | null;
  spec_sha256?: string | null;
};

export type ForeignSymbolSubject = {
  schema: "zerolang-foreign-subject-v1";
  elf_sha256: string;
  target: ForeignTargetId;
  elf_type: ForeignElfType;
  selected_ranges: ForeignSymbolRange[];
  profile_id: string;
  abi_id: string;
  signature_id: string | null;
  caller_stack_bytes: number;
  contract_sha256: string | null;
  ro_regions: ForeignRoRegionDigest[];
  reloc_audit_digest: string;
  verified_callees: ForeignCalleeRef[];
  proof_receipt_sha256: string | null;
  spec_sha256: string | null;
  verification_subject_digest: string;
};

export type ElfSymbolProvenance = {
  elf_sha256: string;
  target: ForeignTargetId;
  elf_type: ForeignElfType;
  symbol: string;
  vaddr: number;
  file_offset: number;
  size: number;
  code_sha256: string;
  checked_reloc_count: number;
  reloc_audit_digest: string;
  ro_region_count: number;
  abi_id: string;
  signature_id: string | null;
  caller_stack_bytes: number;
  verification_subject_digest: string;
};

export function sha256BytesHex(bytes: readonly number[] | Uint8Array): string {
  const buf = bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes);
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

export function sha256TextHex(text: string): string {
  return "sha256:" + createHash("sha256").update(text, "utf8").digest("hex");
}

function cmpStr(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function canonicalRanges(ranges: readonly ForeignSymbolRange[]): ForeignSymbolRange[] {
  const out: ForeignSymbolRange[] = [];
  for (let i = 0; i < ranges.length; i++) {
    const r = ranges[i] as ForeignSymbolRange;
    out.push({
      symbol: r.symbol,
      vaddr: r.vaddr,
      file_offset: r.file_offset,
      size: r.size,
    });
  }
  out.sort((a, b) => {
    if (a.vaddr !== b.vaddr) return a.vaddr - b.vaddr;
    if (a.file_offset !== b.file_offset) return a.file_offset - b.file_offset;
    if (a.size !== b.size) return a.size - b.size;
    return cmpStr(a.symbol, b.symbol);
  });
  return out;
}

function canonicalRoRegions(regions: readonly ForeignRoRegionDigest[]): ForeignRoRegionDigest[] {
  const out: ForeignRoRegionDigest[] = [];
  for (let i = 0; i < regions.length; i++) {
    const r = regions[i] as ForeignRoRegionDigest;
    out.push({ va: r.va, size: r.size, sha256: r.sha256 });
  }
  out.sort((a, b) => {
    if (a.va !== b.va) return a.va - b.va;
    if (a.size !== b.size) return a.size - b.size;
    return cmpStr(a.sha256, b.sha256);
  });
  return out;
}

function canonicalCallees(callees: readonly ForeignCalleeRef[]): ForeignCalleeRef[] {
  const out: ForeignCalleeRef[] = [];
  for (let i = 0; i < callees.length; i++) {
    const c = callees[i] as ForeignCalleeRef;
    out.push({
      target_va: c.target_va,
      symbol: c.symbol,
      contract_sha256: c.contract_sha256,
    });
  }
  out.sort((a, b) => {
    if (a.target_va !== b.target_va) return a.target_va - b.target_va;
    if (a.symbol !== b.symbol) return cmpStr(a.symbol ?? "", b.symbol ?? "");
    return cmpStr(a.contract_sha256, b.contract_sha256);
  });
  return out;
}

/** Builds a canonical `ForeignSymbolSubject` with a domain-separated SHA-256 identity digest. */
export function buildForeignSymbolSubject(input: ForeignSymbolSubjectInput): ForeignSymbolSubject {
  const selected_ranges = canonicalRanges(input.selected_ranges);
  const ro_regions = canonicalRoRegions(input.ro_regions);
  const verified_callees = canonicalCallees(input.verified_callees);
  const proof_receipt_sha256 = input.proof_receipt_sha256 ?? null;
  const spec_sha256 = input.spec_sha256 ?? null;

  const hash = createHash("sha256");
  hash.update(FOREIGN_SUBJECT_SCHEMA + "\n");
  hash.update(
    JSON.stringify({
      schema: FOREIGN_SUBJECT_SCHEMA,
      elf_sha256: input.elf_sha256,
      target: input.target,
      elf_type: input.elf_type,
      selected_ranges,
      profile_id: input.profile_id,
      abi_id: input.abi_id,
      signature_id: input.signature_id,
      caller_stack_bytes: input.caller_stack_bytes,
      contract_sha256: input.contract_sha256,
      ro_regions,
      reloc_audit_digest: input.reloc_audit_digest,
      verified_callees,
      proof_receipt_sha256,
      spec_sha256,
    }),
  );
  const verification_subject_digest = "sha256:" + hash.digest("hex");

  return {
    schema: FOREIGN_SUBJECT_SCHEMA,
    elf_sha256: input.elf_sha256,
    target: input.target,
    elf_type: input.elf_type,
    selected_ranges,
    profile_id: input.profile_id,
    abi_id: input.abi_id,
    signature_id: input.signature_id,
    caller_stack_bytes: input.caller_stack_bytes,
    contract_sha256: input.contract_sha256,
    ro_regions,
    reloc_audit_digest: input.reloc_audit_digest,
    verified_callees,
    proof_receipt_sha256,
    spec_sha256,
    verification_subject_digest,
  };
}
