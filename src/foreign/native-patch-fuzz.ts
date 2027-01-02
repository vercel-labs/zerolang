/**
 * Preregistered Differential Fuzz Gate (`zero native-patch-fuzz`) for native ELF64 patches.
 *
 * Executes both the original symbol's code bytes (`unverified: true` in isolated `guest-exec` /
 * AArch64 emulator) and the verified replacement code bytes on identical deterministic inputs
 * placed strictly according to the manifest's ABI (`sysv`, `aapcs64`, `go-internal` on arm64,
 * `zerolang-leaf-v1`) and argument contract (`opaque-ints`, `buf-len-to-u64`, `string-to-u64`,
 * `bytes-slice-to-u64` full `ptr/len/cap` triple):
 *   - Conventions the runner cannot faithfully populate (e.g. `go-abi0` stack args, or x86-64
 *     `go-internal` requiring `rbx`) fail closed (`fuzz-unsupported-convention`).
 *   - Default preregistered floor: `>= 1,000,000` differential executions (`--cases < 1,000,000`
 *     requires explicit `--allow-reduced-cases` and is NEVER sealed for `"differential-tested"`).
 *   - Strict `0` mismatch threshold: any single difference immediately shrinks/minimizes to a
 *     minimal counterexample and fails closed (`fuzz-mismatch`).
 *   - Strict `100%` replacement basic-block coverage via `buildCfg` + adaptive `guest-exec --coverage` /
 *     `Arm64CoverageSink` (stays armed past case 127 whenever any CFG block remains uncovered).
 *   - Passing preregistered runs are sealed with the evaluator's HMAC-SHA256 key (`openEvaluatorKey`),
 *     binding `abi` and `arg_contract_kind` into `evidence_sha256`.
 *
 * Pure erasable TypeScript with zero `BigInt` and zero imports from `src/experimental/`.
 */
import { archById, type ArchDescriptor } from "../arch/descriptor.ts";
import { decodeForArch, defaultProfileForArch } from "../arch/dispatch.ts";
import type { Arm64CoverageSink } from "../arm64/emu/index.ts";
import { createRng, nextBelow, nextUint, type Rng } from "../fuzz/inputs.ts";
import {
  DEFAULT_LIMITS,
  guestBinaryExists,
  runGuest,
  shouldUseArm64LeafEmu,
  type RunReply,
} from "../host/guest-exec.ts";
import { openEvaluatorKey } from "../receipt/key.ts";
import { buildCfg } from "../verify/cfg.ts";
import { profileById } from "../verify/index.ts";
import { arm64ProfileById } from "../verify/isa-arm64.ts";
import type { LeafProfile } from "../verify/isa-profile.ts";
import { foreignAbiSpecFor, isForeignAbiId, isGuestExecForeignSignature, type ForeignAbiSpec } from "./abi.ts";
import {
  buildSymbolSubjectAndProvenance,
  parseForeignElf,
  resolveElfSymbol,
  type ElfSymbolEntry,
  type LoadSegment,
  type ParsedForeignElf,
} from "./elf-symbols.ts";
import { verifyFramelessLeafReplacement } from "./native-patch-check.ts";
import {
  validateClobberAssumption,
  validateStructBounds,
} from "./patch-contract.ts";
import { sha256TextHex } from "./subject.ts";
import {
  MAX_DIFF_FUZZ_CASES,
  NATIVE_PATCH_FUZZ_SCHEMA,
  PREREGISTERED_DIFF_FUZZ_MIN_CASES,
  computeCodeSpliceSha256,
  computeFuzzEvidenceSha256,
  sealEvidenceDigest,
  type NativePatchFuzzCounterexample,
  type NativePatchFuzzEvidence,
} from "./native-patch-evidence.ts";
import {
  bytesToHexLower,
  computeArgContractSha256,
  computeExpectedOutputDigest,
  computeExtraContractsSha256,
  formatHexVa,
  hashBinaryBytes,
  hexToBytesStrict,
  parseHexVa,
  validateArgContract,
  type NativePatchManifest,
  type NativePatchSplice,
} from "./native-patch-manifest.ts";

const BATCH_CALLS_MAX = 64;
const FUZZ_PAGE_SIZE = 4096;
const MAX_FUZZ_CODE_BUF_BYTES = 65536;
const MAX_FUZZ_RO_REGIONS = 8;
const MAX_FUZZ_RO_TOTAL_BYTES = 16 * 1024 * 1024;

type FuzzElfMappedData = {
  readonly codeVa: number;
  readonly codePrefix: Uint8Array | undefined;
  readonly origCodeBuf: Uint8Array;
  readonly newCodeBuf: Uint8Array;
  readonly roRegions: readonly { readonly va: number; readonly bytes: Uint8Array }[];
};

function rangesOverlap(aLo: number, aHi: number, bLo: number, bHi: number): boolean {
  return aLo < bHi && bLo < aHi;
}

function mergeByteSpans(
  spans: readonly { readonly lo: number; readonly hi: number }[],
): { readonly lo: number; readonly hi: number }[] {
  if (spans.length <= 1) return spans.slice();
  const sorted = spans.slice().sort((a, b) => (a.lo !== b.lo ? a.lo - b.lo : a.hi - b.hi));
  const out: { lo: number; hi: number }[] = [{ lo: sorted[0]!.lo, hi: sorted[0]!.hi }];
  for (let i = 1; i < sorted.length; i++) {
    const cur = sorted[i]!;
    const last = out[out.length - 1]!;
    if (cur.lo <= last.hi) {
      if (cur.hi > last.hi) last.hi = cur.hi;
    } else {
      out.push({ lo: cur.lo, hi: cur.hi });
    }
  }
  return out;
}

function linuxMappedStartVa(seg: LoadSegment): number {
  const segPageLo = Math.floor(seg.vaddr / FUZZ_PAGE_SIZE) * FUZZ_PAGE_SIZE;
  const pageDelta = seg.vaddr - segPageLo;
  if (
    pageDelta > 0 &&
    seg.fileOffset >= pageDelta &&
    (seg.fileOffset % FUZZ_PAGE_SIZE) === pageDelta
  ) {
    return segPageLo;
  }
  return seg.vaddr;
}

function buildFuzzMappedElfData(
  elfBytes: Uint8Array,
  parsed: ParsedForeignElf,
  arch: ArchDescriptor,
  symbolVaddr: number,
  symbolSize: number,
  origBytes: readonly number[],
  newPaddedBytes: readonly number[],
  newCodeArr: readonly number[],
):
  | { readonly ok: true; readonly data: FuzzElfMappedData }
  | { readonly ok: false; readonly code: string; readonly message: string } {
  const symEnd = symbolVaddr + symbolSize;
  let execSeg: LoadSegment | null = null;
  for (let i = 0; i < parsed.loadSegments.length; i++) {
    const seg = parsed.loadSegments[i] as LoadSegment;
    if ((seg.flags & 1) === 0 || seg.fileSize <= 0) continue;
    if (symbolVaddr >= seg.vaddr && symEnd <= seg.vaddr + seg.fileSize) {
      execSeg = seg;
      break;
    }
  }
  if (execSeg === null) {
    return {
      ok: false,
      code: "fuzz-unmapped-elf-data",
      message: `symbol at ${formatHexVa(symbolVaddr)} is not backed by an executable PT_LOAD segment`,
    };
  }

  const codePageLo = Math.floor(symbolVaddr / FUZZ_PAGE_SIZE) * FUZZ_PAGE_SIZE;
  const codePageHi = Math.ceil(symEnd / FUZZ_PAGE_SIZE) * FUZZ_PAGE_SIZE;

  // Refuse if a writable PT_LOAD segment shares the code page `[codePageLo, codePageHi)`.
  for (let i = 0; i < parsed.loadSegments.length; i++) {
    const seg = parsed.loadSegments[i] as LoadSegment;
    if ((seg.flags & 2) !== 0 && rangesOverlap(codePageLo, codePageHi, seg.vaddr, seg.vaddr + Math.max(seg.memSize, seg.fileSize))) {
      return {
        ok: false,
        code: "fuzz-unmapped-elf-data",
        message: `writable PT_LOAD segment overlaps code page ${formatHexVa(codePageLo)}..${formatHexVa(codePageHi)}`,
      };
    }
  }

  // Restore ALL readable, non-writable ELF bytes preceding the symbol on `[codePageLo, symbolVaddr)`
  // (including real file bytes Linux maps from the page start before an unaligned `p_vaddr`)
  // so pointer arithmetic backwards into earlier code-page bytes reads the real ELF image rather
  // than synthetic zero/trap padding!
  const prefixLen = symbolVaddr - codePageLo;
  let codePrefix: Uint8Array | undefined = undefined;
  const codePageRestoredSpans: { readonly lo: number; readonly hi: number }[] = [];
  let hasUnrestoredCodePagePrefix = false;
  if (prefixLen > 0) {
    const pfxBuf = new Uint8Array(prefixLen);
    const pfxCovered: { readonly lo: number; readonly hi: number }[] = [];
    for (let i = 0; i < parsed.loadSegments.length; i++) {
      const seg = parsed.loadSegments[i] as LoadSegment;
      if ((seg.flags & 4) === 0 || (seg.flags & 2) !== 0 || seg.fileSize <= 0) continue;
      const lo = Math.max(codePageLo, linuxMappedStartVa(seg));
      const hi = Math.min(symbolVaddr, seg.vaddr + seg.fileSize);
      if (hi <= lo) continue;
      const foff = seg.fileOffset + (lo - seg.vaddr);
      if (foff < 0 || foff + (hi - lo) > elfBytes.length) {
        return {
          ok: false,
          code: "fuzz-unmapped-elf-data",
          message: "preceding code-page ELF bytes extend past EOF",
        };
      }
      for (let ri = 0; ri < parsed.relocIntervals.length; ri++) {
        const r = parsed.relocIntervals[ri]!;
        if (rangesOverlap(lo, hi, r.lo, r.hi)) {
          return {
            ok: false,
            code: "fuzz-unmapped-elf-data",
            message: `dynamic relocation at ${formatHexVa(r.lo)} overlaps preceding code-page ELF data`,
          };
        }
      }
      pfxBuf.set(elfBytes.subarray(foff, foff + (hi - lo)), lo - codePageLo);
      pfxCovered.push({ lo, hi });
      codePageRestoredSpans.push({ lo, hi });
    }
    const mergedPfx = mergeByteSpans(pfxCovered);
    if (mergedPfx.length !== 1 || mergedPfx[0]!.lo !== codePageLo || mergedPfx[0]!.hi !== symbolVaddr) {
      hasUnrestoredCodePagePrefix = true;
    }
    codePrefix = pfxBuf;
  }

  // Include ALL adjacent read-only ELF bytes immediately following the symbol on the same code page
  // (e.g. literal pools, jump tables, adjacent `.rodata` merged into RX) so PC-relative loads read
  // the real ELF image bytes rather than zero/trap padding!
  let tailEndVa = Math.min(codePageHi, execSeg.vaddr + execSeg.fileSize);
  const tailChunks: { readonly lo: number; readonly hi: number; readonly foff: number }[] = [];
  for (let i = 0; i < parsed.loadSegments.length; i++) {
    const seg = parsed.loadSegments[i] as LoadSegment;
    if ((seg.flags & 4) === 0 || (seg.flags & 2) !== 0 || seg.fileSize <= 0) continue;
    const lo = Math.max(symEnd, linuxMappedStartVa(seg));
    const hi = Math.min(codePageHi, seg.vaddr + seg.fileSize);
    if (hi <= lo) continue;
    const foff = seg.fileOffset + (lo - seg.vaddr);
    if (foff < 0 || foff + (hi - lo) > elfBytes.length) {
      return {
        ok: false,
        code: "fuzz-unmapped-elf-data",
        message: "adjacent code-page ELF bytes extend past EOF",
      };
    }
    if (hi > tailEndVa) tailEndVa = hi;
    tailChunks.push({ lo, hi, foff });
    codePageRestoredSpans.push({ lo, hi });
  }
  const tailLen = Math.max(0, tailEndVa - symEnd);
  const totalCodeBufLen = symbolSize + tailLen;
  if (totalCodeBufLen > MAX_FUZZ_CODE_BUF_BYTES) {
    return {
      ok: false,
      code: "fuzz-unmapped-elf-data",
      message: `symbol plus adjacent code-page ELF data (${String(totalCodeBufLen)} bytes) exceeds ${String(MAX_FUZZ_CODE_BUF_BYTES)}-byte guest code limit`,
    };
  }
  for (let i = 0; i < parsed.relocIntervals.length; i++) {
    const r = parsed.relocIntervals[i]!;
    if (rangesOverlap(symbolVaddr, tailEndVa, r.lo, r.hi)) {
      return {
        ok: false,
        code: "fuzz-unmapped-elf-data",
        message: `dynamic relocation at ${formatHexVa(r.lo)} overlaps symbol or adjacent code-page data`,
      };
    }
  }

  const origCodeBuf = new Uint8Array(totalCodeBufLen);
  for (let i = 0; i < origBytes.length && i < symbolSize; i++) origCodeBuf[i] = origBytes[i]! & 0xff;
  for (let i = 0; i < tailChunks.length; i++) {
    const tc = tailChunks[i]!;
    origCodeBuf.set(elfBytes.subarray(tc.foff, tc.foff + (tc.hi - tc.lo)), tc.lo - symbolVaddr);
  }

  const newCodeBuf = new Uint8Array(totalCodeBufLen);
  for (let i = 0; i < newPaddedBytes.length && i < symbolSize; i++) newCodeBuf[i] = newPaddedBytes[i]! & 0xff;
  for (let i = 0; i < tailChunks.length; i++) {
    const tc = tailChunks[i]!;
    newCodeBuf.set(elfBytes.subarray(tc.foff, tc.foff + (tc.hi - tc.lo)), tc.lo - symbolVaddr);
  }
  codePageRestoredSpans.push({ lo: symbolVaddr, hi: symEnd });

  // Collect ALL non-writable PT_LOAD pages outside `[codePageLo, codePageHi)` so PC-relative reads
  // into `.rodata` or other read-only/executable ELF pages see the true ELF bytes!
  type RawChunk = { readonly va: number; readonly fileOff: number; readonly size: number };
  const rawChunks: RawChunk[] = [];
  const pushClippedChunk = (vaStart: number, vaEnd: number, seg: LoadSegment): void => {
    if (vaEnd <= vaStart) return;
    // Align chunk boundaries away from `[codePageLo, codePageHi)` so no page overlaps the code page.
    if (vaEnd <= codePageLo || vaStart >= codePageHi) {
      const foff = seg.fileOffset + (vaStart - seg.vaddr);
      if (foff >= 0 && foff + (vaEnd - vaStart) <= elfBytes.length) {
        rawChunks.push({ va: vaStart, fileOff: foff, size: vaEnd - vaStart });
      }
      return;
    }
    if (vaStart < codePageLo) {
      pushClippedChunk(vaStart, codePageLo, seg);
    }
    if (vaEnd > codePageHi) {
      pushClippedChunk(codePageHi, vaEnd, seg);
    }
  };

  for (let i = 0; i < parsed.loadSegments.length; i++) {
    const seg = parsed.loadSegments[i] as LoadSegment;
    // Only map readable, non-writable (`PF_W === 0`) PT_LOAD segments.
    if ((seg.flags & 4) === 0 || (seg.flags & 2) !== 0 || seg.fileSize <= 0) continue;
    pushClippedChunk(linuxMappedStartVa(seg), seg.vaddr + seg.fileSize, seg);
  }
  rawChunks.sort((a, b) => a.va - b.va);

  const roRegions: { readonly va: number; readonly bytes: Uint8Array }[] = [];
  const rawMappedRoSpans: { readonly lo: number; readonly hi: number }[] = codePageRestoredSpans.slice();
  let totalRoBytes = 0;
  let roRegionsOverflowed = false;
  let skippedRelocatedRo = false;

  // Group page-adjacent/overlapping read-only chunks into disjoint page-aligned regions (guest-exec
  // requires disjoint page ranges across `--rodata` flags).
  let ci = 0;
  while (ci < rawChunks.length) {
    const first = rawChunks[ci]!;
    let grpLo = first.va;
    let grpHi = first.va + first.size;
    let grpPageHi = Math.ceil(grpHi / FUZZ_PAGE_SIZE) * FUZZ_PAGE_SIZE;
    const grp: RawChunk[] = [first];
    ci++;
    while (ci < rawChunks.length) {
      const nxt = rawChunks[ci]!;
      const nxtPageLo = Math.floor(nxt.va / FUZZ_PAGE_SIZE) * FUZZ_PAGE_SIZE;
      if (nxtPageLo < grpPageHi && nxt.va + nxt.size - grpLo <= MAX_FUZZ_RO_TOTAL_BYTES) {
        grp.push(nxt);
        if (nxt.va + nxt.size > grpHi) {
          grpHi = nxt.va + nxt.size;
          grpPageHi = Math.ceil(grpHi / FUZZ_PAGE_SIZE) * FUZZ_PAGE_SIZE;
        }
        ci++;
      } else {
        break;
      }
    }
    let hasReloc = false;
    for (let ri = 0; ri < parsed.relocIntervals.length; ri++) {
      const rel = parsed.relocIntervals[ri]!;
      if (rangesOverlap(grpLo, grpHi, rel.lo, rel.hi)) {
        hasReloc = true;
        break;
      }
    }
    if (hasReloc) {
      skippedRelocatedRo = true;
      continue;
    }
    const spanLen = grpHi - grpLo;
    if (roRegions.length >= MAX_FUZZ_RO_REGIONS || totalRoBytes + spanLen > MAX_FUZZ_RO_TOTAL_BYTES) {
      roRegionsOverflowed = true;
      continue;
    }
    // Also verify the whole VA window [minPage, maxPage) stays within guest-exec's 96 MiB span window.
    const minSpan = Math.min(codePageLo, Math.floor(grpLo / FUZZ_PAGE_SIZE) * FUZZ_PAGE_SIZE);
    const maxSpan = Math.max(codePageHi, Math.ceil(grpHi / FUZZ_PAGE_SIZE) * FUZZ_PAGE_SIZE);
    if (maxSpan - minSpan > 0x05000000) {
      roRegionsOverflowed = true;
      continue;
    }
    let buf: Uint8Array;
    if (grp.length === 1) {
      buf = elfBytes.subarray(first.fileOff, first.fileOff + first.size);
    } else {
      buf = new Uint8Array(spanLen);
      for (let g = 0; g < grp.length; g++) {
        const c = grp[g]!;
        buf.set(elfBytes.subarray(c.fileOff, c.fileOff + c.size), c.va - grpLo);
      }
    }
    roRegions.push({ va: grpLo, bytes: buf });
    rawMappedRoSpans.push({ lo: grpLo, hi: grpHi });
    totalRoBytes += spanLen;
  }

  const mappedRoSpans = mergeByteSpans(rawMappedRoSpans);

  const isVaFullyMappedReadOnly = (lo: number, hi: number): boolean => {
    for (let i = 0; i < mappedRoSpans.length; i++) {
      const sp = mappedRoSpans[i]!;
      if (lo >= sp.lo && hi <= sp.hi) return true;
    }
    return false;
  };
  const isPageFullyMappedReadOnly = (pageLo: number): boolean => {
    const pageHi = pageLo + FUZZ_PAGE_SIZE;
    // Refuse if this page overlaps an unrestored pre-symbol prefix `[codePageLo, symbolVaddr)` or any writable/relocated segment.
    if (hasUnrestoredCodePagePrefix && rangesOverlap(pageLo, pageHi, codePageLo, symbolVaddr)) return false;
    for (let i = 0; i < parsed.loadSegments.length; i++) {
      const seg = parsed.loadSegments[i] as LoadSegment;
      if ((seg.flags & 2) !== 0 && rangesOverlap(pageLo, pageHi, seg.vaddr, seg.vaddr + Math.max(seg.memSize, seg.fileSize))) {
        return false;
      }
    }
    for (let i = 0; i < parsed.relocIntervals.length; i++) {
      const rel = parsed.relocIntervals[i]!;
      if (rangesOverlap(pageLo, pageHi, rel.lo, rel.hi)) return false;
    }
    for (let i = 0; i < mappedRoSpans.length; i++) {
      const sp = mappedRoSpans[i]!;
      if (rangesOverlap(pageLo, pageHi, sp.lo, sp.hi)) return true;
    }
    return false;
  };

  // Audit every decoded instruction in BOTH `orig` and `new` so NO PC-relative read can silently
  // land in unrestored pre-symbol code-page bytes (`[codePageLo, symbolVaddr)`), writable `.data`/`.bss`,
  // relocated slots, or omitted ELF regions!
  const checkCodePcRel = (
    label: string,
    codeArr: readonly number[],
  ): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly message: string } => {
    const dec = decodeForArch(arch, codeArr, symbolSize);
    if (dec.ok === false) {
      // If `orig` has an undecodable instruction AND there is unmapped ELF data that could be read
      // (unrestored pre-symbol bytes on code page, skipped relocated/overflowed RO, or writable segments), fail closed!
      if (hasUnrestoredCodePagePrefix || roRegionsOverflowed || skippedRelocatedRo) {
        return {
          ok: false,
          code: "fuzz-unmapped-elf-data",
          message: `${label} failed decode (${dec.code}) while adjacent or read-only ELF data could not be completely mapped; refusing fail-closed`,
        };
      }
      return { ok: true };
    }
    for (let i = 0; i < dec.insns.length; i++) {
      const ins = dec.insns[i]!;
      if (arch.id === "linux-x86_64") {
        for (let m = 0; m < ins.memAccess.length; m++) {
          const ma = ins.memAccess[m]!;
          if (ma.ripRelative !== true) continue;
          const targetLo = symbolVaddr + ins.offset + ins.length + ma.disp;
          const width = Math.max(1, ma.width || 1);
          const targetHi = targetLo + width;
          if (!isVaFullyMappedReadOnly(targetLo, targetHi)) {
            return {
              ok: false,
              code: "fuzz-unmapped-elf-data",
              message: `${label} instruction "${ins.opName}" at +${String(ins.offset)} references RIP-relative address ${formatHexVa(targetLo)} outside mapped relocation-free read-only ELF data`,
            };
          }
        }
      } else {
        const op = ins.opName.toLowerCase();
        if (op === "adrp" && ins.immediate !== null) {
          const pcPage = Math.floor((symbolVaddr + ins.offset) / FUZZ_PAGE_SIZE) * FUZZ_PAGE_SIZE;
          const targetPage = pcPage + ins.immediate;
          if (!isPageFullyMappedReadOnly(targetPage)) {
            return {
              ok: false,
              code: "fuzz-unmapped-elf-data",
              message: `${label} instruction "adrp" at +${String(ins.offset)} targets page ${formatHexVa(targetPage)} which is not fully mapped as relocation-free read-only ELF data`,
            };
          }
        } else if ((op === "adr" || ((op === "ldr" || op === "ldrsw" || op === "prfm") && ins.memAccess.length === 1 && ins.memAccess[0]!.ripRelative === true)) && ins.immediate !== null) {
          const targetLo = symbolVaddr + ins.offset + ins.immediate;
          const width = ins.memAccess.length === 1 ? Math.max(1, ins.memAccess[0]!.width || 4) : 1;
          if (!isVaFullyMappedReadOnly(targetLo, targetLo + width)) {
            return {
              ok: false,
              code: "fuzz-unmapped-elf-data",
              message: `${label} PC-relative instruction "${ins.opName}" at +${String(ins.offset)} targets ${formatHexVa(targetLo)} outside mapped relocation-free read-only ELF data`,
            };
          }
        }
      }
    }
    return { ok: true };
  };

  const origPcRel = checkCodePcRel("original symbol", origBytes);
  if (origPcRel.ok === false) return origPcRel;
  const newPcRel = checkCodePcRel("replacement", newCodeArr);
  if (newPcRel.ok === false) return newPcRel;

  return {
    ok: true,
    data: {
      codeVa: symbolVaddr,
      codePrefix,
      origCodeBuf,
      newCodeBuf,
      roRegions,
    },
  };
}
const MAX_SHRINK_STEPS = 48;

/** Entry registers supported by Linux x86-64 `guest-exec --regs` (`native/guest-arch-x64.h`). */
const X64_SUPPORTED_ENTRY_REGS: ReadonlySet<string> = new Set([
  "rdi", "rsi", "rdx", "rcx", "r8", "r9", "rax", "r10", "r11",
]);

/** Entry registers supported by AArch64 emulator (`x0..x15`, covering AAPCS64 and Go ABIInternal). */
const ARM64_SUPPORTED_ENTRY_REGS: ReadonlySet<string> = new Set([
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
  "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
]);

export type NativePatchFuzzOptions = {
  seed: number;
  cases?: number;
  allowReducedCases?: boolean;
  maxInputBytes?: number;
  requireNamespaces?: boolean;
};

type ScalarCase = {
  regNames: readonly string[];
  his: number[];
  los: number[];
  regs: Record<string, string>;
};

type BufferCase = {
  buf: Uint8Array;
  cap: number;
  regs: Record<string, string>;
};

function resolveProfileForArch(arch: ArchDescriptor, profileId: string): LeafProfile | null {
  if (arch.id === "linux-aarch64") return arm64ProfileById(profileId);
  return profileById(profileId);
}

function stripTrailingTrapPadding(arch: ArchDescriptor, bytes: readonly number[]): number[] {
  let end = bytes.length;
  if (arch.id === "linux-aarch64") {
    while (
      end >= 4 &&
      bytes[end - 4] === 0x00 &&
      bytes[end - 3] === 0x00 &&
      bytes[end - 2] === 0x20 &&
      bytes[end - 1] === 0xd4
    ) {
      end -= 4;
    }
  } else {
    while (end > 0 && bytes[end - 1] === 0xcc) {
      end -= 1;
    }
  }
  const out: number[] = [];
  for (let i = 0; i < end; i++) out.push(bytes[i] as number);
  return out;
}

function hex32(u: number): string {
  return (u >>> 0).toString(16).padStart(8, "0");
}

function hex64(hi: number, lo: number): string {
  const h = hi >>> 0;
  const l = lo >>> 0;
  if (h === 0) return "0x" + l.toString(16);
  return "0x" + h.toString(16) + hex32(l);
}

function buildRegMapFromWords(regNames: readonly string[], his: readonly number[], los: readonly number[]): Record<string, string> {
  const regs: Record<string, string> = {};
  for (let i = 0; i < regNames.length; i++) {
    regs[regNames[i] as string] = hex64(his[i] as number, los[i] as number);
  }
  return regs;
}

const SCALAR_BOUNDARY_PAIRS: readonly (readonly [number, number])[] = [
  [0, 0],
  [0, 1],
  [0, 2],
  [0, 3],
  [0, 7],
  [0, 8],
  [0, 15],
  [0, 16],
  [0, 31],
  [0, 32],
  [0, 63],
  [0, 64],
  [0, 127],
  [0, 128],
  [0, 255],
  [0, 256],
  [0, 0xffff],
  [0, 0x7fffffff],
  [0, 0x80000000],
  [0, 0xffffffff],
  [1, 0],
  [0x7fffffff, 0xffffffff],
  [0x80000000, 0],
  [0xffffffff, 0xffffffff],
];

const SLICE_CAP_DELTAS: readonly number[] = [0, 1, 7, 16, 64, 4096];

function nextScalarCase(regNames: readonly string[], idx: number, rng: Rng): ScalarCase {
  const n = regNames.length;
  const his: number[] = [];
  const los: number[] = [];
  if (idx < SCALAR_BOUNDARY_PAIRS.length) {
    const p = SCALAR_BOUNDARY_PAIRS[idx]!;
    his.push(p[0]);
    los.push(p[1]);
    for (let r = 1; r < n; r++) {
      his.push(0);
      los.push(((idx + r * 31) ^ (r * 0x55)) >>> 0);
    }
  } else {
    const bucket = nextBelow(rng, 4);
    for (let r = 0; r < n; r++) {
      if (bucket === 0) {
        his.push(0);
        los.push(nextBelow(rng, 256));
      } else if (bucket === 1) {
        his.push(0);
        los.push(nextUint(rng));
      } else {
        his.push(nextUint(rng));
        los.push(nextUint(rng));
      }
    }
  }
  return {
    regNames,
    his,
    los,
    regs: buildRegMapFromWords(regNames, his, los),
  };
}

function buildBufferRegs(
  abiSpec: ForeignAbiSpec,
  len: number,
  cap: number | null,
): Record<string, string> {
  const regs: Record<string, string> = {};
  regs[abiSpec.argRegs[0] as string] = "input+0";
  regs[abiSpec.argRegs[1] as string] = hex64(0, len);
  if (cap !== null && abiSpec.argRegs.length >= 3) {
    regs[abiSpec.argRegs[2] as string] = hex64(0, cap);
  }
  return regs;
}

function nextBufferCase(
  abiSpec: ForeignAbiSpec,
  isSlice: boolean,
  idx: number,
  rng: Rng,
  maxBytes: number,
): BufferCase {
  let buf: Uint8Array;
  if (idx === 0) buf = new Uint8Array(0);
  else if (idx === 1) buf = new Uint8Array([0x00]);
  else if (idx === 2) buf = new Uint8Array([0x01]);
  else if (idx === 3) buf = new Uint8Array([0x7f]);
  else if (idx === 4) buf = new Uint8Array([0x80]);
  else if (idx === 5) buf = new Uint8Array([0xff]);
  else if (idx < 38) {
    const len = Math.min(idx - 5, maxBytes);
    buf = new Uint8Array(len);
    for (let i = 0; i < len; i++) buf[i] = (i * 13 + idx) & 0xff;
  } else {
    const len = nextBelow(rng, maxBytes + 1);
    buf = new Uint8Array(len);
    for (let i = 0; i < len; i++) buf[i] = nextUint(rng) & 0xff;
  }

  let cap = buf.length;
  if (isSlice) {
    if (idx < SLICE_CAP_DELTAS.length) {
      cap = buf.length + (SLICE_CAP_DELTAS[idx] as number);
    } else {
      const bucket = nextBelow(rng, 3);
      const delta =
        bucket === 0
          ? 0
          : bucket === 1
            ? nextBelow(rng, 65)
            : nextBelow(rng, 65_536);
      cap = buf.length + delta;
    }
  }
  return {
    buf,
    cap,
    regs: buildBufferRegs(abiSpec, buf.length, isSlice ? cap : null),
  };
}

function makeArm64CoverageSink(): { sink: Arm64CoverageSink; hits: Set<number> } {
  const hits = new Set<number>();
  const sink: Arm64CoverageSink = {
    onEntry(offset: number): void {
      hits.add(offset);
    },
    onInsn(offset: number): void {
      hits.add(offset);
    },
    onBranch(_offset: number, _taken: boolean): void {
      // Basic-block coverage is computed from executed instruction offsets against CFG block entries.
    },
  };
  return { sink, hits };
}

function allBlocksCovered(blockEntryOffsets: readonly number[], hitOffsets: ReadonlySet<number>): boolean {
  for (let i = 0; i < blockEntryOffsets.length; i++) {
    if (!hitOffsets.has(blockEntryOffsets[i] as number)) return false;
  }
  return blockEntryOffsets.length > 0;
}

type ObservedOutcome = {
  status: string;
  outcome: string;
  exit: number;
  signal: number | null;
  stdoutHex: string;
  stderrHex: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  result: string | null;
};

function extractObservedOutcome(r: RunReply, overrideResult?: string | null): ObservedOutcome {
  if (r.error !== "") {
    return {
      status: "error:" + r.error,
      outcome: "error",
      exit: -1,
      signal: null,
      stdoutHex: "",
      stderrHex: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      result: null,
    };
  }
  const run = r.run;
  const stdoutHex = run.stdout.toLowerCase();
  const stderrHex = run.stderr.toLowerCase();
  let base: string;
  if (run.fault !== null) {
    base = "fault:" + (run.signalName ?? String(run.signal ?? "fault"));
  } else if (run.outcome === "exited") {
    base = "exited:" + String(run.exit);
  } else if (run.outcome === "returned" && run.ok) {
    base = "returned";
  } else {
    const sigPart = run.signal !== null ? ":sig" + String(run.signal) : ":exit" + String(run.exit);
    base = "outcome:" + run.outcome + sigPart;
  }
  const ioParts: string[] = [];
  if (stdoutHex.length > 0 || run.stdoutTruncated) {
    ioParts.push("stdout=" + stdoutHex + (run.stdoutTruncated ? "+trunc" : ""));
  }
  if (stderrHex.length > 0 || run.stderrTruncated) {
    ioParts.push("stderr=" + stderrHex + (run.stderrTruncated ? "+trunc" : ""));
  }
  const status = ioParts.length > 0 ? base + ":" + ioParts.join(":") : base;
  const callList = run.calls;
  const defaultRes =
    callList !== undefined && callList !== null && callList.length > 0
      ? normalizeHexResult(callList[0])
      : normalizeHexResult(run.result);
  return {
    status,
    outcome: run.outcome,
    exit: run.exit,
    signal: run.signal,
    stdoutHex,
    stderrHex,
    stdoutTruncated: run.stdoutTruncated,
    stderrTruncated: run.stderrTruncated,
    result: overrideResult !== undefined ? overrideResult : defaultRes,
  };
}

function outcomesMatch(a: ObservedOutcome, b: ObservedOutcome): boolean {
  return (
    a.status === b.status &&
    a.outcome === b.outcome &&
    a.exit === b.exit &&
    a.signal === b.signal &&
    a.stdoutHex === b.stdoutHex &&
    a.stderrHex === b.stderrHex &&
    a.stdoutTruncated === b.stdoutTruncated &&
    a.stderrTruncated === b.stderrTruncated &&
    a.result === b.result
  );
}

function isCleanReturn(o: ObservedOutcome): boolean {
  return (
    o.outcome === "returned" &&
    o.signal === null &&
    o.status.startsWith("returned")
  );
}

function normalizeHexResult(raw: string | null | undefined): string | null {
  if (raw === null || raw === undefined) return null;
  return raw.toLowerCase();
}

function buildFuzzReport(fields: {
  ok: boolean;
  code: string;
  message: string;
  gate_passed: boolean;
  preregistered_gate_met: boolean;
  target: "linux-x86_64" | "linux-aarch64";
  abi: string;
  arg_contract_kind: string;
  target_symbol: string;
  target_vaddr: string;
  input_binary_sha256: string;
  expected_output_sha256: string;
  code_splice_sha256: string;
  verification_subject_digest: string;
  seed: number;
  cases_requested: number;
  cases_executed: number;
  mismatches: number;
  total_blocks: number;
  covered_blocks: number;
  block_coverage_pct: number;
  uncovered_block_offsets: number[];
  counterexample: NativePatchFuzzCounterexample | null;
  sealKey: string | null;
}): NativePatchFuzzEvidence {
  const evSha = computeFuzzEvidenceSha256({
    ok: fields.ok,
    code: fields.code,
    gate_passed: fields.gate_passed,
    preregistered_min_cases: PREREGISTERED_DIFF_FUZZ_MIN_CASES,
    preregistered_gate_met: fields.preregistered_gate_met,
    target: fields.target,
    abi: fields.abi,
    arg_contract_kind: fields.arg_contract_kind,
    target_symbol: fields.target_symbol,
    target_vaddr: fields.target_vaddr,
    input_binary_sha256: fields.input_binary_sha256,
    expected_output_sha256: fields.expected_output_sha256,
    code_splice_sha256: fields.code_splice_sha256,
    verification_subject_digest: fields.verification_subject_digest,
    seed: fields.seed,
    cases_requested: fields.cases_requested,
    cases_executed: fields.cases_executed,
    mismatches: fields.mismatches,
    total_blocks: fields.total_blocks,
    covered_blocks: fields.covered_blocks,
    block_coverage_pct: fields.block_coverage_pct,
    uncovered_block_offsets: fields.uncovered_block_offsets,
  });
  const seal =
    fields.gate_passed && fields.preregistered_gate_met && fields.sealKey !== null
      ? sealEvidenceDigest(evSha, fields.sealKey)
      : null;

  return {
    schema: NATIVE_PATCH_FUZZ_SCHEMA,
    ok: fields.ok,
    code: fields.code,
    message: fields.message,
    gate_passed: fields.gate_passed,
    preregistered_min_cases: PREREGISTERED_DIFF_FUZZ_MIN_CASES,
    preregistered_gate_met: fields.preregistered_gate_met,
    target: fields.target,
    abi: fields.abi,
    arg_contract_kind: fields.arg_contract_kind,
    target_symbol: fields.target_symbol,
    target_vaddr: fields.target_vaddr,
    input_binary_sha256: fields.input_binary_sha256,
    expected_output_sha256: fields.expected_output_sha256,
    code_splice_sha256: fields.code_splice_sha256,
    verification_subject_digest: fields.verification_subject_digest,
    seed: fields.seed,
    cases_requested: fields.cases_requested,
    cases_executed: fields.cases_executed,
    mismatches: fields.mismatches,
    total_blocks: fields.total_blocks,
    covered_blocks: fields.covered_blocks,
    block_coverage_pct: fields.block_coverage_pct,
    uncovered_block_offsets: fields.uncovered_block_offsets,
    counterexample: fields.counterexample,
    evidence_sha256: evSha,
    seal_hmac_sha256: seal,
  };
}

/**
 * Runs the preregistered Differential Fuzz Gate (`orig` vs `new`) + 100% replacement CFG
 * basic-block coverage check for a validated `zerolang-native-patch-manifest-v1`.
 */
export function runNativePatchFuzz(
  elfBytes: Uint8Array,
  manifest: NativePatchManifest,
  options: NativePatchFuzzOptions,
): NativePatchFuzzEvidence {
  const seed = (options.seed >>> 0);
  const casesRequested = options.cases !== undefined ? options.cases : PREREGISTERED_DIFF_FUZZ_MIN_CASES;
  const allowReduced = options.allowReducedCases === true;
  const maxInputBytes = Math.min(Math.max(options.maxInputBytes ?? 256, 1), 4096);
  const requireNamespaces = options.requireNamespaces === true;

  const failEarly = (code: string, message: string, codeSha = "sha256:" + "0".repeat(64), subj = "sha256:" + "0".repeat(64)): NativePatchFuzzEvidence =>
    buildFuzzReport({
      ok: false,
      code,
      message,
      gate_passed: false,
      preregistered_gate_met: false,
      target: manifest.target,
      abi: manifest.abi,
      arg_contract_kind: manifest.arg_contract.kind,
      target_symbol: manifest.target_symbol,
      target_vaddr: manifest.target_vaddr,
      input_binary_sha256: manifest.input_binary_sha256,
      expected_output_sha256: manifest.expected_output_sha256,
      code_splice_sha256: codeSha,
      verification_subject_digest: subj,
      seed,
      cases_requested: casesRequested,
      cases_executed: 0,
      mismatches: 0,
      total_blocks: 0,
      covered_blocks: 0,
      block_coverage_pct: 0,
      uncovered_block_offsets: [],
      counterexample: null,
      sealKey: null,
    });

  if (!Number.isInteger(casesRequested) || casesRequested <= 0 || casesRequested > MAX_DIFF_FUZZ_CASES) {
    return failEarly("fuzz-invalid-cases", `--cases must be an integer in 1..${String(MAX_DIFF_FUZZ_CASES)}`);
  }
  if (casesRequested < PREREGISTERED_DIFF_FUZZ_MIN_CASES && !allowReduced) {
    return failEarly(
      "fuzz-below-preregistered-floor",
      `--cases ${String(casesRequested)} is below the preregistered floor ${String(PREREGISTERED_DIFF_FUZZ_MIN_CASES)} (pass --allow-reduced-cases for unsealed lab runs)`,
    );
  }

  // 1. Validate binary digest, ABI/calling-convention support, target symbol, and manifest splice.
  const actualInputSha = hashBinaryBytes(elfBytes);
  if (actualInputSha !== manifest.input_binary_sha256) {
    return failEarly("input-digest-mismatch", `input binary digest ${actualInputSha} does not match manifest ${manifest.input_binary_sha256}`);
  }
  const parsedRes = parseForeignElf(elfBytes);
  if (parsedRes.ok === false) {
    return failEarly(parsedRes.code, parsedRes.message);
  }
  const parsed = parsedRes.elf;
  if (parsed.target !== manifest.target) {
    return failEarly("target-mismatch", `ELF target "${parsed.target}" does not match manifest target "${manifest.target}"`);
  }
  const arch = archById(parsed.target);
  if (arch === null) {
    return failEarly("unsupported-target", `unsupported target "${parsed.target}"`);
  }

  if (!isForeignAbiId(manifest.abi)) {
    return failEarly("unsupported-foreign-abi", `unknown manifest ABI "${manifest.abi}"`);
  }
  const abiSpec = foreignAbiSpecFor(manifest.abi, parsed.target);
  if (abiSpec === null) {
    return failEarly("unsupported-foreign-abi", `ABI "${manifest.abi}" is not valid for target "${parsed.target}"`);
  }
  if (abiSpec.stackOnlyArgs || abiSpec.argRegs.length === 0) {
    return failEarly(
      "fuzz-unsupported-convention",
      `ABI "${abiSpec.id}" passes arguments on the stack; native-patch-fuzz cannot populate stack-only calling conventions`,
    );
  }
  const supportedEntryRegs =
    parsed.target === "linux-aarch64" ? ARM64_SUPPORTED_ENTRY_REGS : X64_SUPPORTED_ENTRY_REGS;
  for (let i = 0; i < abiSpec.argRegs.length; i++) {
    const r = abiSpec.argRegs[i] as string;
    if (!supportedEntryRegs.has(r)) {
      return failEarly(
        "fuzz-unsupported-convention",
        `ABI "${abiSpec.id}" on ${parsed.target} requires entry register "${r}", which the guest runner cannot populate; refused fail-closed`,
      );
    }
  }

  const expectedVa = parseHexVa(manifest.target_vaddr);
  if (expectedVa === null) {
    return failEarly("manifest-invalid", `invalid target_vaddr "${manifest.target_vaddr}"`);
  }
  const resolvedRes = resolveElfSymbol(elfBytes, parsed, manifest.target_symbol, expectedVa);
  if (resolvedRes.ok === false) {
    return failEarly(resolvedRes.code, resolvedRes.message);
  }
  const resolved = resolvedRes.resolved;

  const acValidated = validateArgContract(
    manifest.arg_contract.kind,
    manifest.arg_contract.kind === "opaque-ints" ? null : manifest.arg_contract.justification,
  );
  if (acValidated.ok === false) {
    return failEarly(acValidated.code, acValidated.message);
  }
  const argContract = acValidated.contract;
  if (argContract.kind !== "opaque-ints" && !isGuestExecForeignSignature(argContract.kind)) {
    return failEarly(
      "fuzz-unsupported-convention",
      `arg_contract "${argContract.kind}" is a multi-buffer/writable preset not yet synthesized by native-patch-fuzz`,
    );
  }
  if (argContract.kind === "bytes-slice-to-u64" && abiSpec.argRegs.length < 3) {
    return failEarly(
      "fuzz-unsupported-convention",
      `arg_contract "bytes-slice-to-u64" requires 3 argument registers (ptr, len, cap) for ABI "${abiSpec.id}"`,
    );
  }

  const profile = resolveProfileForArch(arch, manifest.profile) ?? defaultProfileForArch(arch);
  if (profile.id !== manifest.profile) {
    return failEarly("unknown-profile", `unknown profile "${manifest.profile}" for target ${arch.id}`);
  }

  let codeSplice: NativePatchSplice | null = null;
  for (let i = 0; i < manifest.splices.length; i++) {
    const sp = manifest.splices[i] as NativePatchSplice;
    if (sp.kind === "code") {
      codeSplice = sp;
      break;
    }
  }
  if (codeSplice === null) {
    return failEarly("manifest-invalid", 'manifest does not contain a "code" splice');
  }
  if (
    codeSplice.file_offset !== resolved.fileOffset ||
    codeSplice.length !== resolved.size ||
    codeSplice.vaddr !== formatHexVa(resolved.vaddr)
  ) {
    return failEarly(
      "code-splice-target-mismatch",
      `code splice does not match resolved symbol "${resolved.symbol}" at ${formatHexVa(resolved.vaddr)}`,
    );
  }
  if (codeSplice.expected_hex !== bytesToHexLower(resolved.codeBytes)) {
    return failEarly(
      "expected-bytes-mismatch",
      `code splice expected_hex does not match input binary bytes for "${resolved.symbol}"`,
    );
  }
  const outDigestCheck = computeExpectedOutputDigest(elfBytes, manifest.splices);
  if (outDigestCheck.ok === false || outDigestCheck.sha256 !== manifest.expected_output_sha256) {
    return failEarly(
      "rederivation-mismatch",
      "manifest expected_output_sha256 does not match simulated splice output of input binary",
    );
  }
  const codeSpliceSha = computeCodeSpliceSha256(
    codeSplice.file_offset,
    codeSplice.vaddr,
    codeSplice.expected_hex,
    codeSplice.new_hex,
  );
  let symbolBinding: "local" | "global" | "weak" | "other" = "other";
  for (let i = 0; i < parsed.symbols.length; i++) {
    const s = parsed.symbols[i] as ElfSymbolEntry;
    if (s.vaddr === resolved.vaddr && s.name === resolved.symbol) {
      symbolBinding = s.binding;
      break;
    }
  }

  let normalizedClobberAssumption = null;
  if (manifest.clobber_assumption !== undefined) {
    const caRes = validateClobberAssumption(manifest.clobber_assumption, manifest.target, symbolBinding);
    if (caRes.ok === false) {
      return failEarly(caRes.code, caRes.message, codeSpliceSha);
    }
    normalizedClobberAssumption = caRes.normalized;
  }

  let normalizedStructBounds = null;
  if (manifest.struct_bounds !== undefined) {
    const sbRes = validateStructBounds(manifest.struct_bounds, manifest.target, manifest.abi, argContract);
    if (sbRes.ok === false) {
      return failEarly(sbRes.code, sbRes.message, codeSpliceSha);
    }
    normalizedStructBounds = sbRes.normalized;
  }

  const combinedContractSha =
    normalizedClobberAssumption === null && normalizedStructBounds === null
      ? computeArgContractSha256(argContract)
      : sha256TextHex(
          computeArgContractSha256(argContract) +
            "\n" +
            computeExtraContractsSha256(normalizedClobberAssumption, normalizedStructBounds),
        );

  const provenance = buildSymbolSubjectAndProvenance(resolved, {
    profileId: profile.id,
    abiId: manifest.abi,
    signatureId: argContract.kind === "opaque-ints" ? "u64-to-u64" : argContract.kind,
    callerStackBytes: 0,
    contractSha256: combinedContractSha,
    verifiedCallees: [],
  });
  const subjDigest = provenance.subject.verification_subject_digest;

  if (normalizedStructBounds !== null) {
    return failEarly(
      "fuzz-unsupported-convention",
      "native-patch-fuzz does not synthesize mapped struct_bounds pointer inputs; struct-bound patches cannot be promoted to differential-tested",
      codeSpliceSha,
      subjDigest,
    );
  }

  const newPaddedBytes = hexToBytesStrict(codeSplice.new_hex);
  if (newPaddedBytes === null) {
    return failEarly("manifest-invalid", "bad hex in manifest code splice", codeSpliceSha, subjDigest);
  }
  const newCodeArr = stripTrailingTrapPadding(arch, newPaddedBytes);
  const leafCheck = verifyFramelessLeafReplacement(
    arch,
    newCodeArr,
    resolved.size,
    profile,
    manifest.abi,
    argContract,
    normalizedStructBounds,
  );
  if (leafCheck.ok === false) {
    return failEarly(leafCheck.code, leafCheck.message, codeSpliceSha, subjDigest);
  }

  // 2. Build replacement CFG to enumerate ALL reachable basic block entry offsets.
  const decodedNew = decodeForArch(arch, newCodeArr, resolved.size);
  if (decodedNew.ok === false) {
    return failEarly(decodedNew.code, decodedNew.message, codeSpliceSha, subjDigest);
  }
  const indexOf = new Map<number, number>();
  for (let i = 0; i < decodedNew.insns.length; i++) {
    indexOf.set(decodedNew.insns[i]!.offset, i);
  }
  const cfgRes = buildCfg(decodedNew.insns, indexOf, newCodeArr.length);
  if (cfgRes.ok === false) {
    return failEarly(cfgRes.violation.code, cfgRes.violation.message, codeSpliceSha, subjDigest);
  }
  const cfg = cfgRes.cfg;
  const blockEntryOffsets: number[] = [];
  if (cfg.blocks !== undefined && cfg.blocks !== null && cfg.blocks.count > 0) {
    for (let b = 0; b < cfg.blocks.count; b++) {
      const firstIdx = cfg.blocks.start[b] as number;
      const firstInsn = decodedNew.insns[firstIdx];
      if (firstInsn !== undefined) {
        blockEntryOffsets.push(firstInsn.offset);
      }
    }
  } else if (decodedNew.insns.length > 0) {
    blockEntryOffsets.push(decodedNew.insns[0]!.offset);
  }
  blockEntryOffsets.sort((a, b) => a - b);

  const mappedElfRes = buildFuzzMappedElfData(
    elfBytes,
    parsed,
    arch,
    resolved.vaddr,
    resolved.size,
    resolved.codeBytes,
    newPaddedBytes,
    newCodeArr,
  );
  if (mappedElfRes.ok === false) {
    return failEarly(mappedElfRes.code, mappedElfRes.message, codeSpliceSha, subjDigest);
  }
  const fuzzCodeVa = mappedElfRes.data.codeVa;
  const fuzzCodePrefix = mappedElfRes.data.codePrefix;
  const fuzzRoRegions = mappedElfRes.data.roRegions;
  const origCodeBuf = mappedElfRes.data.origCodeBuf;
  const newCodeBuf = mappedElfRes.data.newCodeBuf;
  const isBufferMode = argContract.kind !== "opaque-ints";
  const isSliceMode = argContract.kind === "bytes-slice-to-u64";
  const isArm64 = arch.id === "linux-aarch64";
  const nativeArm64Linux = process.platform === "linux" && process.arch === "arm64";
  const hasGuestBin = guestBinaryExists();

  // Compute exact emulator dispatch matching `runGuest` (even on Linux AArch64 hosts where
  // `regs` requests force the built-in AArch64 emulator instead of native `guest-exec`).
  const runSingle = (
    code: Uint8Array,
    stdinBuf: Uint8Array,
    regs: Record<string, string>,
    collectCov: boolean,
    hitOffsets: Set<number> | null,
  ): ObservedOutcome => {
    const usesEmu = shouldUseArm64LeafEmu(arch.id, nativeArm64Linux, hasGuestBin, { regs });
    const emuSink = collectCov && usesEmu ? makeArm64CoverageSink() : null;
    const reply = runGuest({
      code,
      stdin: stdinBuf,
      limits: DEFAULT_LIMITS,
      trace: false,
      maxSteps: isBufferMode ? 50_000 : 10_000,
      unverified: true,
      requireNamespaces,
      targetArch: arch.id,
      profileId: profile.id,
      codeVa: fuzzCodeVa,
      codePrefix: fuzzCodePrefix,
      roRegions: fuzzRoRegions,
      regs,
      collectCoverage: collectCov && !usesEmu,
      coverage: emuSink !== null ? emuSink.sink : null,
    });
    if (hitOffsets !== null) {
      if (emuSink !== null) {
        for (const off of emuSink.hits) hitOffsets.add(off);
      } else if (reply.run.coverage !== undefined) {
        const insns = reply.run.coverage.insns;
        for (let k = 0; k < insns.length; k++) {
          const pair = insns[k]!;
          if (pair[1] > 0) hitOffsets.add(pair[0]);
        }
      }
    }
    return extractObservedOutcome(reply);
  };

  const hitOffsets = new Set<number>();
  const rng = createRng(seed);
  let executed = 0;

  if (!isBufferMode) {
    // Scalar mode (`opaque-ints`): populate ALL `abiSpec.argRegs` per case; batch 64 calls on x86-64.
    while (executed < casesRequested) {
      const batchSize = isArm64 ? 1 : Math.min(BATCH_CALLS_MAX, casesRequested - executed);
      const batchCases: ScalarCase[] = [];
      const batchRegs: Record<string, string>[] = [];
      for (let b = 0; b < batchSize; b++) {
        const sc = nextScalarCase(abiSpec.argRegs, executed + b, rng);
        batchCases.push(sc);
        batchRegs.push(sc.regs);
      }

      // Keep coverage armed until every reachable CFG block has been hit (never stops at case 127).
      const wantCov = !allBlocksCovered(blockEntryOffsets, hitOffsets);
      if (isArm64 || batchSize === 1) {
        const sc = batchCases[0]!;
        const rOrig = runSingle(origCodeBuf, new Uint8Array(0), sc.regs, false, null);
        const rNew = runSingle(newCodeBuf, new Uint8Array(0), sc.regs, wantCov, wantCov ? hitOffsets : null);
        if (rOrig.status.startsWith("error:") || rNew.status.startsWith("error:")) {
          return failEarly(
            "fuzz-runner-unavailable",
            `AArch64 runner failed: orig=${rOrig.status}, new=${rNew.status}`,
            codeSpliceSha,
            subjDigest,
          );
        }
        executed += 1;
        if (!outcomesMatch(rOrig, rNew)) {
          const ce = shrinkScalarCounterexample(executed - 1, sc, rOrig, rNew, (regs) => ({
            orig: runSingle(origCodeBuf, new Uint8Array(0), regs, false, null),
            next: runSingle(newCodeBuf, new Uint8Array(0), regs, false, null),
          }));
          return buildFuzzReport({
            ok: false,
            code: "fuzz-mismatch",
            message: `differential mismatch at case ${String(ce.case_index)}: orig=${ce.orig_status}/${String(ce.orig_result)} vs new=${ce.new_status}/${String(ce.new_result)}`,
            gate_passed: false,
            preregistered_gate_met: false,
            target: parsed.target,
            abi: manifest.abi,
            arg_contract_kind: argContract.kind,
            target_symbol: resolved.symbol,
            target_vaddr: formatHexVa(resolved.vaddr),
            input_binary_sha256: manifest.input_binary_sha256,
            expected_output_sha256: manifest.expected_output_sha256,
            code_splice_sha256: codeSpliceSha,
            verification_subject_digest: subjDigest,
            seed,
            cases_requested: casesRequested,
            cases_executed: executed,
            mismatches: 1,
            total_blocks: blockEntryOffsets.length,
            covered_blocks: 0,
            block_coverage_pct: 0,
            uncovered_block_offsets: blockEntryOffsets.slice(),
            counterexample: ce,
            sealKey: null,
          });
        }
        if (!isCleanReturn(rOrig) || !isCleanReturn(rNew)) {
          return failEarly(
            "fuzz-execution-fault",
            `differential fuzz execution did not return cleanly at case ${String(executed - 1)}: orig=${rOrig.status}, new=${rNew.status}`,
            codeSpliceSha,
            subjDigest,
          );
        }
      } else {
        const rOrig = runGuest({
          code: origCodeBuf,
          stdin: new Uint8Array(0),
          limits: DEFAULT_LIMITS,
          trace: false,
          maxSteps: 10_000,
          unverified: true,
          requireNamespaces,
          targetArch: arch.id,
          profileId: profile.id,
          codeVa: fuzzCodeVa,
          codePrefix: fuzzCodePrefix,
          roRegions: fuzzRoRegions,
          calls: batchRegs,
        });
        const rNew = runGuest({
          code: newCodeBuf,
          stdin: new Uint8Array(0),
          limits: DEFAULT_LIMITS,
          trace: false,
          maxSteps: 10_000,
          unverified: true,
          requireNamespaces,
          targetArch: arch.id,
          profileId: profile.id,
          codeVa: fuzzCodeVa,
          codePrefix: fuzzCodePrefix,
          roRegions: fuzzRoRegions,
          calls: batchRegs,
          collectCoverage: wantCov,
        });

        const origObs = extractObservedOutcome(rOrig, null);
        const newObs = extractObservedOutcome(rNew, null);
        if (origObs.status.startsWith("error:") || newObs.status.startsWith("error:")) {
          return failEarly(
            "fuzz-runner-unavailable",
            `guest-exec failed: orig=${origObs.status} (${rOrig.detail}), new=${newObs.status} (${rNew.detail})`,
            codeSpliceSha,
            subjDigest,
          );
        }

        const batchCleanAndEqual =
          isCleanReturn(origObs) &&
          isCleanReturn(newObs) &&
          outcomesMatch(origObs, newObs);

        if (!batchCleanAndEqual) {
          // Pinpoint the exact individual case that exited, faulted, or produced divergent I/O.
          for (let b = 0; b < batchSize; b++) {
            const sc = batchCases[b]!;
            const sOrig = runSingle(origCodeBuf, new Uint8Array(0), sc.regs, false, null);
            const sNew = runSingle(newCodeBuf, new Uint8Array(0), sc.regs, false, null);
            if (sOrig.status.startsWith("error:") || sNew.status.startsWith("error:")) {
              return failEarly(
                "fuzz-runner-unavailable",
                `guest-exec failed: orig=${sOrig.status}, new=${sNew.status}`,
                codeSpliceSha,
                subjDigest,
              );
            }
            if (!outcomesMatch(sOrig, sNew)) {
              const ce = shrinkScalarCounterexample(
                executed + b,
                sc,
                sOrig,
                sNew,
                (regs) => ({
                  orig: runSingle(origCodeBuf, new Uint8Array(0), regs, false, null),
                  next: runSingle(newCodeBuf, new Uint8Array(0), regs, false, null),
                }),
              );
              return buildFuzzReport({
                ok: false,
                code: "fuzz-mismatch",
                message: `differential mismatch at case ${String(ce.case_index)}: orig=${ce.orig_status}/${String(ce.orig_result)} vs new=${ce.new_status}/${String(ce.new_result)}`,
                gate_passed: false,
                preregistered_gate_met: false,
                target: parsed.target,
                abi: manifest.abi,
                arg_contract_kind: argContract.kind,
                target_symbol: resolved.symbol,
                target_vaddr: formatHexVa(resolved.vaddr),
                input_binary_sha256: manifest.input_binary_sha256,
                expected_output_sha256: manifest.expected_output_sha256,
                code_splice_sha256: codeSpliceSha,
                verification_subject_digest: subjDigest,
                seed,
                cases_requested: casesRequested,
                cases_executed: executed + b + 1,
                mismatches: 1,
                total_blocks: blockEntryOffsets.length,
                covered_blocks: 0,
                block_coverage_pct: 0,
                uncovered_block_offsets: blockEntryOffsets.slice(),
                counterexample: ce,
                sealKey: null,
              });
            }
          }
          return failEarly(
            "fuzz-execution-fault",
            `differential fuzz batch did not return cleanly at case ${String(executed)}: orig=${origObs.status}, new=${newObs.status}`,
            codeSpliceSha,
            subjDigest,
          );
        }

        if (wantCov && rNew.run.coverage !== undefined) {
          const insns = rNew.run.coverage.insns;
          for (let k = 0; k < insns.length; k++) {
            const pair = insns[k]!;
            if (pair[1] > 0) hitOffsets.add(pair[0]);
          }
        }
        const origCalls = rOrig.run.calls ?? [];
        const newCalls = rNew.run.calls ?? [];
        for (let b = 0; b < batchSize; b++) {
          const oRes = normalizeHexResult(origCalls[b]);
          const nRes = normalizeHexResult(newCalls[b]);
          if (oRes !== nRes || origCalls.length !== batchSize || newCalls.length !== batchSize) {
            const sc = batchCases[b]!;
            const oItem = extractObservedOutcome(rOrig, oRes);
            const nItem = extractObservedOutcome(rNew, nRes);
            const ce = shrinkScalarCounterexample(
              executed + b,
              sc,
              oItem,
              nItem,
              (regs) => ({
                orig: runSingle(origCodeBuf, new Uint8Array(0), regs, false, null),
                next: runSingle(newCodeBuf, new Uint8Array(0), regs, false, null),
              }),
            );
            return buildFuzzReport({
              ok: false,
              code: "fuzz-mismatch",
              message: `differential mismatch at case ${String(ce.case_index)}: orig=${ce.orig_status}/${String(ce.orig_result)} vs new=${ce.new_status}/${String(ce.new_result)}`,
              gate_passed: false,
              preregistered_gate_met: false,
              target: parsed.target,
              abi: manifest.abi,
              arg_contract_kind: argContract.kind,
              target_symbol: resolved.symbol,
              target_vaddr: formatHexVa(resolved.vaddr),
              input_binary_sha256: manifest.input_binary_sha256,
              expected_output_sha256: manifest.expected_output_sha256,
              code_splice_sha256: codeSpliceSha,
              verification_subject_digest: subjDigest,
              seed,
              cases_requested: casesRequested,
              cases_executed: executed + b + 1,
              mismatches: 1,
              total_blocks: blockEntryOffsets.length,
              covered_blocks: 0,
              block_coverage_pct: 0,
              uncovered_block_offsets: blockEntryOffsets.slice(),
              counterexample: ce,
              sealKey: null,
            });
          }
        }
        executed += batchSize;
      }
    }
  } else {
    // Buffer / slice mode (`buf-len-to-u64`, `string-to-u64`, `bytes-slice-to-u64` full ptr/len/cap).
    while (executed < casesRequested) {
      const bc = nextBufferCase(abiSpec, isSliceMode, executed, rng, maxInputBytes);
      const wantCov = !allBlocksCovered(blockEntryOffsets, hitOffsets);
      const rOrig = runSingle(origCodeBuf, bc.buf, bc.regs, false, null);
      const rNew = runSingle(newCodeBuf, bc.buf, bc.regs, wantCov, wantCov ? hitOffsets : null);
      if (rOrig.status.startsWith("error:") || rNew.status.startsWith("error:")) {
        return failEarly(
          "fuzz-runner-unavailable",
          `guest-exec failed: orig=${rOrig.status}, new=${rNew.status}`,
          codeSpliceSha,
          subjDigest,
        );
      }
      executed += 1;
      if (!outcomesMatch(rOrig, rNew)) {
        const ce = shrinkBufferCounterexample(abiSpec, isSliceMode, executed - 1, bc, rOrig, rNew, (candBuf, candRegs) => ({
          orig: runSingle(origCodeBuf, candBuf, candRegs, false, null),
          next: runSingle(newCodeBuf, candBuf, candRegs, false, null),
        }));
        return buildFuzzReport({
          ok: false,
          code: "fuzz-mismatch",
          message: `differential mismatch at case ${String(ce.case_index)}: orig=${ce.orig_status}/${String(ce.orig_result)} vs new=${ce.new_status}/${String(ce.new_result)}`,
          gate_passed: false,
          preregistered_gate_met: false,
          target: parsed.target,
          abi: manifest.abi,
          arg_contract_kind: argContract.kind,
          target_symbol: resolved.symbol,
          target_vaddr: formatHexVa(resolved.vaddr),
          input_binary_sha256: manifest.input_binary_sha256,
          expected_output_sha256: manifest.expected_output_sha256,
          code_splice_sha256: codeSpliceSha,
          verification_subject_digest: subjDigest,
          seed,
          cases_requested: casesRequested,
          cases_executed: executed,
          mismatches: 1,
          total_blocks: blockEntryOffsets.length,
          covered_blocks: 0,
          block_coverage_pct: 0,
          uncovered_block_offsets: blockEntryOffsets.slice(),
          counterexample: ce,
          sealKey: null,
        });
      }
      if (!isCleanReturn(rOrig) || !isCleanReturn(rNew)) {
        return failEarly(
          "fuzz-execution-fault",
          `differential fuzz buffer case ${String(executed - 1)} did not return cleanly: orig=${rOrig.status}, new=${rNew.status}`,
          codeSpliceSha,
          subjDigest,
        );
      }
    }
  }

  // 3. Enforce strict 100% replacement basic-block coverage.
  const uncovered: number[] = [];
  for (let i = 0; i < blockEntryOffsets.length; i++) {
    const off = blockEntryOffsets[i] as number;
    if (!hitOffsets.has(off)) uncovered.push(off);
  }
  const totalBlocks = blockEntryOffsets.length;
  const coveredBlocks = totalBlocks - uncovered.length;
  const blockCoveragePct = totalBlocks > 0 ? Math.floor((coveredBlocks * 10000) / totalBlocks) / 100 : 0;

  if (totalBlocks === 0 || uncovered.length > 0) {
    return buildFuzzReport({
      ok: false,
      code: "fuzz-incomplete-block-coverage",
      message: `replacement basic-block coverage is ${String(coveredBlocks)}/${String(totalBlocks)} (${String(blockCoveragePct)}%); 100% coverage required (uncovered offsets: ${uncovered.join(",")})`,
      gate_passed: false,
      preregistered_gate_met: false,
      target: parsed.target,
      abi: manifest.abi,
      arg_contract_kind: argContract.kind,
      target_symbol: resolved.symbol,
      target_vaddr: formatHexVa(resolved.vaddr),
      input_binary_sha256: manifest.input_binary_sha256,
      expected_output_sha256: manifest.expected_output_sha256,
      code_splice_sha256: codeSpliceSha,
      verification_subject_digest: subjDigest,
      seed,
      cases_requested: casesRequested,
      cases_executed: executed,
      mismatches: 0,
      total_blocks: totalBlocks,
      covered_blocks: coveredBlocks,
      block_coverage_pct: blockCoveragePct,
      uncovered_block_offsets: uncovered,
      counterexample: null,
      sealKey: null,
    });
  }

  const preregMet = executed >= PREREGISTERED_DIFF_FUZZ_MIN_CASES;
  let sealKey: string | null = null;
  if (preregMet) {
    const keyRes = openEvaluatorKey();
    if (keyRes.ok === false) {
      return failEarly("evaluator-key-unavailable", keyRes.message, codeSpliceSha, subjDigest);
    }
    sealKey = keyRes.key;
  }

  return buildFuzzReport({
    ok: true,
    code: preregMet ? "fuzz-gate-passed" : "fuzz-reduced-passed",
    message: preregMet
      ? `differential fuzz gate passed (${String(executed)}/${String(executed)} cases, 0 mismatches, ${String(coveredBlocks)}/${String(totalBlocks)} blocks = 100%)`
      : `reduced-budget lab fuzz run passed (${String(executed)} cases < ${String(PREREGISTERED_DIFF_FUZZ_MIN_CASES)} floor; unsealed)`,
    gate_passed: true,
    preregistered_gate_met: preregMet,
    target: parsed.target,
    abi: manifest.abi,
    arg_contract_kind: argContract.kind,
    target_symbol: resolved.symbol,
    target_vaddr: formatHexVa(resolved.vaddr),
    input_binary_sha256: manifest.input_binary_sha256,
    expected_output_sha256: manifest.expected_output_sha256,
    code_splice_sha256: codeSpliceSha,
    verification_subject_digest: subjDigest,
    seed,
    cases_requested: casesRequested,
    cases_executed: executed,
    mismatches: 0,
    total_blocks: totalBlocks,
    covered_blocks: coveredBlocks,
    block_coverage_pct: 100,
    uncovered_block_offsets: [],
    counterexample: null,
    sealKey,
  });
}

function shrinkScalarCounterexample(
  caseIndex: number,
  initial: ScalarCase,
  origOutcome: ObservedOutcome,
  newOutcome: ObservedOutcome,
  probe: (regs: Record<string, string>) => {
    orig: ObservedOutcome;
    next: ObservedOutcome;
  },
): NativePatchFuzzCounterexample {
  const his = initial.his.slice();
  const los = initial.los.slice();
  let bestOrig = origOutcome;
  let bestNew = newOutcome;
  let minimized = false;
  let steps = 0;

  const tryCand = (cHis: number[], cLos: number[]): boolean => {
    if (steps >= MAX_SHRINK_STEPS) return false;
    steps += 1;
    const regs = buildRegMapFromWords(initial.regNames, cHis, cLos);
    const r = probe(regs);
    if (!outcomesMatch(r.orig, r.next)) {
      for (let i = 0; i < cHis.length; i++) {
        his[i] = cHis[i] as number;
        los[i] = cLos[i] as number;
      }
      bestOrig = r.orig;
      bestNew = r.next;
      minimized = true;
      return true;
    }
    return false;
  };

  // Zero secondary registers first from highest index down, then shrink primary register toward 0.
  for (let i = his.length - 1; i >= 1; i--) {
    if (his[i] !== 0 || los[i] !== 0) {
      const nH = his.slice();
      const nL = los.slice();
      nH[i] = 0;
      nL[i] = 0;
      tryCand(nH, nL);
    }
  }
  if (his[0] !== 0) {
    const nH = his.slice();
    nH[0] = 0;
    tryCand(nH, los.slice());
  }
  if (los[0] !== 0) {
    const nL = los.slice();
    nL[0] = 0;
    tryCand(his.slice(), nL);
  }
  while ((los[0] as number) > 1 && steps < MAX_SHRINK_STEPS) {
    const nL = los.slice();
    nL[0] = (los[0] as number) >>> 1;
    if (!tryCand(his.slice(), nL)) break;
  }

  return {
    case_index: caseIndex,
    input_kind: "scalar",
    input_hex: "",
    input_regs: buildRegMapFromWords(initial.regNames, his, los),
    orig_status: bestOrig.status,
    new_status: bestNew.status,
    orig_result: bestOrig.result,
    new_result: bestNew.result,
    minimized,
  };
}

function shrinkBufferCounterexample(
  abiSpec: ForeignAbiSpec,
  isSlice: boolean,
  caseIndex: number,
  initial: BufferCase,
  origOutcome: ObservedOutcome,
  newOutcome: ObservedOutcome,
  probe: (candBuf: Uint8Array, candRegs: Record<string, string>) => {
    orig: ObservedOutcome;
    next: ObservedOutcome;
  },
): NativePatchFuzzCounterexample {
  let bestBuf = initial.buf;
  let bestCap = initial.cap;
  let bestOrig = origOutcome;
  let bestNew = newOutcome;
  let minimized = false;
  let steps = 0;

  const tryCand = (candBuf: Uint8Array, candCap: number): boolean => {
    if (steps >= MAX_SHRINK_STEPS) return false;
    steps += 1;
    const effCap = isSlice ? Math.max(candBuf.length, candCap) : candBuf.length;
    const regs = buildBufferRegs(abiSpec, candBuf.length, isSlice ? effCap : null);
    const r = probe(candBuf, regs);
    if (!outcomesMatch(r.orig, r.next)) {
      bestBuf = candBuf;
      bestCap = effCap;
      bestOrig = r.orig;
      bestNew = r.next;
      minimized = true;
      return true;
    }
    return false;
  };

  if (bestBuf.length > 0) tryCand(new Uint8Array(0), bestCap);
  while (bestBuf.length > 1 && steps < MAX_SHRINK_STEPS) {
    const half = bestBuf.length >>> 1;
    if (tryCand(bestBuf.subarray(0, half), bestCap)) continue;
    if (tryCand(bestBuf.subarray(half), bestCap)) continue;
    if (tryCand(bestBuf.subarray(0, bestBuf.length - 1), bestCap)) continue;
    break;
  }
  if (isSlice && bestCap > bestBuf.length) {
    tryCand(bestBuf, bestBuf.length);
    while (bestCap > bestBuf.length + 1 && steps < MAX_SHRINK_STEPS) {
      const mid = bestBuf.length + ((bestCap - bestBuf.length) >>> 1);
      if (!tryCand(bestBuf, mid)) break;
    }
  }

  return {
    case_index: caseIndex,
    input_kind: "buffer",
    input_hex: bytesToHexLower(bestBuf),
    input_regs: buildBufferRegs(abiSpec, bestBuf.length, isSlice ? bestCap : null),
    orig_status: bestOrig.status,
    new_status: bestNew.status,
    orig_result: bestOrig.result,
    new_result: bestNew.result,
    minimized,
  };
}
