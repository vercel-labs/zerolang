/**
 * Preregistered Differential Fuzz Gate (`zero native-patch-fuzz`) for native ELF64 patches.
 *
 * Executes both the original symbol's code bytes (`unverified: true` in isolated `guest-exec` /
 * AArch64 emulator) and the verified replacement code bytes on identical deterministic inputs
 * derived from an explicit seed:
 *   - Default preregistered floor: `>= 1,000,000` differential executions (`--cases < 1,000,000`
 *     requires explicit `--allow-reduced-cases` and is NEVER sealed for `"differential-tested"`).
 *   - Strict `0` mismatch threshold: any single difference immediately shrinks/minimizes to a
 *     minimal counterexample and fails closed (`fuzz-mismatch`).
 *   - Strict `100%` replacement basic-block coverage via `buildCfg` + `guest-exec --coverage` /
 *     `Arm64CoverageSink` (`fuzz-incomplete-block-coverage` if any reachable block has 0 hits).
 *   - Passing preregistered runs are sealed with the evaluator's HMAC-SHA256 key (`openEvaluatorKey`).
 *
 * Pure erasable TypeScript with zero `BigInt` and zero imports from `src/experimental/`.
 */
import { archById, type ArchDescriptor } from "../arch/descriptor.ts";
import { decodeForArch, defaultProfileForArch } from "../arch/dispatch.ts";
import type { Arm64CoverageSink } from "../arm64/emu/index.ts";
import { createRng, nextBelow, nextUint, type Rng } from "../fuzz/inputs.ts";
import { DEFAULT_LIMITS, isArm64EmuBackend, runGuest, type RunReply } from "../host/guest-exec.ts";
import { openEvaluatorKey } from "../receipt/key.ts";
import { buildCfg } from "../verify/cfg.ts";
import { profileById } from "../verify/index.ts";
import { arm64ProfileById } from "../verify/isa-arm64.ts";
import type { LeafProfile } from "../verify/isa-profile.ts";
import { buildSymbolSubjectAndProvenance, parseForeignElf, resolveElfSymbol } from "./elf-symbols.ts";
import { verifyFramelessLeafReplacement } from "./native-patch-check.ts";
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
  formatHexVa,
  hashBinaryBytes,
  hexToBytesStrict,
  parseHexVa,
  validateArgContract,
  type NativePatchManifest,
  type NativePatchSplice,
} from "./native-patch-manifest.ts";

const BATCH_CALLS_MAX = 64;
const MAX_COVERAGE_PROBES = 128;
const MAX_SHRINK_STEPS = 48;

export type NativePatchFuzzOptions = {
  seed: number;
  cases?: number;
  allowReducedCases?: boolean;
  maxInputBytes?: number;
  requireNamespaces?: boolean;
};

type ScalarCase = {
  regs: Record<string, string>;
  lo0: number;
  hi0: number;
  lo1: number;
  hi1: number;
  lo2: number;
  hi2: number;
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

function buildScalarRegMap(arch: ArchDescriptor, hi0: number, lo0: number, hi1: number, lo1: number, hi2: number, lo2: number): Record<string, string> {
  if (arch.id === "linux-aarch64") {
    return {
      x0: hex64(hi0, lo0),
      x1: hex64(hi1, lo1),
      x2: hex64(hi2, lo2),
    };
  }
  return {
    rdi: hex64(hi0, lo0),
    rsi: hex64(hi1, lo1),
    rdx: hex64(hi2, lo2),
  };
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

function nextScalarCase(arch: ArchDescriptor, idx: number, rng: Rng): ScalarCase {
  let hi0: number;
  let lo0: number;
  let hi1: number;
  let lo1: number;
  let hi2: number;
  let lo2: number;
  if (idx < SCALAR_BOUNDARY_PAIRS.length) {
    const p = SCALAR_BOUNDARY_PAIRS[idx]!;
    hi0 = p[0];
    lo0 = p[1];
    hi1 = 0;
    lo1 = idx;
    hi2 = 0;
    lo2 = idx ^ 0xff;
  } else {
    // Mix small values, 32-bit values, and full 64-bit values deterministically.
    const bucket = nextBelow(rng, 4);
    if (bucket === 0) {
      hi0 = 0; lo0 = nextBelow(rng, 256);
      hi1 = 0; lo1 = nextBelow(rng, 256);
      hi2 = 0; lo2 = nextBelow(rng, 256);
    } else if (bucket === 1) {
      hi0 = 0; lo0 = nextUint(rng);
      hi1 = 0; lo1 = nextUint(rng);
      hi2 = 0; lo2 = nextUint(rng);
    } else {
      hi0 = nextUint(rng); lo0 = nextUint(rng);
      hi1 = nextUint(rng); lo1 = nextUint(rng);
      hi2 = nextUint(rng); lo2 = nextUint(rng);
    }
  }
  return {
    regs: buildScalarRegMap(arch, hi0, lo0, hi1, lo1, hi2, lo2),
    lo0,
    hi0,
    lo1,
    hi1,
    lo2,
    hi2,
  };
}

function nextBufferCase(idx: number, rng: Rng, maxBytes: number): Uint8Array {
  if (idx === 0) return new Uint8Array(0);
  if (idx === 1) return new Uint8Array([0x00]);
  if (idx === 2) return new Uint8Array([0x01]);
  if (idx === 3) return new Uint8Array([0x7f]);
  if (idx === 4) return new Uint8Array([0x80]);
  if (idx === 5) return new Uint8Array([0xff]);
  if (idx < 38) {
    const len = Math.min(idx - 5, maxBytes);
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) out[i] = (i * 13 + idx) & 0xff;
    return out;
  }
  const len = nextBelow(rng, maxBytes + 1);
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) out[i] = nextUint(rng) & 0xff;
  return out;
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

function extractReplyStatus(r: RunReply): string {
  if (r.error !== "") return "error:" + r.error;
  if (r.run.fault !== null) return "fault:" + (r.run.signalName ?? String(r.run.signal ?? "fault"));
  if (!r.run.ok) return "outcome:" + r.run.outcome;
  return "ok";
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

  // 1. Validate binary digest and resolve target symbol + manifest code splice.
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
  const provenance = buildSymbolSubjectAndProvenance(resolved, {
    profileId: profile.id,
    abiId: manifest.abi,
    signatureId: argContract.kind === "opaque-ints" ? "u64-to-u64" : argContract.kind,
    callerStackBytes: 0,
    contractSha256: computeArgContractSha256(argContract),
    verifiedCallees: [],
  });
  const subjDigest = provenance.subject.verification_subject_digest;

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

  const origCodeBuf = new Uint8Array(resolved.codeBytes);
  const newCodeBuf = new Uint8Array(newCodeArr);
  const isBufferMode = argContract.kind !== "opaque-ints";
  const isArm64 = arch.id === "linux-aarch64";
  const useArm64Emu = isArm64EmuBackend(arch.id);

  // Helper to run ONE single case (used for buffer mode, AArch64, and counterexample shrinking).
  const runSingleScalar = (
    code: Uint8Array,
    unverified: boolean,
    regs: Record<string, string>,
    collectCov: boolean,
    hitOffsets: Set<number> | null,
  ): { status: string; result: string | null } => {
    const emuSink = collectCov && useArm64Emu ? makeArm64CoverageSink() : null;
    const reply = runGuest({
      code,
      stdin: new Uint8Array(0),
      limits: DEFAULT_LIMITS,
      trace: false,
      maxSteps: 10_000,
      unverified,
      requireNamespaces,
      targetArch: arch.id,
      profileId: profile.id,
      regs,
      collectCoverage: collectCov && !useArm64Emu,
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
    const status = extractReplyStatus(reply);
    const callList = reply.run.calls;
    const res =
      callList !== undefined && callList !== null && callList.length > 0
        ? normalizeHexResult(callList[0])
        : normalizeHexResult(reply.run.result);
    return { status, result: res };
  };

  const runSingleBuffer = (
    code: Uint8Array,
    unverified: boolean,
    buf: Uint8Array,
    collectCov: boolean,
    hitOffsets: Set<number> | null,
  ): { status: string; result: string | null } => {
    const emuSink = collectCov && useArm64Emu ? makeArm64CoverageSink() : null;
    const reply = runGuest({
      code,
      stdin: buf,
      limits: DEFAULT_LIMITS,
      trace: false,
      maxSteps: 50_000,
      unverified,
      requireNamespaces,
      targetArch: arch.id,
      profileId: profile.id,
      collectCoverage: collectCov && !useArm64Emu,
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
    return { status: extractReplyStatus(reply), result: normalizeHexResult(reply.run.result) };
  };

  const hitOffsets = new Set<number>();
  const rng = createRng(seed);
  let executed = 0;

  if (!isBufferMode) {
    // Scalar mode (`opaque-ints`): batch up to 64 calls per `guest-exec` spawn on x86-64.
    while (executed < casesRequested) {
      const batchSize = isArm64 ? 1 : Math.min(BATCH_CALLS_MAX, casesRequested - executed);
      const batchCases: ScalarCase[] = [];
      const batchRegs: Record<string, string>[] = [];
      for (let b = 0; b < batchSize; b++) {
        const sc = nextScalarCase(arch, executed + b, rng);
        batchCases.push(sc);
        batchRegs.push(sc.regs);
      }

      const wantCov = executed < MAX_COVERAGE_PROBES;
      if (isArm64) {
        const sc = batchCases[0]!;
        const rOrig = runSingleScalar(origCodeBuf, true, sc.regs, false, null);
        const rNew = runSingleScalar(newCodeBuf, true, sc.regs, wantCov, wantCov ? hitOffsets : null);
        if (rOrig.status.startsWith("error:") || rNew.status.startsWith("error:")) {
          return failEarly(
            "fuzz-runner-unavailable",
            `AArch64 runner failed: orig=${rOrig.status}, new=${rNew.status}`,
            codeSpliceSha,
            subjDigest,
          );
        }
        if (rOrig.status !== "ok" || rNew.status !== "ok") {
          return failEarly(
            "fuzz-execution-fault",
            `differential fuzz execution did not return cleanly at case ${String(executed)}: orig=${rOrig.status}, new=${rNew.status}`,
            codeSpliceSha,
            subjDigest,
          );
        }
        executed += 1;
        if (rOrig.status !== rNew.status || rOrig.result !== rNew.result) {
          const ce = shrinkScalarCounterexample(arch, executed - 1, sc, rOrig, rNew, (regs) => {
            const o = runSingleScalar(origCodeBuf, true, regs, false, null);
            const n = runSingleScalar(newCodeBuf, true, regs, false, null);
            return { orig: o, next: n };
          });
          return buildFuzzReport({
            ok: false,
            code: "fuzz-mismatch",
            message: `differential mismatch at case ${String(ce.case_index)}: orig=${ce.orig_status}/${String(ce.orig_result)} vs new=${ce.new_status}/${String(ce.new_result)}`,
            gate_passed: false,
            preregistered_gate_met: false,
            target: parsed.target,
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
          calls: batchRegs,
          collectCoverage: wantCov,
        });

        const origStatus = extractReplyStatus(rOrig);
        const newStatus = extractReplyStatus(rNew);
        if (origStatus.startsWith("error:") || newStatus.startsWith("error:")) {
          return failEarly(
            "fuzz-runner-unavailable",
            `guest-exec failed: orig=${origStatus} (${rOrig.detail}), new=${newStatus} (${rNew.detail})`,
            codeSpliceSha,
            subjDigest,
          );
        }
        if (origStatus !== "ok" || newStatus !== "ok") {
          return failEarly(
            "fuzz-execution-fault",
            `differential fuzz batch did not return cleanly at case ${String(executed)}: orig=${origStatus}, new=${newStatus}`,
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
          if (origStatus !== newStatus || oRes !== nRes || origCalls.length !== batchSize || newCalls.length !== batchSize) {
            const sc = batchCases[b]!;
            const ce = shrinkScalarCounterexample(
              arch,
              executed + b,
              sc,
              { status: origStatus, result: oRes },
              { status: newStatus, result: nRes },
              (regs) => ({
                orig: runSingleScalar(origCodeBuf, true, regs, false, null),
                next: runSingleScalar(newCodeBuf, true, regs, false, null),
              }),
            );
            return buildFuzzReport({
              ok: false,
              code: "fuzz-mismatch",
              message: `differential mismatch at case ${String(ce.case_index)}: orig=${ce.orig_status}/${String(ce.orig_result)} vs new=${ce.new_status}/${String(ce.new_result)}`,
              gate_passed: false,
              preregistered_gate_met: false,
              target: parsed.target,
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
    // Buffer mode (`buf-len-to-u64`, `bytes-slice-to-u64`, `string-to-u64`).
    while (executed < casesRequested) {
      const buf = nextBufferCase(executed, rng, maxInputBytes);
      const wantCov = executed < MAX_COVERAGE_PROBES;
      const rOrig = runSingleBuffer(origCodeBuf, true, buf, false, null);
      const rNew = runSingleBuffer(newCodeBuf, true, buf, wantCov, wantCov ? hitOffsets : null);
      if (rOrig.status.startsWith("error:") || rNew.status.startsWith("error:")) {
        return failEarly(
          "fuzz-runner-unavailable",
          `guest-exec failed: orig=${rOrig.status}, new=${rNew.status}`,
          codeSpliceSha,
          subjDigest,
        );
      }
      if (rOrig.status !== "ok" || rNew.status !== "ok") {
        return failEarly(
          "fuzz-execution-fault",
          `differential fuzz buffer case ${String(executed)} did not return cleanly: orig=${rOrig.status}, new=${rNew.status}`,
          codeSpliceSha,
          subjDigest,
        );
      }
      executed += 1;
      if (rOrig.status !== rNew.status || rOrig.result !== rNew.result) {
        const ce = shrinkBufferCounterexample(executed - 1, buf, rOrig, rNew, (cand) => ({
          orig: runSingleBuffer(origCodeBuf, true, cand, false, null),
          next: runSingleBuffer(newCodeBuf, true, cand, false, null),
        }));
        return buildFuzzReport({
          ok: false,
          code: "fuzz-mismatch",
          message: `differential mismatch at case ${String(ce.case_index)}: orig=${ce.orig_status}/${String(ce.orig_result)} vs new=${ce.new_status}/${String(ce.new_result)}`,
          gate_passed: false,
          preregistered_gate_met: false,
          target: parsed.target,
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
  arch: ArchDescriptor,
  caseIndex: number,
  initial: ScalarCase,
  origOutcome: { status: string; result: string | null },
  newOutcome: { status: string; result: string | null },
  probe: (regs: Record<string, string>) => {
    orig: { status: string; result: string | null };
    next: { status: string; result: string | null };
  },
): NativePatchFuzzCounterexample {
  let hi0 = initial.hi0;
  let lo0 = initial.lo0;
  let hi1 = initial.hi1;
  let lo1 = initial.lo1;
  let hi2 = initial.hi2;
  let lo2 = initial.lo2;
  let bestOrig = origOutcome;
  let bestNew = newOutcome;
  let minimized = false;
  let steps = 0;

  const tryCand = (
    cHi0: number, cLo0: number, cHi1: number, cLo1: number, cHi2: number, cLo2: number,
  ): boolean => {
    if (steps >= MAX_SHRINK_STEPS) return false;
    steps += 1;
    const regs = buildScalarRegMap(arch, cHi0, cLo0, cHi1, cLo1, cHi2, cLo2);
    const r = probe(regs);
    if (r.orig.status !== r.next.status || r.orig.result !== r.next.result) {
      hi0 = cHi0; lo0 = cLo0;
      hi1 = cHi1; lo1 = cLo1;
      hi2 = cHi2; lo2 = cLo2;
      bestOrig = r.orig;
      bestNew = r.next;
      minimized = true;
      return true;
    }
    return false;
  };

  // Try zeroing upper halves and secondary args first, then halving primary argument toward 0.
  if (hi2 !== 0 || lo2 !== 0) tryCand(hi0, lo0, hi1, lo1, 0, 0);
  if (hi1 !== 0 || lo1 !== 0) tryCand(hi0, lo0, 0, 0, hi2, lo2);
  if (hi0 !== 0) tryCand(0, lo0, hi1, lo1, hi2, lo2);
  if (lo0 !== 0) tryCand(hi0, 0, hi1, lo1, hi2, lo2);
  while (lo0 > 1 && steps < MAX_SHRINK_STEPS) {
    const half = lo0 >>> 1;
    if (!tryCand(hi0, half, hi1, lo1, hi2, lo2)) break;
  }

  return {
    case_index: caseIndex,
    input_kind: "scalar",
    input_hex: "",
    input_regs: buildScalarRegMap(arch, hi0, lo0, hi1, lo1, hi2, lo2),
    orig_status: bestOrig.status,
    new_status: bestNew.status,
    orig_result: bestOrig.result,
    new_result: bestNew.result,
    minimized,
  };
}

function shrinkBufferCounterexample(
  caseIndex: number,
  initial: Uint8Array,
  origOutcome: { status: string; result: string | null },
  newOutcome: { status: string; result: string | null },
  probe: (cand: Uint8Array) => {
    orig: { status: string; result: string | null };
    next: { status: string; result: string | null };
  },
): NativePatchFuzzCounterexample {
  let best = initial;
  let bestOrig = origOutcome;
  let bestNew = newOutcome;
  let minimized = false;
  let steps = 0;

  const tryBuf = (cand: Uint8Array): boolean => {
    if (steps >= MAX_SHRINK_STEPS) return false;
    steps += 1;
    const r = probe(cand);
    if (r.orig.status !== r.next.status || r.orig.result !== r.next.result) {
      best = cand;
      bestOrig = r.orig;
      bestNew = r.next;
      minimized = true;
      return true;
    }
    return false;
  };

  if (best.length > 0) tryBuf(new Uint8Array(0));
  while (best.length > 1 && steps < MAX_SHRINK_STEPS) {
    const half = best.length >>> 1;
    if (tryBuf(best.subarray(0, half))) continue;
    if (tryBuf(best.subarray(half))) continue;
    if (tryBuf(best.subarray(0, best.length - 1))) continue;
    break;
  }

  return {
    case_index: caseIndex,
    input_kind: "buffer",
    input_hex: bytesToHexLower(best),
    input_regs: {},
    orig_status: bestOrig.status,
    new_status: bestNew.status,
    orig_result: bestOrig.result,
    new_result: bestNew.result,
    minimized,
  };
}
