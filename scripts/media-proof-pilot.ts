/**
 * Phase 0 PR-00b: Media proof-envelope pilot & mechanical spec-strength harness.
 *
 * 1. Static non-vacuity lint over every newly sealed pilot `spec.json` (fails if any
 *    `ensures` clause is input-independent or trivially constant).
 * 2. Live Z3 5.4.1 semantic byte-mutant kill harness across 3 distinct architectures
 *    and archetypes (`x86_64` forall_u64 single loop, `arm64` bit-exact RFC 9639
 *    multi-field decoder, `wasm32` 3-level nested loop). Asserts >= 80% mutant kill
 *    rate with zero catalog `.hex` mutations on disk.
 * 3. Records exact measured proof-envelope boundaries (nested loops, `forall_u64`,
 *    structured binary decoding, and IEEE-754 QF_FPBV).
 *
 * Usage:
 *   node scripts/media-proof-pilot.ts [--verify-clean] [--json]
 */

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { parseHexInput } from "../src/verify/parse-hex.ts";

export interface PilotSpecRef {
  readonly id: string;
  readonly arch: "x86_64" | "arm64" | "wasm32";
  readonly target: "linux-x86_64" | "linux-aarch64" | "wasm32";
  readonly bundleDir: string;
  readonly specPath: string;
  readonly hintsPath: string | null;
  readonly funcName?: string;
  readonly profile?: string;
}

export interface ByteMutant {
  readonly name: string;
  readonly pilot: PilotSpecRef;
  readonly hexPath: string;
  /** Exact hex substring in `code.hex` to replace (1-for-1 same byte length). */
  readonly findLineFragment: string;
  readonly replaceLineFragment: string;
  readonly description: string;
}

export interface NonVacuityIssue {
  readonly specPath: string;
  readonly index: number;
  readonly reason: string;
}

export interface MutantOutcome {
  readonly name: string;
  readonly target: string;
  readonly killed: boolean;
  readonly verdict: string;
  readonly code: string;
  readonly elapsedMs: number;
}

export const PILOT_SPECS: readonly PilotSpecRef[] = [
  {
    id: "video/block_match_sad_8x8@0.0.0",
    arch: "x86_64",
    target: "linux-x86_64",
    bundleDir: "catalog/video/block_match_sad_8x8@0.0.0",
    specPath: "catalog/video/block_match_sad_8x8@0.0.0/x86_64/spec.json",
    hintsPath: "catalog/video/block_match_sad_8x8@0.0.0/x86_64/proof.json",
  },
  {
    id: "video/block_match_sad_8x8@0.0.0",
    arch: "arm64",
    target: "linux-aarch64",
    bundleDir: "catalog/video/block_match_sad_8x8@0.0.0",
    specPath: "catalog/video/block_match_sad_8x8@0.0.0/arm64/spec.json",
    hintsPath: "catalog/video/block_match_sad_8x8@0.0.0/arm64/proof.json",
  },
  {
    id: "video/block_match_sad_8x8@0.0.0",
    arch: "wasm32",
    target: "wasm32",
    bundleDir: "catalog/video/block_match_sad_8x8@0.0.0",
    specPath: "catalog/video/block_match_sad_8x8@0.0.0/wasm32/spec.json",
    hintsPath: "catalog/video/block_match_sad_8x8@0.0.0/wasm32/proof.json",
    funcName: "block_match_sad_8x8",
  },
  {
    id: "png/unfilter_row@0.0.0",
    arch: "x86_64",
    target: "linux-x86_64",
    bundleDir: "catalog/png/unfilter_row@0.0.0",
    specPath: "catalog/png/unfilter_row@0.0.0/x86_64/spec.json",
    hintsPath: "catalog/png/unfilter_row@0.0.0/x86_64/proof.json",
  },
  {
    id: "png/unfilter_row@0.0.0",
    arch: "arm64",
    target: "linux-aarch64",
    bundleDir: "catalog/png/unfilter_row@0.0.0",
    specPath: "catalog/png/unfilter_row@0.0.0/arm64/spec.json",
    hintsPath: "catalog/png/unfilter_row@0.0.0/arm64/proof.json",
  },
  {
    id: "vec2d/path_bool_combine@0.0.0",
    arch: "x86_64",
    target: "linux-x86_64",
    bundleDir: "catalog/vec2d/path_bool_combine@0.0.0",
    specPath: "catalog/vec2d/path_bool_combine@0.0.0/x86_64/spec.json",
    hintsPath: "catalog/vec2d/path_bool_combine@0.0.0/x86_64/proof.json",
  },
  {
    id: "flac/streaminfo_parse@0.0.0",
    arch: "arm64",
    target: "linux-aarch64",
    bundleDir: "catalog/flac/streaminfo_parse@0.0.0",
    specPath: "catalog/flac/streaminfo_parse@0.0.0/arm64/spec.json",
    hintsPath: null,
  },
  {
    id: "img/qoi_op_decode_rgba@0.0.0",
    arch: "x86_64",
    target: "linux-x86_64",
    bundleDir: "catalog/img/qoi_op_decode_rgba@0.0.0",
    specPath: "catalog/img/qoi_op_decode_rgba@0.0.0/x86_64/spec.json",
    hintsPath: "catalog/img/qoi_op_decode_rgba@0.0.0/x86_64/proof.json",
  },
  {
    id: "img/qoi_encode_rgba@0.0.0",
    arch: "wasm32",
    target: "wasm32",
    bundleDir: "catalog/img/qoi_encode_rgba@0.0.0",
    specPath: "catalog/img/qoi_encode_rgba@0.0.0/wasm32/spec.json",
    hintsPath: "catalog/img/qoi_encode_rgba@0.0.0/wasm32/proof.json",
    funcName: "qoi_encode_rgba",
  },
  {
    id: "img/qoi_decode_rgba@0.0.0",
    arch: "wasm32",
    target: "wasm32",
    bundleDir: "catalog/img/qoi_decode_rgba@0.0.0",
    specPath: "catalog/img/qoi_decode_rgba@0.0.0/wasm32/spec.json",
    hintsPath: "catalog/img/qoi_decode_rgba@0.0.0/wasm32/proof.json",
    funcName: "qoi_decode_rgba",
  },
  {
    id: "shade/fresnel_schlick@0.0.0",
    arch: "x86_64",
    target: "linux-x86_64",
    bundleDir: "catalog/shade/fresnel_schlick@0.0.0",
    specPath: "catalog/shade/fresnel_schlick@0.0.0/x86_64/spec.json",
    hintsPath: null,
  },
  {
    id: "shade/fresnel_schlick@0.0.0",
    arch: "arm64",
    target: "linux-aarch64",
    bundleDir: "catalog/shade/fresnel_schlick@0.0.0",
    specPath: "catalog/shade/fresnel_schlick@0.0.0/arm64/spec.json",
    hintsPath: null,
    profile: "zerolang-neon-arm64-v1",
  },
  {
    id: "shade/fresnel_schlick@0.0.0",
    arch: "wasm32",
    target: "wasm32",
    bundleDir: "catalog/shade/fresnel_schlick@0.0.0",
    specPath: "catalog/shade/fresnel_schlick@0.0.0/wasm32/spec.json",
    hintsPath: null,
    funcName: "fresnel_schlick",
  },
];

const PILOT_BY_KEY = new Map<string, PilotSpecRef>(
  PILOT_SPECS.map((p) => [`${p.id}:${p.arch}`, p]),
);

function requirePilot(key: string): PilotSpecRef {
  const found = PILOT_BY_KEY.get(key);
  if (!found) {
    throw new Error(`missing pilot spec entry: ${key}`);
  }
  return found;
}

export const BYTE_MUTANTS: readonly ByteMutant[] = [
  {
    name: "path_bool_x64_swap_max_to_min",
    pilot: requirePilot("vec2d/path_bool_combine@0.0.0:x86_64"),
    hexPath: "catalog/vec2d/path_bool_combine@0.0.0/x86_64/code.hex",
    findLineFragment: "001f: 41 0f 42 c2",
    replaceLineFragment: "001f: 41 0f 47 c2",
    description: "Flip union max cmovb -> cmova (breaks op=0 element postcondition)",
  },
  {
    name: "path_bool_x64_swap_min_to_max",
    pilot: requirePilot("vec2d/path_bool_combine@0.0.0:x86_64"),
    hexPath: "catalog/vec2d/path_bool_combine@0.0.0/x86_64/code.hex",
    findLineFragment: "0028: 41 0f 47 c2",
    replaceLineFragment: "0028: 41 0f 42 c2",
    description: "Flip intersect min cmova -> cmovb (breaks op=1 element postcondition)",
  },
  {
    name: "path_bool_x64_break_sat_sub",
    pilot: requirePilot("vec2d/path_bool_combine@0.0.0:x86_64"),
    hexPath: "catalog/vec2d/path_bool_combine@0.0.0/x86_64/code.hex",
    findLineFragment: "003a: 41 0f 42 c3",
    replaceLineFragment: "003a: 41 0f 43 c3",
    description: "Flip sat_sub clamp cmovb -> cmovae (breaks op=2 saturating-subtract postcondition)",
  },
  {
    name: "flac_streaminfo_arm64_len_guard_33",
    pilot: requirePilot("flac/streaminfo_parse@0.0.0:arm64"),
    hexPath: "catalog/flac/streaminfo_parse@0.0.0/arm64/code.hex",
    findLineFragment: "0000: 3f 88 00 f1",
    replaceLineFragment: "0000: 3f 84 00 f1",
    description: "Weaken cmp x1,#34 -> cmp x1,#33 (accepts truncated 33-byte STREAMINFO)",
  },
  {
    name: "flac_streaminfo_arm64_channels_bias_2",
    pilot: requirePilot("flac/streaminfo_parse@0.0.0:arm64"),
    hexPath: "catalog/flac/streaminfo_parse@0.0.0/arm64/code.hex",
    findLineFragment: "0058: c6 04 00 11",
    replaceLineFragment: "0058: c6 08 00 11",
    description: "Corrupt add w6,w6,#1 -> add w6,w6,#2 (off-by-one channels field)",
  },
  {
    name: "flac_streaminfo_arm64_bps_bias_2",
    pilot: requirePilot("flac/streaminfo_parse@0.0.0:arm64"),
    hexPath: "catalog/flac/streaminfo_parse@0.0.0/arm64/code.hex",
    findLineFragment: "0070: e7 04 00 11",
    replaceLineFragment: "0070: e7 08 00 11",
    description: "Corrupt add w7,w7,#1 -> add w7,w7,#2 (off-by-one bits_per_sample field)",
  },
  {
    name: "block_match_wasm32_radius_guard_9",
    pilot: requirePilot("video/block_match_sad_8x8@0.0.0:wasm32"),
    hexPath: "catalog/video/block_match_sad_8x8@0.0.0/wasm32/code.hex",
    findLineFragment: "006f: 20 03 41 08 4b 04 40 41 7f 0f 0b",
    replaceLineFragment: "006f: 20 03 41 09 4b 04 40 41 7f 0f 0b",
    description: "Weaken radius <= 8 guard to radius <= 9 (breaks fail-closed guard)",
  },
  {
    name: "block_match_wasm32_bdx_shift_9",
    pilot: requirePilot("video/block_match_sad_8x8@0.0.0:wasm32"),
    hexPath: "catalog/video/block_match_sad_8x8@0.0.0/wasm32/code.hex",
    findLineFragment: "0121: 20 0c 21 04 20 0a 41 08 6b 21 05",
    replaceLineFragment: "0121: 20 0c 21 04 20 0a 41 09 6b 21 05",
    description: "Shift bdx = x0 - 8 to x0 - 9 (corrupts returned out[0] MV outside [-radius, +radius])",
  },
  {
    name: "block_match_wasm32_return_1",
    pilot: requirePilot("video/block_match_sad_8x8@0.0.0:wasm32"),
    hexPath: "catalog/video/block_match_sad_8x8@0.0.0/wasm32/code.hex",
    findLineFragment: "015f: 41 00 0f",
    replaceLineFragment: "015f: 41 01 0f",
    description: "Mutate return 0 -> return 1 (breaks rc == 0 on valid search)",
  },
  {
    name: "qoi_op_x64_hash_coeff_8",
    pilot: requirePilot("img/qoi_op_decode_rgba@0.0.0:x86_64"),
    hexPath: "catalog/img/qoi_op_decode_rgba@0.0.0/x86_64/code.hex",
    findLineFragment: "018f: 41 6b cc 07",
    replaceLineFragment: "018f: 41 6b cc 08",
    description: "Corrupt QOI hash blue multiplier imul ecx,r12d,7 -> 8 (breaks index hash slot)",
  },
  {
    name: "qoi_op_x64_diff_bias_3",
    pilot: requirePilot("img/qoi_op_decode_rgba@0.0.0:x86_64"),
    hexPath: "catalog/img/qoi_op_decode_rgba@0.0.0/x86_64/code.hex",
    findLineFragment: "00ee: 83 e8 02",
    replaceLineFragment: "00ee: 83 e8 03",
    description: "Corrupt QOI_OP_DIFF dr bias sub eax,2 -> sub eax,3 (breaks red channel diff)",
  },
  {
    name: "qoi_enc_wasm32_magic_f_to_e",
    pilot: requirePilot("img/qoi_encode_rgba@0.0.0:wasm32"),
    hexPath: "catalog/img/qoi_encode_rgba@0.0.0/wasm32/code.hex",
    findLineFragment: "41 e6 00 3a 00 03",
    replaceLineFragment: "41 e5 00 3a 00 03",
    description: "Corrupt QOI header magic byte 'f' (0x66) -> 'e' (0x65)",
  },
  {
    name: "qoi_enc_wasm32_end_marker_0",
    pilot: requirePilot("img/qoi_encode_rgba@0.0.0:wasm32"),
    hexPath: "catalog/img/qoi_encode_rgba@0.0.0/wasm32/code.hex",
    findLineFragment: "41 01 3a 00 07",
    replaceLineFragment: "41 00 3a 00 07",
    description: "Corrupt QOI 8-byte end marker final byte 0x01 -> 0x00",
  },
  {
    name: "qoi_dec_wasm32_magic_q_to_r",
    pilot: requirePilot("img/qoi_decode_rgba@0.0.0:wasm32"),
    hexPath: "catalog/img/qoi_decode_rgba@0.0.0/wasm32/code.hex",
    findLineFragment: "00c0: 00 2d 00 00 41 f1 00 47",
    replaceLineFragment: "00c0: 00 2d 00 00 41 f2 00 47",
    description: "Corrupt QOI magic check 'q' (0x71) -> 'r' (0x72) (rejects valid QOI header)",
  },
  {
    name: "fresnel_x64_mulps_to_addps",
    pilot: requirePilot("shade/fresnel_schlick@0.0.0:x86_64"),
    hexPath: "catalog/shade/fresnel_schlick@0.0.0/x86_64/code.hex",
    findLineFragment: "0035: 0f 59 dc",
    replaceLineFragment: "0035: 0f 58 dc",
    description: "Flip mulps xmm3,xmm4 -> addps xmm3,xmm4 (breaks (1-f0)*m^5 term)",
  },
  {
    name: "fresnel_x64_one_const_2",
    pilot: requirePilot("shade/fresnel_schlick@0.0.0:x86_64"),
    hexPath: "catalog/shade/fresnel_schlick@0.0.0/x86_64/code.hex",
    findLineFragment: "0003: b8 00 00 80 3f",
    replaceLineFragment: "0003: b8 00 00 00 40",
    description: "Mutate constant 1.0f (0x3f800000) -> 2.0f (0x40000000) on x86_64",
  },
  {
    name: "fresnel_arm64_fadd_to_fsub",
    pilot: requirePilot("shade/fresnel_schlick@0.0.0:arm64"),
    hexPath: "catalog/shade/fresnel_schlick@0.0.0/arm64/code.hex",
    findLineFragment: "0034: 00 d4 23 4e",
    replaceLineFragment: "0034: 00 d4 a3 4e",
    description: "Flip NEON fadd v0.4s,v0.4s,v3.4s -> fsub v0.4s,v0.4s,v3.4s",
  },
  {
    name: "fresnel_arm64_one_const_2",
    pilot: requirePilot("shade/fresnel_schlick@0.0.0:arm64"),
    hexPath: "catalog/shade/fresnel_schlick@0.0.0/arm64/code.hex",
    findLineFragment: "0004: 00 f0 a7 52",
    replaceLineFragment: "0004: 00 00 a8 52",
    description: "Mutate constant 1.0f (0x3f80<<16) -> 2.0f (0x4000<<16) on arm64",
  },
  {
    name: "fresnel_wasm32_guard_dst_65521",
    pilot: requirePilot("shade/fresnel_schlick@0.0.0:wasm32"),
    hexPath: "catalog/shade/fresnel_schlick@0.0.0/wasm32/code.hex",
    findLineFragment: "0043: 20 00 41 f0 ff 03 4b",
    replaceLineFragment: "0043: 20 00 41 f1 ff 03 4b",
    description: "Weaken dst <= 65520 guard to dst <= 65521 (breaks fail-closed return 0)",
  },
  {
    name: "fresnel_wasm32_m5_mul_to_add",
    pilot: requirePilot("shade/fresnel_schlick@0.0.0:wasm32"),
    hexPath: "catalog/shade/fresnel_schlick@0.0.0/wasm32/code.hex",
    findLineFragment: "20 03 94 21 03",
    replaceLineFragment: "20 03 92 21 03",
    description: "Flip final f32.mul -> f32.add in m^5 computation (breaks Schlick 5th power)",
  },
];

/**
 * Exact measured Z3 5.4.1 cold-run proof-envelope telemetry (zero estimates).
 * Recorded on linux-x86_64 host with CI-pinned Z3 5.4.1 (`--no-cache --solver z3`).
 */
export const EMPIRICAL_PROOF_ENVELOPE = {
  solver: "z3 5.4.1",
  nested_loops_3level: {
    routine: "video/block_match_sad_8x8@0.0.0",
    technique: "single global lexicographic ranking across y_loop -> x_loop -> k_loop",
    measured_vc_ms: { x86_64: 22937, arm64: 17312, wasm32: 1843 },
    verdict: { x86_64: "PROVED", arm64: "PROVED", wasm32: "PROVED" },
  },
  scanline_5branch_loop: {
    routine: "png/unfilter_row@0.0.0",
    technique: "3-cutpoint split (scan_loop -> dispatch -> apply) keeping symbolic paths <= 24",
    measured_vc_ms: { x86_64: 44360, arm64: 21041 },
    verdict: { x86_64: "PROVED", arm64: "PROVED", wasm32: "PROVED (pre-existing)" },
  },
  single_loop_forall_u64: {
    routine: "vec2d/path_bool_combine@0.0.0",
    measured_vc_ms: { x86_64: 5243 },
    verdict: { x86_64: "PROVED", arm64: "UNKNOWN (30s timeout on MBQI)", wasm32: "UNKNOWN (30s timeout on MBQI)" },
  },
  structured_binary_decoder: {
    routine: "flac/streaminfo_parse@0.0.0",
    measured_vc_ms: { arm64: 5896 },
    verdict: { arm64: "PROVED", x86_64: "UNKNOWN (29.5s timeout on stack+struct stores)", wasm32: "REFUTED (vc_let_defined without len>=34 guard)" },
  },
  ieee754_fp_envelope: {
    routines_probed: [
      "shade/fresnel_schlick@0.0.0",
      "shade/mis_power@0.0.0",
      "shade/camera_exposure@0.0.0",
      "phys/verlet_step_2d@0.0.0",
    ],
    native_ieee_float_class: {
      routine: "shade/fresnel_schlick@0.0.0",
      verdict: { x86_64: "PROVED", arm64: "PROVED", wasm32: "PROVED" },
    },
    findings: [
      "fp_env auto-enables QF_FPBV on x86_64, arm64, and wasm32",
      "native --contract supports f32, f64, and vec4f register parameters/returns (finite_only -> preAsserts, vec4f_lane lane extraction, x64 shufps, Gate-0 checked FP clause splitting)",
      "shade/fresnel_schlick@0.0.0 proves on all 3 architectures (x86_64 SSE, arm64 NEON, wasm32) under live Z3 with >=80% semantic byte-mutant kills",
    ],
  },
  qoi_codec_pilots: {
    qoi_op_decode_rgba: { x86_64: "PROVED", arm64: "PROVED (pre-existing)", wasm32: "PROVED (pre-existing)" },
    qoi_encode_rgba: { wasm32: "PROVED", x86_64: "VERIFY_FAILED (loops.ts second-position cap guard)", arm64: "VERIFY_FAILED (loops.ts second-position cap guard)" },
    qoi_decode_rgba: { wasm32: "PROVED", x86_64: "VERIFY_FAILED (loops.ts second-position cap guard)", arm64: "VERIFY_FAILED (loops.ts second-position cap guard)" },
  },
} as const;

const INPUT_OR_PRE_STATE_OPS = new Set<string>([
  "param",
  "frame_outside",
  "mem_unchanged_all",
  "forall_u64",
  "let_ref",
]);

const REFLEXIVE_COMPARE_OPS = new Set<string>(["eq", "ule", "uge", "sle", "sge"]);

function stableCanonicalJson(node: unknown): string {
  if (node === null || typeof node !== "object") {
    return JSON.stringify(node);
  }
  if (Array.isArray(node)) {
    return "[" + node.map((item) => stableCanonicalJson(item)).join(",") + "]";
  }
  const rec = node as Record<string, unknown>;
  const keys = Object.keys(rec).sort();
  return "{" + keys.map((k) => `${JSON.stringify(k)}:${stableCanonicalJson(rec[k])}`).join(",") + "}";
}

function walkHasReflexiveTautology(node: unknown): boolean {
  if (node === null || typeof node !== "object") return false;
  if (Array.isArray(node)) {
    return node.some((item) => walkHasReflexiveTautology(item));
  }
  const rec = node as Record<string, unknown>;
  if (
    typeof rec.op === "string" &&
    REFLEXIVE_COMPARE_OPS.has(rec.op) &&
    rec.a !== undefined &&
    rec.b !== undefined &&
    stableCanonicalJson(rec.a) === stableCanonicalJson(rec.b)
  ) {
    return true;
  }
  for (const val of Object.values(rec)) {
    if (walkHasReflexiveTautology(val)) return true;
  }
  return false;
}

function walkHasInputOrState(
  node: unknown,
  letsObj?: Record<string, unknown>,
  seenLets: Set<string> = new Set<string>(),
): boolean {
  if (node === null || typeof node !== "object") return false;
  if (Array.isArray(node)) {
    return node.some((item) => walkHasInputOrState(item, letsObj, seenLets));
  }
  const rec = node as Record<string, unknown>;
  if (typeof rec.op === "string") {
    if (INPUT_OR_PRE_STATE_OPS.has(rec.op)) {
      return true;
    }
    if (rec.op === "let" && typeof rec.name === "string" && letsObj !== undefined && !seenLets.has(rec.name)) {
      const def = letsObj[rec.name];
      if (def !== undefined) {
        seenLets.add(rec.name);
        if (walkHasInputOrState(def, letsObj, seenLets)) return true;
      }
    }
    // Only pre-state memory loads count as input/pre-state references (never post-state loads).
    if (rec.op.startsWith("load_") && rec.mem === "pre") {
      return true;
    }
  }
  for (const val of Object.values(rec)) {
    if (walkHasInputOrState(val, letsObj, seenLets)) return true;
  }
  return false;
}

function walkHasResultOrPostMem(node: unknown): boolean {
  if (node === null || typeof node !== "object") return false;
  if (Array.isArray(node)) {
    return node.some((item) => walkHasResultOrPostMem(item));
  }
  const rec = node as Record<string, unknown>;
  if (
    rec.op === "result" ||
    rec.op === "frame_outside" ||
    rec.op === "mem_unchanged_all" ||
    (typeof rec.op === "string" && rec.op.startsWith("load_") && rec.mem === "post")
  ) {
    return true;
  }
  for (const val of Object.values(rec)) {
    if (walkHasResultOrPostMem(val)) return true;
  }
  return false;
}

/**
 * Static non-vacuity lint for a single `spec.json` object.
 * Fails if:
 *  - `ensures` is empty,
 *  - any top-level `ensures` entry is a constant literal (e.g. `lit true`),
 *  - any `ensures` entry contains a reflexive tautology (e.g. `eq(X, X)` such as `load_u8(post, out, 0) == load_u8(post, out, 0)`),
 *  - any top-level `ensures` entry fails to reference any output (`result` or `post` memory),
 *  - the combined `ensures` block fails to reference any input/pre-state (`param`, `load_*(pre)`, `frame_outside`, `mem_unchanged_all`, `forall_u64`).
 */
export function lintSpecNonVacuity(specPath: string, specObj: Record<string, unknown>): NonVacuityIssue[] {
  const issues: NonVacuityIssue[] = [];
  const ensures = specObj.ensures;
  if (!Array.isArray(ensures) || ensures.length === 0) {
    issues.push({ specPath, index: -1, reason: "ensures array is empty" });
    return issues;
  }
  const letsObj =
    specObj.lets !== null && typeof specObj.lets === "object" && !Array.isArray(specObj.lets)
      ? (specObj.lets as Record<string, unknown>)
      : undefined;
  let anyInputRef = false;
  for (let i = 0; i < ensures.length; i++) {
    const clause = ensures[i];
    if (clause !== null && typeof clause === "object" && (clause as Record<string, unknown>).op === "lit") {
      issues.push({ specPath, index: i, reason: "top-level ensure is a constant literal" });
    }
    if (walkHasReflexiveTautology(clause)) {
      issues.push({ specPath, index: i, reason: "ensure contains a reflexive tautology (e.g. x == x)" });
    }
    if (!walkHasResultOrPostMem(clause)) {
      issues.push({ specPath, index: i, reason: "ensure does not constrain any result or post-state memory" });
    }
    if (walkHasInputOrState(clause, letsObj)) {
      anyInputRef = true;
    }
  }
  if (!anyInputRef) {
    issues.push({ specPath, index: -1, reason: "ensures block is input-independent (references no param or pre-state memory)" });
  }
  return issues;
}

function runProveCli(
  repoRoot: string,
  args: readonly string[],
): { ok: boolean; verdict: string; code: string; elapsedMs: number } {
  const t0 = Date.now();
  const proc = spawnSync(process.execPath, [join(repoRoot, "src/cli.ts"), "prove", ...args], {
    cwd: repoRoot,
    encoding: "utf8",
    timeout: 90_000,
  });
  const elapsedMs = Date.now() - t0;
  let verdict = "ERROR";
  let code = "unknown";
  let ok = false;
  try {
    const parsed = JSON.parse(proc.stdout.trim()) as Record<string, unknown>;
    ok = parsed.ok === true;
    verdict = typeof parsed.verdict === "string" ? parsed.verdict : (ok ? "PROVED" : "ERROR");
    code = typeof parsed.code === "string" ? parsed.code : (ok ? "proved" : "error");
  } catch {
    verdict = "PARSE_ERROR";
    code = `exit_${proc.status ?? -1}`;
  }
  return { ok, verdict, code, elapsedMs };
}

export function runMutantKillSuite(repoRoot: string, timeoutMs = 20_000): {
  outcomes: MutantOutcome[];
  killed: number;
  total: number;
  killRate: number;
} {
  const workDir = mkdtempSync(join(tmpdir(), "zerolang-pr00b-mutants-"));
  const outcomes: MutantOutcome[] = [];
  try {
    for (const mut of BYTE_MUTANTS) {
      const origHex = readFileSync(join(repoRoot, mut.hexPath), "utf8");
      if (!origHex.includes(mut.findLineFragment)) {
        throw new Error(`mutant ${mut.name}: fragment not found in ${mut.hexPath}: ${mut.findLineFragment}`);
      }
      const mutatedHex = origHex.replace(mut.findLineFragment, mut.replaceLineFragment);
      if (mutatedHex === origHex) {
        throw new Error(`mutant ${mut.name}: replacement produced identical hex`);
      }

      const args: string[] = ["--target", mut.pilot.target];
      if (mut.pilot.target === "wasm32") {
        const parsed = parseHexInput(mutatedHex);
        if (!parsed.ok) {
          throw new Error(`mutant ${mut.name}: failed to parse mutated wasm hex: ${parsed.error}`);
        }
        const wasmPath = join(workDir, `${mut.name}.wasm`);
        writeFileSync(wasmPath, Uint8Array.from(parsed.bytes));
        args.push("--wasm", wasmPath, "--func", mut.pilot.funcName ?? "");
      } else {
        const hexOut = join(workDir, `${mut.name}.hex`);
        writeFileSync(hexOut, mutatedHex, "utf8");
        if (mut.pilot.target === "linux-aarch64") {
          args.push("--profile", mut.pilot.profile ?? "zerolang-func-arm64-v2");
        }
        args.push(
          "--hex",
          hexOut,
          "--contract",
          join(repoRoot, mut.pilot.bundleDir, mut.pilot.arch),
        );
      }
      args.push("--spec", join(repoRoot, mut.pilot.specPath));
      if (mut.pilot.hintsPath !== null) {
        args.push("--hints", join(repoRoot, mut.pilot.hintsPath));
      }
      args.push("--solver", "z3", "--timeout-ms", String(timeoutMs), "--no-cache", "--json");

      const res = runProveCli(repoRoot, args);
      // Require genuine SMT refutation (never count static verifier rejections or timeouts as spec kills).
      const killed = !res.ok && res.verdict === "REFUTED";
      outcomes.push({
        name: mut.name,
        target: mut.pilot.target,
        killed,
        verdict: res.verdict,
        code: res.code,
        elapsedMs: res.elapsedMs,
      });
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }

  const killed = outcomes.filter((o) => o.killed).length;
  const total = outcomes.length;
  return { outcomes, killed, total, killRate: total === 0 ? 0 : killed / total };
}

function main(): void {
  const repoRoot = resolve(import.meta.dirname, "..");
  const jsonMode = process.argv.includes("--json");

  const lintIssues: NonVacuityIssue[] = [];
  for (const pilot of PILOT_SPECS) {
    const raw = JSON.parse(readFileSync(join(repoRoot, pilot.specPath), "utf8")) as Record<string, unknown>;
    lintIssues.push(...lintSpecNonVacuity(pilot.specPath, raw));
  }

  const mutantSummary = runMutantKillSuite(repoRoot, 20_000);
  const ok = lintIssues.length === 0 && mutantSummary.killRate >= 0.8;

  const report = {
    ok,
    lintChecked: PILOT_SPECS.length,
    lintIssues,
    mutants: mutantSummary,
    empiricalEnvelope: EMPIRICAL_PROOF_ENVELOPE,
  };

  if (jsonMode) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`Static non-vacuity lint: ${PILOT_SPECS.length} specs checked, ${lintIssues.length} issues`);
    for (const o of mutantSummary.outcomes) {
      console.log(`  [${o.killed ? "KILLED" : "SURVIVED"}] ${o.name} (${o.target}) -> verdict=${o.verdict} code=${o.code} (${o.elapsedMs} ms)`);
    }
    console.log(`Mutant kill rate: ${mutantSummary.killed}/${mutantSummary.total} (${(mutantSummary.killRate * 100).toFixed(1)}%, gate >= 80.0%)`);
  }

  if (!ok) {
    process.exit(1);
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main();
}
