/**
 * Step 7 catalog cutover in shadow mode: runs the shared two-tier IR verifier
 * (`liftAndCheckX64` / `liftAndCheckArm64` + `makeIrStepInsnX64` / `makeIrStepInsnArm64`
 * via `verifyStructure`) on catalog bundles alongside the legacy catalog verifier
 * (`verifyCatalogBundle` in `src/catalog/verify.ts`).
 *
 * - All 94 catalog bundles undergo full contract validation, SHA-256 verification,
 *   decoder cross-check, and IR lifter/decoder semantic-field equality assertion.
 * - `audited_syscall_primitive` bundles (30) enforce the audited syscall policy and
 *   return `audited-syscall-verified` (0 diffs vs `verifyCatalogBundle`).
 * - `self_verified` bundles (64) run through the shared IR verifier with the catalog
 *   size/widening envelope (`maxLeafBytes: 65536`, `widenCap: 67108864`).
 * - Any verdict difference outside `CATALOG_CUTOVER_KNOWN_GAPS` or any false acceptance
 *   (where `verifyCatalogBundle` refuses and `verifyCatalogBundleIr` accepts) fails CI
 *   and lists every difference for a decision.
 */
import { createHash } from "node:crypto";

import { DEFAULT_ARCH, archById, archGprIndex, type ArchDescriptor } from "../arch/descriptor.ts";
import { crossCheckForArch, decodeForArch, profileVerdictForArch } from "../arch/dispatch.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import { clampAlign, gcdAlign } from "../verify/align.ts";
import {
  checkAccessAlignment,
  checkAccessWithCode,
  checkArm64PacPairing,
  checkRequiredAlignMeta,
  checkStackProbes,
  isProvablyNonStackDisjointWrite,
  rodataSegment,
  verifyStructure,
} from "../verify/bounds.ts";
import type { CallContext, CallTarget } from "../verify/calls.ts";
import { buildCfg, type Cfg, type Violation } from "../verify/cfg.ts";
import {
  checkContractRegisters,
  checkContractReturns,
  contractEntryState,
} from "../verify/contract-check.ts";
import {
  clobberBelowRsp,
  copyState,
  emptyFrame,
  joinState,
  topVal,
  type FlowState,
} from "../verify/domain.ts";
import { requireArm64TierForConsumer } from "../verify/ir-arm64.ts";
import { requireTierForConsumer } from "../verify/ir-x64.ts";
import { LEAF_ARM64_PROFILE, arm64ProfileById } from "../verify/isa-arm64.ts";
import { LEAF_PROFILE, profileById, type LeafProfile } from "../verify/isa-profile.ts";
import { type JumpTableContext } from "../verify/jump-tables.ts";
import { liftAndCheckArm64 } from "../verify/lift-arm64.ts";
import { liftAndCheckX64 } from "../verify/lift-x64.ts";
import { certifyLoops } from "../verify/loops.ts";
import { parseHexInput } from "../verify/parse-hex.ts";
import { verifyBoundedRecursion } from "../verify/recursion.ts";
import { solveFlow, type StepInsnFn } from "../verify/transfer.ts";
import { makeIrStepInsnArm64, makeIrStepInsnX64 } from "../verify/transfer-ir.ts";
import {
  MAX_INTRA_HELPER_EVALS,
  calleeEntryStackResidue,
  makeSyntheticHelperCallTarget,
  partitionIntraBundleCalls,
  type IntraBundlePartition,
  type IntraSubroutine,
} from "./intra-calls.ts";
import { parseJson } from "./json.ts";
import { validateContract, type RoutineContract } from "./schema.ts";
import { resolveSealedRoutinePaths, validateBundleDir } from "./validate.ts";
import { CATALOG_PC_REL_CODE_VA, verifyCatalogBundle, type CatalogVerifyReport } from "./verify.ts";

export type CatalogIrVerifyResult = {
  ok: boolean;
  code: string;
  message: string;
  id: string | null;
  version: string | null;
  offset: number | null;
  exactCount: number;
  havocCount: number;
};

export type CatalogCutoverGap = {
  id: string;
  version?: string;
  irCode: string;
  catalogOnlyFeature:
    | "struct-ptr-field-return"
    | "doubling-loop-counter"
    | "signed-int-param-and-doubling-loop"
    | "nonlinear-product-span"
    | "dead-runtime-guard-and-struct-ptr"
    | "2d-nested-event-loop"
    | "high-zero-nibble-scan"
    | "multi-region-dynamic-span";
  reason: string;
};

/**
 * Exact set of `self_verified` catalog bundles that legacy `verifyCatalogBundle` accepts via
 * catalog-only abstract-domain extensions not yet ported to the shared `src/verify/` IR engine.
 * Every other bundle (80 accepted + 4 pinned refusals = 84/94) matches in shadow mode.
 * Any drift in this list (either a new gap or a resolved gap) fails CI so each change is reviewed.
 */
export const CATALOG_CUTOVER_KNOWN_GAPS: readonly CatalogCutoverGap[] = [
  {
    id: "arena/alloc",
    irCode: "return-value",
    catalogOnlyFeature: "struct-ptr-field-return",
    reason: "returns bump pointer loaded from struct_ptr arena header [rdi+8]",
  },
  {
    id: "audio-arm64/binaural_hrtf_itd_ild_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "dual dynamic length parameters (count and ring_len) proven via catalog per-param ltParam",
  },
  {
    id: "audio/binaural_hrtf_itd_ild_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "dual dynamic length parameters (count and ring_len) proven via catalog per-param ltParam",
  },
  {
    id: "audio-arm64/chorus_flanger_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "dual dynamic length parameters (count and ring_len) proven via catalog per-param ltParam",
  },
  {
    id: "audio/chorus_flanger_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "dual dynamic length parameters (count and ring_len) proven via catalog per-param ltParam",
  },
  {
    id: "audio-arm64/delay_line_fb_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "dual dynamic length parameters (count and ring_len) proven via catalog per-param ltParam",
  },
  {
    id: "audio/delay_line_fb_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "dual dynamic length parameters (count and ring_len) proven via catalog per-param ltParam",
  },
  {
    id: "audio-arm64/doppler_delay_shift_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "dual dynamic length parameters (count and ring_len) proven via catalog per-param ltParam",
  },
  {
    id: "audio/doppler_delay_shift_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "dual dynamic length parameters (count and ring_len) proven via catalog per-param ltParam",
  },
  {
    id: "audio-arm64/granular_grain_add_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "dual dynamic length parameters (count and src_len) proven via catalog per-param ltParam",
  },
  {
    id: "audio/granular_grain_add_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "dual dynamic length parameters (count and src_len) proven via catalog per-param ltParam",
  },
  {
    id: "audio-arm64/reverb_allpass_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "dual dynamic length parameters (count and ring_len) proven via catalog per-param ltParam",
  },
  {
    id: "audio/reverb_allpass_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "dual dynamic length parameters (count and ring_len) proven via catalog per-param ltParam",
  },
  {
    id: "audio-arm64/reverb_comb_lp_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "dual dynamic length parameters (count and ring_len) proven via catalog per-param ltParam",
  },
  {
    id: "audio/reverb_comb_lp_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "dual dynamic length parameters (count and ring_len) proven via catalog per-param ltParam",
  },
  {
    id: "core/fmt_i64_dec",
    irCode: "contract-unsupported",
    catalogOnlyFeature: "signed-int-param-and-doubling-loop",
    reason: "signed i64 input parameter (min < 0) plus doubling reciprocal-division loop",
  },
  {
    id: "core-arm64/fmt_i64_dec",
    irCode: "contract-unsupported",
    catalogOnlyFeature: "signed-int-param-and-doubling-loop",
    reason: "signed i64 input parameter (min < 0) is outside the unsigned leaf IR domain",
  },
  {
    id: "core/fmt_u64_dec",
    irCode: "non-monotone-back-edge",
    catalogOnlyFeature: "doubling-loop-counter",
    reason: "reciprocal-division loop doubles counter via `add ecx, ecx` (4->8->16->32->64)",
  },
  {
    id: "core/sort_u64",
    irCode: "contract-unsupported",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "array span `n * 8` with unbounded `n <= profile.max_tracked` overflows tracked span domain",
  },
  {
    id: "core-arm64/sort_u64",
    irCode: "contract-unsupported",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "array span `n * 8` with unbounded `n <= profile.max_tracked` overflows tracked span domain",
  },
  {
    id: "geom-arm64/mesh_smooth_normals",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "AArch64 multi-step triangle index walk and dynamic `12 * idx` gather/scatter",
  },
  {
    id: "geom-arm64/mesh_tangents_accum",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "AArch64 multi-step triangle index walk and dynamic `12/24 * idx` gather/scatter",
  },
  {
    id: "geom/bvh_build_sah",
    irCode: "non-monotone-back-edge",
    catalogOnlyFeature: "2d-nested-event-loop",
    reason: "SAH BVH builder uses stack-slot fuel counter and converging two-pointer partition loop",
  },
  {
    id: "geom/bvh_traverse",
    irCode: "unreachable-instruction",
    catalogOnlyFeature: "dead-runtime-guard-and-struct-ptr",
    reason: "defensive `cmp r9d, 65535; jbe` guard is statically dead under contract max=65535",
  },
  {
    id: "geom/grid_traverse",
    irCode: "non-monotone-back-edge",
    catalogOnlyFeature: "2d-nested-event-loop",
    reason: "DDA traversal loop uses catalog-only event-counter postpass",
  },
  {
    id: "geom/mesh_smooth_normals",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "multi-step triangle index walk (`stride 12`, `step 3`) and dynamic `12 * idx` gather/scatter",
  },
  {
    id: "geom/mesh_tangents_accum",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "x86-64 multi-step triangle index walk and dynamic `12/24 * idx` gather/scatter",
  },
  {
    id: "geom/mesh_tangents_ortho",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "x86-64 strided `12 * i` / `24 * i` (`lea [r8+r8*2]; shl`) tangent orthogonalization loop",
  },
  {
    id: "geom/ray_heightfield",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "heightfield raymarcher indexes 2D grid cells via catalog-only nonlinear span tracking",
  },
  // Phase 0 PR-02c: AArch64 ports (`sky_nishita`, `sky_atmosphere`, `denoise_atrous`, `write_png_stored` are shadow-IR clean)
  {
    id: "rast-arm64/tri_raster_z",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "AArch64 Pineda triangle rasterizer indexes `(w * h) * 4` RGBA8 and Z buffers via nonlinear 2D product span",
  },
  {
    id: "img-arm64/write_png_stream",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "AArch64 streaming PNG encoder indexes `out_buf + 6 + i` within `43 + 3 * width` affine span",
  },
  {
    id: "img-arm64/write_png_stored",
    irCode: "non-monotone-back-edge",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "AArch64 stored PNG encoder bounds IDAT CRC loop by nonlinear `6 + H * (6 + 3 * W)` product",
  },
  {
    id: "png/adam7_deinterlace_row",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "PR-07 Adam7 row scatter computes (y0+pass_y*dy)*dst_stride+(x0+px*dx)*4 via nonlinear product",
  },
  {
    id: "png-arm64/adam7_deinterlace_row",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "PR-07 AArch64 Adam7 row scatter computes strided row*stride+x*4 via nonlinear product",
  },
  {
    id: "png/filter_row_adaptive",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-07 adaptive PNG filter indexes cur_row/prev_row at i-bpp and out_row at i+1 across two passes",
  },
  {
    id: "png-arm64/filter_row_adaptive",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-07 AArch64 adaptive PNG filter indexes cur_row/prev_row at i-bpp and out_row at i+1",
  },
  {
    id: "png/plte_expand_rgba8",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-07 multi-depth PNG row expander indexes bit-packed src_row and aux_buf PLTE/tRNS tables",
  },
  {
    id: "png-arm64/plte_expand_rgba8",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-07 AArch64 multi-depth PNG row expander indexes bit-packed src_row and aux_buf PLTE/tRNS tables",
  },
  {
    id: "png/chunk_stream_iter",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-07 PNG chunk/CRC-32 stream iterator tracks dynamic pos+8+clen offsets across chunk loop",
  },
  {
    id: "png-arm64/chunk_stream_iter",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-07 AArch64 PNG chunk/CRC-32 stream iterator tracks dynamic pos+8+clen offsets across chunk loop",
  },
  {
    id: "jpeg/fdct_8x8_islow_i16",
    irCode: "non-monotone-back-edge",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-08b x86-64 ISLOW 8x8 FDCT reuses rdi as monotone induction register across two sequential loops",
  },
  // Phase 1 PR-09 (GIF89a LZW + frame compositor & QOI codec: multi-region dynamic spans)
  {
    id: "img/qoi_decode_rgba",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-09 QOI decoder tracks independent input/output/hash-table spans across opcode loop",
  },
  {
    id: "img-arm64/qoi_decode_rgba",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-09 AArch64 QOI decoder tracks independent input/output/hash-table spans across opcode loop",
  },
  {
    id: "img/qoi_encode_rgba",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-09 QOI encoder tracks independent input/output/hash-table spans across pixel loop",
  },
  {
    id: "img-arm64/qoi_encode_rgba",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-09 AArch64 QOI encoder tracks independent input/output/hash-table spans across pixel loop",
  },
  {
    id: "img/gif_lzw_decode",
    irCode: "non-monotone-back-edge",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-09 GIF89a LZW decoder tracks dynamic bit-buffer/prefix-stack/output spans across variable-width code loop",
  },
  {
    id: "img-arm64/gif_lzw_decode",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-09 AArch64 GIF89a LZW decoder tracks dynamic bit-buffer/prefix-stack/output spans across variable-width code loop",
  },
  {
    id: "img/gif_lzw_encode",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-09 GIF89a LZW encoder tracks dynamic input/output/8192-slot hash-table spans",
  },
  {
    id: "img-arm64/gif_lzw_encode",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-09 AArch64 GIF89a LZW encoder tracks dynamic input/output/8192-slot hash-table spans",
  },
  {
    id: "img/gif_frame_composite_rgba",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "PR-09 GIF89a interlaced frame compositor computes (fy+y)*cw+(fx+sx) strided canvas offsets",
  },
  {
    id: "img-arm64/gif_frame_composite_rgba",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "PR-09 AArch64 GIF89a interlaced frame compositor computes (fy+y)*cw+(fx+sx) strided canvas offsets",
  },
  {
    id: "jpeg/mcu_chroma_resample",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "PR-08a JPEG MCU chroma resampler computes strided gy*dst_stride+gx*4 via nonlinear product",
  },
  {
    id: "jpeg/idct_8x8_islow_i16",
    irCode: "non-monotone-back-edge",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-08a x86-64 ISLOW 8x8 IDCT reuses rdi as monotone induction register across two sequential loops",
  },
  // Phase 1 PR-10a (RFC 6386 Lossy WebP / VP8 keyframe core: 8/10 shadow-IR CLEAN; only vp8_bool_decode uses 3 dynamic spans)
  {
    id: "img/vp8_bool_decode",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-10a RFC 6386 boolean decoder tracks independent in_buf/probs_in/out_bits dynamic spans",
  },
  {
    id: "img-arm64/vp8_bool_decode",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-10a AArch64 RFC 6386 boolean decoder tracks independent in_buf/probs_in/out_bits dynamic spans",
  },
  // Phase 1 PR-10b (VP8 coeff tree + DEFLATE LZ77/Huff compressor + Lossless WebP VP8L encode/decode; vp8_coeff_tree_decode is 2/2 IR CLEAN)
  {
    id: "compress/deflate_compress_lz77_huff",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-10b RFC 1951 LZ77+Fixed-Huffman compressor tracks independent src/dst dynamic spans with stored-block fallback",
  },
  {
    id: "compress-arm64/deflate_compress_lz77_huff",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-10b AArch64 RFC 1951 LZ77+Fixed-Huffman compressor tracks independent src/dst dynamic spans with stored-block fallback",
  },
  {
    id: "img/webp_vp8l_encode",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-10b Lossless WebP VP8L encoder tracks independent rgba_in/dst dynamic spans across bitstream and LZ77 emission",
  },
  {
    id: "img-arm64/webp_vp8l_encode",
    irCode: "non-monotone-back-edge",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-10b AArch64 Lossless WebP VP8L encoder advances pixel index by variable LZ77 run length under bounded outer guard",
  },
  {
    id: "img/webp_vp8l_decode",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-10b Lossless WebP VP8L decoder tracks independent in_buf/out_rgba/scratch spans across canonical Huffman and palette tables",
  },
  {
    id: "img-arm64/webp_vp8l_decode",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-10b AArch64 Lossless WebP VP8L decoder tracks independent in_buf/out_rgba/scratch spans across canonical Huffman and palette tables",
  },
  // Lossy WebP / VP8 keyframe encode (6/10 shadow-IR CLEAN: vp8_fdct4x4_wht, vp8_quantize_4x4, vp8_coeff_tree_encode; only webp_riff_vp8_write and vp8_bool_encode track dual dynamic spans)
  {
    id: "img/webp_riff_vp8_write",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "Lossy WebP RIFF/VP8 writer tracks independent payload_in/dst dynamic spans with RIFF even-byte padding",
  },
  {
    id: "img-arm64/webp_riff_vp8_write",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "AArch64 Lossy WebP RIFF/VP8 writer tracks independent payload_in/dst dynamic spans with RIFF even-byte padding",
  },
  {
    id: "img/vp8_bool_encode",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "RFC 6386 boolean encoder tracks independent cmds_in/out_buf dynamic spans with carry propagation",
  },
  {
    id: "img-arm64/vp8_bool_encode",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "AArch64 RFC 6386 boolean encoder tracks independent cmds_in/out_buf dynamic spans with carry propagation",
  },
  {
    id: "compress/zlib_stream_frame",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "RFC 1950/1951 dynamic trailer/scratch offset exceeds IR single-pass affine span domain",
  },
  {
    id: "compress-arm64/zlib_stream_frame",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "RFC 1950/1951 dynamic trailer/scratch offset exceeds IR single-pass affine span domain",
  },
  {
    id: "compress/deflate_inflate_stream",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "RFC 1950/1951 dynamic trailer/scratch offset exceeds IR single-pass affine span domain",
  },
  {
    id: "compress-arm64/deflate_inflate_stream",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "RFC 1950/1951 dynamic trailer/scratch offset exceeds IR single-pass affine span domain",
  },
  {
    id: "geom/halfedge_build_twins",
    version: "0.0.1",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-04 @0.0.1 lifted n_he<=65536 half-edge twin matcher shares @0.0.0 indirect index pattern",
  },
  {
    id: "geom-arm64/halfedge_build_twins",
    version: "0.0.1",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-04 @0.0.1 AArch64 lifted n_he<=65536 half-edge twin matcher shares @0.0.0 indirect index pattern",
  },
  {
    id: "tex/mipmap_box2x_rgba8",
    version: "0.0.1",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "PR-04 @0.0.1 tiled/strided 2x2 RGBA8 mipmap indexes oy*dst_stride+ox*4 via nonlinear product",
  },
  {
    id: "tex-arm64/mipmap_box2x_rgba8",
    version: "0.0.1",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "PR-04 @0.0.1 AArch64 tiled/strided 2x2 RGBA8 mipmap indexes oy*dst_stride+ox*4 via nonlinear product",
  },
  {
    id: "audio/resample_polyphase_f32",
    version: "0.0.1",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-04 @0.0.1 lifted dynamic src_len*4 polyphase tap indexing exceeds IR affine span domain",
  },
  {
    id: "audio-arm64/resample_polyphase_f32",
    version: "0.0.1",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-04 @0.0.1 AArch64 lifted dynamic src_len*4 polyphase tap indexing exceeds IR affine span domain",
  },
  {
    id: "img/blur_box_1d_u8",
    version: "0.0.1",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "PR-04 @0.0.1 strided 1D blur indexes i*stride via nonlinear product outside IR linear-span domain",
  },
  {
    id: "img-arm64/blur_box_1d_u8",
    version: "0.0.1",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "PR-04 @0.0.1 AArch64 strided 1D blur indexes i*stride via nonlinear product outside IR linear-span domain",
  },
  {
    id: "video/perspective_warp_u8",
    version: "0.0.1",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "PR-04 @0.0.1 tiled/strided perspective warp indexes iy*src_stride+ix via nonlinear product",
  },
  {
    id: "video-arm64/perspective_warp_u8",
    version: "0.0.1",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "PR-04 @0.0.1 AArch64 tiled/strided perspective warp indexes iy*src_stride+ix via nonlinear product",
  },
  // Phase 0 PR-01: AArch64 ports of BVH/DDA multi-loop geometry kernels (`geom-arm64/ray_heightfield` is shadow-IR clean)
  {
    id: "geom-arm64/bvh_build_sah",
    irCode: "non-monotone-back-edge",
    catalogOnlyFeature: "2d-nested-event-loop",
    reason: "AArch64 SAH BVH builder uses nested node/axis/bin/partition loops with fuel-counter termination",
  },
  {
    id: "geom-arm64/bvh_traverse",
    irCode: "non-monotone-back-edge",
    catalogOnlyFeature: "2d-nested-event-loop",
    reason: "AArch64 iterative BVH2 traversal uses stack-pop outer loop + leaf triangle inner loop with shared fuel counter",
  },
  {
    id: "geom-arm64/grid_traverse",
    irCode: "non-monotone-back-edge",
    catalogOnlyFeature: "2d-nested-event-loop",
    reason: "AArch64 3D Amanatides-Woo DDA traversal decrements step budget across 3-axis step arms",
  },
  {
    id: "img/aa_resolve",
    irCode: "contract-unsupported",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "4-factor supersampled buffer span `(w * ss) * (h * ss) * 16`",
  },
  // Wave 4 PR-18a (Fireworks 2D HDR water SSR & light grid: `(w * h) * 16` product span)
  {
    id: "shade/water_ssr_reflect_2d_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "2D RGBA32F grid span `(w * h) * 16` indexed by `y * w + x` requires catalog symbolic product-span reasoning",
  },
  {
    id: "shade-arm64/water_ssr_reflect_2d_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "AArch64 2D RGBA32F grid span `(w * h) * 16` indexed by `y * w + x` requires catalog symbolic product-span reasoning",
  },
  {
    id: "shade/light_grid_2d_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "2D RGBA32F grid span `(w * h) * 16` indexed by `y * w + x` requires catalog symbolic product-span reasoning",
  },
  {
    id: "shade-arm64/light_grid_2d_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "2D RGBA32F grid span `(w * h) * 16` indexed by `y * w + x` requires catalog symbolic product-span reasoning",
  },
  // Wave 3 PR-17a (Fireworks 2D volumetric shadow march & curl advection: `w * h * 4` product span)
  {
    id: "shade/vol_shadow_march_2d_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "2D density grid span w * h * 4 indexed by iy * w + ix requires catalog symbolic product-span reasoning",
  },
  {
    id: "shade-arm64/vol_shadow_march_2d_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "AArch64 2D density grid span w * h * 4 indexed by iy * w + ix requires catalog symbolic product-span reasoning",
  },
  {
    id: "phys/grid2d_curl_advect_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "2D scalar grid span w * h * 4 indexed by y * w + x requires catalog symbolic product-span reasoning",
  },
  {
    id: "phys-arm64/grid2d_curl_advect_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "AArch64 2D scalar grid span w * h * 4 indexed by y * w + x requires catalog symbolic product-span reasoning",
  },
  {
    id: "tex/sample_bilinear_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "2D RGBA32F texture gather indexes `(y * w + x) * 16` against `(w * h) * 16`",
  },
  {
    id: "tex-arm64/sample_bilinear_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "AArch64 2D RGBA32F texture gather indexes `(y * w + x) * 16` against `(w * h) * 16`",
  },
  {
    id: "img/hdr_downsample_box_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "2D 2x2 RGBA32F box downsample indexes `(2*y * 2*w + 2*x) * 16` against `w * h * 64`",
  },
  {
    id: "img-arm64/hdr_downsample_box_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "AArch64 2D 2x2 RGBA32F box downsample indexes `(2*y * 2*w + 2*x) * 16` against `w * h * 64`",
  },
  {
    id: "img/bloom_hdr_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "2D RGBA32F separable Atrous bloom indexes `(y * w + x) * 16` against `(w * h) * 16`",
  },
  {
    id: "img-arm64/bloom_hdr_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "AArch64 2D RGBA32F separable Atrous bloom indexes `(y * w + x) * 16` against `(w * h) * 16`",
  },
  {
    id: "img/tonemap_hdr_camera_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "2D RGBA32F camera tonemapper indexes `(y * w + x) * 16` against `(w * h) * 16`",
  },
  {
    id: "img-arm64/tonemap_hdr_camera_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "AArch64 2D RGBA32F camera tonemapper indexes `(y * w + x) * 16` against `(w * h) * 16`",
  },
  {
    id: "gfx2d/splat_streak_hdr_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "2D RGBA32F sub-pixel bilinear streak splat indexes `(y * w + x) * 16` against `(w * h) * 16`",
  },
  {
    id: "gfx2d-arm64/splat_streak_hdr_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "AArch64 2D RGBA32F sub-pixel bilinear streak splat indexes `(y * w + x) * 16` against `(w * h) * 16`",
  },
  {
    id: "img-arm64/aa_resolve",
    irCode: "contract-unsupported",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "AArch64 4-factor supersampled buffer span `(w * ss) * (h * ss) * 16`",
  },
  {
    id: "img/denoise_atrous",
    irCode: "non-monotone-back-edge",
    catalogOnlyFeature: "2d-nested-event-loop",
    reason: "2D pixel loop bounds x/y against struct-loaded w/h stored on stack with w * h <= n_pixels",
  },
  {
    id: "img/fmt_ppm_header",
    irCode: "non-monotone-back-edge",
    catalogOnlyFeature: "doubling-loop-counter",
    reason: "decimal header formatter uses doubling reciprocal-division loop",
  },
  {
    id: "img/write_png_stored",
    irCode: "non-monotone-back-edge",
    catalogOnlyFeature: "doubling-loop-counter",
    reason: "zlib/CRC stored-block encoder uses catalog-only nested loop counter tracking",
  },
  {
    id: "img/write_png_stream",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "doubling-loop-counter",
    reason: "streaming zlib/PNG encoder uses catalog-only chunk cursor span tracking",
  },
  {
    id: "core/fmt_u64_hex",
    irCode: "non-monotone-back-edge",
    catalogOnlyFeature: "high-zero-nibble-scan",
    reason: "hex formatter uses catalog-only inductive upper-zero-bits shift scan and pending linear cap",
  },
  {
    id: "rast/tri_raster_z",
    irCode: "non-monotone-back-edge",
    catalogOnlyFeature: "2d-nested-event-loop",
    reason: "2D triangle rasterizer uses catalog-only 2D symbolic pointer walk",
  },
  {
    id: "tex/height_to_normal_rgba8",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "two independent dynamic-length buffer spans (dst[rsi], src[rcx]) proved by catalog verifier",
  },
  {
    id: "tex-arm64/height_to_normal_rgba8",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "two independent dynamic-length buffer spans (dst[x1], src[x3]) proved by catalog verifier",
  },
  {
    id: "tex/mipmap_box2x_rgba8",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "two independent dynamic-length buffer spans (dst[rsi], src[rcx]) proved by catalog verifier",
  },
  {
    id: "tex-arm64/mipmap_box2x_rgba8",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "two independent dynamic-length buffer spans (dst[x1], src[x3]) proved by catalog verifier",
  },
  {
    id: "env/lsystem_turtle_branch",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "two independent dynamic-length buffer spans (rules_in[r8], segs_out[r9*32]) proved by catalog verifier",
  },
  {
    id: "env-arm64/lsystem_turtle_branch",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "two independent dynamic-length buffer spans (rules_in[x4], segs_out[x5*32]) proved by catalog verifier",
  },
  {
    id: "geom/halfedge_build_twins",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "dynamic `16 * idx` half-edge gather/scatter across `he[he[i].next]`",
  },
  {
    id: "geom-arm64/halfedge_build_twins",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "AArch64 dynamic `16 * idx` half-edge gather/scatter across `he[he[i].next]`",
  },
  {
    id: "geom/halfedge_edge_flip",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "dynamic `16 * idx` half-edge gather/scatter across twin/next topology links",
  },
  {
    id: "geom-arm64/halfedge_edge_flip",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "AArch64 dynamic `16 * idx` half-edge gather/scatter across twin/next topology links",
  },
  {
    id: "geom/mesh_extrude_face",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "multi-section output buffers (`2*k` two-ring vertices and `2*k + (k-2)` side+cap indices)",
  },
  {
    id: "geom-arm64/mesh_extrude_face",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "AArch64 multi-section output buffers (`2*k` two-ring vertices and `2*k + (k-2)` side+cap indices)",
  },
  {
    id: "geom/mesh_gen_grid",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "two independent dynamic-length output spans (verts_out[rcx*12], indices_out[r8*12]) proved by catalog verifier",
  },
  {
    id: "geom-arm64/mesh_gen_grid",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "two independent dynamic-length output spans (verts_out[x3*12], indices_out[x4*12]) proved by catalog verifier",
  },
  {
    id: "geom/mesh_inset_face",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "multi-section output buffers (`2*k` two-ring vertices and `2*k + (k-2)` side+cap indices)",
  },
  {
    id: "geom-arm64/mesh_inset_face",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "AArch64 multi-section output buffers (`2*k` two-ring vertices and `2*k + (k-2)` side+cap indices)",
  },
  {
    id: "geom/mesh_lathe_profile",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "two independent dynamic-length buffer spans (profile_in[rcx*8], verts_out[r9*12]) proved by catalog verifier",
  },
  {
    id: "geom-arm64/mesh_lathe_profile",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "two independent dynamic-length buffer spans (profile_in[x3*8], verts_out[x5*12]) proved by catalog verifier",
  },
  // Wave 5a media catalog bundles that use catalog-only features not yet in the shared IR engine:
  // non-power-of-two `3*idx`/`12*idx` dynamic gather, independent `src_len`/`dst_len` span drivers,
  // and multi-step `.cube` keyword skip counter updates.
  {
    id: "color/cube_lut_parse",
    irCode: "non-monotone-back-edge",
    catalogOnlyFeature: "2d-nested-event-loop",
    reason: "Adobe .cube FSM skips fixed-width keyword spans inside the byte scan loop",
  },
  {
    id: "color-arm64/cube_lut_parse",
    irCode: "non-monotone-back-edge",
    catalogOnlyFeature: "2d-nested-event-loop",
    reason: "Adobe .cube FSM skips fixed-width keyword spans inside the byte scan loop",
  },
  {
    id: "color/wheels_lgg_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "nested per-channel `3*i + c` float index inside `12*npixels` RGB span",
  },
  {
    id: "color-arm64/wheels_lgg_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "nested per-channel `3*i + c` float index inside `12*npixels` RGB span",
  },
  {
    id: "img/chromatic_aberration_rgb8",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "dynamic non-power-of-two `3*idx` RGB channel gather inside `3*width` span",
  },
  {
    id: "img-arm64/chromatic_aberration_rgb8",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "dynamic non-power-of-two `3*idx` RGB channel gather inside `3*width` span",
  },
  {
    id: "img/displace_map_rgb8",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "dynamic non-power-of-two `3*idx` RGB gather and `2*i` displacement read",
  },
  {
    id: "img-arm64/displace_map_rgb8",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "dynamic non-power-of-two `3*idx` RGB gather and `2*i` displacement read",
  },
  {
    id: "img/glitch_scanline_rgb8",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "dynamic non-power-of-two `3*idx` RGB channel gather inside `3*width` span",
  },
  {
    id: "img-arm64/glitch_scanline_rgb8",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "dynamic non-power-of-two `3*idx` RGB channel gather inside `3*width` span",
  },
  {
    id: "img/pixelate_mosaic_rgb8",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "dynamic non-power-of-two `3*idx` RGB block-center gather inside `3*npixels` span",
  },
  {
    id: "img-arm64/pixelate_mosaic_rgb8",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "dynamic non-power-of-two `3*idx` RGB block-center gather inside `3*npixels` span",
  },
  {
    id: "img/upscale_bicubic_1d_u8",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "resampler indexes two independent length-driven spans (`dst_len` and `src_len`)",
  },
  {
    id: "img-arm64/upscale_bicubic_1d_u8",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "resampler indexes two independent length-driven spans (`dst_len` and `src_len`)",
  },
  {
    id: "img/upscale_lanczos3_1d_u8",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "resampler indexes two independent length-driven spans (`dst_len` and `src_len`)",
  },
  {
    id: "img-arm64/upscale_lanczos3_1d_u8",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "resampler indexes two independent length-driven spans (`dst_len` and `src_len`)",
  },
  {
    id: "anim/retarget_pose_map",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "multi-length skeleton retarget contract (src_count and dst_count drivers)",
  },
  {
    id: "anim-arm64/retarget_pose_map",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "AArch64 multi-length skeleton retarget contract (src_count and dst_count drivers)",
  },
  {
    id: "anim/skin_lbs_3d",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "multi-length 4-bone LBS skinning contract (vcount and bcount drivers)",
  },
  {
    id: "anim-arm64/skin_lbs_3d",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "AArch64 multi-length 4-bone LBS skinning contract (vcount and bcount drivers)",
  },
  {
    id: "anim/skin_dqs_3d",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "multi-length 4-bone DQS skinning contract (vcount and bcount drivers)",
  },
  {
    id: "anim-arm64/skin_dqs_3d",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "AArch64 multi-length 4-bone DQS skinning contract (vcount and bcount drivers)",
  },
  {
    id: "phys/sap_aabb3d_pairs",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "multi-length broadphase contract (count and max_pairs drivers)",
  },
  {
    id: "phys-arm64/sap_aabb3d_pairs",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "AArch64 multi-length broadphase nested walk (count and max_pairs drivers)",
  },
  {
    id: "phys-arm64/sph_density_pressure_3d",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "2d-nested-event-loop",
    reason: "AArch64 two-pass SPH loop saves and restores walking base pointer across passes",
  },
  {
    id: "phys/particle_step_trail_3d",
    irCode: "return-value",
    catalogOnlyFeature: "2d-nested-event-loop",
    reason: "conditional alive-particle accumulator widens past max=256 in leaf IR return check",
  },
  {
    id: "regex/cclass_compile",
    irCode: "non-monotone-back-edge",
    catalogOnlyFeature: "2d-nested-event-loop",
    reason: "nested ASCII range-fill loop inside character-class parser resets inner counter",
  },
  {
    id: "regex-arm64/cclass_compile",
    irCode: "non-monotone-back-edge",
    catalogOnlyFeature: "2d-nested-event-loop",
    reason: "AArch64 nested ASCII range-fill loop inside character-class parser resets inner counter",
  },
  {
    id: "regex/escape_meta",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "two independent dynamic length drivers (`len` for input and `out_len` for output)",
  },
  {
    id: "regex-arm64/escape_meta",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "AArch64 two independent dynamic length drivers (`len` for input and `out_len` for output)",
  },
  {
    id: "regex/find_literal",
    irCode: "non-monotone-back-edge",
    catalogOnlyFeature: "2d-nested-event-loop",
    reason: "nested inner needle comparison loop inside outer haystack scan resets inner counter",
  },
  {
    id: "regex-arm64/find_literal",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "AArch64 dual dynamic length drivers (`hay_len` and `needle_len`)",
  },
  {
    id: "regex/fuzzy_subseq_score",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "dual dynamic length drivers (`pat_len` and `text_len`)",
  },
  {
    id: "regex-arm64/fuzzy_subseq_score",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "AArch64 dual dynamic length drivers (`pat_len` and `text_len`)",
  },
  {
    id: "regex-arm64/nfa_epsilon_close",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "AArch64 scaled `n_states * 8` NFA instruction table indexing",
  },
  {
    id: "regex-arm64/nfa_step",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "nonlinear-product-span",
    reason: "AArch64 scaled `n_states * 8` NFA instruction table indexing",
  },
  {
    id: "log/secret_mask_span",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "dual dynamic length parameters (src_len and out_cap drivers) proven via catalog per-param ltParam",
  },
  {
    id: "log-arm64/secret_mask_span",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "AArch64 dual dynamic length parameters (src_len and out_cap drivers) proven via catalog per-param ltParam",
  },
  {
    id: "log/kv_pair_write",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "multi-length logfmt writer contract (key_len, val_len, and out_cap drivers) proven via catalog per-param ltParam",
  },
  {
    id: "log-arm64/kv_pair_write",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "AArch64 multi-length logfmt writer contract (key_len, val_len, and out_cap drivers) proven via catalog per-param ltParam",
  },
  {
    id: "utf8/lossy_copy",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "dual dynamic length drivers (`dst_cap` and `src_len`)",
  },
  {
    id: "utf8-arm64/lossy_copy",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "AArch64 dual dynamic length drivers (`dst_cap` and `src_len`)",
  },
  {
    id: "rast/tri_tile_bin",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "tiled triangle binner tracks independent tile_bins (`tiles_x*tiles_y*128`) and tri_edges (`tri_count*64`) spans",
  },
  {
    id: "rast-arm64/tri_tile_bin",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "AArch64 tiled triangle binner tracks independent tile_bins (`tiles_x*tiles_y*128`) and tri_edges (`tri_count*64`) spans",
  },
  {
    id: "rast/tile_gbuf_raster",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "per-tile G-buffer rasterizer tracks independent gbuf (`tile_pixels*32`) and tris (`tri_count*128`) spans via indirect bin indices",
  },
  {
    id: "rast-arm64/tile_gbuf_raster",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "AArch64 per-tile G-buffer rasterizer tracks independent gbuf (`tile_pixels*32`) and tris (`tri_count*128`) spans via indirect bin indices",
  },
  {
    id: "shade/deferred_pbr_tile",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "deferred PBR tile pass tracks independent out (`tile_pixels*16`), gbuf (`tile_pixels*32`), and lights (`light_count*64`) spans",
  },
  {
    id: "shade-arm64/deferred_pbr_tile",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "AArch64 deferred PBR tile pass tracks independent out (`tile_pixels*16`), gbuf (`tile_pixels*32`), and lights (`light_count*64`) spans",
  },
  // Phase 2 PR-13a (2D curves, dash split, gradient stop LUT: 6/8 IR CLEAN; path_dash_split has 2 dynamic spans pts_bytes & out_bytes)
  {
    id: "vec2d/path_dash_split",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-13a SVG/Canvas polyline dash splitter tracks two independent dynamic buffer spans (pts_bytes and out_bytes)",
  },
  {
    id: "vec2d-arm64/path_dash_split",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-13a AArch64 SVG/Canvas polyline dash splitter tracks two independent dynamic buffer spans (pts_bytes and out_bytes)",
  },
  {
    id: "font/cff_charstring_eval",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "two independent dynamic-length buffer spans (cs[rsi], out_edges[r9]) proved by catalog verifier",
  },
  {
    id: "font-arm64/cff_charstring_eval",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "two independent dynamic-length buffer spans (cs[x1], out_edges[x5]) proved by catalog verifier",
  },
  // Phase 1 PR-12 (Spectral DSP & 2D filtering; fft_radix2_inplace_f32, sinc_kaiser_taps_f32, fft2d_f32 are 6/6 shadow-IR clean!)
  {
    id: "audio/rfft_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-12 real FFT tracks independent src_bytes and dst_bytes spans across forward/inverse Hermitian pack/unpack",
  },
  {
    id: "audio-arm64/rfft_f32",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-12 AArch64 real FFT tracks independent src_bytes and dst_bytes spans across forward/inverse Hermitian pack/unpack",
  },
  {
    id: "img/blur_gaussian_rgba8",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-12 2-pass Gaussian blur tracks independent src/dst dynamic spans alongside 524800B scratch intermediate",
  },
  {
    id: "img-arm64/blur_gaussian_rgba8",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-12 AArch64 2-pass Gaussian blur tracks independent src/dst dynamic spans alongside 524800B scratch intermediate",
  },
  {
    id: "img/resize_lanczos3_2d_rgba8",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-12 2-pass Lanczos-3 resizer tracks independent src/dst dynamic spans alongside 524800B Q9.6 scratch intermediate",
  },
  {
    id: "img-arm64/resize_lanczos3_2d_rgba8",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-12 AArch64 2-pass Lanczos-3 resizer tracks independent src/dst dynamic spans alongside 524800B Q9.6 scratch intermediate",
  },
  // Phase 2 PR-13b (2D tessellation, boolean clip, analytic AA coverage, radial/conic gradient: 6/8 IR CLEAN; scanline_aa has 2 dynamic spans edges_bytes & width)
  {
    id: "vec2d/scanline_aa_coverage_span",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-13b analytic AA scanline coverage rasterizer tracks two independent dynamic buffer spans (edges_bytes and width)",
  },
  {
    id: "vec2d-arm64/scanline_aa_coverage_span",
    irCode: "illegal-memory-access",
    catalogOnlyFeature: "multi-region-dynamic-span",
    reason: "PR-13b AArch64 analytic AA scanline coverage rasterizer tracks two independent dynamic buffer spans (edges_bytes and width)",
  },
];

const KNOWN_GAP_BY_ID = new Map<string, CatalogCutoverGap>(
  CATALOG_CUTOVER_KNOWN_GAPS.map((g) => [g.version !== undefined ? `${g.id}@${g.version}` : g.id, g]),
);

export type CatalogShadowDiff = {
  dirPath: string;
  id: string;
  oldOk: boolean;
  oldCode: string;
  oldMessage: string;
  irOk: boolean;
  irCode: string;
  irMessage: string;
  irOffset: number | null;
  knownGap: CatalogCutoverGap | null;
  unexpected: boolean;
};

export type CatalogShadowResult = {
  dirPath: string;
  id: string;
  oldResult: CatalogVerifyReport;
  irResult: CatalogIrVerifyResult;
  diff: CatalogShadowDiff | null;
};

function sha256Hex(bytes: Uint8Array): string {
  return "sha256:" + createHash("sha256").update(bytes).digest("hex");
}

function catalogIrProfile(contract: RoutineContract): LeafProfile {
  const isArm64 = contract.target === "linux-aarch64";
  const base =
    (isArm64 ? arm64ProfileById(contract.isa_profile) : profileById(contract.isa_profile)) ??
    (isArm64 ? LEAF_ARM64_PROFILE : LEAF_PROFILE);
  return {
    ...base,
    maxLeafBytes: 65536,
    widenCap: Math.max(base.widenCap, 67108864),
  };
}

function irFail(
  code: string,
  message: string,
  id: string | null = null,
  version: string | null = null,
  offset: number | null = null,
  exactCount: number = 0,
  havocCount: number = 0,
): CatalogIrVerifyResult {
  return { ok: false, code, message, id, version, offset, exactCount, havocCount };
}

function isRetOp(insn: DecodedInsn): boolean {
  return insn.opClass === "ret" || insn.opName === "ret" || insn.opName === "retaa" || insn.opName === "retab";
}

function makeIrViolation(code: string, insn: DecodedInsn | null, invariant: string, message: string): Violation {
  return {
    ok: false,
    code,
    offset: insn === null ? 0 : insn.offset,
    bytesHex: insn === null ? "" : insn.bytesHex,
    violatedInvariant: invariant,
    message,
  };
}

function verifyIrIntraBundle(
  part: IntraBundlePartition,
  byteLength: number,
  prof: LeafProfile,
  contract: RoutineContract,
  arch: ArchDescriptor,
  baseStepFn: StepInsnFn,
): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly message: string; readonly offset: number | null } {
  const selfTarget: CallTarget = {
    rangeId: contract.id,
    entryVa: 0,
    allowedOffsets: contract.allowed_entry_offsets,
    contract,
    callees: part.hasSelfRecursion ? [contract.id] : [],
  };
  const selfCallCtx: CallContext | null = part.hasSelfRecursion
    ? { callerRangeId: contract.id, callerVa: 0, targets: [selfTarget] }
    : null;

  // Pure self-recursion with zero internal helpers: delegate directly to `verifyStructure`.
  if (part.helperOffsets.length === 0) {
    const res = verifyStructure(part.main.insns, byteLength, prof, selfCallCtx, contract, null, null, null, baseStepFn);
    if (res.ok === false) {
      return { ok: false, code: res.code, message: res.message, offset: res.offset };
    }
    if (contract.termination.kind === "straight_line" && res.facts.loops > 0) {
      return {
        ok: false,
        code: "termination-mismatch",
        message: "contract declares straight_line termination, but machine code contains a loop",
        offset: 0,
      };
    }
    return { ok: true };
  }

  // Bundle with internal DAG helpers (and optional self-recursion on offset 0).
  for (let pi = 0; pi < contract.abi.params.length; pi++) {
    const p = contract.abi.params[pi]!;
    if ((p.kind === "ptr" || p.kind === "struct_ptr") && p.no_capture === true) {
      return {
        ok: false,
        code: "contract-violation",
        message: "no_capture catalog verification does not support internal helper sub-calls",
        offset: null,
      };
    }
  }
  const helperCfgs = new Map<number, Cfg>();
  for (let i = 0; i < part.helperOffsets.length; i++) {
    const hOff = part.helperOffsets[i]!;
    const hSub = part.helpers.get(hOff)!;
    const regCheck = checkContractRegisters(contract, hSub.insns, prof, null);
    if (regCheck !== null) {
      return { ok: false, code: regCheck.code, message: regCheck.message, offset: regCheck.offset };
    }
    const hCfgRes = buildCfg(hSub.insns, hSub.indexOf, byteLength);
    if (hCfgRes.ok === false) {
      return { ok: false, code: hCfgRes.violation.code, message: hCfgRes.violation.message, offset: hCfgRes.violation.offset };
    }
    if (contract.termination.kind === "straight_line" && hCfgRes.cfg.loops.length > 0) {
      const hdr = hSub.insns[hCfgRes.cfg.loops[0]!.header];
      return {
        ok: false,
        code: "termination-mismatch",
        message: "contract declares straight_line termination, but internal helper contains a loop",
        offset: hdr !== undefined ? hdr.offset : hOff,
      };
    }
    helperCfgs.set(hOff, hCfgRes.cfg);
  }

  const mainRegCheck = checkContractRegisters(contract, part.main.insns, prof, null);
  if (mainRegCheck !== null) {
    return { ok: false, code: mainRegCheck.code, message: mainRegCheck.message, offset: mainRegCheck.offset };
  }
  const mainCfgRes = buildCfg(part.main.insns, part.main.indexOf, byteLength);
  if (mainCfgRes.ok === false) {
    return { ok: false, code: mainCfgRes.violation.code, message: mainCfgRes.violation.message, offset: mainCfgRes.violation.offset };
  }
  const mainCfg = mainCfgRes.cfg;
  if (contract.termination.kind === "straight_line" && mainCfg.loops.length > 0) {
    const hdr = part.main.insns[mainCfg.loops[0]!.header];
    return {
      ok: false,
      code: "termination-mismatch",
      message: "contract declares straight_line termination, but machine code contains a loop",
      offset: hdr !== undefined ? hdr.offset : 0,
    };
  }

  const rodata = rodataSegment(contract, byteLength);
  const stackCap = Math.min(contract.abi.stack_bytes, prof.maxStackBytes);
  const helperMaxStack = new Map<number, number>();
  const helperVisited = new Set<number>();
  let evalCount = 0;
  let globalPeakStack = 0;

  const checkSubMemory = (
    sub: IntraSubroutine,
    states: readonly FlowState[],
    subProfile: LeafProfile,
  ): Violation | null => {
    for (let i = 0; i < sub.insns.length; i++) {
      const insn = sub.insns[i]!;
      const st = states[i]!;
      if (insn.memAccess.length > 0 && insn.opName !== "push" && insn.opName !== "pop" && insn.opName !== "lea") {
        const missingMeta = checkRequiredAlignMeta(insn);
        if (missingMeta !== null) return makeIrViolation("decoder-missing-align", insn, "memory alignment metadata", missingMeta);
        const prob = checkAccessWithCode(insn, st, subProfile, rodata, arch, null, null);
        if (prob !== null) return makeIrViolation(prob.code, insn, "memory access", prob.message);
        const alignProb = checkAccessAlignment(insn, st, subProfile, rodata, arch, null);
        if (alignProb !== null) return makeIrViolation("unaligned-memory-access", insn, "memory alignment", alignProb);
      }
      if (insn.opName === "lea") {
        for (let m = 0; m < insn.memAccess.length; m++) {
          const access = insn.memAccess[m]!;
          if (access.ripRelative || (access.base === null && access.index === null)) {
            return makeIrViolation("illegal-memory-access", insn, "memory access", "RIP-relative or absolute addressing is not allowed in catalog bundles");
          }
        }
      }
    }
    return null;
  };

  const makeWrappedStep = (remainingBudget: number, isHelper: boolean): StepInsnFn => {
    const lrIdx = arch.id === "linux-aarch64" ? archGprIndex(arch, "x30") : -1;
    const wrapped: StepInsnFn = (state, insn, curProf, ct, cc, wh, as, env) => {
      if (insn.opClass !== "call") {
        return baseStepFn(state, insn, curProf, ct, cc, wh, as, env);
      }
      if (insn.branchTarget === null) {
        return { ok: false, violation: makeIrViolation("external-call-not-allowed", insn, "call target", "call instruction has no direct relative target") };
      }
      const callerActive = state.frame.rspOffset;
      const usedAtCall = callerActive + arch.callReturnPushBytes;
      if (usedAtCall > remainingBudget) {
        return {
          ok: false,
          violation: makeIrViolation(
            "stack-imbalance",
            insn,
            "stack budget",
            `call at 0x${insn.offset.toString(16)} requires ${String(usedAtCall)} B stack (budget ${String(remainingBudget)} B)`,
          ),
        };
      }
      if (usedAtCall > globalPeakStack) globalPeakStack = usedAtCall;

      // Direct self-recursion (`call 0` / `bl 0`)
      if (insn.branchTarget === 0) {
        if (isHelper) {
          return { ok: false, violation: makeIrViolation("call-cycle", insn, "acyclic call graph", "internal helper may not call entry offset 0") };
        }
        return baseStepFn(state, insn, curProf, ct, cc, wh, as, { callCtx: selfCallCtx, jumpTableCtx: null });
      }

      // Internal DAG helper call (`H > 0`)
      const hOff = insn.branchTarget;
      const hSub = part.helpers.get(hOff);
      const hCfg = helperCfgs.get(hOff);
      if (hSub === undefined || hCfg === undefined) {
        return { ok: false, violation: makeIrViolation("entry-into-interior", insn, "call target", `unknown internal helper 0x${hOff.toString(16)}`) };
      }
      evalCount += 1;
      if (evalCount > MAX_INTRA_HELPER_EVALS) {
        return {
          ok: false,
          violation: makeIrViolation(
            "analysis-limit",
            insn,
            "intra-bundle call budget",
            `intra-bundle helper evaluation exceeded ${String(MAX_INTRA_HELPER_EVALS)}-call budget`,
          ),
        };
      }

      const subBudget = remainingBudget - usedAtCall;
      const hResidue = calleeEntryStackResidue(state.frame.entryStackResidue, callerActive, arch.callReturnPushBytes);
      const hEntry = copyState(state);
      hEntry.frame = emptyFrame(hResidue);
      if (lrIdx >= 0) {
        hEntry.regs[lrIdx] = { tag: "saved", origReg: lrIdx };
      }

      const hProfile: LeafProfile = {
        ...prof,
        maxStackBytes: subBudget,
        calleeSaved: arch.id === "linux-aarch64" ? ["x30"] : [],
      };
      const hStep = makeWrappedStep(subBudget, true);
      const hFlow = solveFlow(hSub.insns, hCfg, hProfile, null, hEntry, null, null, contract, hStep, null);
      if (hFlow.ok === false) {
        return { ok: false, violation: hFlow.violation };
      }

      const hMemErr = checkSubMemory(hSub, hFlow.states, hProfile);
      if (hMemErr !== null) {
        return { ok: false, violation: hMemErr };
      }
      const hCallTargets = new Map<number, CallTarget>();
      for (let i = 0; i < hSub.insns.length; i++) {
        const hi = hSub.insns[i]!;
        if (hi.opClass === "call" && hi.branchTarget !== null && hi.branchTarget > 0) {
          hCallTargets.set(
            hi.offset,
            makeSyntheticHelperCallTarget(
              hi.branchTarget,
              contract,
              helperMaxStack.get(hi.branchTarget) ?? 0,
              part.helperWrittenGprs.get(hi.branchTarget) ?? [],
            ),
          );
        }
      }
      const hLoops = certifyLoops(hSub.insns, hCfg, hFlow.states, hProfile, hCallTargets);
      if (hLoops.ok === false) {
        return { ok: false, violation: hLoops.violation };
      }
      if (arch.id === "linux-aarch64") {
        const pacErr = checkArm64PacPairing(hSub.insns, hCfg, hFlow.states.map((s) => s !== null));
        if (pacErr !== null && pacErr.ok === false) {
          return { ok: false, violation: pacErr };
        }
      }

      let hPeak = 0;
      let joinedRet: FlowState | null = null;
      for (let i = 0; i < hSub.insns.length; i++) {
        const hi = hSub.insns[i]!;
        const hs = hFlow.states[i]!;
        if (hs.frame.frameAlloc > hPeak) hPeak = hs.frame.frameAlloc;
        if (hi.opClass === "call" && hi.branchTarget !== null && hi.branchTarget > 0) {
          const nested = hs.frame.rspOffset + arch.callReturnPushBytes + (helperMaxStack.get(hi.branchTarget) ?? 0);
          if (nested > hPeak) hPeak = nested;
        }
        if (isRetOp(hi)) {
          if (joinedRet === null) {
            joinedRet = copyState(hs);
          } else {
            const j = joinState(joinedRet, hs);
            if (j === null) {
              return { ok: false, violation: makeIrViolation("stack-imbalance", hi, "helper return join", "incompatible stack state across internal helper returns") };
            }
            joinedRet = j;
          }
        }
      }
      if (joinedRet === null) {
        return { ok: false, violation: makeIrViolation("non-monotone-back-edge", hSub.insns[0] ?? insn, "helper return", "internal helper has no reachable return") };
      }

      helperVisited.add(hOff);
      const prevPeak = helperMaxStack.get(hOff) ?? 0;
      if (hPeak > prevPeak) helperMaxStack.set(hOff, hPeak);
      const totalAtCall = usedAtCall + hPeak;
      if (totalAtCall > remainingBudget) {
        return {
          ok: false,
          violation: makeIrViolation(
            "stack-imbalance",
            insn,
            "stack budget",
            `call to internal helper 0x${hOff.toString(16)} requires ${String(totalAtCall)} B stack (budget ${String(remainingBudget)} B)`,
          ),
        };
      }
      if (totalAtCall > globalPeakStack) globalPeakStack = totalAtCall;

      const post = copyState(joinedRet);
      const savedCallerFrame = copyState(state).frame;
      clobberBelowRsp(savedCallerFrame);
      post.frame = savedCallerFrame;
      if (lrIdx >= 0) {
        post.regs[lrIdx] = topVal();
      }
      return { ok: true, state: post };
    };
    return wrapped;
  };

  const entryRes = contractEntryState(contract, prof);
  if (entryRes.ok === false) {
    return { ok: false, code: entryRes.violation.code, message: entryRes.violation.message, offset: entryRes.violation.offset };
  }
  const mainCallTargets = new Map<number, CallTarget>();
  for (let i = 0; i < part.main.insns.length; i++) {
    const mi = part.main.insns[i]!;
    if (mi.opClass === "call" && mi.branchTarget === 0) {
      mainCallTargets.set(mi.offset, selfTarget);
    }
  }
  const mainStep = makeWrappedStep(stackCap, false);
  const mainFlow = solveFlow(
    part.main.insns,
    mainCfg,
    prof,
    mainCallTargets.size > 0 ? mainCallTargets : null,
    entryRes.state,
    null,
    null,
    contract,
    mainStep,
    null,
  );
  if (mainFlow.ok === false) {
    return { ok: false, code: mainFlow.violation.code, message: mainFlow.violation.message, offset: mainFlow.violation.offset };
  }

  for (let i = 0; i < part.helperOffsets.length; i++) {
    const hOff = part.helperOffsets[i]!;
    if (!helperVisited.has(hOff)) {
      return {
        ok: false,
        code: "unreachable-instruction",
        message: `internal helper at 0x${hOff.toString(16)} was never reached by any verified call site`,
        offset: hOff,
      };
    }
  }

  for (let i = 0; i < part.main.insns.length; i++) {
    const mi = part.main.insns[i]!;
    if (mi.opClass === "call" && mi.branchTarget !== null && mi.branchTarget > 0) {
      mainCallTargets.set(
        mi.offset,
        makeSyntheticHelperCallTarget(
          mi.branchTarget,
          contract,
          helperMaxStack.get(mi.branchTarget) ?? 0,
          part.helperWrittenGprs.get(mi.branchTarget) ?? [],
        ),
      );
    }
  }

  const mainMemErr = checkSubMemory(part.main, mainFlow.states, prof);
  if (mainMemErr !== null) {
    return { ok: false, code: mainMemErr.code, message: mainMemErr.message, offset: mainMemErr.offset };
  }
  for (let i = 0; i < part.main.insns.length; i++) {
    const mi = part.main.insns[i]!;
    const ms = mainFlow.states[i]!;
    if (ms.frame.frameAlloc > globalPeakStack) globalPeakStack = ms.frame.frameAlloc;
    if (isRetOp(mi)) {
      const retErr = checkContractReturns(contract, ms, mi, prof);
      if (retErr !== null) {
        return { ok: false, code: retErr.code, message: retErr.message, offset: retErr.offset };
      }
    }
  }

  const mainLoops = certifyLoops(part.main.insns, mainCfg, mainFlow.states, prof, mainCallTargets);
  if (mainLoops.ok === false) {
    return { ok: false, code: mainLoops.violation.code, message: mainLoops.violation.message, offset: mainLoops.violation.offset };
  }
  if (arch.id === "linux-aarch64") {
    const pacErr = checkArm64PacPairing(part.main.insns, mainCfg, mainFlow.states.map((s) => s !== null));
    if (pacErr !== null && pacErr.ok === false) {
      return { ok: false, code: pacErr.code, message: pacErr.message, offset: pacErr.offset };
    }
  }
  const probeErr = checkStackProbes(part.main.insns, mainCfg, mainFlow.states, prof, arch, mainCallTargets, selfCallCtx, new Map<string, number>());
  if (probeErr !== null) {
    return { ok: false, code: probeErr.code, message: probeErr.message, offset: probeErr.offset };
  }

  if (part.hasSelfRecursion) {
    const provablyDisjointNonStackWrites = new Set<number>();
    for (let i = 0; i < part.main.insns.length; i++) {
      const mi = part.main.insns[i]!;
      if (mi.memAccess.length === 0 || mi.opName === "lea") continue;
      if (isProvablyNonStackDisjointWrite(mi, mainFlow.states[i]!, prof, rodata, arch, null, null, contract)) {
        provablyDisjointNonStackWrites.add(mi.offset);
      }
    }
    const recCheck = verifyBoundedRecursion(
      part.main.insns,
      mainCfg,
      mainFlow.states,
      mainCallTargets,
      new Map<number, CallTarget>(),
      new Set<string>([contract.id]),
      contract,
      prof,
      arch,
      0,
      provablyDisjointNonStackWrites,
      contract.id,
      [selfTarget],
    );
    if (recCheck.ok === false) {
      return { ok: false, code: recCheck.violation.code, message: recCheck.violation.message, offset: recCheck.violation.offset };
    }
    if (recCheck.totalStackBytes > globalPeakStack) globalPeakStack = recCheck.totalStackBytes;
  }

  if (globalPeakStack > stackCap) {
    return {
      ok: false,
      code: "stack-imbalance",
      message: `worst-case stack ${String(globalPeakStack)} B exceeds stack budget ${String(stackCap)} B`,
      offset: 0,
    };
  }
  return { ok: true };
}

/** Verifies one catalog bundle directory using the two-tier IR verifier (`src/verify/`). */
export function verifyCatalogBundleIr(dirPath: string): CatalogIrVerifyResult {
  const bundleValidated = validateBundleDir(dirPath);
  if (bundleValidated.ok === false) {
    return irFail(bundleValidated.code, bundleValidated.message, bundleValidated.id, bundleValidated.version);
  }
  const resolved = resolveSealedRoutinePaths(dirPath);
  if (resolved.ok === false) {
    return irFail(resolved.code, resolved.message, bundleValidated.id, bundleValidated.version);
  }
  const contract = resolved.contract;
  const arch = archById(contract.target) ?? DEFAULT_ARCH;
  const hexParsed = parseHexInput(resolved.codeHexData.toString("utf8"));
  if (hexParsed.ok === false) {
    return irFail("bad-hex", hexParsed.error.message, contract.id, contract.version);
  }
  const bytes = hexParsed.bytes;
  if (bytes.length !== contract.code_bytes) {
    return irFail(
      "code-length-mismatch",
      `${arch.codeHexFile} is ${String(bytes.length)} bytes, contract declares ${String(contract.code_bytes)}`,
      contract.id,
      contract.version,
    );
  }
  const digest = sha256Hex(Uint8Array.from(bytes));
  if (digest !== contract.code_sha256) {
    return irFail(
      "code-digest-mismatch",
      `${arch.codeHexFile} digest ${digest} does not match contract ${contract.code_sha256}`,
      contract.id,
      contract.version,
    );
  }

  let rodataBytes: number[] | null = null;
  if (contract.rodata !== null) {
    if (resolved.rodataHexData === null) {
      return irFail("missing-file", "rodata.hex declared in contract but missing from sealed manifest", contract.id, contract.version);
    }
    const rodataParsed = parseHexInput(resolved.rodataHexData.toString("utf8"));
    if (rodataParsed.ok === false) {
      return irFail("hex-parse-error", rodataParsed.error.message, contract.id, contract.version);
    }
    const roBuf = Uint8Array.from(rodataParsed.bytes);
    if (roBuf.length !== contract.rodata.bytes) {
      return irFail("rodata-length-mismatch", "rodata.hex length mismatch", contract.id, contract.version);
    }
    if (sha256Hex(roBuf) !== contract.rodata.sha256) {
      return irFail("rodata-digest-mismatch", "rodata.hex digest mismatch", contract.id, contract.version);
    }
    rodataBytes = rodataParsed.bytes;
  }
  const jumpTableCtx: JumpTableContext | null =
    contract.rodata !== null && contract.rodata.pc_rel_offset !== undefined && rodataBytes !== null
      ? {
          codeVa: CATALOG_PC_REL_CODE_VA,
          roRegions: [
            {
              va: CATALOG_PC_REL_CODE_VA + contract.rodata.pc_rel_offset,
              bytes: rodataBytes,
              align: contract.rodata.align,
            },
          ],
          isPie: true,
          isPageFixedVa: false,
        }
      : null;
  void parseJson;
  void validateContract;

  const decoded = decodeForArch(arch, bytes);
  if (decoded.ok === false) {
    return irFail(decoded.code, decoded.message, contract.id, contract.version, decoded.offset);
  }
  const insns = decoded.insns;

  let syscallCount = 0;
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    if (insn.opClass === "call") {
      if (
        contract.verification_mode === "audited_syscall_primitive" ||
        insn.branchTarget === null ||
        insn.branchTarget < 0 ||
        insn.branchTarget >= bytes.length
      ) {
        return irFail(
          "external-call-not-allowed",
          "catalog bundles must not contain external call instructions",
          contract.id,
          contract.version,
          insn.offset,
        );
      }
    }
    if (insn.opClass === "jmp_indirect") {
      const canDeferJumpTable =
        contract.verification_mode === "self_verified" &&
        jumpTableCtx !== null &&
        (arch.id !== "linux-aarch64" || (insn.opName === "br" && insn.srcReg !== "x18"));
      if (!canDeferJumpTable) {
        return irFail(
          "opcode-not-allowed",
          "catalog bundles must not contain uncertified indirect jump instructions",
          contract.id,
          contract.version,
          insn.offset,
        );
      }
      continue;
    }
    if (insn.opClass === "syscall") {
      syscallCount += 1;
      if (contract.verification_mode === "audited_syscall_primitive") {
        if (arch.id === "linux-aarch64" && insn.immediate !== 0) {
          return irFail(
            "opcode-not-allowed",
            "linux-aarch64 audited_syscall_primitive bundles may only issue svc #0",
            contract.id,
            contract.version,
            insn.offset,
          );
        }
        continue;
      }
    }
    const verdict = profileVerdictForArch(arch, contract.isa_profile, insn);
    if (verdict.ok === false) {
      const deferArm64RoAdr =
        contract.verification_mode === "self_verified" &&
        arch.id === "linux-aarch64" &&
        jumpTableCtx !== null &&
        insn.opClass === "adr" &&
        (insn.opName === "adr" || insn.opName === "adrp") &&
        insn.dstReg !== "x18";
      if (deferArm64RoAdr) {
        continue;
      }
      return irFail(verdict.code, verdict.message, contract.id, contract.version, insn.offset);
    }
    if (jumpTableCtx === null) {
      if (insn.opClass === "adr") {
        return irFail(
          "illegal-memory-access",
          "PC-relative addressing requires sealed rodata.pc_rel_offset in catalog bundles",
          contract.id,
          contract.version,
          insn.offset,
        );
      }
      for (const mem of insn.memAccess) {
        if (mem.ripRelative) {
          return irFail(
            "illegal-memory-access",
            "RIP-relative addressing requires sealed rodata.pc_rel_offset in catalog bundles",
            contract.id,
            contract.version,
            insn.offset,
          );
        }
      }
    }
  }

  if (contract.verification_mode === "audited_syscall_primitive" && syscallCount === 0) {
    return irFail(
      "contract-violation",
      "audited_syscall_primitive bundle must contain at least one syscall instruction",
      contract.id,
      contract.version,
    );
  }

  const cross = crossCheckForArch(arch, bytes, insns);
  if (cross.ok === false) {
    return irFail(cross.code, cross.message, contract.id, contract.version);
  }

  const offsets = new Set<number>();
  for (let i = 0; i < insns.length; i++) offsets.add(insns[i]!.offset);
  for (let i = 0; i < contract.allowed_entry_offsets.length; i++) {
    const off = contract.allowed_entry_offsets[i]!;
    if (!offsets.has(off)) {
      return irFail(
        "entry-into-interior",
        `allowed_entry_offsets contains offset ${String(off)}, which is not a decoded instruction boundary`,
        contract.id,
        contract.version,
      );
    }
  }
  let irHasNoCapture = false;
  for (let i = 0; i < contract.abi.params.length; i++) {
    const p = contract.abi.params[i]!;
    if ((p.kind === "ptr" || p.kind === "struct_ptr") && p.no_capture === true) {
      irHasNoCapture = true;
      break;
    }
  }
  if (irHasNoCapture && (contract.allowed_entry_offsets.length !== 1 || contract.allowed_entry_offsets[0] !== 0)) {
    return irFail(
      "contract-violation",
      "no_capture requires allowed_entry_offsets to be [0] (interior entry points are not supported)",
      contract.id,
      contract.version,
    );
  }

  // Two-tier IR lifting + decoder semantic-field cross-check on EVERY catalog bundle.
  let exactCount = 0;
  let havocCount = 0;
  if (arch.id === "linux-aarch64") {
    const lifted = liftAndCheckArm64(insns);
    if (lifted.ok === false) {
      return irFail(
        "ir-lifter-mismatch",
        `arm64 lifter disagreed with decoder at offset ${String(lifted.offset)} (${lifted.opName}): ${lifted.mismatches.join("; ")}`,
        contract.id,
        contract.version,
        lifted.offset,
      );
    }
    for (let i = 0; i < lifted.lifted.length; i++) {
      const item = lifted.lifted[i]!;
      const tier = requireArm64TierForConsumer(item, "verifier");
      if (tier.ok === false) {
        return irFail(tier.code, tier.message, contract.id, contract.version, item.offset, exactCount, havocCount);
      }
      if (item.tier === "exact") exactCount += 1;
      else havocCount += 1;
    }

    if (contract.verification_mode === "audited_syscall_primitive") {
      for (let i = 0; i < insns.length; i++) {
        const insn = insns[i]!;
        for (const mem of insn.memAccess) {
          if (mem.ripRelative) {
            if (
              contract.rodata === null ||
              contract.rodata.pc_rel_offset === undefined ||
              mem.kind !== "read" ||
              insn.opClass === "lea"
            ) {
              return irFail(
                "illegal-memory-access",
                "RIP-relative or absolute addressing is not allowed",
                contract.id,
                contract.version,
                insn.offset,
                exactCount,
                havocCount,
              );
            }
            const targetRel = insn.opClass === "ldr_lit" ? mem.disp : insn.offset + insn.length + mem.disp;
            const roBase = contract.rodata.pc_rel_offset;
            const roEnd = roBase + contract.rodata.bytes;
            if (targetRel < roBase || targetRel + mem.width > roEnd) {
              return irFail(
                "illegal-memory-access",
                "RIP-relative read leaves sealed rodata bounds",
                contract.id,
                contract.version,
                insn.offset,
                exactCount,
                havocCount,
              );
            }
            const req = mem.requiredAlign ?? 1;
            if (req > 1 && gcdAlign(clampAlign(contract.rodata.align), targetRel - roBase) < req) {
              return irFail(
                "unaligned-memory-access",
                "RIP-relative read violates rodata alignment",
                contract.id,
                contract.version,
                insn.offset,
                exactCount,
                havocCount,
              );
            }
            continue;
          }
          if (mem.base === null) {
            return irFail(
              "illegal-memory-access",
              "RIP-relative or absolute addressing is not allowed",
              contract.id,
              contract.version,
              insn.offset,
              exactCount,
              havocCount,
            );
          }
        }
      }
      return {
        ok: true,
        code: "audited-syscall-verified",
        message: "audited syscall primitive verified via IR",
        id: contract.id,
        version: contract.version,
        offset: null,
        exactCount,
        havocCount,
      };
    }

    const prof = catalogIrProfile(contract);
    const stepFn = makeIrStepInsnArm64(lifted.lifted);
    const fullIndexOf = new Map<number, number>();
    for (let i = 0; i < insns.length; i++) fullIndexOf.set(insns[i]!.offset, i);
    const partRes = partitionIntraBundleCalls(insns, fullIndexOf, bytes.length, contract, arch);
    if (partRes.ok === false) {
      return irFail(partRes.code, partRes.message, contract.id, contract.version, partRes.insn?.offset ?? null, exactCount, havocCount);
    }
    if (partRes.partition.hasCalls) {
      const intraRes = verifyIrIntraBundle(partRes.partition, bytes.length, prof, contract, arch, stepFn);
      if (intraRes.ok === false) {
        return irFail(intraRes.code, intraRes.message, contract.id, contract.version, intraRes.offset, exactCount, havocCount);
      }
    } else {
      const structRes = verifyStructure(insns, bytes.length, prof, null, contract, null, null, jumpTableCtx, stepFn);
      if (structRes.ok === false) {
        return irFail(structRes.code, structRes.message, contract.id, contract.version, structRes.offset, exactCount, havocCount);
      }
    }
    return {
      ok: true,
      code: "verified",
      message: "catalog bundle verified via IR",
      id: contract.id,
      version: contract.version,
      offset: null,
      exactCount,
      havocCount,
    };
  }

  const lifted = liftAndCheckX64(insns);
  if (lifted.ok === false) {
    return irFail(
      "ir-lifter-mismatch",
      `x64 lifter disagreed with decoder at offset ${String(lifted.offset)} (${lifted.opName}): ${lifted.mismatches.join("; ")}`,
      contract.id,
      contract.version,
      lifted.offset,
    );
  }
  for (let i = 0; i < lifted.lifted.length; i++) {
    const item = lifted.lifted[i]!;
    const tier = requireTierForConsumer(item, "verifier");
    if (tier.ok === false) {
      return irFail(tier.code, tier.message, contract.id, contract.version, item.offset, exactCount, havocCount);
    }
    if (item.tier === "exact") exactCount += 1;
    else havocCount += 1;
  }

  if (contract.verification_mode === "audited_syscall_primitive") {
    for (let i = 0; i < insns.length; i++) {
      const insn = insns[i]!;
      for (const mem of insn.memAccess) {
        if (mem.ripRelative) {
          if (
            contract.rodata === null ||
            contract.rodata.pc_rel_offset === undefined ||
            mem.kind !== "read" ||
            insn.opClass === "lea"
          ) {
            return irFail(
              "illegal-memory-access",
              "RIP-relative or absolute addressing is not allowed",
              contract.id,
              contract.version,
              insn.offset,
              exactCount,
              havocCount,
            );
          }
          const targetRel = insn.opClass === "ldr_lit" ? mem.disp : insn.offset + insn.length + mem.disp;
          const roBase = contract.rodata.pc_rel_offset;
          const roEnd = roBase + contract.rodata.bytes;
          if (targetRel < roBase || targetRel + mem.width > roEnd) {
            return irFail(
              "illegal-memory-access",
              "RIP-relative read leaves sealed rodata bounds",
              contract.id,
              contract.version,
              insn.offset,
              exactCount,
              havocCount,
            );
          }
          const req = mem.requiredAlign ?? 1;
          if (req > 1 && gcdAlign(clampAlign(contract.rodata.align), targetRel - roBase) < req) {
            return irFail(
              "unaligned-memory-access",
              "RIP-relative read violates rodata alignment",
              contract.id,
              contract.version,
              insn.offset,
              exactCount,
              havocCount,
            );
          }
          continue;
        }
        if (mem.base === null) {
          return irFail(
            "illegal-memory-access",
            "RIP-relative or absolute addressing is not allowed",
            contract.id,
            contract.version,
            insn.offset,
            exactCount,
            havocCount,
          );
        }
      }
    }
    return {
      ok: true,
      code: "audited-syscall-verified",
      message: "audited syscall primitive verified via IR",
      id: contract.id,
      version: contract.version,
      offset: null,
      exactCount,
      havocCount,
    };
  }

  const prof = catalogIrProfile(contract);
  const stepFn = makeIrStepInsnX64(lifted.lifted);
  const fullIndexOf = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) fullIndexOf.set(insns[i]!.offset, i);
  const partRes = partitionIntraBundleCalls(insns, fullIndexOf, bytes.length, contract, arch);
  if (partRes.ok === false) {
    return irFail(partRes.code, partRes.message, contract.id, contract.version, partRes.insn?.offset ?? null, exactCount, havocCount);
  }
  if (partRes.partition.hasCalls) {
    const intraRes = verifyIrIntraBundle(partRes.partition, bytes.length, prof, contract, arch, stepFn);
    if (intraRes.ok === false) {
      return irFail(intraRes.code, intraRes.message, contract.id, contract.version, intraRes.offset, exactCount, havocCount);
    }
  } else {
    const structRes = verifyStructure(insns, bytes.length, prof, null, contract, null, null, jumpTableCtx, stepFn);
    if (structRes.ok === false) {
      return irFail(structRes.code, structRes.message, contract.id, contract.version, structRes.offset, exactCount, havocCount);
    }
  }
  return {
    ok: true,
    code: "verified",
    message: "catalog bundle verified via IR",
    id: contract.id,
    version: contract.version,
    offset: null,
    exactCount,
    havocCount,
  };
}

/**
 * Runs both legacy `verifyCatalogBundle` and IR-backed `verifyCatalogBundleIr` on a bundle
 * directory in shadow mode, flagging every verdict difference and every false acceptance.
 */
export function verifyCatalogBundleShadow(dirPath: string): CatalogShadowResult {
  const oldResult = verifyCatalogBundle(dirPath);
  const irResult = verifyCatalogBundleIr(dirPath);
  const id = oldResult.id ?? irResult.id ?? dirPath;
  const ver = oldResult.version ?? irResult.version ?? null;
  const knownGap = (ver !== null ? KNOWN_GAP_BY_ID.get(`${id}@${ver}`) : undefined) ?? KNOWN_GAP_BY_ID.get(id) ?? null;

  if (oldResult.ok === irResult.ok) {
    // Both accepted: require exact code agreement (`verified` vs `audited-syscall-verified`)
    if (oldResult.ok && oldResult.code !== irResult.code) {
      return {
        dirPath,
        id,
        oldResult,
        irResult,
        diff: {
          dirPath,
          id,
          oldOk: oldResult.ok,
          oldCode: oldResult.code,
          oldMessage: oldResult.message,
          irOk: irResult.ok,
          irCode: irResult.code,
          irMessage: irResult.message,
          irOffset: irResult.offset,
          knownGap,
          unexpected: true,
        },
      };
    }
    // If a known gap now passes under IR, surface it as unexpected so the table is updated!
    if (oldResult.ok && knownGap !== null) {
      return {
        dirPath,
        id,
        oldResult,
        irResult,
        diff: {
          dirPath,
          id,
          oldOk: oldResult.ok,
          oldCode: oldResult.code,
          oldMessage: oldResult.message,
          irOk: irResult.ok,
          irCode: irResult.code,
          irMessage: "known gap now verified via IR; remove from CATALOG_CUTOVER_KNOWN_GAPS",
          irOffset: irResult.offset,
          knownGap,
          unexpected: true,
        },
      };
    }
    return { dirPath, id, oldResult, irResult, diff: null };
  }

  // False acceptance (`!oldResult.ok && irResult.ok`) is ALWAYS unexpected (fail-closed!).
  const isPinnedGap = oldResult.ok && !irResult.ok && knownGap !== null && knownGap.irCode === irResult.code;
  return {
    dirPath,
    id,
    oldResult,
    irResult,
    diff: {
      dirPath,
      id,
      oldOk: oldResult.ok,
      oldCode: oldResult.code,
      oldMessage: oldResult.message,
      irOk: irResult.ok,
      irCode: irResult.code,
      irMessage: irResult.message,
      irOffset: irResult.offset,
      knownGap,
      unexpected: !isPinnedGap,
    },
  };
}

export function formatCatalogShadowDiffs(diffs: readonly CatalogShadowDiff[]): string {
  const lines: string[] = [];
  for (let i = 0; i < diffs.length; i++) {
    const d = diffs[i]!;
    const tag = d.unexpected ? "UNEXPECTED" : "KNOWN-GAP";
    lines.push(
      `[${tag}] ${d.id}: old=(${String(d.oldOk)}:${d.oldCode} "${d.oldMessage}") vs ir=(${String(d.irOk)}:${d.irCode}@${String(d.irOffset)} "${d.irMessage}")`,
    );
  }
  return lines.join("\n");
}
