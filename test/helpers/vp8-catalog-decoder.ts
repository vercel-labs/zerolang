/**
 * End-to-end RFC 6386 VP8 IVF video decoder test harness composing verified
 * catalog routines directly from their `wasm32/code.hex` bytes:
 *   - `video/ivf_header_parse@0.0.0`
 *   - `video/ivf_frame_hdr_parse@0.0.0`
 *   - `img/vp8_bool_decode@0.0.0`
 *   - `img/vp8_coeff_tree_decode@0.0.0`
 *   - `img/vp8_idct4x4_wht@0.0.0`
 *   - `img/vp8_intra_pred_16x16_4x4@0.0.1`
 *   - `img/vp8_loop_filter_mb@0.0.0`
 *   - `img/vp8_mv_decode@0.0.0`
 *   - `img/vp8_mv_clamp_chroma@0.0.0`
 *   - `img/vp8_subpel_pred@0.0.0`
 *   - `img/vp8_ref_frame_update@0.0.0`
 *   - `img/vp8_ref_border_extend@0.0.0`
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { parseHexInput } from "../../src/verify/parse-hex.ts";

// --- RFC 6386 constant tables ---

const DC_QLOOKUP = new Int32Array([
  4, 5, 6, 7, 8, 9, 10, 10, 11, 12, 13, 14, 15, 16, 17, 17, 18, 19, 20, 20, 21, 21, 22, 22, 23, 23,
  24, 25, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 37, 38, 39, 40, 41, 42, 43, 44, 45,
  46, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68,
  69, 70, 71, 72, 73, 74, 75, 76, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 91, 93,
  95, 96, 98, 100, 101, 102, 104, 106, 108, 110, 112, 114, 116, 118, 122, 124, 126, 128, 130, 132,
  134, 136, 138, 140, 143, 145, 148, 151, 154, 157,
]);

const AC_QLOOKUP = new Int32Array([
  4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
  30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53,
  54, 55, 56, 57, 58, 60, 62, 64, 66, 68, 70, 72, 74, 76, 78, 80, 82, 84, 86, 88, 90, 92, 94, 96,
  98, 100, 102, 104, 106, 108, 110, 112, 114, 116, 119, 122, 125, 128, 131, 134, 137, 140, 143, 146,
  149, 152, 155, 158, 161, 164, 167, 170, 173, 177, 181, 185, 189, 193, 197, 201, 205, 209, 213,
  217, 221, 225, 229, 234, 239, 245, 249, 254, 259, 264, 269, 274, 279, 284,
]);

const DEFAULT_MV_CONTEXT = Uint8Array.from([
  162, 128, 225, 146, 172, 147, 214, 39, 156, 128, 129, 132, 75, 145, 178, 206, 239, 254, 254,
  164, 128, 204, 170, 119, 235, 140, 230, 228, 128, 130, 130, 74, 148, 180, 203, 236, 254, 254,
]);

const MV_UPDATE_PROBS = Uint8Array.from([
  237, 246, 253, 253, 254, 254, 254, 254, 254, 254, 254, 254, 254, 254, 250, 250, 252, 254, 254,
  231, 243, 245, 253, 254, 254, 254, 254, 254, 254, 254, 254, 254, 254, 251, 251, 254, 254, 254,
]);

const DEFAULT_YMODE_PROB = [112, 86, 140, 37] as const;
const KF_YMODE_PROB = [145, 156, 163, 128] as const;
const DEFAULT_UV_MODE_PROB = [162, 101, 204] as const;
const KF_UV_MODE_PROB = [142, 114, 183] as const;
const BMODE_PROB = [120, 90, 79, 133, 87, 85, 80, 111, 151] as const;

const MODE_CONTEXTS: readonly (readonly number[])[] = [
  [7, 1, 1, 143],
  [14, 18, 14, 107],
  [135, 64, 57, 68],
  [60, 56, 128, 65],
  [159, 134, 128, 34],
  [234, 188, 128, 28],
];

const SUB_MV_REF_PROB2: readonly (readonly number[])[] = [
  [147, 136, 18],
  [106, 145, 1],
  [179, 121, 1],
  [223, 1, 34],
  [208, 1, 1],
];

const MBSPLIT_PROBS = [110, 111, 150] as const;
const MBSPLIT_COUNT = [2, 2, 4, 16] as const;
const MBSPLITS: readonly (readonly number[])[] = [
  [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1],
  [0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1],
  [0, 0, 1, 1, 0, 0, 1, 1, 2, 2, 3, 3, 2, 2, 3, 3],
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
];
const MBFIRSTIDX: readonly (readonly number[])[] = [
  [0, 8],
  [0, 2],
  [0, 2, 8, 10],
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
];

// Modes
const DC_PRED = 0, V_PRED = 1, H_PRED = 2, TM_PRED = 3, B_PRED = 4;
const NEARESTMV = 5, NEARMV = 6, ZEROMV = 7, NEWMV = 8, SPLITMV = 9;
const B_DC_PRED = 0, B_TM_PRED = 1, B_VE_PRED = 2, B_HE_PRED = 3, B_LD_PRED = 4;
const B_RD_PRED = 5, B_VR_PRED = 6, B_VL_PRED = 7, B_HD_PRED = 8, B_HU_PRED = 9;
const LEFT4X4 = 10, ABOVE4X4 = 11, ZERO4X4 = 12, NEW4X4 = 13;

// Trees (RFC 6386)
const KF_YMODE_TREE = [-B_PRED, 2, 4, 6, -DC_PRED, -V_PRED, -H_PRED, -TM_PRED] as const;
const YMODE_TREE = [-DC_PRED, 2, 4, 6, -V_PRED, -H_PRED, -TM_PRED, -B_PRED] as const;
const UV_MODE_TREE = [-DC_PRED, 2, -V_PRED, 4, -H_PRED, -TM_PRED] as const;
const BMODE_TREE = [
  -B_DC_PRED, 2, -B_TM_PRED, 4, -B_VE_PRED, 6, 8, 12, -B_HE_PRED, 10,
  -B_RD_PRED, -B_VR_PRED, -B_LD_PRED, 14, -B_VL_PRED, 16, -B_HD_PRED, -B_HU_PRED,
] as const;
const MBSPLIT_TREE = [-3, 2, -2, 4, -0, -1] as const;
const SUB_MV_REF_TREE = [-LEFT4X4, 2, -ABOVE4X4, 4, -ZERO4X4, -NEW4X4] as const;

const KF_BMODE_PROB: readonly (readonly (readonly number[])[])[] = [
  [
    [231, 120, 48, 89, 115, 113, 120, 152, 112], [152, 179, 64, 126, 170, 118, 46, 70, 95],
    [175, 69, 143, 80, 85, 82, 72, 155, 103], [56, 58, 10, 171, 218, 189, 17, 13, 152],
    [144, 71, 10, 38, 171, 213, 144, 34, 26], [114, 26, 17, 163, 44, 195, 21, 10, 173],
    [121, 24, 80, 195, 26, 62, 44, 64, 85], [170, 46, 55, 19, 136, 160, 33, 206, 71],
    [63, 20, 8, 114, 114, 208, 12, 9, 226], [81, 40, 11, 96, 182, 84, 29, 16, 36],
  ],
  [
    [134, 183, 89, 137, 98, 101, 106, 165, 148], [72, 187, 100, 130, 157, 111, 32, 75, 80],
    [66, 102, 167, 99, 74, 62, 40, 234, 128], [41, 53, 9, 178, 241, 141, 26, 8, 107],
    [104, 79, 12, 27, 217, 255, 87, 17, 7], [74, 43, 26, 146, 73, 166, 49, 23, 157],
    [65, 38, 105, 160, 51, 52, 31, 115, 128], [87, 68, 71, 44, 114, 51, 15, 186, 23],
    [47, 41, 14, 110, 182, 183, 21, 17, 194], [66, 45, 25, 102, 197, 189, 23, 18, 22],
  ],
  [
    [88, 88, 147, 150, 42, 46, 45, 196, 205], [43, 97, 183, 117, 85, 38, 35, 179, 61],
    [39, 53, 200, 87, 26, 21, 43, 232, 171], [56, 34, 51, 104, 114, 102, 29, 93, 77],
    [107, 54, 32, 26, 51, 1, 81, 43, 31], [39, 28, 85, 171, 58, 165, 90, 98, 64],
    [34, 22, 116, 206, 23, 34, 43, 166, 73], [68, 25, 106, 22, 64, 171, 36, 225, 114],
    [34, 19, 21, 102, 132, 188, 16, 76, 124], [62, 18, 78, 95, 85, 57, 50, 48, 51],
  ],
  [
    [193, 101, 35, 159, 215, 111, 89, 46, 111], [60, 148, 31, 172, 219, 228, 21, 18, 111],
    [112, 113, 77, 85, 179, 255, 38, 120, 114], [40, 42, 1, 196, 245, 209, 10, 25, 109],
    [100, 80, 8, 43, 154, 1, 51, 26, 71], [88, 43, 29, 140, 166, 213, 37, 43, 154],
    [61, 63, 30, 155, 67, 45, 68, 1, 209], [142, 78, 78, 16, 255, 128, 34, 197, 171],
    [41, 40, 5, 102, 211, 183, 4, 1, 221], [51, 50, 17, 168, 209, 192, 23, 25, 82],
  ],
  [
    [125, 98, 42, 88, 104, 85, 117, 175, 82], [95, 84, 53, 89, 128, 100, 113, 101, 45],
    [75, 79, 123, 47, 51, 128, 81, 171, 1], [57, 17, 5, 71, 102, 57, 53, 41, 49],
    [115, 21, 2, 10, 102, 255, 166, 23, 6], [38, 33, 13, 121, 57, 73, 26, 1, 85],
    [41, 10, 67, 138, 77, 110, 90, 47, 114], [101, 29, 16, 10, 85, 128, 101, 196, 26],
    [57, 18, 10, 102, 102, 213, 34, 20, 43], [117, 20, 15, 36, 163, 128, 68, 1, 26],
  ],
  [
    [138, 31, 36, 171, 27, 166, 38, 44, 229], [67, 87, 58, 169, 82, 115, 26, 59, 179],
    [63, 59, 90, 180, 59, 166, 93, 73, 154], [40, 40, 21, 116, 143, 209, 34, 39, 175],
    [57, 46, 22, 24, 128, 1, 54, 17, 37], [47, 15, 16, 183, 34, 223, 49, 45, 183],
    [46, 17, 33, 183, 6, 98, 15, 32, 183], [65, 32, 73, 115, 28, 128, 23, 128, 205],
    [40, 3, 9, 115, 51, 192, 18, 6, 223], [87, 37, 9, 115, 59, 77, 64, 21, 47],
  ],
  [
    [104, 55, 44, 218, 9, 54, 53, 130, 226], [64, 90, 70, 205, 40, 41, 23, 26, 57],
    [54, 57, 112, 184, 5, 41, 38, 166, 213], [30, 34, 26, 133, 152, 116, 10, 32, 134],
    [75, 32, 12, 51, 192, 255, 160, 43, 51], [39, 19, 53, 221, 26, 114, 32, 73, 255],
    [31, 9, 65, 234, 2, 15, 1, 118, 73], [88, 31, 35, 67, 102, 85, 55, 186, 85],
    [56, 21, 23, 111, 59, 205, 45, 37, 192], [55, 38, 70, 124, 73, 102, 1, 34, 98],
  ],
  [
    [102, 61, 71, 37, 34, 53, 31, 243, 192], [69, 60, 71, 38, 73, 119, 28, 222, 37],
    [68, 45, 128, 34, 1, 47, 11, 245, 171], [62, 17, 19, 70, 146, 85, 55, 62, 70],
    [75, 15, 9, 9, 64, 255, 184, 119, 16], [37, 43, 37, 154, 100, 163, 85, 160, 1],
    [63, 9, 92, 136, 28, 64, 32, 201, 85], [86, 6, 28, 5, 64, 255, 25, 248, 1],
    [56, 8, 17, 132, 137, 255, 55, 116, 128], [58, 15, 20, 82, 135, 57, 26, 121, 40],
  ],
  [
    [164, 50, 31, 137, 154, 133, 25, 35, 218], [51, 103, 44, 131, 131, 123, 31, 6, 158],
    [86, 40, 64, 135, 148, 224, 45, 183, 128], [22, 26, 17, 131, 240, 154, 14, 1, 209],
    [83, 12, 13, 54, 192, 255, 68, 47, 28], [45, 16, 21, 91, 64, 222, 7, 1, 197],
    [56, 21, 39, 155, 60, 138, 23, 102, 213], [85, 26, 85, 85, 128, 128, 32, 146, 171],
    [18, 11, 7, 63, 144, 171, 4, 4, 246], [35, 27, 10, 146, 174, 171, 12, 26, 128],
  ],
  [
    [190, 80, 35, 99, 180, 80, 126, 54, 45], [85, 126, 47, 87, 176, 51, 41, 20, 32],
    [101, 75, 128, 139, 118, 146, 116, 128, 85], [56, 41, 15, 176, 236, 85, 37, 9, 62],
    [146, 36, 19, 30, 171, 255, 97, 27, 20], [71, 30, 17, 119, 118, 255, 17, 18, 138],
    [101, 38, 60, 138, 55, 70, 43, 26, 142], [138, 45, 61, 62, 219, 1, 81, 188, 64],
    [32, 41, 20, 117, 151, 142, 20, 21, 163], [112, 19, 12, 61, 195, 128, 48, 4, 24],
  ],
];

const DEFAULT_COEF_PROBS = Uint8Array.from([
  // Block type 0 (Y without DC)
  128,128,128,128,128,128,128,128,128,128,128, 128,128,128,128,128,128,128,128,128,128,128, 128,128,128,128,128,128,128,128,128,128,128,
  253,136,254,255,228,219,128,128,128,128,128, 189,129,242,255,227,213,255,219,128,128,128, 106,126,227,252,214,209,255,255,128,128,128,
  1,98,248,255,236,226,255,255,128,128,128, 181,133,238,254,221,234,255,154,128,128,128, 78,134,202,247,198,180,255,219,128,128,128,
  1,185,249,255,243,255,128,128,128,128,128, 184,150,247,255,236,224,128,128,128,128,128, 77,110,216,255,236,230,128,128,128,128,128,
  1,101,251,255,241,255,128,128,128,128,128, 170,139,241,252,236,209,255,255,128,128,128, 37,116,196,243,228,255,255,255,128,128,128,
  1,204,254,255,245,255,128,128,128,128,128, 207,160,250,255,238,128,128,128,128,128,128, 102,103,231,255,211,171,128,128,128,128,128,
  1,152,252,255,240,255,128,128,128,128,128, 177,135,243,255,234,225,128,128,128,128,128, 80,129,211,255,194,224,128,128,128,128,128,
  1,1,255,128,128,128,128,128,128,128,128, 246,1,255,128,128,128,128,128,128,128,128, 255,128,128,128,128,128,128,128,128,128,128,
  // Block type 1 (Y2)
  198,35,237,223,193,187,162,160,145,155,62, 131,45,198,221,172,176,220,157,252,221,1, 68,47,146,208,149,167,221,162,255,223,128,
  1,149,241,255,221,224,255,255,128,128,128, 184,141,234,253,222,220,255,199,128,128,128, 81,99,181,242,176,190,249,202,255,255,128,
  1,129,232,253,214,197,242,196,255,255,128, 99,121,210,250,201,198,255,202,128,128,128, 23,91,163,242,170,187,247,210,255,255,128,
  1,200,246,255,234,255,128,128,128,128,128, 109,178,241,255,231,245,255,255,128,128,128, 44,130,201,253,205,192,255,255,128,128,128,
  1,132,239,251,219,209,255,165,128,128,128, 94,136,225,251,218,190,255,255,128,128,128, 22,100,174,245,186,161,255,199,128,128,128,
  1,182,249,255,232,235,128,128,128,128,128, 124,143,241,255,227,234,128,128,128,128,128, 35,77,181,251,193,211,255,205,128,128,128,
  1,157,247,255,236,231,255,255,128,128,128, 121,141,235,255,225,227,255,255,128,128,128, 45,99,188,251,195,217,255,224,128,128,128,
  1,1,251,255,213,255,128,128,128,128,128, 203,1,248,255,255,128,128,128,128,128,128, 137,1,177,255,224,255,128,128,128,128,128,
  // Block type 2 (UV)
  253,9,248,251,207,208,255,192,128,128,128, 175,13,224,243,193,185,249,198,255,255,128, 73,17,171,221,161,179,236,167,255,234,128,
  1,95,247,253,212,183,255,255,128,128,128, 239,90,244,250,211,209,255,255,128,128,128, 155,77,195,248,188,195,255,255,128,128,128,
  1,24,239,251,218,219,255,205,128,128,128, 201,51,219,255,196,186,128,128,128,128,128, 69,46,190,239,201,218,255,228,128,128,128,
  1,191,251,255,255,128,128,128,128,128,128, 223,165,249,255,213,255,128,128,128,128,128, 141,124,248,255,255,128,128,128,128,128,128,
  1,16,248,255,255,128,128,128,128,128,128, 190,36,230,255,236,255,128,128,128,128,128, 149,1,255,128,128,128,128,128,128,128,128,
  1,226,255,128,128,128,128,128,128,128,128, 247,192,255,128,128,128,128,128,128,128,128, 240,128,255,128,128,128,128,128,128,128,128,
  1,134,252,255,255,128,128,128,128,128,128, 213,62,250,255,255,128,128,128,128,128,128, 55,93,255,128,128,128,128,128,128,128,128,
  128,128,128,128,128,128,128,128,128,128,128, 128,128,128,128,128,128,128,128,128,128,128, 128,128,128,128,128,128,128,128,128,128,128,
  // Block type 3 (Y with DC)
  202,24,213,235,186,191,220,160,240,175,255, 126,38,182,232,169,184,228,174,255,187,128, 61,46,138,219,151,178,240,170,255,216,128,
  1,112,230,250,199,191,247,159,255,255,128, 166,109,228,252,211,215,255,174,128,128,128, 39,77,162,232,172,180,245,178,255,255,128,
  1,52,220,246,198,199,249,220,255,255,128, 124,74,191,243,183,193,250,221,255,255,128, 24,71,130,219,154,170,243,182,255,255,128,
  1,182,225,249,219,240,255,224,128,128,128, 149,150,226,252,216,205,255,171,128,128,128, 28,108,170,242,183,194,254,223,255,255,128,
  1,81,230,252,204,203,255,192,128,128,128, 123,102,209,247,188,196,255,233,128,128,128, 20,95,153,243,164,173,255,203,128,128,128,
  1,222,248,255,216,213,128,128,128,128,128, 168,175,246,252,235,205,255,255,128,128,128, 47,116,215,255,211,212,255,255,128,128,128,
  1,121,236,253,212,214,255,255,128,128,128, 141,84,213,252,201,202,255,219,128,128,128, 42,80,160,240,162,185,255,205,128,128,128,
  1,1,255,128,128,128,128,128,128,128,128, 244,1,255,128,128,128,128,128,128,128,128, 238,1,255,128,128,128,128,128,128,128,128,
]);

const COEF_UPDATE_PROBS = Uint8Array.from([
  // Type 0
  255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  176,246,255,255,255,255,255,255,255,255,255, 223,241,252,255,255,255,255,255,255,255,255, 249,253,253,255,255,255,255,255,255,255,255,
  255,244,252,255,255,255,255,255,255,255,255, 234,254,254,255,255,255,255,255,255,255,255, 253,255,255,255,255,255,255,255,255,255,255,
  255,246,254,255,255,255,255,255,255,255,255, 239,253,254,255,255,255,255,255,255,255,255, 254,255,254,255,255,255,255,255,255,255,255,
  255,248,254,255,255,255,255,255,255,255,255, 251,255,254,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  255,253,254,255,255,255,255,255,255,255,255, 251,254,254,255,255,255,255,255,255,255,255, 254,255,254,255,255,255,255,255,255,255,255,
  255,254,253,255,254,255,255,255,255,255,255, 250,255,254,255,254,255,255,255,255,255,255, 254,255,255,255,255,255,255,255,255,255,255,
  255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  // Type 1
  217,255,255,255,255,255,255,255,255,255,255, 225,252,241,253,255,255,254,255,255,255,255, 234,250,241,250,253,255,253,254,255,255,255,
  255,254,255,255,255,255,255,255,255,255,255, 223,254,254,255,255,255,255,255,255,255,255, 238,253,254,254,255,255,255,255,255,255,255,
  255,248,254,255,255,255,255,255,255,255,255, 249,254,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  255,253,255,255,255,255,255,255,255,255,255, 247,254,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  255,253,254,255,255,255,255,255,255,255,255, 252,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  255,254,254,255,255,255,255,255,255,255,255, 253,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  255,254,253,255,255,255,255,255,255,255,255, 250,255,255,255,255,255,255,255,255,255,255, 254,255,255,255,255,255,255,255,255,255,255,
  255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  // Type 2
  186,251,250,255,255,255,255,255,255,255,255, 234,251,244,254,255,255,255,255,255,255,255, 251,251,243,253,254,255,254,255,255,255,255,
  255,253,254,255,255,255,255,255,255,255,255, 236,253,254,255,255,255,255,255,255,255,255, 251,253,253,254,254,255,255,255,255,255,255,
  255,254,254,255,255,255,255,255,255,255,255, 254,254,254,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  255,254,255,255,255,255,255,255,255,255,255, 254,254,255,255,255,255,255,255,255,255,255, 254,255,255,255,255,255,255,255,255,255,255,
  255,255,255,255,255,255,255,255,255,255,255, 254,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  // Type 3
  248,255,255,255,255,255,255,255,255,255,255, 250,254,252,254,255,255,255,255,255,255,255, 248,254,249,253,255,255,255,255,255,255,255,
  255,253,253,255,255,255,255,255,255,255,255, 246,253,253,255,255,255,255,255,255,255,255, 252,254,251,254,254,255,255,255,255,255,255,
  255,254,252,255,255,255,255,255,255,255,255, 248,254,253,255,255,255,255,255,255,255,255, 253,255,254,254,255,255,255,255,255,255,255,
  255,251,254,255,255,255,255,255,255,255,255, 245,251,254,255,255,255,255,255,255,255,255, 253,253,254,255,255,255,255,255,255,255,255,
  255,251,253,255,255,255,255,255,255,255,255, 252,253,254,255,255,255,255,255,255,255,255, 255,254,255,255,255,255,255,255,255,255,255,
  255,252,255,255,255,255,255,255,255,255,255, 249,255,254,255,255,255,255,255,255,255,255, 255,255,254,255,255,255,255,255,255,255,255,
  255,255,253,255,255,255,255,255,255,255,255, 250,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  255,255,255,255,255,255,255,255,255,255,255, 254,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
]);

// --- Fast native V8 WebAssembly loader for catalog wasm32/code.hex bundles ---

interface WasmMemoryLike {
  readonly buffer: ArrayBuffer;
}
interface WasmInstanceLike {
  readonly exports: Record<string, unknown>;
}
interface WebAssemblyGlobal {
  readonly Module: new (bytes: Uint8Array) => unknown;
  readonly Instance: new (mod: unknown) => WasmInstanceLike;
}

interface WasmKernel {
  readonly mem: Uint8Array;
  readonly dv: DataView;
  readonly fn: (...args: number[]) => number;
}

function loadFastWasm(root: string, bundleRel: string, exportName: string): WasmKernel {
  const hex = readFileSync(join(root, bundleRel, "wasm32/code.hex"), "utf8");
  const parsed = parseHexInput(hex);
  if (!parsed.ok) throw new Error(`parseHexInput failed for ${bundleRel}`);
  const wa = (globalThis as unknown as { WebAssembly: WebAssemblyGlobal }).WebAssembly;
  const mod = new wa.Module(new Uint8Array(parsed.bytes));
  const inst = new wa.Instance(mod);
  const memory = inst.exports["memory"] as WasmMemoryLike;
  const fn = inst.exports[exportName] as (...args: number[]) => number;
  const mem = new Uint8Array(memory.buffer);
  const dv = new DataView(memory.buffer);
  return { mem, dv, fn };
}

export interface Vp8Kernels {
  readonly ivfHdr: WasmKernel;
  readonly ivfFrameHdr: WasmKernel;
  readonly boolDec: WasmKernel;
  readonly coeffDec: WasmKernel;
  readonly idct: WasmKernel;
  readonly intra: WasmKernel;
  readonly loopFilter: WasmKernel;
  readonly mvDec: WasmKernel;
  readonly mvClampChroma: WasmKernel;
  readonly subpel: WasmKernel;
  readonly refUpdate: WasmKernel;
  readonly borderExtend: WasmKernel;
}

export function loadVp8Kernels(root: string): Vp8Kernels {
  return {
    ivfHdr: loadFastWasm(root, "catalog/video/ivf_header_parse@0.0.0", "ivf_header_parse"),
    ivfFrameHdr: loadFastWasm(root, "catalog/video/ivf_frame_hdr_parse@0.0.0", "ivf_frame_hdr_parse"),
    boolDec: loadFastWasm(root, "catalog/img/vp8_bool_decode@0.0.0", "vp8_bool_decode"),
    coeffDec: loadFastWasm(root, "catalog/img/vp8_coeff_tree_decode@0.0.0", "vp8_coeff_tree_decode"),
    idct: loadFastWasm(root, "catalog/img/vp8_idct4x4_wht@0.0.0", "vp8_idct4x4_wht"),
    intra: loadFastWasm(root, "catalog/img/vp8_intra_pred_16x16_4x4@0.0.1", "vp8_intra_pred_16x16_4x4"),
    loopFilter: loadFastWasm(root, "catalog/img/vp8_loop_filter_mb@0.0.0", "vp8_loop_filter_mb"),
    mvDec: loadFastWasm(root, "catalog/img/vp8_mv_decode@0.0.0", "vp8_mv_decode"),
    mvClampChroma: loadFastWasm(root, "catalog/img/vp8_mv_clamp_chroma@0.0.0", "vp8_mv_clamp_chroma"),
    subpel: loadFastWasm(root, "catalog/img/vp8_subpel_pred@0.0.0", "vp8_subpel_pred"),
    refUpdate: loadFastWasm(root, "catalog/img/vp8_ref_frame_update@0.0.0", "vp8_ref_frame_update"),
    borderExtend: loadFastWasm(root, "catalog/img/vp8_ref_border_extend@0.0.0", "vp8_ref_border_extend"),
  };
}

// --- Catalog-backed BoolReader (calls img/vp8_bool_decode & img/vp8_mv_decode) ---

const BD_STATE = 0x1000;
const BD_PROBS = 0x1100;
const BD_OUT = 0x1200;
const BD_BUF = 0x10000;

class CatalogBoolReader {
  private readonly k: Vp8Kernels;
  private readonly bufLen: number;
  readonly state = new Uint32Array(4); // [pos, val, range, bit_count]
  private readonly rawBuf: Uint8Array;

  constructor(k: Vp8Kernels, buf: Uint8Array) {
    this.k = k;
    this.rawBuf = buf;
    this.bufLen = buf.length;
    // Load buffer once into both boolDec and mvDec memories
    k.boolDec.mem.set(buf, BD_BUF);
    k.mvDec.mem.set(buf, BD_BUF);
    this.state.fill(0);
    // Auto-init state via 0-cmd? vp8_bool_decode auto-inits on first call or we init identically
    if (buf.length >= 2) {
      this.state[0] = 2;
      this.state[1] = (buf[0]! << 8) | buf[1]!;
      this.state[2] = 255;
      this.state[3] = 0;
    }
  }

  private syncTo(ker: WasmKernel): void {
    ker.dv.setUint32(BD_STATE + 0, this.state[0]!, true);
    ker.dv.setUint32(BD_STATE + 4, this.state[1]!, true);
    ker.dv.setUint32(BD_STATE + 8, this.state[2]!, true);
    ker.dv.setUint32(BD_STATE + 12, this.state[3]!, true);
  }

  private syncFrom(ker: WasmKernel): void {
    this.state[0] = ker.dv.getUint32(BD_STATE + 0, true);
    this.state[1] = ker.dv.getUint32(BD_STATE + 4, true);
    this.state[2] = ker.dv.getUint32(BD_STATE + 8, true);
    this.state[3] = ker.dv.getUint32(BD_STATE + 12, true);
  }

  readBool(prob: number): number {
    const bd = this.k.boolDec;
    this.syncTo(bd);
    bd.mem[BD_PROBS] = prob;
    const rc = bd.fn(BD_BUF, this.bufLen, BD_STATE, BD_PROBS, 1, BD_OUT);
    if (rc !== 1) throw new Error(`vp8_bool_decode failed: rc=${rc} prob=${prob}`);
    this.syncFrom(bd);
    return bd.mem[BD_OUT]!;
  }

  readLiteral(n: number): number {
    if (n === 0) return 0;
    const bd = this.k.boolDec;
    this.syncTo(bd);
    for (let i = 0; i < n; i++) bd.mem[BD_PROBS + i] = 128;
    const rc = bd.fn(BD_BUF, this.bufLen, BD_STATE, BD_PROBS, n, BD_OUT);
    if (rc !== n) throw new Error(`vp8_bool_decode lit(${n}) failed: rc=${rc}`);
    this.syncFrom(bd);
    let v = 0;
    for (let i = 0; i < n; i++) v = (v << 1) | bd.mem[BD_OUT + i]!;
    return v;
  }

  readSigned(n: number): number {
    const v = this.readLiteral(n);
    return this.readBool(128) ? -v : v;
  }

  readTree(tree: readonly number[], probs: readonly number[] | Uint8Array): number {
    let i = 0;
    while (true) {
      const bit = this.readBool(probs[i >> 1]!);
      const next = tree[i + bit]!;
      if (next <= 0) return -next;
      i = next;
    }
  }

  readMv(mvProbs: Uint8Array): [number, number] {
    const md = this.k.mvDec;
    this.syncTo(md);
    md.mem.set(mvProbs, BD_PROBS);
    const rc = md.fn(BD_BUF, this.bufLen, BD_STATE, BD_PROBS, BD_OUT);
    if (rc !== 0) throw new Error(`vp8_mv_decode failed: rc=${rc}`);
    this.syncFrom(md);
    return [md.dv.getInt16(BD_OUT, true), md.dv.getInt16(BD_OUT + 2, true)];
  }
}

// --- Reference frame pool ---

interface FrameBuf {
  y: Uint8Array;
  u: Uint8Array;
  v: Uint8Array;
  yStride: number;
  uvStride: number;
  yOrig: number;
  uvOrig: number;
}

interface MbInfo {
  refFrame: number; // 0=INTRA, 1=LAST, 2=GOLDEN, 3=ALTREF
  mode: number;
  uvMode: number;
  segId: number;
  skipCoeff: number;
  hasNz: number;
  mvRow: number; // 1/8-pel
  mvCol: number;
  needClamp: number;
  partitioning: number;
  bModes: Int32Array;
  bMvRow: Int32Array;
  bMvCol: Int32Array;
}

function makeMbInfo(): MbInfo {
  return {
    refFrame: 0, mode: DC_PRED, uvMode: DC_PRED, segId: 0, skipCoeff: 0, hasNz: 0,
    mvRow: 0, mvCol: 0, needClamp: 0, partitioning: 0,
    bModes: new Int32Array(16),
    bMvRow: new Int32Array(16),
    bMvCol: new Int32Array(16),
  };
}

function clamp(v: number, lo: number, hi: number): number {
  return v < lo ? lo : v > hi ? hi : v;
}

export interface DecodedIvfResult {
  readonly width: number;
  readonly height: number;
  readonly totalFrames: number;
  readonly displayedFrames: number;
  readonly frameMd5s: string[];
  readonly lastFrameI420: Uint8Array | null;
}

export function decodeIvfWithCatalog(ivfBytes: Uint8Array, kernels: Vp8Kernels): DecodedIvfResult {
  // 1. Parse IVF header via video/ivf_header_parse@0.0.0
  const ih = kernels.ivfHdr;
  ih.mem.set(ivfBytes.subarray(0, 32), 0x2000);
  if (ih.fn(0x1000, 0x2000, 32) !== 0) throw new Error("ivf_header_parse rejected IVF header");
  const Y_BORDER = 32;
  const UV_BORDER = 16;

  let width = 0, height = 0;
  let mbCols = 0, mbRows = 0, paddedW = 0, paddedH = 0;
  let uvCropW = 0, uvCropH = 0, uvPadW = 0, uvPadH = 0;
  let yStride = 0, uvStride = 0, yTotalRows = 0, uvTotalRows = 0, yOrig = 0, uvOrig = 0;
  let pool: FrameBuf[] = [];
  let miStride = 0;
  let miGrid: MbInfo[] = [];

  const allocForSize = (w: number, h: number): void => {
    width = w;
    height = h;
    mbCols = (width + 15) >> 4;
    mbRows = (height + 15) >> 4;
    paddedW = mbCols * 16;
    paddedH = mbRows * 16;
    uvCropW = (width + 1) >> 1;
    uvCropH = (height + 1) >> 1;
    uvPadW = mbCols * 8;
    uvPadH = mbRows * 8;
    yStride = paddedW + 2 * Y_BORDER;
    uvStride = uvPadW + 2 * UV_BORDER;
    yTotalRows = paddedH + 2 * Y_BORDER;
    uvTotalRows = uvPadH + 2 * UV_BORDER;
    yOrig = Y_BORDER * yStride + Y_BORDER;
    uvOrig = UV_BORDER * uvStride + UV_BORDER;
    pool = Array.from({ length: 4 }, () => ({
      y: new Uint8Array(yStride * yTotalRows),
      u: new Uint8Array(uvStride * uvTotalRows),
      v: new Uint8Array(uvStride * uvTotalRows),
      yStride, uvStride, yOrig, uvOrig,
    }));
    miStride = mbCols + 1;
    miGrid = Array.from({ length: (mbRows + 1) * miStride }, makeMbInfo);
  };
  allocForSize(ih.dv.getUint32(0x1000 + 4, true), ih.dv.getUint32(0x1000 + 8, true));

  // Reference pool state managed by img/vp8_ref_frame_update@0.0.0: [last, golden, altref, cur]
  const refState = new Uint32Array([0, 0, 0, 0]);

  // Persistent decoder entropy & feature state across frames
  const coefProbs = new Uint8Array(DEFAULT_COEF_PROBS);
  const savedCoefProbs = new Uint8Array(1056);
  const mvProbs = new Uint8Array(DEFAULT_MV_CONTEXT);
  const savedMvProbs = new Uint8Array(38);
  let yModeProb: number[] = [...DEFAULT_YMODE_PROB];
  let uvModeProb: number[] = [...DEFAULT_UV_MODE_PROB];
  let savedYModeProb: number[] = [...DEFAULT_YMODE_PROB];
  let savedUvModeProb: number[] = [...DEFAULT_UV_MODE_PROB];

  let segEnabled = 0;
  let segAbsDelta = 0;
  const segQuant = new Int32Array(4);
  const segLf = new Int32Array(4);
  const segTreeProbs = new Uint8Array([255, 255, 255]);

  let modeRefLfDeltaEnabled = 0;
  const refLfDeltas = new Int32Array(4);
  const modeLfDeltas = new Int32Array(4);

  // Helpers invoking catalog kernels
  const callMvClamp = (mvR: number, mvC: number, minR: number, maxR: number, minC: number, maxC: number): [number, number] => {
    const mc = kernels.mvClampChroma;
    mc.dv.setInt16(0x1000, mvR, true);
    mc.dv.setInt16(0x1002, mvC, true);
    mc.dv.setInt16(0x1004, minR, true);
    mc.dv.setInt16(0x1006, maxR, true);
    mc.dv.setInt16(0x1008, minC, true);
    mc.dv.setInt16(0x100a, maxC, true);
    if (mc.fn(0x1000, 0x1020, 0) !== 0) throw new Error("vp8_mv_clamp_chroma(0) failed");
    return [mc.dv.getInt16(0x1020, true), mc.dv.getInt16(0x1022, true)];
  };

  const callChromaMv = (
    r0: number, c0: number, r1: number, c1: number,
    r2: number, c2: number, r3: number, c3: number,
    fullPixel: number,
  ): [number, number] => {
    const mc = kernels.mvClampChroma;
    mc.dv.setInt16(0x1000, r0, true); mc.dv.setInt16(0x1002, c0, true);
    mc.dv.setInt16(0x1004, r1, true); mc.dv.setInt16(0x1006, c1, true);
    mc.dv.setInt16(0x1008, r2, true); mc.dv.setInt16(0x100a, c2, true);
    mc.dv.setInt16(0x100c, r3, true); mc.dv.setInt16(0x100e, c3, true);
    if (mc.fn(0x1000, 0x1020, fullPixel ? 2 : 1) !== 0) throw new Error("vp8_mv_clamp_chroma(chroma) failed");
    return [mc.dv.getInt16(0x1020, true), mc.dv.getInt16(0x1022, true)];
  };

  const callBorderExtend = (plane: Uint8Array, stride: number, orig: number, w: number, h: number, el: number, er: number, et: number, eb: number): void => {
    const be = kernels.borderExtend;
    const planeBase = 0x10000;
    be.mem.set(plane, planeBase);
    const cfg = [stride, orig, w, h, el, er, et, eb];
    for (let i = 0; i < 8; i++) be.dv.setUint32(0x1000 + i * 4, cfg[i]!, true);
    const rc = be.fn(planeBase, plane.length, 0x1000);
    if (rc !== 0) throw new Error(`vp8_ref_border_extend failed: rc=${rc} cfg=${cfg.join(",")}`);
    plane.set(be.mem.subarray(planeBase, planeBase + plane.length));
  };

  const callSubpel = (
    refPlane: Uint8Array, refStride: number, refOff: number,
    dstPlane: Uint8Array, dstStride: number, dstOff: number,
    w: number, h: number, mx: number, my: number, isBilinear: number,
  ): void => {
    // Copy minimal source patch around refOff into subpel wasm memory so even 1432x888 frames run fast!
    const sp = kernels.subpel;
    const lpad = (mx !== 0 && isBilinear === 0) ? 2 : 0;
    const rext = (mx === 0) ? 0 : (isBilinear ? 1 : 3);
    const tpad = (my !== 0 && isBilinear === 0) ? 2 : 0;
    const bext = (my === 0) ? 0 : (isBilinear ? 1 : 3);
    const patchW = lpad + w + rext;
    const patchH = tpad + h + bext;
    const pStride = Math.max(4, patchW);
    const srcBase = 0x20000;
    const dstBase = 0x30000;
    const cfgBase = 0x1000;
    const scrBase = 0x2000;
    for (let r = 0; r < patchH; r++) {
      const sRow = refOff + (r - tpad) * refStride - lpad;
      sp.mem.set(refPlane.subarray(sRow, sRow + patchW), srcBase + r * pStride);
    }
    const cfg = [pStride, tpad * pStride + lpad, w, 0, w, h, mx, my, isBilinear];
    for (let i = 0; i < 9; i++) sp.dv.setUint32(cfgBase + i * 4, cfg[i]!, true);
    const rc = sp.fn(srcBase, patchH * pStride, dstBase, h * w, cfgBase, scrBase);
    if (rc !== 0) throw new Error(`vp8_subpel_pred failed: rc=${rc} cfg=${cfg.join(",")}`);
    for (let r = 0; r < h; r++) {
      dstPlane.set(sp.mem.subarray(dstBase + r * w, dstBase + (r + 1) * w), dstOff + r * dstStride);
    }
  };

  const callIdct = (coef: Int16Array, mode: number): Int16Array => {
    const id = kernels.idct;
    for (let i = 0; i < 16; i++) id.dv.setInt16(0x1000 + i * 2, coef[i]!, true);
    if (id.fn(0x1000, 0x1040, mode, 0x1080) !== 0) throw new Error("vp8_idct4x4_wht failed");
    const out = new Int16Array(16);
    for (let i = 0; i < 16; i++) out[i] = id.dv.getInt16(0x1040 + i * 2, true);
    return out;
  };

  const callIntra = (above: Uint8Array, left: Uint8Array, tl: number, blockSize: number, mode: number): Uint8Array => {
    const ip = kernels.intra;
    ip.mem.fill(0, 0x1000, 0x1018);
    ip.mem.set(above.subarray(0, Math.min(24, above.length)), 0x1000);
    ip.mem.fill(0, 0x1020, 0x1030);
    ip.mem.set(left.subarray(0, Math.min(16, left.length)), 0x1020);
    if (ip.fn(0x1000, 0x1020, tl, 0x1100, blockSize, mode) !== 0) {
      throw new Error(`vp8_intra_pred_16x16_4x4 failed: bs=${blockSize} mode=${mode}`);
    }
    return new Uint8Array(ip.mem.subarray(0x1100, 0x1100 + blockSize * blockSize));
  };

  const callLoopFilterPlane = (
    plane: Uint8Array, stride: number, orig: number,
    isSimple: number, frameType: number, sharpness: number,
    isChroma: boolean, mbLvls: Int32Array, mbSkipLf: Uint8Array,
  ): void => {
    const lf = kernels.loopFilter;
    const planeBase = 0x10000;
    lf.mem.set(plane, planeBase);
    const cfgBase = 0x1000;
    const bs = isChroma ? 8 : 16;

    const runEdge = (edgeBase: number, isHoriz: number, isMbEdge: number, lvl: number): void => {
      let inside = lvl;
      if (sharpness > 0) {
        inside >>= (sharpness > 4 ? 2 : 1);
        if (inside > 9 - sharpness) inside = 9 - sharpness;
      }
      if (inside < 1) inside = 1;
      const blimit = isMbEdge ? (2 * (lvl + 2) + inside) : (2 * lvl + inside);
      let hev = 0;
      if (frameType === 0) {
        if (lvl >= 40) hev = 2; else if (lvl >= 15) hev = 1;
      } else {
        if (lvl >= 40) hev = 3; else if (lvl >= 20) hev = 2; else if (lvl >= 15) hev = 1;
      }
      const cfg = [stride, edgeBase, bs, isHoriz, isMbEdge, isSimple, blimit, inside, hev, 0];
      for (let i = 0; i < 10; i++) lf.dv.setUint32(cfgBase + i * 4, cfg[i]!, true);
      const rc = lf.fn(planeBase, plane.length, cfgBase);
      if (rc < 0) throw new Error(`vp8_loop_filter_mb failed: rc=${rc} cfg=${cfg.join(",")}`);
    };

    for (let mr = 0; mr < mbRows; mr++) {
      for (let mc = 0; mc < mbCols; mc++) {
        const idx = mr * mbCols + mc;
        const lvl = mbLvls[idx]!;
        if (lvl === 0) continue;
        const skipSub = mbSkipLf[idx]!;
        const mbOff = orig + mr * bs * stride + mc * bs;
        if (mc > 0) runEdge(mbOff, 0, 1, lvl);
        if (!skipSub) {
          runEdge(mbOff + 4, 0, 0, lvl);
          if (!isChroma) {
            runEdge(mbOff + 8, 0, 0, lvl);
            runEdge(mbOff + 12, 0, 0, lvl);
          }
        }
        if (mr > 0) runEdge(mbOff, 1, 1, lvl);
        if (!skipSub) {
          runEdge(mbOff + 4 * stride, 1, 0, lvl);
          if (!isChroma) {
            runEdge(mbOff + 8 * stride, 1, 0, lvl);
            runEdge(mbOff + 12 * stride, 1, 0, lvl);
          }
        }
      }
    }
    plane.set(lf.mem.subarray(planeBase, planeBase + plane.length));
  };

  // --- Walk IVF frames via video/ivf_frame_hdr_parse@0.0.0 ---
  const frameMd5s: string[] = [];
  let lastFrameI420: Uint8Array | null = null;
  let totalFrames = 0;
  let fileOff = 32;

  while (fileOff + 12 <= ivfBytes.length) {
    const fh = kernels.ivfFrameHdr;
    const rem = ivfBytes.length - fileOff;
    const fszRaw = new DataView(ivfBytes.buffer, ivfBytes.byteOffset + fileOff, 12).getUint32(0, true);
    let frameSize: number;
    if (12 + fszRaw <= 4096 && 12 + fszRaw <= rem) {
      fh.mem.set(ivfBytes.subarray(fileOff, fileOff + 12), 0x2000);
      if (fh.fn(0x1000, 0x2000, Math.min(rem, 4096)) !== 0) {
        throw new Error(`ivf_frame_hdr_parse failed at ${fileOff}`);
      }
      frameSize = fh.dv.getUint32(0x1000, true);
    } else {
      if (12 + fszRaw > rem) throw new Error(`truncated IVF frame at ${fileOff}`);
      frameSize = fszRaw;
    }
    fileOff += 12;
    const frameData = ivfBytes.subarray(fileOff, fileOff + frameSize);
    fileOff += frameSize;
    totalFrames++;

    // Parse 3-byte uncompressed frame tag (RFC 6386 §9.1)
    const tag = frameData[0]! | (frameData[1]! << 8) | (frameData[2]! << 16);
    const frameType = tag & 1; // 0 = keyframe, 1 = interframe
    const version = (tag >> 1) & 7;
    const showFrame = (tag >> 4) & 1;
    const firstPartSize = tag >> 5;
    const isBilinear = version !== 0 ? 1 : 0;
    const noLpf = (version === 2 || version === 3) ? 1 : 0;
    const forceSimpleLpf = version === 1 ? 1 : 0;
    const fullPixel = version === 3 ? 1 : 0;

    let pos = 3;
    if (frameType === 0) {
      if (frameData[3] !== 0x9d || frameData[4] !== 0x01 || frameData[5] !== 0x2a) {
        throw new Error("invalid VP8 keyframe sync code");
      }
      const kfW = (frameData[6]! | (frameData[7]! << 8)) & 0x3fff;
      const kfH = (frameData[8]! | (frameData[9]! << 8)) & 0x3fff;
      if (kfW > 0 && kfH > 0 && (kfW !== width || kfH !== height)) {
        allocForSize(kfW, kfH);
      }
      pos = 10;
      // Keyframe resets
      coefProbs.set(DEFAULT_COEF_PROBS);
      mvProbs.set(DEFAULT_MV_CONTEXT);
      yModeProb = [...DEFAULT_YMODE_PROB];
      uvModeProb = [...DEFAULT_UV_MODE_PROB];
      segEnabled = 0;
      segAbsDelta = 0;
      segQuant.fill(0);
      segLf.fill(0);
      segTreeProbs.fill(255);
      modeRefLfDeltaEnabled = 0;
      refLfDeltas.fill(0);
      modeLfDeltas.fill(0);
    }

    const part0 = frameData.subarray(pos, pos + firstPartSize);
    const br = new CatalogBoolReader(kernels, part0);

    if (frameType === 0) {
      br.readLiteral(1); // color_space
      br.readLiteral(1); // clamping_type
    }

    // Segmentation header (§9.3)
    segEnabled = br.readBool(128);
    let updateMbSegMap = 0;
    if (segEnabled) {
      updateMbSegMap = br.readBool(128);
      const updateSegData = br.readBool(128);
      if (updateSegData) {
        segAbsDelta = br.readBool(128);
        segQuant.fill(0);
        segLf.fill(0);
        for (let i = 0; i < 4; i++) {
          if (br.readBool(128)) segQuant[i] = br.readSigned(7);
        }
        for (let i = 0; i < 4; i++) {
          if (br.readBool(128)) segLf[i] = br.readSigned(6);
        }
      }
      if (updateMbSegMap) {
        for (let i = 0; i < 3; i++) {
          segTreeProbs[i] = br.readBool(128) ? br.readLiteral(8) : 255;
        }
      }
    }

    // Loop filter header (§9.4)
    let filterType = br.readBool(128);
    if (forceSimpleLpf) filterType = 1;
    const filterLevel = br.readLiteral(6);
    const sharpnessLevel = br.readLiteral(3);
    modeRefLfDeltaEnabled = br.readBool(128);
    if (modeRefLfDeltaEnabled) {
      if (br.readBool(128)) {
        for (let i = 0; i < 4; i++) {
          if (br.readBool(128)) refLfDeltas[i] = br.readSigned(6);
        }
        for (let i = 0; i < 4; i++) {
          if (br.readBool(128)) modeLfDeltas[i] = br.readSigned(6);
        }
      }
    }

    // Token partitions (§9.5)
    const log2Parts = br.readLiteral(2);
    const numTokenParts = 1 << log2Parts;
    const tokStart = pos + firstPartSize;
    const tokenPartitions: Uint8Array[] = [];
    let tOff = tokStart + (numTokenParts - 1) * 3;
    for (let p = 0; p < numTokenParts - 1; p++) {
      const szOff = tokStart + p * 3;
      const psz = frameData[szOff]! | (frameData[szOff + 1]! << 8) | (frameData[szOff + 2]! << 16);
      tokenPartitions.push(frameData.subarray(tOff, tOff + psz));
      tOff += psz;
    }
    tokenPartitions.push(frameData.subarray(tOff));

    // Quantization indices (§9.6)
    const yacQi = br.readLiteral(7);
    const ydcDelta = br.readBool(128) ? br.readSigned(4) : 0;
    const y2dcDelta = br.readBool(128) ? br.readSigned(4) : 0;
    const y2acDelta = br.readBool(128) ? br.readSigned(4) : 0;
    const uvdcDelta = br.readBool(128) ? br.readSigned(4) : 0;
    const uvacDelta = br.readBool(128) ? br.readSigned(4) : 0;

    // Build per-segment dequant factors (RFC 6386 §14.1 & §20.4)
    const deqY1Dc = new Int32Array(4), deqY1Ac = new Int32Array(4);
    const deqY2Dc = new Int32Array(4), deqY2Ac = new Int32Array(4);
    const deqUvDc = new Int32Array(4), deqUvAc = new Int32Array(4);
    for (let s = 0; s < 4; s++) {
      let q = yacQi;
      if (segEnabled) q = clamp(segAbsDelta ? segQuant[s]! : q + segQuant[s]!, 0, 127);
      deqY1Dc[s] = DC_QLOOKUP[clamp(q + ydcDelta, 0, 127)]!;
      deqY1Ac[s] = AC_QLOOKUP[clamp(q, 0, 127)]!;
      deqY2Dc[s] = DC_QLOOKUP[clamp(q + y2dcDelta, 0, 127)]! * 2;
      deqY2Ac[s] = Math.max(8, Math.trunc((AC_QLOOKUP[clamp(q + y2acDelta, 0, 127)]! * 155) / 100));
      deqUvDc[s] = Math.min(132, DC_QLOOKUP[clamp(q + uvdcDelta, 0, 127)]!);
      deqUvAc[s] = AC_QLOOKUP[clamp(q + uvacDelta, 0, 127)]!;
    }

    // Reference frame update flags (§9.7 & §9.8)
    let refreshGolden = 1, refreshAltref = 1, copyToGf = 0, copyToArf = 0;
    const signBias = [0, 0, 0, 0];
    if (frameType !== 0) {
      refreshGolden = br.readBool(128);
      refreshAltref = br.readBool(128);
      copyToGf = refreshGolden ? 0 : br.readLiteral(2);
      copyToArf = refreshAltref ? 0 : br.readLiteral(2);
      signBias[2] = br.readBool(128);
      signBias[3] = br.readBool(128);
    }

    const refreshEntropyProbs = br.readBool(128);
    if (refreshEntropyProbs === 0) {
      savedCoefProbs.set(coefProbs);
      savedMvProbs.set(mvProbs);
      savedYModeProb = [...yModeProb];
      savedUvModeProb = [...uvModeProb];
    }

    const refreshLast = frameType === 0 ? 1 : br.readBool(128);

    // Coeff prob updates (§13.4)
    for (let i = 0; i < 4; i++) {
      for (let j = 0; j < 8; j++) {
        for (let k = 0; k < 3; k++) {
          for (let l = 0; l < 11; l++) {
            const idx = ((i * 8 + j) * 3 + k) * 11 + l;
            if (br.readBool(COEF_UPDATE_PROBS[idx]!)) {
              coefProbs[idx] = br.readLiteral(8);
            }
          }
        }
      }
    }

    // mb_no_coeff_skip (§9.10)
    const mbNoSkipCoeff = br.readBool(128);
    const probSkipFalse = mbNoSkipCoeff ? br.readLiteral(8) : 0;

    // Inter-frame mode & MV prob updates (§16.1, §17.2)
    let probIntra = 0, probLast = 0, probGf = 0;
    if (frameType !== 0) {
      probIntra = br.readLiteral(8);
      probLast = br.readLiteral(8);
      probGf = br.readLiteral(8);
      if (br.readBool(128)) {
        for (let i = 0; i < 4; i++) yModeProb[i] = br.readLiteral(8);
      }
      if (br.readBool(128)) {
        for (let i = 0; i < 3; i++) uvModeProb[i] = br.readLiteral(8);
      }
      for (let c = 0; c < 2; c++) {
        for (let i = 0; i < 19; i++) {
          const idx = c * 19 + i;
          if (br.readBool(MV_UPDATE_PROBS[idx]!)) {
            const p = br.readLiteral(7);
            mvProbs[idx] = p ? (p << 1) : 1;
          }
        }
      }
    }

    // Reset border MBs (row 0 and col 0 of miGrid)
    for (let i = 0; i < miGrid.length; i++) {
      const m = miGrid[i]!;
      m.refFrame = 0; m.mode = DC_PRED; m.uvMode = DC_PRED;
      m.skipCoeff = 0; m.hasNz = 0; m.mvRow = 0; m.mvCol = 0;
      m.needClamp = 0; m.partitioning = 0;
      m.bModes.fill(B_DC_PRED); m.bMvRow.fill(0); m.bMvCol.fill(0);
    }

    // --- Decode macroblock modes & MVs from partition 0 ---
    for (let mr = 0; mr < mbRows; mr++) {
      const toTop = -((mr * 16) << 3);
      const toBot = ((mbRows - 1 - mr) * 16) << 3;
      for (let mc = 0; mc < mbCols; mc++) {
        const toLeft = -((mc * 16) << 3);
        const toRight = ((mbCols - 1 - mc) * 16) << 3;
        const mi = miGrid[(mr + 1) * miStride + (mc + 1)]!;
        const above = miGrid[mr * miStride + (mc + 1)]!;
        const left = miGrid[(mr + 1) * miStride + mc]!;
        const aboveLeft = miGrid[mr * miStride + mc]!;

        if (segEnabled && updateMbSegMap) {
          const b0 = br.readBool(segTreeProbs[0]!);
          mi.segId = (b0 << 1) | br.readBool(segTreeProbs[1 + b0]!);
        } else if (!segEnabled) {
          mi.segId = 0;
        }
        mi.skipCoeff = mbNoSkipCoeff ? br.readBool(probSkipFalse) : 0;

        if (frameType === 0) {
          mi.refFrame = 0;
          mi.mode = br.readTree(KF_YMODE_TREE, KF_YMODE_PROB);
          if (mi.mode === B_PRED) {
            for (let b = 0; b < 16; b++) {
              const aMode = b < 4 ? above.bModes[b + 12]! : mi.bModes[b - 4]!;
              const lMode = (b & 3) === 0 ? left.bModes[b + 3]! : mi.bModes[b - 1]!;
              mi.bModes[b] = br.readTree(BMODE_TREE, KF_BMODE_PROB[aMode]![lMode]!);
            }
          } else {
            const bm = mi.mode === DC_PRED ? B_DC_PRED : mi.mode === V_PRED ? B_VE_PRED : mi.mode === H_PRED ? B_HE_PRED : B_TM_PRED;
            mi.bModes.fill(bm);
          }
          mi.uvMode = br.readTree(UV_MODE_TREE, KF_UV_MODE_PROB);
        } else {
          // Inter frame MB
          const isInter = br.readBool(probIntra);
          if (!isInter) {
            mi.refFrame = 0;
            mi.mode = br.readTree(YMODE_TREE, yModeProb);
            if (mi.mode === B_PRED) {
              for (let b = 0; b < 16; b++) {
                mi.bModes[b] = br.readTree(BMODE_TREE, BMODE_PROB);
              }
            } else {
              const bm = mi.mode === DC_PRED ? B_DC_PRED : mi.mode === V_PRED ? B_VE_PRED : mi.mode === H_PRED ? B_HE_PRED : B_TM_PRED;
              mi.bModes.fill(bm);
            }
            mi.uvMode = br.readTree(UV_MODE_TREE, uvModeProb);
          } else {
            // Reference frame selection (§16.2)
            mi.refFrame = br.readBool(probLast) ? (2 + br.readBool(probGf)) : 1;

            // find_near_mvs (RFC 6386 §16.3 / libvpx decodemv.c)
            const nmvR = [0, 0, 0, 0];
            const nmvC = [0, 0, 0, 0];
            const cnt = [0, 0, 0, 0];
            let idx = 0;

            const biasMv = (src: MbInfo): [number, number] => {
              if (signBias[src.refFrame]! !== signBias[mi.refFrame]!) {
                return [-src.mvRow, -src.mvCol];
              }
              return [src.mvRow, src.mvCol];
            };

            if (above.refFrame !== 0) {
              if (above.mvRow !== 0 || above.mvCol !== 0) {
                const [r, c] = biasMv(above);
                idx++;
                nmvR[idx] = r; nmvC[idx] = c;
              }
              cnt[idx]! += 2;
            }
            if (left.refFrame !== 0) {
              if (left.mvRow !== 0 || left.mvCol !== 0) {
                const [r, c] = biasMv(left);
                if (r !== nmvR[idx] || c !== nmvC[idx]) {
                  idx++;
                  nmvR[idx] = r; nmvC[idx] = c;
                }
                cnt[idx]! += 2;
              } else {
                cnt[0]! += 2;
              }
            }
            if (aboveLeft.refFrame !== 0) {
              if (aboveLeft.mvRow !== 0 || aboveLeft.mvCol !== 0) {
                const [r, c] = biasMv(aboveLeft);
                if (r !== nmvR[idx] || c !== nmvC[idx]) {
                  idx++;
                  nmvR[idx] = r; nmvC[idx] = c;
                }
                cnt[idx]! += 1;
              } else {
                cnt[0]! += 1;
              }
            }

            if (br.readBool(MODE_CONTEXTS[cnt[0]!]![0]!)) {
              // Merge above-left with NEAREST if 3 distinct MVs
              if (cnt[3]! > 0 && nmvR[idx] === nmvR[1] && nmvC[idx] === nmvC[1]) {
                cnt[1]! += 1;
              }
              if (cnt[2]! > cnt[1]!) {
                const tc = cnt[1]!; cnt[1] = cnt[2]!; cnt[2] = tc;
                const tr = nmvR[1]!; nmvR[1] = nmvR[2]!; nmvR[2] = tr;
                const tcol = nmvC[1]!; nmvC[1] = nmvC[2]!; nmvC[2] = tcol;
              }
              const minR = toTop - 128, maxR = toBot + 128;
              const minC = toLeft - 128, maxC = toRight + 128;

              if (br.readBool(MODE_CONTEXTS[cnt[1]!]![1]!)) {
                if (br.readBool(MODE_CONTEXTS[cnt[2]!]![2]!)) {
                  const bestIdx = cnt[1]! >= cnt[0]! ? 1 : 0;
                  const [bestR, bestC] = callMvClamp(nmvR[bestIdx]!, nmvC[bestIdx]!, minR, maxR, minC, maxC);
                  const splitCnt = ((above.mode === SPLITMV ? 1 : 0) + (left.mode === SPLITMV ? 1 : 0)) * 2
                    + (aboveLeft.mode === SPLITMV ? 1 : 0);
                  if (br.readBool(MODE_CONTEXTS[splitCnt]![3]!)) {
                    // SPLITMV (§16.4)
                    mi.mode = SPLITMV;
                    const part = br.readTree(MBSPLIT_TREE, MBSPLIT_PROBS);
                    mi.partitioning = part;
                    const nSub = MBSPLIT_COUNT[part]!;
                    const labels = MBSPLITS[part]!;
                    const firsts = MBFIRSTIDX[part]!;
                    for (let s = 0; s < nSub; s++) {
                      const k = firsts[s]!;
                      let lR: number, lC: number, aR: number, aC: number;
                      if ((k & 3) === 0) {
                        lR = left.mode === SPLITMV ? left.bMvRow[k + 3]! : left.mvRow;
                        lC = left.mode === SPLITMV ? left.bMvCol[k + 3]! : left.mvCol;
                      } else {
                        lR = mi.bMvRow[k - 1]!; lC = mi.bMvCol[k - 1]!;
                      }
                      if (k < 4) {
                        aR = above.mode === SPLITMV ? above.bMvRow[k + 12]! : above.mvRow;
                        aC = above.mode === SPLITMV ? above.bMvCol[k + 12]! : above.mvCol;
                      } else {
                        aR = mi.bMvRow[k - 4]!; aC = mi.bMvCol[k - 4]!;
                      }
                      const lez = lR === 0 && lC === 0;
                      const aez = aR === 0 && aC === 0;
                      const lea = lR === aR && lC === aC;
                      const mvCtx = (lea && lez) ? 4 : lea ? 3 : aez ? 2 : lez ? 1 : 0;
                      const smode = br.readTree(SUB_MV_REF_TREE, SUB_MV_REF_PROB2[mvCtx]!);
                      let brR = 0, brC = 0;
                      if (smode === LEFT4X4) { brR = lR; brC = lC; }
                      else if (smode === ABOVE4X4) { brR = aR; brC = aC; }
                      else if (smode === NEW4X4) {
                        const [dR, dC] = br.readMv(mvProbs);
                        brR = bestR + dR;
                        brC = bestC + dC;
                      }
                      if (brR < minR || brR > maxR || brC < minC || brC > maxC) mi.needClamp = 1;
                      for (let b = 0; b < 16; b++) {
                        if (labels[b] === s) { mi.bMvRow[b] = brR; mi.bMvCol[b] = brC; }
                      }
                    }
                    mi.mvRow = mi.bMvRow[15]!;
                    mi.mvCol = mi.bMvCol[15]!;
                  } else {
                    // NEWMV
                    mi.mode = NEWMV;
                    const [dR, dC] = br.readMv(mvProbs);
                    mi.mvRow = bestR + dR;
                    mi.mvCol = bestC + dC;
                    if (mi.mvRow < minR || mi.mvRow > maxR || mi.mvCol < minC || mi.mvCol > maxC) {
                      mi.needClamp = 1;
                    }
                  }
                } else {
                  mi.mode = NEARMV;
                  [mi.mvRow, mi.mvCol] = callMvClamp(nmvR[2]!, nmvC[2]!, minR, maxR, minC, maxC);
                }
              } else {
                mi.mode = NEARESTMV;
                [mi.mvRow, mi.mvCol] = callMvClamp(nmvR[1]!, nmvC[1]!, minR, maxR, minC, maxC);
              }
            } else {
              mi.mode = ZEROMV;
              mi.mvRow = 0; mi.mvCol = 0;
            }
          }
        }
      }
    }

    // --- Decode token partitions & reconstruct macroblocks ---
    const dstBuf = pool[refState[3]!]!;
    const refPool = [dstBuf, pool[refState[0]!]!, pool[refState[1]!]!, pool[refState[2]!]!];

    // Prepare token partition bool states (each partition has its own [pos, val, range, bc])
    const tokStates = tokenPartitions.map((tp) => {
      const s = new Uint32Array(4);
      if (tp.length >= 2) { s[0] = 2; s[1] = (tp[0]! << 8) | tp[1]!; s[2] = 255; s[3] = 0; }
      return s;
    });
    // Load coeff probs once into coeffDec memory
    const cd = kernels.coeffDec;
    const CD_STATE = 0x1000, CD_PROBS = 0x1100, CD_CFG = 0x1600, CD_OUT = 0x1700, CD_BUF = 0x10000;
    // RFC 6386 §7.3: for any normalized range in 128..255, split(p=0) == split(p=1) == 1.
    // Normalize 0 -> 1 for vp8_coeff_tree_decode@0.0.0's strict 1..255 prob domain.
    for (let i = 0; i < 1056; i++) cd.mem[CD_PROBS + i] = coefProbs[i] === 0 ? 1 : coefProbs[i]!;
    let loadedTokPart = -1;

    const decodeBlockCoeffs = (
      partIdx: number, blockType: number, firstCoeff: number, prevCtx: number, dcQ: number, acQ: number,
    ): { nz: number; coef: Int16Array } => {
      const tp = tokenPartitions[partIdx]!;
      const st = tokStates[partIdx]!;
      if (loadedTokPart !== partIdx) {
        cd.mem.set(tp, CD_BUF);
        loadedTokPart = partIdx;
      }
      for (let i = 0; i < 4; i++) cd.dv.setUint32(CD_STATE + i * 4, st[i]!, true);
      cd.dv.setUint32(CD_CFG + 0, blockType, true);
      cd.dv.setUint32(CD_CFG + 4, firstCoeff, true);
      cd.dv.setUint32(CD_CFG + 8, prevCtx, true);
      cd.dv.setUint32(CD_CFG + 12, dcQ, true);
      cd.dv.setUint32(CD_CFG + 16, acQ, true);
      cd.dv.setUint32(CD_CFG + 20, 0, true);
      cd.dv.setUint32(CD_CFG + 24, 0, true);
      cd.dv.setUint32(CD_CFG + 28, 0, true);
      const rc = cd.fn(CD_BUF, tp.length, CD_STATE, CD_PROBS, CD_CFG, CD_OUT);
      if (rc < 0) throw new Error(`vp8_coeff_tree_decode failed: rc=${rc} bt=${blockType}`);
      for (let i = 0; i < 4; i++) st[i] = cd.dv.getUint32(CD_STATE + i * 4, true);
      const coef = new Int16Array(16);
      if (rc > 0) {
        for (let i = 0; i < 16; i++) coef[i] = cd.dv.getInt16(CD_OUT + i * 2, true);
      }
      return { nz: rc, coef };
    };

    // Above/left nonzero coefficient contexts
    const aboveY = new Uint8Array(mbCols * 4);
    const aboveU = new Uint8Array(mbCols * 2);
    const aboveV = new Uint8Array(mbCols * 2);
    const aboveY2 = new Uint8Array(mbCols);

    const clampMvUmv = (r: number, c: number, toTop: number, toBot: number, toLeft: number, toRight: number): [number, number] => {
      let nr = r, nc = c;
      if (nc < toLeft - 152) nc = toLeft - 128;
      else if (nc > toRight + 144) nc = toRight + 128;
      if (nr < toTop - 152) nr = toTop - 128;
      else if (nr > toBot + 144) nr = toBot + 128;
      return [nr, nc];
    };

    const clampUvUmv = (r: number, c: number, toTop: number, toBot: number, toLeft: number, toRight: number): [number, number] => {
      let nr = r, nc = c;
      if (2 * nc < toLeft - 152) nc = (toLeft - 128) >> 1;
      else if (2 * nc > toRight + 144) nc = (toRight + 128) >> 1;
      if (2 * nr < toTop - 152) nr = (toTop - 128) >> 1;
      else if (2 * nr > toBot + 144) nr = (toBot + 128) >> 1;
      return [nr, nc];
    };

    const addResidual4x4 = (plane: Uint8Array, stride: number, off: number, res: Int16Array): void => {
      for (let r = 0; r < 4; r++) {
        for (let c = 0; c < 4; c++) {
          plane[off + r * stride + c] = clamp(plane[off + r * stride + c]! + res[r * 4 + c]!, 0, 255);
        }
      }
    };

    for (let mr = 0; mr < mbRows; mr++) {
      const partIdx = mr & (numTokenParts - 1);
      const leftY = new Uint8Array(4);
      const leftU = new Uint8Array(2);
      const leftV = new Uint8Array(2);
      let leftY2 = 0;
      const toTop = -((mr * 16) << 3);
      const toBot = ((mbRows - 1 - mr) * 16) << 3;

      for (let mc = 0; mc < mbCols; mc++) {
        const toLeft = -((mc * 16) << 3);
        const toRight = ((mbCols - 1 - mc) * 16) << 3;
        const mi = miGrid[(mr + 1) * miStride + (mc + 1)]!;
        const s = mi.segId;
        const hasY2 = mi.mode !== B_PRED && mi.mode !== SPLITMV;

        // Decode tokens for this MB
        let y2Dc: Int16Array | null = null;
        const yBlocks: (Int16Array | null)[] = new Array(16).fill(null);
        const uBlocks: (Int16Array | null)[] = new Array(4).fill(null);
        const vBlocks: (Int16Array | null)[] = new Array(4).fill(null);
        let eobTotal = 0;

        if (mi.skipCoeff) {
          if (hasY2) { aboveY2[mc] = 0; leftY2 = 0; }
          aboveY.fill(0, mc * 4, mc * 4 + 4); leftY.fill(0);
          aboveU.fill(0, mc * 2, mc * 2 + 2); leftU.fill(0);
          aboveV.fill(0, mc * 2, mc * 2 + 2); leftV.fill(0);
        } else {
          if (hasY2) {
            const ctx = aboveY2[mc]! + leftY2;
            const d = decodeBlockCoeffs(partIdx, 1, 0, ctx, deqY2Dc[s]!, deqY2Ac[s]!);
            aboveY2[mc] = d.nz; leftY2 = d.nz;
            if (d.nz) { y2Dc = callIdct(d.coef, 1); eobTotal++; }
          }
          const yBt = hasY2 ? 0 : 3;
          const yFirst = hasY2 ? 1 : 0;
          for (let br4 = 0; br4 < 4; br4++) {
            for (let bc4 = 0; bc4 < 4; bc4++) {
              const b = br4 * 4 + bc4;
              const ctx = aboveY[mc * 4 + bc4]! + leftY[br4]!;
              const d = decodeBlockCoeffs(partIdx, yBt, yFirst, ctx, deqY1Dc[s]!, deqY1Ac[s]!);
              aboveY[mc * 4 + bc4] = d.nz; leftY[br4] = d.nz;
              if (hasY2 && y2Dc) d.coef[0] = y2Dc[b]!;
              if (d.nz || (hasY2 && y2Dc && y2Dc[b] !== 0)) {
                yBlocks[b] = callIdct(d.coef, 0);
                eobTotal++;
              }
            }
          }
          for (let br4 = 0; br4 < 2; br4++) {
            for (let bc4 = 0; bc4 < 2; bc4++) {
              const b = br4 * 2 + bc4;
              const ctx = aboveU[mc * 2 + bc4]! + leftU[br4]!;
              const d = decodeBlockCoeffs(partIdx, 2, 0, ctx, deqUvDc[s]!, deqUvAc[s]!);
              aboveU[mc * 2 + bc4] = d.nz; leftU[br4] = d.nz;
              if (d.nz) { uBlocks[b] = callIdct(d.coef, 0); eobTotal++; }
            }
          }
          for (let br4 = 0; br4 < 2; br4++) {
            for (let bc4 = 0; bc4 < 2; bc4++) {
              const b = br4 * 2 + bc4;
              const ctx = aboveV[mc * 2 + bc4]! + leftV[br4]!;
              const d = decodeBlockCoeffs(partIdx, 2, 0, ctx, deqUvDc[s]!, deqUvAc[s]!);
              aboveV[mc * 2 + bc4] = d.nz; leftV[br4] = d.nz;
              if (d.nz) { vBlocks[b] = callIdct(d.coef, 0); eobTotal++; }
            }
          }
        }
        mi.hasNz = eobTotal > 0 ? 1 : 0;

        // --- Predict + Reconstruct ---
        const yOff = yOrig + mr * 16 * yStride + mc * 16;
        const uvOff = uvOrig + mr * 8 * uvStride + mc * 8;

        if (mi.refFrame === 0) {
          // INTRA prediction via img/vp8_intra_pred_16x16_4x4@0.0.1
          if (mi.mode === B_PRED) {
            for (let br4 = 0; br4 < 4; br4++) {
              for (let bc4 = 0; bc4 < 4; bc4++) {
                const b = br4 * 4 + bc4;
                const bOff = yOff + br4 * 4 * yStride + bc4 * 4;
                const ab = new Uint8Array(8);
                const lf = new Uint8Array(4);
                let tl: number;
                const atTop = mr === 0 && br4 === 0;
                const atLeft = mc === 0 && bc4 === 0;
                if (atTop) {
                  ab.fill(127);
                } else {
                  for (let i = 0; i < 4; i++) ab[i] = dstBuf.y[bOff - yStride + i]!;
                  if (bc4 < 3) {
                    for (let i = 0; i < 4; i++) ab[4 + i] = dstBuf.y[bOff - yStride + 4 + i]!;
                  } else if (br4 === 0) {
                    if (mc < mbCols - 1) {
                      for (let i = 0; i < 4; i++) ab[4 + i] = dstBuf.y[bOff - yStride + 4 + i]!;
                    } else {
                      ab.fill(dstBuf.y[bOff - yStride + 3]!, 4, 8);
                    }
                  } else {
                    // RFC 6386 §12.3: rightmost col rows 1..3 borrow top-right from above MB row 15!
                    if (mr === 0) {
                      ab.fill(127, 4, 8);
                    } else if (mc < mbCols - 1) {
                      const aboveMbTopRight = yOff - yStride + 16;
                      for (let i = 0; i < 4; i++) ab[4 + i] = dstBuf.y[aboveMbTopRight + i]!;
                    } else {
                      ab.fill(dstBuf.y[yOff - yStride + 15]!, 4, 8);
                    }
                  }
                }
                if (atLeft) {
                  lf.fill(129);
                } else {
                  for (let i = 0; i < 4; i++) lf[i] = dstBuf.y[bOff + i * yStride - 1]!;
                }
                tl = atTop ? 127 : atLeft ? 129 : dstBuf.y[bOff - yStride - 1]!;
                const pred = callIntra(ab, lf, tl, 4, mi.bModes[b]!);
                for (let r = 0; r < 4; r++) {
                  for (let c = 0; c < 4; c++) dstBuf.y[bOff + r * yStride + c] = pred[r * 4 + c]!;
                }
                if (yBlocks[b]) addResidual4x4(dstBuf.y, yStride, bOff, yBlocks[b]!);
              }
            }
          } else {
            // 16x16 intra
            const ab = new Uint8Array(16);
            const lf = new Uint8Array(16);
            if (mr > 0) ab.set(dstBuf.y.subarray(yOff - yStride, yOff - yStride + 16));
            else ab.fill(127);
            if (mc > 0) { for (let i = 0; i < 16; i++) lf[i] = dstBuf.y[yOff + i * yStride - 1]!; }
            else lf.fill(129);
            const tl = mr === 0 ? 127 : mc === 0 ? 129 : dstBuf.y[yOff - yStride - 1]!;
            // RFC 6386 §12.2 DC_PRED boundary handling: mirror available edge when one side missing
            let predAb = ab, predLf = lf;
            if (mi.mode === DC_PRED) {
              if (mr === 0 && mc === 0) { predAb = new Uint8Array(16).fill(128); predLf = new Uint8Array(16).fill(128); }
              else if (mr === 0) { predAb = lf; }
              else if (mc === 0) { predLf = ab; }
            }
            const pred = callIntra(predAb, predLf, tl, 16, mi.mode);
            for (let r = 0; r < 16; r++) dstBuf.y.set(pred.subarray(r * 16, r * 16 + 16), yOff + r * yStride);
            for (let br4 = 0; br4 < 4; br4++) {
              for (let bc4 = 0; bc4 < 4; bc4++) {
                const res = yBlocks[br4 * 4 + bc4];
                if (res) addResidual4x4(dstBuf.y, yStride, yOff + br4 * 4 * yStride + bc4 * 4, res);
              }
            }
          }

          // 8x8 Chroma intra (U and V)
          for (const [plane, blocks] of [[dstBuf.u, uBlocks], [dstBuf.v, vBlocks]] as const) {
            const ab = new Uint8Array(8);
            const lf = new Uint8Array(8);
            if (mr > 0) ab.set(plane.subarray(uvOff - uvStride, uvOff - uvStride + 8));
            else ab.fill(127);
            if (mc > 0) { for (let i = 0; i < 8; i++) lf[i] = plane[uvOff + i * uvStride - 1]!; }
            else lf.fill(129);
            const tl = mr === 0 ? 127 : mc === 0 ? 129 : plane[uvOff - uvStride - 1]!;
            let predAb = ab, predLf = lf;
            if (mi.uvMode === DC_PRED) {
              if (mr === 0 && mc === 0) { predAb = new Uint8Array(8).fill(128); predLf = new Uint8Array(8).fill(128); }
              else if (mr === 0) { predAb = lf; }
              else if (mc === 0) { predLf = ab; }
            }
            const pred = callIntra(predAb, predLf, tl, 8, mi.uvMode);
            for (let r = 0; r < 8; r++) plane.set(pred.subarray(r * 8, r * 8 + 8), uvOff + r * uvStride);
            for (let br4 = 0; br4 < 2; br4++) {
              for (let bc4 = 0; bc4 < 2; bc4++) {
                const res = blocks[br4 * 2 + bc4];
                if (res) addResidual4x4(plane, uvStride, uvOff + br4 * 4 * uvStride + bc4 * 4, res);
              }
            }
          }
        } else {
          // INTER prediction via img/vp8_subpel_pred@0.0.0 & img/vp8_mv_clamp_chroma@0.0.0
          const refBuf = refPool[mi.refFrame]!;
          if (mi.mode !== SPLITMV) {
            let mvR = mi.mvRow, mvC = mi.mvCol;
            if (mi.needClamp) [mvR, mvC] = clampMvUmv(mvR, mvC, toTop, toBot, toLeft, toRight);
            const ry = yOff + (mvR >> 3) * yStride + (mvC >> 3);
            callSubpel(refBuf.y, yStride, ry, dstBuf.y, yStride, yOff, 16, 16, mvC & 7, mvR & 7, isBilinear);

            // Chroma MV via img/vp8_mv_clamp_chroma@0.0.0
            let [uvR, uvC] = callChromaMv(mvR, mvC, mvR, mvC, mvR, mvC, mvR, mvC, fullPixel);
            if (mi.needClamp) [uvR, uvC] = clampUvUmv(uvR, uvC, toTop, toBot, toLeft, toRight);
            const ruv = uvOff + (uvR >> 3) * uvStride + (uvC >> 3);
            callSubpel(refBuf.u, uvStride, ruv, dstBuf.u, uvStride, uvOff, 8, 8, uvC & 7, uvR & 7, isBilinear);
            callSubpel(refBuf.v, uvStride, ruv, dstBuf.v, uvStride, uvOff, 8, 8, uvC & 7, uvR & 7, isBilinear);
          } else {
            // SPLITMV: 16 luma 4x4 subblocks + 4 chroma 4x4 subblocks
            for (let br4 = 0; br4 < 4; br4++) {
              for (let bc4 = 0; bc4 < 4; bc4++) {
                const b = br4 * 4 + bc4;
                let mvR = mi.bMvRow[b]!, mvC = mi.bMvCol[b]!;
                if (mi.needClamp) [mvR, mvC] = clampMvUmv(mvR, mvC, toTop, toBot, toLeft, toRight);
                const bOff = yOff + br4 * 4 * yStride + bc4 * 4;
                const ry = bOff + (mvR >> 3) * yStride + (mvC >> 3);
                callSubpel(refBuf.y, yStride, ry, dstBuf.y, yStride, bOff, 4, 4, mvC & 7, mvR & 7, isBilinear);
              }
            }
            for (let br4 = 0; br4 < 2; br4++) {
              for (let bc4 = 0; bc4 < 2; bc4++) {
                const yo = br4 * 8 + bc4 * 2;
                let [uvR, uvC] = callChromaMv(
                  mi.bMvRow[yo]!, mi.bMvCol[yo]!,
                  mi.bMvRow[yo + 1]!, mi.bMvCol[yo + 1]!,
                  mi.bMvRow[yo + 4]!, mi.bMvCol[yo + 4]!,
                  mi.bMvRow[yo + 5]!, mi.bMvCol[yo + 5]!,
                  fullPixel,
                );
                if (mi.needClamp) [uvR, uvC] = clampUvUmv(uvR, uvC, toTop, toBot, toLeft, toRight);
                const bOff = uvOff + br4 * 4 * uvStride + bc4 * 4;
                const ruv = bOff + (uvR >> 3) * uvStride + (uvC >> 3);
                callSubpel(refBuf.u, uvStride, ruv, dstBuf.u, uvStride, bOff, 4, 4, uvC & 7, uvR & 7, isBilinear);
                callSubpel(refBuf.v, uvStride, ruv, dstBuf.v, uvStride, bOff, 4, 4, uvC & 7, uvR & 7, isBilinear);
              }
            }
          }

          // Add decoded residuals
          for (let br4 = 0; br4 < 4; br4++) {
            for (let bc4 = 0; bc4 < 4; bc4++) {
              const res = yBlocks[br4 * 4 + bc4];
              if (res) addResidual4x4(dstBuf.y, yStride, yOff + br4 * 4 * yStride + bc4 * 4, res);
            }
          }
          for (let br4 = 0; br4 < 2; br4++) {
            for (let bc4 = 0; bc4 < 2; bc4++) {
              const ru = uBlocks[br4 * 2 + bc4];
              if (ru) addResidual4x4(dstBuf.u, uvStride, uvOff + br4 * 4 * uvStride + bc4 * 4, ru);
              const rv = vBlocks[br4 * 2 + bc4];
              if (rv) addResidual4x4(dstBuf.v, uvStride, uvOff + br4 * 4 * uvStride + bc4 * 4, rv);
            }
          }
        }
      }
    }

    // --- In-loop deblocking filter via img/vp8_loop_filter_mb@0.0.0 ---
    if (filterLevel > 0 && !noLpf) {
      const mbLvls = new Int32Array(mbRows * mbCols);
      const mbSkipLf = new Uint8Array(mbRows * mbCols);
      for (let mr = 0; mr < mbRows; mr++) {
        for (let mc = 0; mc < mbCols; mc++) {
          const mi = miGrid[(mr + 1) * miStride + (mc + 1)]!;
          let lvl = filterLevel;
          if (segEnabled) {
            lvl = segAbsDelta ? segLf[mi.segId]! : lvl + segLf[mi.segId]!;
            lvl = clamp(lvl, 0, 63);
          }
          if (modeRefLfDeltaEnabled) {
            lvl += refLfDeltas[mi.refFrame]!;
            if (mi.refFrame === 0) {
              if (mi.mode === B_PRED) lvl += modeLfDeltas[0]!;
            } else {
              if (mi.mode === ZEROMV) lvl += modeLfDeltas[1]!;
              else if (mi.mode === SPLITMV) lvl += modeLfDeltas[3]!;
              else lvl += modeLfDeltas[2]!;
            }
            lvl = clamp(lvl, 0, 63);
          }
          mbLvls[mr * mbCols + mc] = lvl;
          mbSkipLf[mr * mbCols + mc] = (mi.mode !== B_PRED && mi.mode !== SPLITMV && mi.hasNz === 0) ? 1 : 0;
        }
      }
      callLoopFilterPlane(dstBuf.y, yStride, yOrig, filterType, frameType, sharpnessLevel, false, mbLvls, mbSkipLf);
      if (filterType === 0) {
        callLoopFilterPlane(dstBuf.u, uvStride, uvOrig, 0, frameType, sharpnessLevel, true, mbLvls, mbSkipLf);
        callLoopFilterPlane(dstBuf.v, uvStride, uvOrig, 0, frameType, sharpnessLevel, true, mbLvls, mbSkipLf);
      }
    }

    // --- Extend reference frame borders via img/vp8_ref_border_extend@0.0.0 ---
    // RFC 6386 / libvpx vp8_yv12_extend_frame_borders_c extends from the macroblock-aligned
    // reconstructed plane (paddedW x paddedH / uvPadW x uvPadH), preserving reconstructed
    // pixels beyond the display crop window for subsequent inter-frame prediction.
    callBorderExtend(dstBuf.y, yStride, yOrig, paddedW, paddedH, Y_BORDER, Y_BORDER, Y_BORDER, Y_BORDER);
    callBorderExtend(dstBuf.u, uvStride, uvOrig, uvPadW, uvPadH, UV_BORDER, UV_BORDER, UV_BORDER, UV_BORDER);
    callBorderExtend(dstBuf.v, uvStride, uvOrig, uvPadW, uvPadH, UV_BORDER, UV_BORDER, UV_BORDER, UV_BORDER);

    // --- Output displayed I420 frame MD5 if show_frame == 1 ---
    if (showFrame) {
      const i420 = new Uint8Array(width * height + 2 * uvCropW * uvCropH);
      let o = 0;
      for (let r = 0; r < height; r++) {
        i420.set(dstBuf.y.subarray(yOrig + r * yStride, yOrig + r * yStride + width), o);
        o += width;
      }
      for (let r = 0; r < uvCropH; r++) {
        i420.set(dstBuf.u.subarray(uvOrig + r * uvStride, uvOrig + r * uvStride + uvCropW), o);
        o += uvCropW;
      }
      for (let r = 0; r < uvCropH; r++) {
        i420.set(dstBuf.v.subarray(uvOrig + r * uvStride, uvOrig + r * uvStride + uvCropW), o);
        o += uvCropW;
      }
      frameMd5s.push(createHash("md5").update(i420).digest("hex"));
      lastFrameI420 = i420;
    }

    // --- Restore entropy probs if refresh_entropy_probs == 0 ---
    if (refreshEntropyProbs === 0) {
      coefProbs.set(savedCoefProbs);
      mvProbs.set(savedMvProbs);
      yModeProb = [...savedYModeProb];
      uvModeProb = [...savedUvModeProb];
    }

    // --- Update reference frame pool via img/vp8_ref_frame_update@0.0.0 ---
    const ru = kernels.refUpdate;
    for (let i = 0; i < 4; i++) ru.dv.setUint32(0x1000 + i * 4, refState[i]!, true);
    const rfFlags =
      (frameType === 0 ? 1 : 0) |
      (refreshLast << 1) |
      (refreshGolden << 2) |
      (refreshAltref << 3) |
      (copyToGf << 4) |
      (copyToArf << 6) |
      (signBias[2]! << 8) |
      (signBias[3]! << 9);
    if (ru.fn(0x1000, rfFlags) !== 0) throw new Error(`vp8_ref_frame_update failed: flags=${rfFlags}`);
    for (let i = 0; i < 4; i++) refState[i] = ru.dv.getUint32(0x1000 + i * 4, true);
  }

  return { width, height, totalFrames, displayedFrames: frameMd5s.length, frameMd5s, lastFrameI420 };
}
