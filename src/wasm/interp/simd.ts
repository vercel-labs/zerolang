/**
 * Complete WebAssembly 2.0 Fixed-Width 128-bit SIMD (`0xFD`) instruction semantics.
 *
 * Operates on four scratch 16-byte buffers (`VA`, `VB`, `VC`, `VR`) backed by
 * shared `ArrayBuffer` views (`u8`, `i8`, `u16`, `i16`, `u32`, `i32`), so lane
 * operations allocate nothing and run identically in Node and `scriptc --strict`.
 */
import {
  DEFAULT_RELAXED_SIMD_MODE,
  type RelaxedSimdMode,
} from "../types.ts";
import {
  F64_OUT,
  f32Abs,
  f32Add,
  f32Ceil,
  f32ConvertI32S,
  f32ConvertI32U,
  f32DemoteF64,
  f32Div,
  f32Eq,
  f32Floor,
  f32Ge,
  f32Gt,
  f32Le,
  f32Lt,
  f32Max,
  f32Min,
  f32Mul,
  f32Ne,
  f32Nearest,
  f32Neg,
  f32Pmax,
  f32Pmin,
  f32Sqrt,
  f32Sub,
  f32Trunc,
  f64Abs,
  f64Add,
  f64Ceil,
  f64ConvertI32S,
  f64ConvertI32U,
  f64Div,
  f64Eq,
  f64Floor,
  f64Ge,
  f64Gt,
  f64Le,
  f64Lt,
  f64Max,
  f64Min,
  f64Mul,
  f64Ne,
  f64Nearest,
  f64Neg,
  f64Pmax,
  f64Pmin,
  f64PromoteF32,
  f64Sqrt,
  f64Sub,
  f64Trunc,
  i32TruncSatF32S,
  i32TruncSatF32U,
  i32TruncSatF64S,
  i32TruncSatF64U,
} from "./float.ts";
import {
  I64_OUT,
  i64Add,
  i64GeS,
  i64GtS,
  i64LeS,
  i64LtS,
  i64Mul,
  i64Neg,
  i64Shl,
  i64ShrS,
  i64ShrU,
  i64Sub,
  popcnt32,
} from "./i64.ts";

const AB_A: ArrayBuffer = new ArrayBuffer(16);
const AB_B: ArrayBuffer = new ArrayBuffer(16);
const AB_C: ArrayBuffer = new ArrayBuffer(16);
const AB_R: ArrayBuffer = new ArrayBuffer(16);

export const VA_U8: Uint8Array = new Uint8Array(AB_A);
export const VA_I8: Int8Array = new Int8Array(AB_A);
export const VA_U16: Uint16Array = new Uint16Array(AB_A);
export const VA_I16: Int16Array = new Int16Array(AB_A);
export const VA_U32: Uint32Array = new Uint32Array(AB_A);
export const VA_I32: Int32Array = new Int32Array(AB_A);

export const VB_U8: Uint8Array = new Uint8Array(AB_B);
export const VB_I8: Int8Array = new Int8Array(AB_B);
export const VB_U16: Uint16Array = new Uint16Array(AB_B);
export const VB_I16: Int16Array = new Int16Array(AB_B);
export const VB_U32: Uint32Array = new Uint32Array(AB_B);
export const VB_I32: Int32Array = new Int32Array(AB_B);

export const VC_U8: Uint8Array = new Uint8Array(AB_C);
export const VC_U16: Uint16Array = new Uint16Array(AB_C);
export const VC_U32: Uint32Array = new Uint32Array(AB_C);
export const VC_I32: Int32Array = new Int32Array(AB_C);
const VA_F32: Float32Array = new Float32Array(AB_A);
const VB_F32: Float32Array = new Float32Array(AB_B);
const VC_F32: Float32Array = new Float32Array(AB_C);
const VR_F32: Float32Array = new Float32Array(AB_R);
const VA_F64: Float64Array = new Float64Array(AB_A);

export const VR_U8: Uint8Array = new Uint8Array(AB_R);
export const VR_I8: Int8Array = new Int8Array(AB_R);
export const VR_U16: Uint16Array = new Uint16Array(AB_R);
export const VR_I16: Int16Array = new Int16Array(AB_R);
export const VR_U32: Uint32Array = new Uint32Array(AB_R);
export const VR_I32: Int32Array = new Int32Array(AB_R);

function satI8(x: number): number {
  if (x < -128) return -128;
  if (x > 127) return 127;
  return x;
}

function satU8(x: number): number {
  if (x < 0) return 0;
  if (x > 255) return 255;
  return x;
}

function satI16(x: number): number {
  if (x < -32768) return -32768;
  if (x > 32767) return 32767;
  return x;
}

function satU16(x: number): number {
  if (x < 0) return 0;
  if (x > 65535) return 65535;
  return x;
}

/** Load 16 bytes into `VA` from four stack words. */
export function loadVA(w0: number, w1: number, w2: number, w3: number): void {
  VA_U32[0] = w0 >>> 0;
  VA_U32[1] = w1 >>> 0;
  VA_U32[2] = w2 >>> 0;
  VA_U32[3] = w3 >>> 0;
}

/** Load 16 bytes into `VB` from four stack words. */
export function loadVB(w0: number, w1: number, w2: number, w3: number): void {
  VB_U32[0] = w0 >>> 0;
  VB_U32[1] = w1 >>> 0;
  VB_U32[2] = w2 >>> 0;
  VB_U32[3] = w3 >>> 0;
}

/** Load 16 bytes into `VC` from four stack words. */
export function loadVC(w0: number, w1: number, w2: number, w3: number): void {
  VC_U32[0] = w0 >>> 0;
  VC_U32[1] = w1 >>> 0;
  VC_U32[2] = w2 >>> 0;
  VC_U32[3] = w3 >>> 0;
}

/** Execute `i8x16.shuffle` using 16 lane indices (0..31) over `VA` and `VB`, writing `VR`. */
export function simdShuffle(lanes: Uint8Array): void {
  for (let i = 0; i < 16; i++) {
    const idx = lanes[i] as number;
    VR_U8[i] = idx < 16 ? (VA_U8[idx] as number) : (VB_U8[idx - 16] as number);
  }
}

/**
 * Execute a non-memory, non-lane-imm, non-splat SIMD instruction whose vector operands
 * are already loaded into `VA`, `VB`, `VC` (and scalar shift count in `shift` when needed).
 *
 * Returns:
 * - `0` when result is in `VR_U32[0..3]` (a `v128`).
 * - `1` when result is an `i32` stored in `VR_U32[0]`.
 * - `-1` if `subOp` is not handled by this dispatcher.
 */
export function execSimdCoreOp(
  subOp: number,
  shift: number,
  relaxedMode: RelaxedSimdMode = DEFAULT_RELAXED_SIMD_MODE,
): number {
  switch (subOp) {
    // 14: i8x16.swizzle
    case 14: {
      for (let i = 0; i < 16; i++) {
        const idx = VB_U8[i] as number;
        VR_U8[i] = idx < 16 ? (VA_U8[idx] as number) : 0;
      }
      return 0;
    }

    // 35..44: i8x16 comparisons
    case 35:
      for (let i = 0; i < 16; i++) VR_U8[i] = (VA_U8[i] as number) === (VB_U8[i] as number) ? 0xff : 0;
      return 0;
    case 36:
      for (let i = 0; i < 16; i++) VR_U8[i] = (VA_U8[i] as number) !== (VB_U8[i] as number) ? 0xff : 0;
      return 0;
    case 37:
      for (let i = 0; i < 16; i++) VR_U8[i] = (VA_I8[i] as number) < (VB_I8[i] as number) ? 0xff : 0;
      return 0;
    case 38:
      for (let i = 0; i < 16; i++) VR_U8[i] = (VA_U8[i] as number) < (VB_U8[i] as number) ? 0xff : 0;
      return 0;
    case 39:
      for (let i = 0; i < 16; i++) VR_U8[i] = (VA_I8[i] as number) > (VB_I8[i] as number) ? 0xff : 0;
      return 0;
    case 40:
      for (let i = 0; i < 16; i++) VR_U8[i] = (VA_U8[i] as number) > (VB_U8[i] as number) ? 0xff : 0;
      return 0;
    case 41:
      for (let i = 0; i < 16; i++) VR_U8[i] = (VA_I8[i] as number) <= (VB_I8[i] as number) ? 0xff : 0;
      return 0;
    case 42:
      for (let i = 0; i < 16; i++) VR_U8[i] = (VA_U8[i] as number) <= (VB_U8[i] as number) ? 0xff : 0;
      return 0;
    case 43:
      for (let i = 0; i < 16; i++) VR_U8[i] = (VA_I8[i] as number) >= (VB_I8[i] as number) ? 0xff : 0;
      return 0;
    case 44:
      for (let i = 0; i < 16; i++) VR_U8[i] = (VA_U8[i] as number) >= (VB_U8[i] as number) ? 0xff : 0;
      return 0;

    // 45..54: i16x8 comparisons
    case 45:
      for (let i = 0; i < 8; i++) VR_U16[i] = (VA_U16[i] as number) === (VB_U16[i] as number) ? 0xffff : 0;
      return 0;
    case 46:
      for (let i = 0; i < 8; i++) VR_U16[i] = (VA_U16[i] as number) !== (VB_U16[i] as number) ? 0xffff : 0;
      return 0;
    case 47:
      for (let i = 0; i < 8; i++) VR_U16[i] = (VA_I16[i] as number) < (VB_I16[i] as number) ? 0xffff : 0;
      return 0;
    case 48:
      for (let i = 0; i < 8; i++) VR_U16[i] = (VA_U16[i] as number) < (VB_U16[i] as number) ? 0xffff : 0;
      return 0;
    case 49:
      for (let i = 0; i < 8; i++) VR_U16[i] = (VA_I16[i] as number) > (VB_I16[i] as number) ? 0xffff : 0;
      return 0;
    case 50:
      for (let i = 0; i < 8; i++) VR_U16[i] = (VA_U16[i] as number) > (VB_U16[i] as number) ? 0xffff : 0;
      return 0;
    case 51:
      for (let i = 0; i < 8; i++) VR_U16[i] = (VA_I16[i] as number) <= (VB_I16[i] as number) ? 0xffff : 0;
      return 0;
    case 52:
      for (let i = 0; i < 8; i++) VR_U16[i] = (VA_U16[i] as number) <= (VB_U16[i] as number) ? 0xffff : 0;
      return 0;
    case 53:
      for (let i = 0; i < 8; i++) VR_U16[i] = (VA_I16[i] as number) >= (VB_I16[i] as number) ? 0xffff : 0;
      return 0;
    case 54:
      for (let i = 0; i < 8; i++) VR_U16[i] = (VA_U16[i] as number) >= (VB_U16[i] as number) ? 0xffff : 0;
      return 0;

    // 55..64: i32x4 comparisons
    case 55:
      for (let i = 0; i < 4; i++) VR_U32[i] = (VA_U32[i] as number) === (VB_U32[i] as number) ? 0xffffffff : 0;
      return 0;
    case 56:
      for (let i = 0; i < 4; i++) VR_U32[i] = (VA_U32[i] as number) !== (VB_U32[i] as number) ? 0xffffffff : 0;
      return 0;
    case 57:
      for (let i = 0; i < 4; i++) VR_U32[i] = (VA_I32[i] as number) < (VB_I32[i] as number) ? 0xffffffff : 0;
      return 0;
    case 58:
      for (let i = 0; i < 4; i++) VR_U32[i] = (VA_U32[i] as number) < (VB_U32[i] as number) ? 0xffffffff : 0;
      return 0;
    case 59:
      for (let i = 0; i < 4; i++) VR_U32[i] = (VA_I32[i] as number) > (VB_I32[i] as number) ? 0xffffffff : 0;
      return 0;
    case 60:
      for (let i = 0; i < 4; i++) VR_U32[i] = (VA_U32[i] as number) > (VB_U32[i] as number) ? 0xffffffff : 0;
      return 0;
    case 61:
      for (let i = 0; i < 4; i++) VR_U32[i] = (VA_I32[i] as number) <= (VB_I32[i] as number) ? 0xffffffff : 0;
      return 0;
    case 62:
      for (let i = 0; i < 4; i++) VR_U32[i] = (VA_U32[i] as number) <= (VB_U32[i] as number) ? 0xffffffff : 0;
      return 0;
    case 63:
      for (let i = 0; i < 4; i++) VR_U32[i] = (VA_I32[i] as number) >= (VB_I32[i] as number) ? 0xffffffff : 0;
      return 0;
    case 64:
      for (let i = 0; i < 4; i++) VR_U32[i] = (VA_U32[i] as number) >= (VB_U32[i] as number) ? 0xffffffff : 0;
      return 0;

    // 65..70: f32x4 comparisons
    case 65:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32Eq(VA_U32[i] as number, VB_U32[i] as number) ? 0xffffffff : 0;
      return 0;
    case 66:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32Ne(VA_U32[i] as number, VB_U32[i] as number) ? 0xffffffff : 0;
      return 0;
    case 67:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32Lt(VA_U32[i] as number, VB_U32[i] as number) ? 0xffffffff : 0;
      return 0;
    case 68:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32Gt(VA_U32[i] as number, VB_U32[i] as number) ? 0xffffffff : 0;
      return 0;
    case 69:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32Le(VA_U32[i] as number, VB_U32[i] as number) ? 0xffffffff : 0;
      return 0;
    case 70:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32Ge(VA_U32[i] as number, VB_U32[i] as number) ? 0xffffffff : 0;
      return 0;

    // 71..76: f64x2 comparisons
    case 71:
      for (let i = 0; i < 2; i++) {
        const m = f64Eq(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number) ? 0xffffffff : 0;
        VR_U32[i * 2] = m;
        VR_U32[i * 2 + 1] = m;
      }
      return 0;
    case 72:
      for (let i = 0; i < 2; i++) {
        const m = f64Ne(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number) ? 0xffffffff : 0;
        VR_U32[i * 2] = m;
        VR_U32[i * 2 + 1] = m;
      }
      return 0;
    case 73:
      for (let i = 0; i < 2; i++) {
        const m = f64Lt(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number) ? 0xffffffff : 0;
        VR_U32[i * 2] = m;
        VR_U32[i * 2 + 1] = m;
      }
      return 0;
    case 74:
      for (let i = 0; i < 2; i++) {
        const m = f64Gt(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number) ? 0xffffffff : 0;
        VR_U32[i * 2] = m;
        VR_U32[i * 2 + 1] = m;
      }
      return 0;
    case 75:
      for (let i = 0; i < 2; i++) {
        const m = f64Le(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number) ? 0xffffffff : 0;
        VR_U32[i * 2] = m;
        VR_U32[i * 2 + 1] = m;
      }
      return 0;
    case 76:
      for (let i = 0; i < 2; i++) {
        const m = f64Ge(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number) ? 0xffffffff : 0;
        VR_U32[i * 2] = m;
        VR_U32[i * 2 + 1] = m;
      }
      return 0;

    // 77..83: v128 bitwise & any_true
    case 77:
      for (let i = 0; i < 4; i++) VR_U32[i] = (~(VA_U32[i] as number)) >>> 0;
      return 0;
    case 78:
      for (let i = 0; i < 4; i++) VR_U32[i] = ((VA_U32[i] as number) & (VB_U32[i] as number)) >>> 0;
      return 0;
    case 79:
      for (let i = 0; i < 4; i++) VR_U32[i] = ((VA_U32[i] as number) & ~(VB_U32[i] as number)) >>> 0;
      return 0;
    case 80:
      for (let i = 0; i < 4; i++) VR_U32[i] = ((VA_U32[i] as number) | (VB_U32[i] as number)) >>> 0;
      return 0;
    case 81:
      for (let i = 0; i < 4; i++) VR_U32[i] = ((VA_U32[i] as number) ^ (VB_U32[i] as number)) >>> 0;
      return 0;
    case 82:
      for (let i = 0; i < 4; i++) {
        const c = VC_U32[i] as number;
        VR_U32[i] = (((VA_U32[i] as number) & c) | ((VB_U32[i] as number) & ~c)) >>> 0;
      }
      return 0;
    case 83: {
      const any =
        (VA_U32[0] as number) !== 0 ||
        (VA_U32[1] as number) !== 0 ||
        (VA_U32[2] as number) !== 0 ||
        (VA_U32[3] as number) !== 0;
      VR_U32[0] = any ? 1 : 0;
      return 1;
    }

    // 94: f32x4.demote_f64x2_zero
    case 94:
      VR_U32[0] = f32DemoteF64(VA_U32[0] as number, VA_U32[1] as number);
      VR_U32[1] = f32DemoteF64(VA_U32[2] as number, VA_U32[3] as number);
      VR_U32[2] = 0;
      VR_U32[3] = 0;
      return 0;

    // 95: f64x2.promote_low_f32x4
    case 95:
      f64PromoteF32(VA_U32[0] as number);
      VR_U32[0] = F64_OUT[0] as number;
      VR_U32[1] = F64_OUT[1] as number;
      f64PromoteF32(VA_U32[1] as number);
      VR_U32[2] = F64_OUT[0] as number;
      VR_U32[3] = F64_OUT[1] as number;
      return 0;

    // 96..123: i8x16 + f32x4/f64x2 rounding
    case 96:
      for (let i = 0; i < 16; i++) {
        const v = VA_I8[i] as number;
        VR_I8[i] = v < 0 ? -v : v;
      }
      return 0;
    case 97:
      for (let i = 0; i < 16; i++) VR_I8[i] = -(VA_I8[i] as number);
      return 0;
    case 98:
      for (let i = 0; i < 16; i++) VR_U8[i] = popcnt32(VA_U8[i] as number);
      return 0;
    case 99: {
      let ok = 1;
      for (let i = 0; i < 16; i++) {
        if ((VA_U8[i] as number) === 0) {
          ok = 0;
          break;
        }
      }
      VR_U32[0] = ok;
      return 1;
    }
    case 100: {
      let mask = 0;
      for (let i = 0; i < 16; i++) {
        if (((VA_U8[i] as number) & 0x80) !== 0) mask |= 1 << i;
      }
      VR_U32[0] = mask >>> 0;
      return 1;
    }
    case 101:
      for (let i = 0; i < 8; i++) VR_I8[i] = satI8(VA_I16[i] as number);
      for (let i = 0; i < 8; i++) VR_I8[8 + i] = satI8(VB_I16[i] as number);
      return 0;
    case 102:
      for (let i = 0; i < 8; i++) VR_U8[i] = satU8(VA_I16[i] as number);
      for (let i = 0; i < 8; i++) VR_U8[8 + i] = satU8(VB_I16[i] as number);
      return 0;
    case 103:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32Ceil(VA_U32[i] as number);
      return 0;
    case 104:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32Floor(VA_U32[i] as number);
      return 0;
    case 105:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32Trunc(VA_U32[i] as number);
      return 0;
    case 106:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32Nearest(VA_U32[i] as number);
      return 0;
    case 107: {
      const k = shift & 7;
      for (let i = 0; i < 16; i++) VR_U8[i] = ((VA_U8[i] as number) << k) & 0xff;
      return 0;
    }
    case 108: {
      const k = shift & 7;
      for (let i = 0; i < 16; i++) VR_I8[i] = (VA_I8[i] as number) >> k;
      return 0;
    }
    case 109: {
      const k = shift & 7;
      for (let i = 0; i < 16; i++) VR_U8[i] = (VA_U8[i] as number) >>> k;
      return 0;
    }
    case 110:
      for (let i = 0; i < 16; i++) VR_U8[i] = ((VA_U8[i] as number) + (VB_U8[i] as number)) & 0xff;
      return 0;
    case 111:
      for (let i = 0; i < 16; i++) VR_I8[i] = satI8((VA_I8[i] as number) + (VB_I8[i] as number));
      return 0;
    case 112:
      for (let i = 0; i < 16; i++) VR_U8[i] = satU8((VA_U8[i] as number) + (VB_U8[i] as number));
      return 0;
    case 113:
      for (let i = 0; i < 16; i++) VR_U8[i] = ((VA_U8[i] as number) - (VB_U8[i] as number)) & 0xff;
      return 0;
    case 114:
      for (let i = 0; i < 16; i++) VR_I8[i] = satI8((VA_I8[i] as number) - (VB_I8[i] as number));
      return 0;
    case 115:
      for (let i = 0; i < 16; i++) VR_U8[i] = satU8((VA_U8[i] as number) - (VB_U8[i] as number));
      return 0;
    case 116:
      for (let i = 0; i < 2; i++) {
        f64Ceil(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number);
        VR_U32[i * 2] = F64_OUT[0] as number;
        VR_U32[i * 2 + 1] = F64_OUT[1] as number;
      }
      return 0;
    case 117:
      for (let i = 0; i < 2; i++) {
        f64Floor(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number);
        VR_U32[i * 2] = F64_OUT[0] as number;
        VR_U32[i * 2 + 1] = F64_OUT[1] as number;
      }
      return 0;
    case 118:
      for (let i = 0; i < 16; i++) VR_I8[i] = (VA_I8[i] as number) < (VB_I8[i] as number) ? (VA_I8[i] as number) : (VB_I8[i] as number);
      return 0;
    case 119:
      for (let i = 0; i < 16; i++) VR_U8[i] = (VA_U8[i] as number) < (VB_U8[i] as number) ? (VA_U8[i] as number) : (VB_U8[i] as number);
      return 0;
    case 120:
      for (let i = 0; i < 16; i++) VR_I8[i] = (VA_I8[i] as number) > (VB_I8[i] as number) ? (VA_I8[i] as number) : (VB_I8[i] as number);
      return 0;
    case 121:
      for (let i = 0; i < 16; i++) VR_U8[i] = (VA_U8[i] as number) > (VB_U8[i] as number) ? (VA_U8[i] as number) : (VB_U8[i] as number);
      return 0;
    case 122:
      for (let i = 0; i < 2; i++) {
        f64Trunc(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number);
        VR_U32[i * 2] = F64_OUT[0] as number;
        VR_U32[i * 2 + 1] = F64_OUT[1] as number;
      }
      return 0;
    case 123:
      for (let i = 0; i < 16; i++) VR_U8[i] = ((VA_U8[i] as number) + (VB_U8[i] as number) + 1) >>> 1;
      return 0;

    // 124..127: extadd_pairwise
    case 124:
      for (let i = 0; i < 8; i++) VR_I16[i] = (VA_I8[i * 2] as number) + (VA_I8[i * 2 + 1] as number);
      return 0;
    case 125:
      for (let i = 0; i < 8; i++) VR_U16[i] = (VA_U8[i * 2] as number) + (VA_U8[i * 2 + 1] as number);
      return 0;
    case 126:
      for (let i = 0; i < 4; i++) VR_I32[i] = (VA_I16[i * 2] as number) + (VA_I16[i * 2 + 1] as number);
      return 0;
    case 127:
      for (let i = 0; i < 4; i++) VR_U32[i] = (VA_U16[i * 2] as number) + (VA_U16[i * 2 + 1] as number);
      return 0;

    // 128..159: i16x8 ops
    case 128:
      for (let i = 0; i < 8; i++) {
        const v = VA_I16[i] as number;
        VR_I16[i] = v < 0 ? -v : v;
      }
      return 0;
    case 129:
      for (let i = 0; i < 8; i++) VR_I16[i] = -(VA_I16[i] as number);
      return 0;
    case 130:
      for (let i = 0; i < 8; i++) {
        const prod = (VA_I16[i] as number) * (VB_I16[i] as number) + 0x4000;
        VR_I16[i] = satI16(prod >> 15);
      }
      return 0;
    case 131: {
      let ok = 1;
      for (let i = 0; i < 8; i++) {
        if ((VA_U16[i] as number) === 0) {
          ok = 0;
          break;
        }
      }
      VR_U32[0] = ok;
      return 1;
    }
    case 132: {
      let mask = 0;
      for (let i = 0; i < 8; i++) {
        if (((VA_U16[i] as number) & 0x8000) !== 0) mask |= 1 << i;
      }
      VR_U32[0] = mask >>> 0;
      return 1;
    }
    case 133:
      for (let i = 0; i < 4; i++) VR_I16[i] = satI16(VA_I32[i] as number);
      for (let i = 0; i < 4; i++) VR_I16[4 + i] = satI16(VB_I32[i] as number);
      return 0;
    case 134:
      for (let i = 0; i < 4; i++) VR_U16[i] = satU16(VA_I32[i] as number);
      for (let i = 0; i < 4; i++) VR_U16[4 + i] = satU16(VB_I32[i] as number);
      return 0;
    case 135:
      for (let i = 0; i < 8; i++) VR_I16[i] = VA_I8[i] as number;
      return 0;
    case 136:
      for (let i = 0; i < 8; i++) VR_I16[i] = VA_I8[8 + i] as number;
      return 0;
    case 137:
      for (let i = 0; i < 8; i++) VR_U16[i] = VA_U8[i] as number;
      return 0;
    case 138:
      for (let i = 0; i < 8; i++) VR_U16[i] = VA_U8[8 + i] as number;
      return 0;
    case 139: {
      const k = shift & 15;
      for (let i = 0; i < 8; i++) VR_U16[i] = ((VA_U16[i] as number) << k) & 0xffff;
      return 0;
    }
    case 140: {
      const k = shift & 15;
      for (let i = 0; i < 8; i++) VR_I16[i] = (VA_I16[i] as number) >> k;
      return 0;
    }
    case 141: {
      const k = shift & 15;
      for (let i = 0; i < 8; i++) VR_U16[i] = (VA_U16[i] as number) >>> k;
      return 0;
    }
    case 142:
      for (let i = 0; i < 8; i++) VR_U16[i] = ((VA_U16[i] as number) + (VB_U16[i] as number)) & 0xffff;
      return 0;
    case 143:
      for (let i = 0; i < 8; i++) VR_I16[i] = satI16((VA_I16[i] as number) + (VB_I16[i] as number));
      return 0;
    case 144:
      for (let i = 0; i < 8; i++) VR_U16[i] = satU16((VA_U16[i] as number) + (VB_U16[i] as number));
      return 0;
    case 145:
      for (let i = 0; i < 8; i++) VR_U16[i] = ((VA_U16[i] as number) - (VB_U16[i] as number)) & 0xffff;
      return 0;
    case 146:
      for (let i = 0; i < 8; i++) VR_I16[i] = satI16((VA_I16[i] as number) - (VB_I16[i] as number));
      return 0;
    case 147:
      for (let i = 0; i < 8; i++) VR_U16[i] = satU16((VA_U16[i] as number) - (VB_U16[i] as number));
      return 0;
    case 148:
      for (let i = 0; i < 2; i++) {
        f64Nearest(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number);
        VR_U32[i * 2] = F64_OUT[0] as number;
        VR_U32[i * 2 + 1] = F64_OUT[1] as number;
      }
      return 0;
    case 149:
      for (let i = 0; i < 8; i++) VR_I16[i] = (VA_I16[i] as number) * (VB_I16[i] as number);
      return 0;
    case 150:
      for (let i = 0; i < 8; i++) VR_I16[i] = (VA_I16[i] as number) < (VB_I16[i] as number) ? (VA_I16[i] as number) : (VB_I16[i] as number);
      return 0;
    case 151:
      for (let i = 0; i < 8; i++) VR_U16[i] = (VA_U16[i] as number) < (VB_U16[i] as number) ? (VA_U16[i] as number) : (VB_U16[i] as number);
      return 0;
    case 152:
      for (let i = 0; i < 8; i++) VR_I16[i] = (VA_I16[i] as number) > (VB_I16[i] as number) ? (VA_I16[i] as number) : (VB_I16[i] as number);
      return 0;
    case 153:
      for (let i = 0; i < 8; i++) VR_U16[i] = (VA_U16[i] as number) > (VB_U16[i] as number) ? (VA_U16[i] as number) : (VB_U16[i] as number);
      return 0;
    case 155:
      for (let i = 0; i < 8; i++) VR_U16[i] = ((VA_U16[i] as number) + (VB_U16[i] as number) + 1) >>> 1;
      return 0;
    case 156:
      for (let i = 0; i < 8; i++) VR_I16[i] = (VA_I8[i] as number) * (VB_I8[i] as number);
      return 0;
    case 157:
      for (let i = 0; i < 8; i++) VR_I16[i] = (VA_I8[8 + i] as number) * (VB_I8[8 + i] as number);
      return 0;
    case 158:
      for (let i = 0; i < 8; i++) VR_U16[i] = (VA_U8[i] as number) * (VB_U8[i] as number);
      return 0;
    case 159:
      for (let i = 0; i < 8; i++) VR_U16[i] = (VA_U8[8 + i] as number) * (VB_U8[8 + i] as number);
      return 0;

    // 160..191: i32x4 ops
    case 160:
      for (let i = 0; i < 4; i++) {
        const v = VA_I32[i] as number;
        VR_I32[i] = v < 0 ? (-v | 0) : v;
      }
      return 0;
    case 161:
      for (let i = 0; i < 4; i++) VR_I32[i] = (-(VA_I32[i] as number)) | 0;
      return 0;
    case 163: {
      let ok = 1;
      for (let i = 0; i < 4; i++) {
        if ((VA_U32[i] as number) === 0) {
          ok = 0;
          break;
        }
      }
      VR_U32[0] = ok;
      return 1;
    }
    case 164: {
      let mask = 0;
      for (let i = 0; i < 4; i++) {
        if (((VA_U32[i] as number) & 0x80000000) !== 0) mask |= 1 << i;
      }
      VR_U32[0] = mask >>> 0;
      return 1;
    }
    case 167:
      for (let i = 0; i < 4; i++) VR_I32[i] = VA_I16[i] as number;
      return 0;
    case 168:
      for (let i = 0; i < 4; i++) VR_I32[i] = VA_I16[4 + i] as number;
      return 0;
    case 169:
      for (let i = 0; i < 4; i++) VR_U32[i] = VA_U16[i] as number;
      return 0;
    case 170:
      for (let i = 0; i < 4; i++) VR_U32[i] = VA_U16[4 + i] as number;
      return 0;
    case 171: {
      const k = shift & 31;
      for (let i = 0; i < 4; i++) VR_U32[i] = ((VA_U32[i] as number) << k) >>> 0;
      return 0;
    }
    case 172: {
      const k = shift & 31;
      for (let i = 0; i < 4; i++) VR_I32[i] = (VA_I32[i] as number) >> k;
      return 0;
    }
    case 173: {
      const k = shift & 31;
      for (let i = 0; i < 4; i++) VR_U32[i] = (VA_U32[i] as number) >>> k;
      return 0;
    }
    case 174:
      for (let i = 0; i < 4; i++) VR_I32[i] = ((VA_I32[i] as number) + (VB_I32[i] as number)) | 0;
      return 0;
    case 177:
      for (let i = 0; i < 4; i++) VR_I32[i] = ((VA_I32[i] as number) - (VB_I32[i] as number)) | 0;
      return 0;
    case 181:
      for (let i = 0; i < 4; i++) VR_I32[i] = Math.imul(VA_I32[i] as number, VB_I32[i] as number);
      return 0;
    case 182:
      for (let i = 0; i < 4; i++) VR_I32[i] = (VA_I32[i] as number) < (VB_I32[i] as number) ? (VA_I32[i] as number) : (VB_I32[i] as number);
      return 0;
    case 183:
      for (let i = 0; i < 4; i++) VR_U32[i] = (VA_U32[i] as number) < (VB_U32[i] as number) ? (VA_U32[i] as number) : (VB_U32[i] as number);
      return 0;
    case 184:
      for (let i = 0; i < 4; i++) VR_I32[i] = (VA_I32[i] as number) > (VB_I32[i] as number) ? (VA_I32[i] as number) : (VB_I32[i] as number);
      return 0;
    case 185:
      for (let i = 0; i < 4; i++) VR_U32[i] = (VA_U32[i] as number) > (VB_U32[i] as number) ? (VA_U32[i] as number) : (VB_U32[i] as number);
      return 0;
    case 186:
      for (let i = 0; i < 4; i++) {
        const p0 = (VA_I16[i * 2] as number) * (VB_I16[i * 2] as number);
        const p1 = (VA_I16[i * 2 + 1] as number) * (VB_I16[i * 2 + 1] as number);
        VR_I32[i] = (p0 + p1) | 0;
      }
      return 0;
    case 188:
      for (let i = 0; i < 4; i++) VR_I32[i] = Math.imul(VA_I16[i] as number, VB_I16[i] as number);
      return 0;
    case 189:
      for (let i = 0; i < 4; i++) VR_I32[i] = Math.imul(VA_I16[4 + i] as number, VB_I16[4 + i] as number);
      return 0;
    case 190:
      for (let i = 0; i < 4; i++) VR_U32[i] = Math.imul(VA_U16[i] as number, VB_U16[i] as number) >>> 0;
      return 0;
    case 191:
      for (let i = 0; i < 4; i++) VR_U32[i] = Math.imul(VA_U16[4 + i] as number, VB_U16[4 + i] as number) >>> 0;
      return 0;

    // 192..223: i64x2 ops
    case 192:
      for (let i = 0; i < 2; i++) {
        const lo = VA_U32[i * 2] as number;
        const hi = VA_U32[i * 2 + 1] as number;
        if ((hi & 0x80000000) !== 0) {
          i64Neg(lo, hi);
          VR_U32[i * 2] = I64_OUT[0] as number;
          VR_U32[i * 2 + 1] = I64_OUT[1] as number;
        } else {
          VR_U32[i * 2] = lo;
          VR_U32[i * 2 + 1] = hi;
        }
      }
      return 0;
    case 193:
      for (let i = 0; i < 2; i++) {
        i64Neg(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number);
        VR_U32[i * 2] = I64_OUT[0] as number;
        VR_U32[i * 2 + 1] = I64_OUT[1] as number;
      }
      return 0;
    case 195: {
      const ok0 = (VA_U32[0] as number) !== 0 || (VA_U32[1] as number) !== 0;
      const ok1 = (VA_U32[2] as number) !== 0 || (VA_U32[3] as number) !== 0;
      VR_U32[0] = ok0 && ok1 ? 1 : 0;
      return 1;
    }
    case 196: {
      let mask = 0;
      if (((VA_U32[1] as number) & 0x80000000) !== 0) mask |= 1;
      if (((VA_U32[3] as number) & 0x80000000) !== 0) mask |= 2;
      VR_U32[0] = mask;
      return 1;
    }
    case 199:
      for (let i = 0; i < 2; i++) {
        const v = VA_I32[i] as number;
        VR_U32[i * 2] = v >>> 0;
        VR_U32[i * 2 + 1] = (v >> 31) >>> 0;
      }
      return 0;
    case 200:
      for (let i = 0; i < 2; i++) {
        const v = VA_I32[2 + i] as number;
        VR_U32[i * 2] = v >>> 0;
        VR_U32[i * 2 + 1] = (v >> 31) >>> 0;
      }
      return 0;
    case 201:
      for (let i = 0; i < 2; i++) {
        VR_U32[i * 2] = VA_U32[i] as number;
        VR_U32[i * 2 + 1] = 0;
      }
      return 0;
    case 202:
      for (let i = 0; i < 2; i++) {
        VR_U32[i * 2] = VA_U32[2 + i] as number;
        VR_U32[i * 2 + 1] = 0;
      }
      return 0;
    case 203:
      for (let i = 0; i < 2; i++) {
        i64Shl(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, shift);
        VR_U32[i * 2] = I64_OUT[0] as number;
        VR_U32[i * 2 + 1] = I64_OUT[1] as number;
      }
      return 0;
    case 204:
      for (let i = 0; i < 2; i++) {
        i64ShrS(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, shift);
        VR_U32[i * 2] = I64_OUT[0] as number;
        VR_U32[i * 2 + 1] = I64_OUT[1] as number;
      }
      return 0;
    case 205:
      for (let i = 0; i < 2; i++) {
        i64ShrU(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, shift);
        VR_U32[i * 2] = I64_OUT[0] as number;
        VR_U32[i * 2 + 1] = I64_OUT[1] as number;
      }
      return 0;
    case 206:
      for (let i = 0; i < 2; i++) {
        i64Add(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number);
        VR_U32[i * 2] = I64_OUT[0] as number;
        VR_U32[i * 2 + 1] = I64_OUT[1] as number;
      }
      return 0;
    case 209:
      for (let i = 0; i < 2; i++) {
        i64Sub(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number);
        VR_U32[i * 2] = I64_OUT[0] as number;
        VR_U32[i * 2 + 1] = I64_OUT[1] as number;
      }
      return 0;
    case 213:
      for (let i = 0; i < 2; i++) {
        i64Mul(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number);
        VR_U32[i * 2] = I64_OUT[0] as number;
        VR_U32[i * 2 + 1] = I64_OUT[1] as number;
      }
      return 0;
    case 214:
      for (let i = 0; i < 2; i++) {
        const eq =
          (VA_U32[i * 2] as number) === (VB_U32[i * 2] as number) &&
          (VA_U32[i * 2 + 1] as number) === (VB_U32[i * 2 + 1] as number);
        const m = eq ? 0xffffffff : 0;
        VR_U32[i * 2] = m;
        VR_U32[i * 2 + 1] = m;
      }
      return 0;
    case 215:
      for (let i = 0; i < 2; i++) {
        const ne =
          (VA_U32[i * 2] as number) !== (VB_U32[i * 2] as number) ||
          (VA_U32[i * 2 + 1] as number) !== (VB_U32[i * 2 + 1] as number);
        const m = ne ? 0xffffffff : 0;
        VR_U32[i * 2] = m;
        VR_U32[i * 2 + 1] = m;
      }
      return 0;
    case 216:
      for (let i = 0; i < 2; i++) {
        const m = i64LtS(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number) ? 0xffffffff : 0;
        VR_U32[i * 2] = m;
        VR_U32[i * 2 + 1] = m;
      }
      return 0;
    case 217:
      for (let i = 0; i < 2; i++) {
        const m = i64GtS(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number) ? 0xffffffff : 0;
        VR_U32[i * 2] = m;
        VR_U32[i * 2 + 1] = m;
      }
      return 0;
    case 218:
      for (let i = 0; i < 2; i++) {
        const m = i64LeS(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number) ? 0xffffffff : 0;
        VR_U32[i * 2] = m;
        VR_U32[i * 2 + 1] = m;
      }
      return 0;
    case 219:
      for (let i = 0; i < 2; i++) {
        const m = i64GeS(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number) ? 0xffffffff : 0;
        VR_U32[i * 2] = m;
        VR_U32[i * 2 + 1] = m;
      }
      return 0;
    case 220:
      for (let i = 0; i < 2; i++) {
        const a = VA_I32[i] as number;
        const b = VB_I32[i] as number;
        i64Mul(a >>> 0, (a >> 31) >>> 0, b >>> 0, (b >> 31) >>> 0);
        VR_U32[i * 2] = I64_OUT[0] as number;
        VR_U32[i * 2 + 1] = I64_OUT[1] as number;
      }
      return 0;
    case 221:
      for (let i = 0; i < 2; i++) {
        const a = VA_I32[2 + i] as number;
        const b = VB_I32[2 + i] as number;
        i64Mul(a >>> 0, (a >> 31) >>> 0, b >>> 0, (b >> 31) >>> 0);
        VR_U32[i * 2] = I64_OUT[0] as number;
        VR_U32[i * 2 + 1] = I64_OUT[1] as number;
      }
      return 0;
    case 222:
      for (let i = 0; i < 2; i++) {
        i64Mul(VA_U32[i] as number, 0, VB_U32[i] as number, 0);
        VR_U32[i * 2] = I64_OUT[0] as number;
        VR_U32[i * 2 + 1] = I64_OUT[1] as number;
      }
      return 0;
    case 223:
      for (let i = 0; i < 2; i++) {
        i64Mul(VA_U32[2 + i] as number, 0, VB_U32[2 + i] as number, 0);
        VR_U32[i * 2] = I64_OUT[0] as number;
        VR_U32[i * 2 + 1] = I64_OUT[1] as number;
      }
      return 0;

    // 224..235: f32x4 arithmetic
    case 224:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32Abs(VA_U32[i] as number);
      return 0;
    case 225:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32Neg(VA_U32[i] as number);
      return 0;
    case 227:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32Sqrt(VA_U32[i] as number);
      return 0;
    case 228:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32Add(VA_U32[i] as number, VB_U32[i] as number);
      return 0;
    case 229:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32Sub(VA_U32[i] as number, VB_U32[i] as number);
      return 0;
    case 230:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32Mul(VA_U32[i] as number, VB_U32[i] as number);
      return 0;
    case 231:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32Div(VA_U32[i] as number, VB_U32[i] as number);
      return 0;
    case 232:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32Min(VA_U32[i] as number, VB_U32[i] as number);
      return 0;
    case 233:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32Max(VA_U32[i] as number, VB_U32[i] as number);
      return 0;
    case 234:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32Pmin(VA_U32[i] as number, VB_U32[i] as number);
      return 0;
    case 235:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32Pmax(VA_U32[i] as number, VB_U32[i] as number);
      return 0;

    // 236..247: f64x2 arithmetic
    case 236:
      for (let i = 0; i < 2; i++) {
        f64Abs(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number);
        VR_U32[i * 2] = F64_OUT[0] as number;
        VR_U32[i * 2 + 1] = F64_OUT[1] as number;
      }
      return 0;
    case 237:
      for (let i = 0; i < 2; i++) {
        f64Neg(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number);
        VR_U32[i * 2] = F64_OUT[0] as number;
        VR_U32[i * 2 + 1] = F64_OUT[1] as number;
      }
      return 0;
    case 239:
      for (let i = 0; i < 2; i++) {
        f64Sqrt(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number);
        VR_U32[i * 2] = F64_OUT[0] as number;
        VR_U32[i * 2 + 1] = F64_OUT[1] as number;
      }
      return 0;
    case 240:
      for (let i = 0; i < 2; i++) {
        f64Add(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number);
        VR_U32[i * 2] = F64_OUT[0] as number;
        VR_U32[i * 2 + 1] = F64_OUT[1] as number;
      }
      return 0;
    case 241:
      for (let i = 0; i < 2; i++) {
        f64Sub(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number);
        VR_U32[i * 2] = F64_OUT[0] as number;
        VR_U32[i * 2 + 1] = F64_OUT[1] as number;
      }
      return 0;
    case 242:
      for (let i = 0; i < 2; i++) {
        f64Mul(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number);
        VR_U32[i * 2] = F64_OUT[0] as number;
        VR_U32[i * 2 + 1] = F64_OUT[1] as number;
      }
      return 0;
    case 243:
      for (let i = 0; i < 2; i++) {
        f64Div(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number);
        VR_U32[i * 2] = F64_OUT[0] as number;
        VR_U32[i * 2 + 1] = F64_OUT[1] as number;
      }
      return 0;
    case 244:
      for (let i = 0; i < 2; i++) {
        f64Min(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number);
        VR_U32[i * 2] = F64_OUT[0] as number;
        VR_U32[i * 2 + 1] = F64_OUT[1] as number;
      }
      return 0;
    case 245:
      for (let i = 0; i < 2; i++) {
        f64Max(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number);
        VR_U32[i * 2] = F64_OUT[0] as number;
        VR_U32[i * 2 + 1] = F64_OUT[1] as number;
      }
      return 0;
    case 246:
      for (let i = 0; i < 2; i++) {
        f64Pmin(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number);
        VR_U32[i * 2] = F64_OUT[0] as number;
        VR_U32[i * 2 + 1] = F64_OUT[1] as number;
      }
      return 0;
    case 247:
      for (let i = 0; i < 2; i++) {
        f64Pmax(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number);
        VR_U32[i * 2] = F64_OUT[0] as number;
        VR_U32[i * 2 + 1] = F64_OUT[1] as number;
      }
      return 0;

    // 248..255: SIMD integer <-> float conversions
    case 248:
      for (let i = 0; i < 4; i++) VR_U32[i] = i32TruncSatF32S(VA_U32[i] as number);
      return 0;
    case 249:
      for (let i = 0; i < 4; i++) VR_U32[i] = i32TruncSatF32U(VA_U32[i] as number);
      return 0;
    case 250:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32ConvertI32S(VA_I32[i] as number);
      return 0;
    case 251:
      for (let i = 0; i < 4; i++) VR_U32[i] = f32ConvertI32U(VA_U32[i] as number);
      return 0;
    case 252:
      VR_U32[0] = i32TruncSatF64S(VA_U32[0] as number, VA_U32[1] as number);
      VR_U32[1] = i32TruncSatF64S(VA_U32[2] as number, VA_U32[3] as number);
      VR_U32[2] = 0;
      VR_U32[3] = 0;
      return 0;
    case 253:
      VR_U32[0] = i32TruncSatF64U(VA_U32[0] as number, VA_U32[1] as number);
      VR_U32[1] = i32TruncSatF64U(VA_U32[2] as number, VA_U32[3] as number);
      VR_U32[2] = 0;
      VR_U32[3] = 0;
      return 0;
    case 254:
      f64ConvertI32S(VA_I32[0] as number);
      VR_U32[0] = F64_OUT[0] as number;
      VR_U32[1] = F64_OUT[1] as number;
      f64ConvertI32S(VA_I32[1] as number);
      VR_U32[2] = F64_OUT[0] as number;
      VR_U32[3] = F64_OUT[1] as number;
      return 0;
    case 255:
      f64ConvertI32U(VA_U32[0] as number);
      VR_U32[0] = F64_OUT[0] as number;
      VR_U32[1] = F64_OUT[1] as number;
      f64ConvertI32U(VA_U32[1] as number);
      VR_U32[2] = F64_OUT[0] as number;
      VR_U32[3] = F64_OUT[1] as number;
      return 0;

    // Opt-in Relaxed SIMD (W3C WebAssembly Core 3.0, 11 Dec 2026 CRD, 0xfd 0x100..0x113)
    case 0x100: { // i8x16.relaxed_swizzle
      for (let i = 0; i < 16; i++) {
        const idx = VB_U8[i] as number;
        if (idx < 16) {
          VR_U8[i] = VA_U8[idx] as number;
        } else if (idx >= 128) {
          VR_U8[i] = 0;
        } else {
          VR_U8[i] = relaxedMode.rSwizzle === 0 ? 0 : (VA_U8[idx & 15] as number);
        }
      }
      return 0;
    }
    case 0x101: { // i32x4.relaxed_trunc_f32x4_s
      for (let i = 0; i < 4; i++) {
        const bits = VA_U32[i] as number;
        const f = VA_F32[i] as number;
        if (relaxedMode.rTrunc === 1 && (Number.isNaN(f) || f < -2147483648 || f >= 2147483648)) {
          VR_U32[i] = 0x80000000;
        } else {
          VR_U32[i] = i32TruncSatF32S(bits);
        }
      }
      return 0;
    }
    case 0x102: { // i32x4.relaxed_trunc_f32x4_u
      for (let i = 0; i < 4; i++) {
        const bits = VA_U32[i] as number;
        const f = VA_F32[i] as number;
        if (relaxedMode.rTrunc === 1 && (Number.isNaN(f) || f <= -1 || f >= 4294967296)) {
          VR_U32[i] = 0xffffffff;
        } else {
          VR_U32[i] = i32TruncSatF32U(bits);
        }
      }
      return 0;
    }
    case 0x103: { // i32x4.relaxed_trunc_f64x2_s_zero
      for (let i = 0; i < 2; i++) {
        const f = VA_F64[i] as number;
        if (relaxedMode.rTrunc === 1 && (Number.isNaN(f) || f < -2147483648 || f >= 2147483648)) {
          VR_U32[i] = 0x80000000;
        } else {
          VR_U32[i] = i32TruncSatF64S(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number);
        }
      }
      VR_U32[2] = 0;
      VR_U32[3] = 0;
      return 0;
    }
    case 0x104: { // i32x4.relaxed_trunc_f64x2_u_zero
      for (let i = 0; i < 2; i++) {
        const f = VA_F64[i] as number;
        if (relaxedMode.rTrunc === 1 && (Number.isNaN(f) || f <= -1 || f >= 4294967296)) {
          VR_U32[i] = 0xffffffff;
        } else {
          VR_U32[i] = i32TruncSatF64U(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number);
        }
      }
      VR_U32[2] = 0;
      VR_U32[3] = 0;
      return 0;
    }
    case 0x105: { // f32x4.relaxed_madd: a * b + c
      for (let i = 0; i < 4; i++) {
        if (relaxedMode.rFmadd === "fused") {
          const r = Math.fround((VA_F32[i] as number) * (VB_F32[i] as number) + (VC_F32[i] as number));
          VR_F32[i] = r;
          if (Number.isNaN(r)) VR_U32[i] = 0x7fc00000;
        } else {
          VR_U32[i] = f32Add(f32Mul(VA_U32[i] as number, VB_U32[i] as number), VC_U32[i] as number);
        }
      }
      return 0;
    }
    case 0x106: { // f32x4.relaxed_nmadd: -(a * b) + c
      for (let i = 0; i < 4; i++) {
        if (relaxedMode.rFmadd === "fused") {
          const r = Math.fround(-((VA_F32[i] as number) * (VB_F32[i] as number)) + (VC_F32[i] as number));
          VR_F32[i] = r;
          if (Number.isNaN(r)) VR_U32[i] = 0x7fc00000;
        } else {
          VR_U32[i] = f32Add(f32Neg(f32Mul(VA_U32[i] as number, VB_U32[i] as number)), VC_U32[i] as number);
        }
      }
      return 0;
    }
    case 0x107: { // f64x2.relaxed_madd: a * b + c
      for (let i = 0; i < 2; i++) {
        const aLo = VA_U32[i * 2] as number;
        const aHi = VA_U32[i * 2 + 1] as number;
        const bLo = VB_U32[i * 2] as number;
        const bHi = VB_U32[i * 2 + 1] as number;
        const cLo = VC_U32[i * 2] as number;
        const cHi = VC_U32[i * 2 + 1] as number;
        f64Mul(aLo, aHi, bLo, bHi);
        const pLo = F64_OUT[0] as number;
        const pHi = F64_OUT[1] as number;
        f64Add(pLo, pHi, cLo, cHi);
        VR_U32[i * 2] = F64_OUT[0] as number;
        VR_U32[i * 2 + 1] = F64_OUT[1] as number;
      }
      return 0;
    }
    case 0x108: { // f64x2.relaxed_nmadd: -(a * b) + c
      for (let i = 0; i < 2; i++) {
        const aLo = VA_U32[i * 2] as number;
        const aHi = VA_U32[i * 2 + 1] as number;
        const bLo = VB_U32[i * 2] as number;
        const bHi = VB_U32[i * 2 + 1] as number;
        const cLo = VC_U32[i * 2] as number;
        const cHi = VC_U32[i * 2 + 1] as number;
        f64Mul(aLo, aHi, bLo, bHi);
        f64Neg(F64_OUT[0] as number, F64_OUT[1] as number);
        const pLo = F64_OUT[0] as number;
        const pHi = F64_OUT[1] as number;
        f64Add(pLo, pHi, cLo, cHi);
        VR_U32[i * 2] = F64_OUT[0] as number;
        VR_U32[i * 2 + 1] = F64_OUT[1] as number;
      }
      return 0;
    }
    case 0x109: { // i8x16.relaxed_laneselect
      for (let i = 0; i < 16; i++) {
        const a = VA_U8[i] as number;
        const b = VB_U8[i] as number;
        const m = VC_U8[i] as number;
        VR_U8[i] = relaxedMode.rLaneselect === 0 ? ((a & m) | (b & (~m & 0xff))) : ((m & 0x80) !== 0 ? a : b);
      }
      return 0;
    }
    case 0x10a: { // i16x8.relaxed_laneselect
      for (let i = 0; i < 8; i++) {
        const a = VA_U16[i] as number;
        const b = VB_U16[i] as number;
        const m = VC_U16[i] as number;
        VR_U16[i] = relaxedMode.rLaneselect === 0 ? ((a & m) | (b & (~m & 0xffff))) : ((m & 0x8000) !== 0 ? a : b);
      }
      return 0;
    }
    case 0x10b: { // i32x4.relaxed_laneselect
      for (let i = 0; i < 4; i++) {
        const a = VA_U32[i] as number;
        const b = VB_U32[i] as number;
        const m = VC_U32[i] as number;
        VR_U32[i] = relaxedMode.rLaneselect === 0 ? (((a & m) | (b & ~m)) >>> 0) : ((m & 0x80000000) !== 0 ? a : b);
      }
      return 0;
    }
    case 0x10c: { // i64x2.relaxed_laneselect
      for (let i = 0; i < 2; i++) {
        const aLo = VA_U32[i * 2] as number;
        const aHi = VA_U32[i * 2 + 1] as number;
        const bLo = VB_U32[i * 2] as number;
        const bHi = VB_U32[i * 2 + 1] as number;
        const mLo = VC_U32[i * 2] as number;
        const mHi = VC_U32[i * 2 + 1] as number;
        if (relaxedMode.rLaneselect === 0) {
          VR_U32[i * 2] = ((aLo & mLo) | (bLo & ~mLo)) >>> 0;
          VR_U32[i * 2 + 1] = ((aHi & mHi) | (bHi & ~mHi)) >>> 0;
        } else if ((mHi & 0x80000000) !== 0) {
          VR_U32[i * 2] = aLo;
          VR_U32[i * 2 + 1] = aHi;
        } else {
          VR_U32[i * 2] = bLo;
          VR_U32[i * 2 + 1] = bHi;
        }
      }
      return 0;
    }
    case 0x10d: { // f32x4.relaxed_min
      for (let i = 0; i < 4; i++) {
        VR_U32[i] = relaxedMode.rFminmax === 0
          ? f32Pmin(VA_U32[i] as number, VB_U32[i] as number)
          : f32Min(VA_U32[i] as number, VB_U32[i] as number);
      }
      return 0;
    }
    case 0x10e: { // f32x4.relaxed_max
      for (let i = 0; i < 4; i++) {
        VR_U32[i] = relaxedMode.rFminmax === 0
          ? f32Pmax(VA_U32[i] as number, VB_U32[i] as number)
          : f32Max(VA_U32[i] as number, VB_U32[i] as number);
      }
      return 0;
    }
    case 0x10f: { // f64x2.relaxed_min
      for (let i = 0; i < 2; i++) {
        if (relaxedMode.rFminmax === 0) {
          f64Pmin(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number);
        } else {
          f64Min(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number);
        }
        VR_U32[i * 2] = F64_OUT[0] as number;
        VR_U32[i * 2 + 1] = F64_OUT[1] as number;
      }
      return 0;
    }
    case 0x110: { // f64x2.relaxed_max
      for (let i = 0; i < 2; i++) {
        if (relaxedMode.rFminmax === 0) {
          f64Pmax(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number);
        } else {
          f64Max(VA_U32[i * 2] as number, VA_U32[i * 2 + 1] as number, VB_U32[i * 2] as number, VB_U32[i * 2 + 1] as number);
        }
        VR_U32[i * 2] = F64_OUT[0] as number;
        VR_U32[i * 2 + 1] = F64_OUT[1] as number;
      }
      return 0;
    }
    case 0x111: { // i16x8.relaxed_q15mulr_s
      for (let i = 0; i < 8; i++) {
        const a = VA_I16[i] as number;
        const b = VB_I16[i] as number;
        if (a === -32768 && b === -32768) {
          VR_I16[i] = relaxedMode.rQ15 === 0 ? 32767 : -32768;
        } else {
          VR_I16[i] = (a * b + 16384) >> 15;
        }
      }
      return 0;
    }
    case 0x112: { // i16x8.relaxed_dot_i8x16_i7x16_s (W3C Core 3.0 §4.3.6.8)
      for (let i = 0; i < 8; i++) {
        const a0 = VA_I8[i * 2] as number;
        const a1 = VA_I8[i * 2 + 1] as number;
        const b0 = relaxedMode.rIdot === 0 ? (VB_U8[i * 2] as number) : (VB_I8[i * 2] as number);
        const b1 = relaxedMode.rIdot === 0 ? (VB_U8[i * 2 + 1] as number) : (VB_I8[i * 2 + 1] as number);
        VR_I16[i] = satI16(a0 * b0 + a1 * b1);
      }
      return 0;
    }
    case 0x113: { // i32x4.relaxed_dot_i8x16_i7x16_add_s (W3C Core 3.0 §4.3.6.9, post-spec#2311)
      for (let i = 0; i < 4; i++) {
        const k = i * 4;
        const a0 = VA_I8[k] as number;
        const a1 = VA_I8[k + 1] as number;
        const a2 = VA_I8[k + 2] as number;
        const a3 = VA_I8[k + 3] as number;
        const b0 = relaxedMode.rIdot === 0 ? (VB_U8[k] as number) : (VB_I8[k] as number);
        const b1 = relaxedMode.rIdot === 0 ? (VB_U8[k + 1] as number) : (VB_I8[k + 1] as number);
        const b2 = relaxedMode.rIdot === 0 ? (VB_U8[k + 2] as number) : (VB_I8[k + 2] as number);
        const b3 = relaxedMode.rIdot === 0 ? (VB_U8[k + 3] as number) : (VB_I8[k + 3] as number);
        let p0 = a0 * b0 + a1 * b1;
        let p1 = a2 * b2 + a3 * b3;
        if (relaxedMode.rIdotAdd === 1) {
          p0 = satI16(p0);
          p1 = satI16(p1);
        }
        VR_I32[i] = ((VC_I32[i] as number) + p0 + p1) | 0;
      }
      return 0;
    }

    default:
      return -1;
  }
}

/**
 * Arity classification for `0xFD` sub-opcodes dispatched by `execSimdCoreOp`.
 * Returns:
 * - `1`: unary `(v128) -> v128` or `(v128) -> i32`
 * - `2`: binary `(v128, v128) -> v128`
 * - `3`: shift `(v128, i32) -> v128`
 * - `4`: ternary `(v128, v128, v128) -> v128` (`v128.bitselect`)
 */
export function simdCoreArity(subOp: number): number {
  if (subOp === 82 || (subOp >= 0x105 && subOp <= 0x10c) || subOp === 0x113) return 4;
  if (subOp >= 0x101 && subOp <= 0x104) return 1;
  if (subOp === 0x100 || (subOp >= 0x10d && subOp <= 0x112)) return 2;
  if (
    subOp === 107 ||
    subOp === 108 ||
    subOp === 109 ||
    subOp === 139 ||
    subOp === 140 ||
    subOp === 141 ||
    subOp === 171 ||
    subOp === 172 ||
    subOp === 173 ||
    subOp === 203 ||
    subOp === 204 ||
    subOp === 205
  ) {
    return 3;
  }
  if (
    subOp === 77 ||
    subOp === 83 ||
    subOp === 94 ||
    subOp === 95 ||
    subOp === 96 ||
    subOp === 97 ||
    subOp === 98 ||
    subOp === 99 ||
    subOp === 100 ||
    subOp === 103 ||
    subOp === 104 ||
    subOp === 105 ||
    subOp === 106 ||
    subOp === 116 ||
    subOp === 117 ||
    subOp === 122 ||
    subOp === 124 ||
    subOp === 125 ||
    subOp === 126 ||
    subOp === 127 ||
    subOp === 128 ||
    subOp === 129 ||
    subOp === 131 ||
    subOp === 132 ||
    subOp === 135 ||
    subOp === 136 ||
    subOp === 137 ||
    subOp === 138 ||
    subOp === 148 ||
    subOp === 160 ||
    subOp === 161 ||
    subOp === 163 ||
    subOp === 164 ||
    subOp === 167 ||
    subOp === 168 ||
    subOp === 169 ||
    subOp === 170 ||
    subOp === 192 ||
    subOp === 193 ||
    subOp === 195 ||
    subOp === 196 ||
    subOp === 199 ||
    subOp === 200 ||
    subOp === 201 ||
    subOp === 202 ||
    subOp === 224 ||
    subOp === 225 ||
    subOp === 227 ||
    subOp === 236 ||
    subOp === 237 ||
    subOp === 239 ||
    (subOp >= 248 && subOp <= 255)
  ) {
    return 1;
  }
  return 2;
}
