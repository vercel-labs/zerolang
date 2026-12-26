/*
 * Fair Fixed-SIMD128 C reference baselines for bench/wasm-ml-showcase.
 * Compiled on demand at benchmark runtime with:
 *   A-fixed: clang --target=wasm32 -O3 -msimd128 -mbulk-memory -matomics -nostdlib
 *            -Wl,--no-entry,--export-all,--import-memory,--shared-memory,--max-memory=4194304
 *   A-best:  same + -mrelaxed-simd -ffast-math -flto
 *
 * Exports the exact same shared-memory ABI as src/wasm32/ml_kernels.hex.
 */
#include <stdint.h>
#include <wasm_simd128.h>

#define MEM_BYTES 4194304u

int32_t gemv_q4_k_q8_k_range(
    uint32_t qs_base,
    uint32_t q8_ptr,
    uint32_t sc_base,
    uint32_t out_ptr,
    uint32_t r0,
    uint32_t r1,
    uint32_t nsb) {
  if (r0 >= r1 || nsb == 0) return 0;
  if (r1 > 4096u || nsb > 64u) return 1;
  uint32_t row_qs = nsb * 128u;
  uint32_t row_sc = nsb * 8u;
  if (qs_base > MEM_BYTES - r1 * row_qs) return 1;
  if (q8_ptr > MEM_BYTES - nsb * 256u) return 1;
  if (sc_base > MEM_BYTES - r1 * row_sc) return 1;
  if (out_ptr > MEM_BYTES - r1 * 4u) return 1;

  const uint8_t *qs_mem = (const uint8_t *)(uintptr_t)qs_base;
  const int8_t *q8_mem = (const int8_t *)(uintptr_t)q8_ptr;
  const uint8_t *sc_mem = (const uint8_t *)(uintptr_t)sc_base;
  int32_t *out = (int32_t *)(uintptr_t)out_ptr;
  const v128_t vmask = wasm_i8x16_splat(0x0f);

  for (uint32_t r = r0; r < r1; r++) {
    int32_t acc = 0;
    const uint8_t *qp = qs_mem + r * row_qs;
    const int8_t *xp = q8_mem;
    const uint8_t *sp = sc_mem + r * row_sc;
    for (uint32_t sb = 0; sb < nsb; sb++) {
      for (uint32_t c = 0; c < 4u; c++) {
        v128_t q0 = wasm_v128_load(qp);
        v128_t q1 = wasm_v128_load(qp + 16);
        v128_t lo0 = wasm_v128_and(q0, vmask);
        v128_t lo1 = wasm_v128_and(q1, vmask);
        v128_t x0 = wasm_v128_load(xp);
        v128_t x1 = wasm_v128_load(xp + 16);
        v128_t vd = wasm_i32x4_dot_i16x8(wasm_u16x8_extend_low_u8x16(lo0), wasm_i16x8_extend_low_i8x16(x0));
        vd = wasm_i32x4_add(vd, wasm_i32x4_dot_i16x8(wasm_u16x8_extend_high_u8x16(lo0), wasm_i16x8_extend_high_i8x16(x0)));
        vd = wasm_i32x4_add(vd, wasm_i32x4_dot_i16x8(wasm_u16x8_extend_low_u8x16(lo1), wasm_i16x8_extend_low_i8x16(x1)));
        vd = wasm_i32x4_add(vd, wasm_i32x4_dot_i16x8(wasm_u16x8_extend_high_u8x16(lo1), wasm_i16x8_extend_high_i8x16(x1)));
        int32_t dot_lo = wasm_i32x4_extract_lane(vd, 0) + wasm_i32x4_extract_lane(vd, 1) +
                         wasm_i32x4_extract_lane(vd, 2) + wasm_i32x4_extract_lane(vd, 3);
        acc += (int32_t)(sp[0] & 0x3fu) * dot_lo;

        v128_t hi0 = wasm_u8x16_shr(q0, 4);
        v128_t hi1 = wasm_u8x16_shr(q1, 4);
        v128_t x2 = wasm_v128_load(xp + 32);
        v128_t x3 = wasm_v128_load(xp + 48);
        vd = wasm_i32x4_dot_i16x8(wasm_u16x8_extend_low_u8x16(hi0), wasm_i16x8_extend_low_i8x16(x2));
        vd = wasm_i32x4_add(vd, wasm_i32x4_dot_i16x8(wasm_u16x8_extend_high_u8x16(hi0), wasm_i16x8_extend_high_i8x16(x2)));
        vd = wasm_i32x4_add(vd, wasm_i32x4_dot_i16x8(wasm_u16x8_extend_low_u8x16(hi1), wasm_i16x8_extend_low_i8x16(x3)));
        vd = wasm_i32x4_add(vd, wasm_i32x4_dot_i16x8(wasm_u16x8_extend_high_u8x16(hi1), wasm_i16x8_extend_high_i8x16(x3)));
        int32_t dot_hi = wasm_i32x4_extract_lane(vd, 0) + wasm_i32x4_extract_lane(vd, 1) +
                         wasm_i32x4_extract_lane(vd, 2) + wasm_i32x4_extract_lane(vd, 3);
        acc += (int32_t)(sp[1] & 0x3fu) * dot_hi;

        qp += 32;
        xp += 64;
        sp += 2;
      }
    }
    out[r] = acc;
  }
  return 0;
}

int32_t gemv_q4_0_q8_0_range(
    uint32_t w_base,
    uint32_t x_ptr,
    uint32_t out_ptr,
    uint32_t r0,
    uint32_t r1,
    uint32_t nb) {
  if (r0 >= r1 || nb == 0) return 0;
  if (r1 > 4096u || nb > 512u) return 1;
  uint32_t row_w = nb * 16u;
  if (w_base > MEM_BYTES - r1 * row_w) return 1;
  if (x_ptr > MEM_BYTES - nb * 32u) return 1;
  if (out_ptr > MEM_BYTES - r1 * 4u) return 1;

  const uint8_t *w_mem = (const uint8_t *)(uintptr_t)w_base;
  const int8_t *x_mem = (const int8_t *)(uintptr_t)x_ptr;
  int32_t *out = (int32_t *)(uintptr_t)out_ptr;
  const v128_t vm = wasm_i8x16_splat(0x0f);
  const v128_t v8 = wasm_i8x16_splat(8);

  for (uint32_t r = r0; r < r1; r++) {
    v128_t va = wasm_i32x4_const_splat(0);
    const uint8_t *wp = w_mem + r * row_w;
    const int8_t *xp = x_mem;
    for (uint32_t b = 0; b < nb; b++) {
      v128_t w = wasm_v128_load(wp);
      v128_t wl = wasm_i8x16_sub(wasm_v128_and(w, vm), v8);
      v128_t wh = wasm_i8x16_sub(wasm_u8x16_shr(w, 4), v8);
      v128_t xl = wasm_v128_load(xp);
      v128_t xh = wasm_v128_load(xp + 16);
      va = wasm_i32x4_add(va, wasm_i32x4_dot_i16x8(wasm_i16x8_extend_low_i8x16(wl), wasm_i16x8_extend_low_i8x16(xl)));
      va = wasm_i32x4_add(va, wasm_i32x4_dot_i16x8(wasm_i16x8_extend_high_i8x16(wl), wasm_i16x8_extend_high_i8x16(xl)));
      va = wasm_i32x4_add(va, wasm_i32x4_dot_i16x8(wasm_i16x8_extend_low_i8x16(wh), wasm_i16x8_extend_low_i8x16(xh)));
      va = wasm_i32x4_add(va, wasm_i32x4_dot_i16x8(wasm_i16x8_extend_high_i8x16(wh), wasm_i16x8_extend_high_i8x16(xh)));
      wp += 16;
      xp += 32;
    }
    out[r] = wasm_i32x4_extract_lane(va, 0) + wasm_i32x4_extract_lane(va, 1) +
             wasm_i32x4_extract_lane(va, 2) + wasm_i32x4_extract_lane(va, 3);
  }
  return 0;
}

int32_t conv2d_3x3_tile_f32(
    uint32_t src_ptr,
    uint32_t w_ptr,
    uint32_t bias_ptr,
    uint32_t dst_ptr,
    uint32_t cin,
    uint32_t h,
    uint32_t w,
    uint32_t cout,
    uint32_t y0,
    uint32_t y1) {
  if (y0 >= y1 || cin == 0 || cout == 0 || w == 0) return 0;
  if ((cin & 3u) != 0u || cin > 64u || cout > 64u || h > 128u || w > 128u || y1 > h) return 1;
  uint32_t cin_b = cin * 4u;
  uint32_t w_oc_b = 9u * cin_b;
  uint32_t row_b = w * cin_b;
  if (src_ptr > MEM_BYTES - h * row_b) return 1;
  if (w_ptr > MEM_BYTES - cout * w_oc_b) return 1;
  if (bias_ptr > MEM_BYTES - cout * 4u) return 1;
  if (dst_ptr > MEM_BYTES - h * w * cout * 4u) return 1;

  const float *src = (const float *)(uintptr_t)src_ptr;
  const float *wt = (const float *)(uintptr_t)w_ptr;
  const float *bias = (const float *)(uintptr_t)bias_ptr;
  float *dst = (float *)(uintptr_t)dst_ptr;

  for (uint32_t y = y0; y < y1; y++) {
    for (uint32_t x = 0; x < w; x++) {
      for (uint32_t oc = 0; oc < cout; oc++) {
        v128_t vacc = wasm_f32x4_const_splat(0.0f);
        const float *w_oc = wt + oc * 9u * cin;
        for (uint32_t ky = 0; ky < 3u; ky++) {
          uint32_t iy = y + ky - 1u;
          if (iy < h) {
            for (uint32_t kx = 0; kx < 3u; kx++) {
              uint32_t ix = x + kx - 1u;
              if (ix < w) {
                const float *sp = src + (iy * w + ix) * cin;
                const float *wp = w_oc + (ky * 3u + kx) * cin;
                for (uint32_t ic = 0; ic < cin; ic += 4u) {
                  vacc = wasm_f32x4_add(vacc, wasm_f32x4_mul(wasm_v128_load(sp + ic), wasm_v128_load(wp + ic)));
                }
              }
            }
          }
        }
        float s = wasm_f32x4_extract_lane(vacc, 0) + wasm_f32x4_extract_lane(vacc, 1) +
                  wasm_f32x4_extract_lane(vacc, 2) + wasm_f32x4_extract_lane(vacc, 3) + bias[oc];
        dst[(y * w + x) * cout + oc] = s;
      }
    }
  }
  return 0;
}
