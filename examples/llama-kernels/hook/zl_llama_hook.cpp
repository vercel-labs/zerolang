#include "zl_llama_kernels.h"
#include "ggml-backend-impl.h"
#include "ggml-common.h"
#include "ggml-cpu-impl.h"
#include "ggml-cpu.h"
#include "ggml-quants.h"
#include "quants.h"
#include "traits.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <immintrin.h>
#include <thread>
#include <vector>

extern "C" ggml_backend_buffer_type_t ggml_backend_cpu_zl_repack16_buffer_type(void);

namespace {

__attribute__((noinline, target("no-avx,no-avx2,no-avx512f")))
static bool zl_cpu_supports_avx512vnni() {
#if defined(__x86_64__)
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    __asm__ __volatile__("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(0), "c"(0));
    if (eax < 7) return false;
    __asm__ __volatile__("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(1), "c"(0));
    if (((ecx & (1u << 27)) == 0) || ((ecx & (1u << 28)) == 0) || ((ecx & (1u << 29)) == 0) || ((ecx & (1u << 12)) == 0)) return false;
    unsigned int xcr0_lo = 0, xcr0_hi = 0;
    __asm__ __volatile__("xgetbv" : "=a"(xcr0_lo), "=d"(xcr0_hi) : "c"(0));
    if ((xcr0_lo & 0xE6u) != 0xE6u) return false;
    __asm__ __volatile__("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(7), "c"(0));
    return ((ebx & (1u << 5)) != 0) && ((ebx & (1u << 16)) != 0) && ((ebx & (1u << 17)) != 0) &&
           ((ebx & (1u << 28)) != 0) && ((ebx & (1u << 30)) != 0) && ((ebx & (1u << 31)) != 0) &&
           ((ecx & (1u << 11)) != 0);
#else
    return false;
#endif
}

static bool zl_kernels_enabled() {
    static const bool enabled = []() -> bool {
        const char * v = std::getenv("ZL_LLAMA_KERNELS");
        if (v && std::strcmp(v, "0") == 0) return false;
        return zl_cpu_supports_avx512vnni();
    }();
    return enabled;
}

static bool zl_trace_enabled() {
    static const bool tr = []() {
        const char * v = std::getenv("ZL_LLAMA_TRACE");
        return v && std::strcmp(v, "1") == 0;
    }();
    return tr;
}

static zl_gemv_q4_0_repack16x2_fn zl_get_q4_0_hex_fn() {
    static const zl_gemv_q4_0_repack16x2_fn fn = reinterpret_cast<zl_gemv_q4_0_repack16x2_fn>(
        zl_load_verified_hex_wx("ZL_Q4_0_HEX", "q4_0_repack16x2_avx512vnni.hex", 517, ZL_Q4_0_EXPECTED_SHA256));
    return fn;
}

static zl_gemv_q8_0_repack16x2_fn zl_get_q8_0_hex_fn() {
    static const zl_gemv_q8_0_repack16x2_fn fn = reinterpret_cast<zl_gemv_q8_0_repack16x2_fn>(
        zl_load_verified_hex_wx("ZL_Q8_0_HEX", "q8_0_repack16x2_avx512vnni.hex", 434, ZL_Q8_0_EXPECTED_SHA256));
    return fn;
}

struct zl_trace_t {
    std::atomic<uint64_t> q4_0_hex_tiles{0};
    std::atomic<uint64_t> q8_0_hex_tiles{0};
    std::atomic<uint64_t> prefill_calls{0};
    ~zl_trace_t() {
        if (!zl_trace_enabled()) return;
        uint64_t tot = q4_0_hex_tiles + q8_0_hex_tiles + prefill_calls;
        if (tot > 0) {
            std::fprintf(stderr,
                "[ZL_LLAMA_TRACE] q4_0_hex_tiles=%llu q8_0_hex_tiles=%llu prefill_calls=%llu\n",
                (unsigned long long)q4_0_hex_tiles.load(),
                (unsigned long long)q8_0_hex_tiles.load(),
                (unsigned long long)prefill_calls.load());
        }
    }
};

static zl_trace_t g_trace;

static bool zl_tensor_supported(const struct ggml_tensor * t) {
    if (!t || !ggml_is_contiguous(t)) return false;
    if (t->ne[2] != 1 || t->ne[3] != 1) return false;
    if (t->ne[1] <= 0 || (t->ne[1] % 16) != 0) return false;
    if (t->type == GGML_TYPE_Q4_0 || t->type == GGML_TYPE_Q8_0) {
        return t->ne[0] > 0 && (t->ne[0] % 32) == 0 && (t->ne[0] / 32) <= 4096;
    }
    return false;
}

static inline void zl_quantize_q8_0_row(const float * __restrict x, zl_act_q8_0_40_t * __restrict out,
                                        uint64_t b0, uint64_t b1, int32_t bias_mul) {
    block_q8_0 tmp[64];
    uint64_t b = b0;
    while (b < b1) {
        const uint64_t n = std::min<uint64_t>(64, b1 - b);
        quantize_row_q8_0(x + b * 32, tmp, (int64_t)(n * 32));
        for (uint64_t i = 0; i < n; ++i) {
            out[b + i].dy = ggml_fp16_to_fp32(tmp[i].d);
            std::memcpy(out[b + i].y32, tmp[i].qs, 32);
            int32_t sum_y = 0;
            for (int j = 0; j < 32; ++j) sum_y += tmp[i].qs[j];
            out[b + i].bias_sum_y = bias_mul * sum_y;
        }
        b += n;
    }
}

static void zl_get_row_from_repack16(const struct ggml_tensor * src0, int64_t row_idx, float * dst_row) {
    const int64_t g = row_idx / 16;
    const int64_t r = row_idx % 16;
    const uint64_t nb = (uint64_t)(src0->ne[0] / 32);
    if (src0->type == GGML_TYPE_Q8_0) {
        const auto * W = reinterpret_cast<const zl_block_q8_0x16_u8_t *>(src0->data) + (size_t)g * nb;
        for (uint64_t b = 0; b < nb; ++b) {
            const float d = ggml_fp16_to_fp32(W[b].d[r]);
            for (int c = 0; c < 8; ++c) {
                for (int k = 0; k < 4; ++k) {
                    const int8_t q = (int8_t)(W[b].qs_u8[c * 64 + r * 4 + k] ^ 0x80u);
                    dst_row[b * 32 + c * 4 + k] = d * (float)q;
                }
            }
        }
    } else if (src0->type == GGML_TYPE_Q4_0) {
        const auto * W = reinterpret_cast<const zl_block_q4_0x16_u4_t *>(src0->data) + (size_t)g * nb;
        for (uint64_t b = 0; b < nb; ++b) {
            const float d = ggml_fp16_to_fp32(W[b].d[r]);
            for (int c = 0; c < 4; ++c) {
                for (int k = 0; k < 4; ++k) {
                    const uint8_t byte = W[b].qs[c * 64 + r * 4 + k];
                    dst_row[b * 32 + c * 4 + k]      = d * (float)((int)(byte & 0x0Fu) - 8);
                    dst_row[b * 32 + 16 + c * 4 + k] = d * (float)((int)(byte >> 4) - 8);
                }
            }
        }
    }
}

__attribute__((noinline, target("avx512f,avx512bw,avx512dq,avx512vl,avx512vnni,f16c,fma")))
static void zl_gemm_q4_0_repack16x4c(
    const zl_block_q4_0x16_u4_t * __restrict W0,
    const zl_act_q8_0_40_t * __restrict A0, const zl_act_q8_0_40_t * __restrict A1,
    const zl_act_q8_0_40_t * __restrict A2, const zl_act_q8_0_40_t * __restrict A3,
    float * __restrict out0, float * __restrict out1, float * __restrict out2, float * __restrict out3,
    uint64_t nb)
{
    const __m512i mask0f = _mm512_set1_epi32(0x0F0F0F0F);
    __m512 acc0 = _mm512_setzero_ps(), acc1 = _mm512_setzero_ps();
    __m512 acc2 = _mm512_setzero_ps(), acc3 = _mm512_setzero_ps();
    for (uint64_t b = 0; b < nb; ++b) {
        const __m512 dw = _mm512_cvtph_ps(_mm256_loadu_si256((const __m256i *)W0[b].d));
        __m512i i0 = _mm512_set1_epi32(A0[b].bias_sum_y);
        __m512i i1 = _mm512_set1_epi32(A1[b].bias_sum_y);
        __m512i i2 = _mm512_set1_epi32(A2[b].bias_sum_y);
        __m512i i3 = _mm512_set1_epi32(A3[b].bias_sum_y);
        for (int c = 0; c < 4; ++c) {
            const __m512i r = _mm512_loadu_si512((const void *)(W0[b].qs + c * 64));
            const __m512i lo = _mm512_and_si512(r, mask0f);
            const __m512i hi = _mm512_and_si512(_mm512_srli_epi16(r, 4), mask0f);
            i0 = _mm512_dpbusd_epi32(i0, lo, _mm512_set1_epi32(A0[b].y32[c]));
            i0 = _mm512_dpbusd_epi32(i0, hi, _mm512_set1_epi32(A0[b].y32[c + 4]));
            i1 = _mm512_dpbusd_epi32(i1, lo, _mm512_set1_epi32(A1[b].y32[c]));
            i1 = _mm512_dpbusd_epi32(i1, hi, _mm512_set1_epi32(A1[b].y32[c + 4]));
            i2 = _mm512_dpbusd_epi32(i2, lo, _mm512_set1_epi32(A2[b].y32[c]));
            i2 = _mm512_dpbusd_epi32(i2, hi, _mm512_set1_epi32(A2[b].y32[c + 4]));
            i3 = _mm512_dpbusd_epi32(i3, lo, _mm512_set1_epi32(A3[b].y32[c]));
            i3 = _mm512_dpbusd_epi32(i3, hi, _mm512_set1_epi32(A3[b].y32[c + 4]));
        }
        acc0 = _mm512_fmadd_ps(_mm512_cvtepi32_ps(i0), _mm512_mul_ps(dw, _mm512_set1_ps(A0[b].dy)), acc0);
        acc1 = _mm512_fmadd_ps(_mm512_cvtepi32_ps(i1), _mm512_mul_ps(dw, _mm512_set1_ps(A1[b].dy)), acc1);
        acc2 = _mm512_fmadd_ps(_mm512_cvtepi32_ps(i2), _mm512_mul_ps(dw, _mm512_set1_ps(A2[b].dy)), acc2);
        acc3 = _mm512_fmadd_ps(_mm512_cvtepi32_ps(i3), _mm512_mul_ps(dw, _mm512_set1_ps(A3[b].dy)), acc3);
    }
    _mm512_storeu_ps(out0, acc0); _mm512_storeu_ps(out1, acc1);
    _mm512_storeu_ps(out2, acc2); _mm512_storeu_ps(out3, acc3);
}

__attribute__((noinline, target("avx512f,avx512bw,avx512dq,avx512vl,avx512vnni,f16c,fma")))
static void zl_gemm_q8_0_repack16x4c(
    const zl_block_q8_0x16_u8_t * __restrict W0,
    const zl_act_q8_0_40_t * __restrict A0, const zl_act_q8_0_40_t * __restrict A1,
    const zl_act_q8_0_40_t * __restrict A2, const zl_act_q8_0_40_t * __restrict A3,
    float * __restrict out0, float * __restrict out1, float * __restrict out2, float * __restrict out3,
    uint64_t nb)
{
    __m512 acc0 = _mm512_setzero_ps(), acc1 = _mm512_setzero_ps();
    __m512 acc2 = _mm512_setzero_ps(), acc3 = _mm512_setzero_ps();
    for (uint64_t b = 0; b < nb; ++b) {
        const __m512 dw = _mm512_cvtph_ps(_mm256_loadu_si256((const __m256i *)W0[b].d));
        __m512i i0 = _mm512_set1_epi32(A0[b].bias_sum_y);
        __m512i i1 = _mm512_set1_epi32(A1[b].bias_sum_y);
        __m512i i2 = _mm512_set1_epi32(A2[b].bias_sum_y);
        __m512i i3 = _mm512_set1_epi32(A3[b].bias_sum_y);
        for (int c = 0; c < 8; ++c) {
            const __m512i w = _mm512_loadu_si512((const void *)(W0[b].qs_u8 + c * 64));
            i0 = _mm512_dpbusd_epi32(i0, w, _mm512_set1_epi32(A0[b].y32[c]));
            i1 = _mm512_dpbusd_epi32(i1, w, _mm512_set1_epi32(A1[b].y32[c]));
            i2 = _mm512_dpbusd_epi32(i2, w, _mm512_set1_epi32(A2[b].y32[c]));
            i3 = _mm512_dpbusd_epi32(i3, w, _mm512_set1_epi32(A3[b].y32[c]));
        }
        acc0 = _mm512_fmadd_ps(_mm512_cvtepi32_ps(i0), _mm512_mul_ps(dw, _mm512_set1_ps(A0[b].dy)), acc0);
        acc1 = _mm512_fmadd_ps(_mm512_cvtepi32_ps(i1), _mm512_mul_ps(dw, _mm512_set1_ps(A1[b].dy)), acc1);
        acc2 = _mm512_fmadd_ps(_mm512_cvtepi32_ps(i2), _mm512_mul_ps(dw, _mm512_set1_ps(A2[b].dy)), acc2);
        acc3 = _mm512_fmadd_ps(_mm512_cvtepi32_ps(i3), _mm512_mul_ps(dw, _mm512_set1_ps(A3[b].dy)), acc3);
    }
    _mm512_storeu_ps(out0, acc0); _mm512_storeu_ps(out1, acc1);
    _mm512_storeu_ps(out2, acc2); _mm512_storeu_ps(out3, acc3);
}

class zl_tensor_traits : public ggml::cpu::tensor_traits {
public:
    bool work_size(int, const struct ggml_tensor * op, size_t & size) override {
        if (!op || !op->src[0] || !op->src[1]) return false;
        if (op->op == GGML_OP_GET_ROWS) { size = 0; return true; }
        if (op->op != GGML_OP_MUL_MAT) return false;
        const int64_t K = op->src[0]->ne[0];
        const int64_t ncols = op->src[1]->ne[1] * op->src[1]->ne[2] * op->src[1]->ne[3];
        size = (size_t)ncols * (size_t)(K / 32) * sizeof(zl_act_q8_0_40_t) + 128;
        return true;
    }

    bool compute_forward(struct ggml_compute_params * params, struct ggml_tensor * op) override {
        if (!params || !op || !op->src[0] || !op->src[1]) return false;
        const ggml_tensor * src0 = op->src[0];
        const ggml_tensor * src1 = op->src[1];
        if (!zl_tensor_supported(src0)) return false;

        if (op->op == GGML_OP_GET_ROWS) {
            if (src1->type != GGML_TYPE_I32 || op->type != GGML_TYPE_F32) return false;
            if (!ggml_is_contiguous(src1) || !ggml_is_contiguous(op)) return false;
            if (src1->ne[2] != 1 || src1->ne[3] != 1) return false;
            const int64_t nr = src1->ne[0] * src1->ne[1];
            const int ith = params->ith, nth = params->nth;
            const int64_t per = (nr + nth - 1) / nth;
            const int64_t i0 = std::min((int64_t)ith * per, nr);
            const int64_t i1 = std::min(i0 + per, nr);
            const auto * ids = reinterpret_cast<const int32_t *>(src1->data);
            auto * dst = reinterpret_cast<float *>(op->data);
            const size_t row_stride = op->nb[1] / sizeof(float);
            for (int64_t i = i0; i < i1; ++i) {
                const int64_t r = ids[i];
                GGML_ASSERT(r >= 0 && r < src0->ne[1]);
                zl_get_row_from_repack16(src0, r, dst + (size_t)i * row_stride);
            }
            return true;
        }

        if (op->op != GGML_OP_MUL_MAT || src1->type != GGML_TYPE_F32 || op->type != GGML_TYPE_F32) return false;
        if (src1->ne[2] != 1 || src1->ne[3] != 1 || !ggml_is_contiguous(src1) || !ggml_is_contiguous(op)) return false;

        const ggml_type wtype = src0->type;
        const int64_t K = src0->ne[0];
        const int64_t nrows = src0->ne[1];
        const int64_t ncols = src1->ne[1];
        const int ith = params->ith, nth = params->nth;
        const uint64_t nb = (uint64_t)(K / 32);
        const int32_t bias_mul = (wtype == GGML_TYPE_Q4_0) ? -8 : -128;

        const auto * x_f32 = reinterpret_cast<const float *>(src1->data);
        const size_t x_col_stride = src1->nb[1] / sizeof(float);
        auto * A = reinterpret_cast<zl_act_q8_0_40_t *>(params->wdata);

        if (ncols == 1) {
            const uint64_t per_b = (nb + (uint64_t)nth - 1) / (uint64_t)nth;
            const uint64_t b0 = std::min((uint64_t)ith * per_b, nb);
            const uint64_t b1 = std::min(b0 + per_b, nb);
            if (b0 < b1) zl_quantize_q8_0_row(x_f32, A, b0, b1, bias_mul);
        } else {
            const int64_t per_c = (ncols + nth - 1) / nth;
            const int64_t c0 = std::min((int64_t)ith * per_c, ncols);
            const int64_t c1 = std::min(c0 + per_c, ncols);
            for (int64_t c = c0; c < c1; ++c) {
                zl_quantize_q8_0_row(x_f32 + (size_t)c * x_col_stride, A + (size_t)c * nb, 0, nb, bias_mul);
            }
        }
        ggml_barrier(params->threadpool);

        auto * dst = reinterpret_cast<float *>(op->data);
        const size_t dst_col_stride = op->nb[1] / sizeof(float);
        const int64_t ng16 = nrows / 16;

        const unsigned int saved_mxcsr = _mm_getcsr();
        _mm_setcsr((saved_mxcsr & ~0x8040u) & ~0x6000u);

        if (ncols == 1) {
            const int64_t ng32 = ng16 / 2;
            const int64_t g_per_t = (ng32 + nth - 1) / nth;
            const int64_t g0 = std::min((int64_t)ith * g_per_t, ng32);
            const int64_t g1 = std::min(g0 + g_per_t, ng32);
            if (wtype == GGML_TYPE_Q4_0) {
                const auto * W = reinterpret_cast<const zl_block_q4_0x16_u4_t *>(src0->data);
                const auto hex_fn = zl_get_q4_0_hex_fn();
                for (int64_t g = g0; g < g1; ++g) {
                    hex_fn(W + (size_t)(g * 2) * nb, W + (size_t)(g * 2 + 1) * nb, A, dst + g * 32, dst + g * 32 + 16, nb);
                }
                if ((ng16 & 1) && ith == 0) {
                    float scratch[16];
                    const auto * Wt = W + (size_t)(ng16 - 1) * nb;
                    hex_fn(Wt, Wt, A, dst + (ng16 - 1) * 16, scratch, nb);
                }
                if (zl_trace_enabled()) {
                    g_trace.q4_0_hex_tiles.fetch_add((uint64_t)(g1 - g0) + ((ng16 & 1) && ith == 0 ? 1u : 0u), std::memory_order_relaxed);
                }
            } else {
                const auto * W = reinterpret_cast<const zl_block_q8_0x16_u8_t *>(src0->data);
                const auto hex_fn = zl_get_q8_0_hex_fn();
                for (int64_t g = g0; g < g1; ++g) {
                    hex_fn(W + (size_t)(g * 2) * nb, W + (size_t)(g * 2 + 1) * nb, A, dst + g * 32, dst + g * 32 + 16, nb);
                }
                if ((ng16 & 1) && ith == 0) {
                    float scratch[16];
                    const auto * Wt = W + (size_t)(ng16 - 1) * nb;
                    hex_fn(Wt, Wt, A, dst + (ng16 - 1) * 16, scratch, nb);
                }
                if (zl_trace_enabled()) {
                    g_trace.q8_0_hex_tiles.fetch_add((uint64_t)(g1 - g0) + ((ng16 & 1) && ith == 0 ? 1u : 0u), std::memory_order_relaxed);
                }
            }
        } else {
            const int64_t g_per_t = (ng16 + nth - 1) / nth;
            const int64_t g0 = std::min((int64_t)ith * g_per_t, ng16);
            const int64_t g1 = std::min(g0 + g_per_t, ng16);
            for (int64_t g = g0; g < g1; ++g) {
                int64_t c = 0;
                if (wtype == GGML_TYPE_Q4_0) {
                    const auto * Wg = reinterpret_cast<const zl_block_q4_0x16_u4_t *>(src0->data) + (size_t)g * nb;
                    for (; c + 3 < ncols; c += 4) {
                        zl_gemm_q4_0_repack16x4c(Wg, A + (size_t)c * nb, A + (size_t)(c + 1) * nb,
                                                 A + (size_t)(c + 2) * nb, A + (size_t)(c + 3) * nb,
                                                 dst + (size_t)c * dst_col_stride + g * 16,
                                                 dst + (size_t)(c + 1) * dst_col_stride + g * 16,
                                                 dst + (size_t)(c + 2) * dst_col_stride + g * 16,
                                                 dst + (size_t)(c + 3) * dst_col_stride + g * 16, nb);
                    }
                    const auto hex_fn = zl_get_q4_0_hex_fn();
                    float scratch[16];
                    for (; c < ncols; ++c) {
                        hex_fn(Wg, Wg, A + (size_t)c * nb, dst + (size_t)c * dst_col_stride + g * 16, scratch, nb);
                    }
                } else {
                    const auto * Wg = reinterpret_cast<const zl_block_q8_0x16_u8_t *>(src0->data) + (size_t)g * nb;
                    for (; c + 3 < ncols; c += 4) {
                        zl_gemm_q8_0_repack16x4c(Wg, A + (size_t)c * nb, A + (size_t)(c + 1) * nb,
                                                 A + (size_t)(c + 2) * nb, A + (size_t)(c + 3) * nb,
                                                 dst + (size_t)c * dst_col_stride + g * 16,
                                                 dst + (size_t)(c + 1) * dst_col_stride + g * 16,
                                                 dst + (size_t)(c + 2) * dst_col_stride + g * 16,
                                                 dst + (size_t)(c + 3) * dst_col_stride + g * 16, nb);
                    }
                    const auto hex_fn = zl_get_q8_0_hex_fn();
                    float scratch[16];
                    for (; c < ncols; ++c) {
                        hex_fn(Wg, Wg, A + (size_t)c * nb, dst + (size_t)c * dst_col_stride + g * 16, scratch, nb);
                    }
                }
            }
            if (zl_trace_enabled() && ith == 0) {
                g_trace.prefill_calls.fetch_add(1, std::memory_order_relaxed);
            }
        }

        _mm_setcsr(saved_mxcsr);
        return true;
    }
};

static zl_tensor_traits g_traits;

static enum ggml_status zl_init_tensor(ggml_backend_buffer_t buffer, struct ggml_tensor * tensor) {
    tensor->extra = (void *)&g_traits;
    GGML_UNUSED(buffer);
    return GGML_STATUS_SUCCESS;
}

static void zl_repack_q4_0_range(const uint8_t * src, zl_block_q4_0x16_u4_t * dst, int64_t nb, int64_t g0, int64_t g1) {
    const size_t row_bytes = (size_t)nb * 18ULL;
    for (int64_t g = g0; g < g1; ++g) {
        zl_block_q4_0x16_u4_t * out_g = dst + (size_t)g * (size_t)nb;
        const uint8_t * row_base = src + (size_t)(g * 16) * row_bytes;
        for (int64_t b = 0; b < nb; ++b) {
            zl_block_q4_0x16_u4_t * blk = &out_g[b];
            for (int r = 0; r < 16; ++r) {
                const uint8_t * sb = row_base + (size_t)r * row_bytes + (size_t)b * 18ULL;
                std::memcpy(&blk->d[r], sb, 2);
                const uint8_t * qs = sb + 2;
                for (int c = 0; c < 4; ++c) {
                    std::memcpy(&blk->qs[c * 64 + r * 4], qs + c * 4, 4);
                }
            }
        }
    }
}

static void zl_repack_q8_0_range(const uint8_t * src, zl_block_q8_0x16_u8_t * dst, int64_t nb, int64_t g0, int64_t g1) {
    const size_t row_bytes = (size_t)nb * 34ULL;
    for (int64_t g = g0; g < g1; ++g) {
        zl_block_q8_0x16_u8_t * out_g = dst + (size_t)g * (size_t)nb;
        const uint8_t * row_base = src + (size_t)(g * 16) * row_bytes;
        for (int64_t b = 0; b < nb; ++b) {
            zl_block_q8_0x16_u8_t * blk = &out_g[b];
            for (int r = 0; r < 16; ++r) {
                const uint8_t * sb = row_base + (size_t)r * row_bytes + (size_t)b * 34ULL;
                std::memcpy(&blk->d[r], sb, 2);
                const uint8_t * qs = sb + 2;
                for (int c = 0; c < 8; ++c) {
                    uint32_t v;
                    std::memcpy(&v, qs + c * 4, 4);
                    v ^= 0x80808080u;
                    std::memcpy(&blk->qs_u8[c * 64 + r * 4], &v, 4);
                }
            }
        }
    }
}

template <typename Fn>
static void zl_repack_parallel(int64_t ng, Fn fn) {
    unsigned hw = std::thread::hardware_concurrency();
    int nt = (int)std::min<unsigned>(hw ? hw : 4u, 8u);
    if (ng < 32 || nt <= 1) {
        fn(0, ng);
        return;
    }
    std::vector<std::thread> threads;
    threads.reserve((size_t)nt - 1);
    const int64_t chunk = (ng + nt - 1) / nt;
    for (int t = 1; t < nt; ++t) {
        const int64_t g0 = std::min((int64_t)t * chunk, ng);
        const int64_t g1 = std::min(g0 + chunk, ng);
        if (g0 < g1) threads.emplace_back(fn, g0, g1);
    }
    fn(0, std::min(chunk, ng));
    for (auto & th : threads) th.join();
}

static void zl_set_tensor(ggml_backend_buffer_t buffer, struct ggml_tensor * tensor,
                          const void * data, size_t offset, size_t size) {
    GGML_ASSERT(offset == 0);
    GGML_ASSERT(size == ggml_nbytes(tensor));
    const int64_t ng = tensor->ne[1] / 16;
    const int64_t nb = tensor->ne[0] / 32;
    const uint8_t * src = reinterpret_cast<const uint8_t *>(data);
    if (tensor->type == GGML_TYPE_Q4_0) {
        auto * dst = reinterpret_cast<zl_block_q4_0x16_u4_t *>(tensor->data);
        zl_repack_parallel(ng, [=](int64_t g0, int64_t g1) { zl_repack_q4_0_range(src, dst, nb, g0, g1); });
    } else if (tensor->type == GGML_TYPE_Q8_0) {
        auto * dst = reinterpret_cast<zl_block_q8_0x16_u8_t *>(tensor->data);
        zl_repack_parallel(ng, [=](int64_t g0, int64_t g1) { zl_repack_q8_0_range(src, dst, nb, g0, g1); });
    } else {
        std::memcpy(tensor->data, data, size);
    }
    GGML_UNUSED(buffer);
}

static const char * zl_buft_get_name(ggml_backend_buffer_type_t) { return "CPU_ZL_REPACK16"; }
static size_t zl_buft_get_alignment(ggml_backend_buffer_type_t) { return 64; }

static ggml_backend_buffer_t zl_buft_alloc_buffer(ggml_backend_buffer_type_t buft, size_t size) {
    ggml_backend_buffer_t buffer = ggml_backend_buft_alloc_buffer(ggml_backend_cpu_buffer_type(), size);
    if (!buffer) return nullptr;
    buffer->buft              = buft;
    buffer->iface.init_tensor = zl_init_tensor;
    buffer->iface.set_tensor  = zl_set_tensor;
    buffer->iface.get_tensor  = nullptr;
    buffer->iface.cpy_tensor  = nullptr;
    return buffer;
}

class zl_extra_buffer_type : public ggml::cpu::extra_buffer_type {
public:
    bool supports_op(ggml_backend_dev_t, const struct ggml_tensor * op) override {
        if (!zl_kernels_enabled() || !op) return false;
        const ggml_tensor * s0 = op->src[0];
        const ggml_tensor * s1 = op->src[1];
        if (!s0 || !s1 || !s0->buffer) return false;
        if (s0->buffer->buft != ggml_backend_cpu_zl_repack16_buffer_type()) return false;
        if (!zl_tensor_supported(s0)) return false;
        if (s1->buffer && !ggml_backend_buft_is_host(s1->buffer->buft)) return false;
        if (op->op == GGML_OP_MUL_MAT) {
            return s1->type == GGML_TYPE_F32 && op->type == GGML_TYPE_F32 &&
                   s1->ne[2] == 1 && s1->ne[3] == 1 &&
                   ggml_is_contiguous(s1) && ggml_is_contiguous(op);
        }
        if (op->op == GGML_OP_GET_ROWS) {
            return s1->type == GGML_TYPE_I32 && op->type == GGML_TYPE_F32 &&
                   s1->ne[2] == 1 && s1->ne[3] == 1 &&
                   ggml_is_contiguous(s1) && ggml_is_contiguous(op);
        }
        return false;
    }

    ggml::cpu::tensor_traits * get_tensor_traits(const struct ggml_tensor * op) override {
        if (!zl_kernels_enabled() || !op) return nullptr;
        if ((op->op == GGML_OP_MUL_MAT || op->op == GGML_OP_GET_ROWS) && op->src[0] && op->src[0]->buffer &&
            op->src[0]->buffer->buft == ggml_backend_cpu_zl_repack16_buffer_type()) {
            return &g_traits;
        }
        return nullptr;
    }
};

} // namespace

extern "C" ggml_backend_buffer_type_t ggml_backend_cpu_zl_repack16_buffer_type(void) {
    static zl_extra_buffer_type extra;
    static ggml_backend_buffer_type buft = []() {
        ggml_backend_buffer_type b{};
        b.iface.get_name      = zl_buft_get_name;
        b.iface.alloc_buffer  = zl_buft_alloc_buffer;
        b.iface.get_alignment = zl_buft_get_alignment;
        b.device              = ggml_backend_reg_dev_get(ggml_backend_cpu_reg(), 0);
        b.context             = &extra;
        return b;
    }();
    return &buft;
}
