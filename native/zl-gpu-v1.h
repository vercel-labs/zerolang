/*
 * Shared zero-dependency C11 `host-abi-gpu-v1` (`ZLGPU1` + additive `ZLGPU2`) atomic
 * command-stream validator, resource manager, deterministic built-in pipeline renderer,
 * and bounded ranged readback engine for all three native OS host templates:
 *   - `native/app-template-linux.c`  (Linux x86-64 ELF64)
 *   - `native/app-template-win32.c`  (Windows x86-64 PE32+)
 *   - `native/app-template-macos.m`  (macOS AArch64 Mach-O)
 *
 * Matches `src/xplat/gpu-v1.ts` (`validateGpuCommandStream` + `GpuNullBackend`) bit-for-bit:
 *   - Atomic whole-stream validation completes BEFORE any state mutation (including OOM rollback).
 *   - Enforces memory, resource, draw, index/vertex/UBO/texture, and backend-scaled pixel-work
 *     quotas fail-closed (`ZLGPU1` keeps its fixed 16M pixel cap and opcodes 1..11 only).
 *   - Refuses `CUSTOM_UNVERIFIED` shaders (`-1` / `-EPERM`) unless `allow_unverified_shaders != 0`.
 *   - Bounded ranged readback copies strictly `min(byte_len, available)` bytes (0 bytes when 0).
 */
#ifndef ZL_GPU_V1_H
#define ZL_GPU_V1_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define ZL_GPU_ERR_OK           0
#define ZL_GPU_ERR_EPERM       (-1)
#define ZL_GPU_ERR_EBADF       (-9)
#define ZL_GPU_ERR_ENOMEM      (-12)
#define ZL_GPU_ERR_EFAULT      (-14)
#define ZL_GPU_ERR_EINVAL      (-22)
#define ZL_GPU_ERR_DEVICE_LOST (-108)

#define ZL_GPU_HDR_BYTES          16U
#define ZL_GPU_INIT_DESC_BYTES    32U
#define ZL_GPU_SUBMIT_RES_BYTES   32U
#define ZL_GPU_DEFAULT_MEM_BUDGET (128ULL * 1024ULL * 1024ULL)
#define ZL_GPU_MAX_STREAM_BYTES   (4ULL * 1024ULL * 1024ULL)
#define ZL_GPU_MAX_CMDS           4096U
#define ZL_GPU_MAX_RESOURCES      1024U
#define ZL_GPU_MAX_TEX_DIM        4096U
#define ZL_GPU_MAX_VERTS          1000000U
#define ZL_GPU_MAX_INSTANCES      65536U
#define ZL_GPU_MAX_DRAWS          1024U
#define ZL_GPU_MAX_SHADER_BYTES   (256U * 1024U)
#define ZL_GPU_MAX_PIXEL_WORK     (16ULL * 1024ULL * 1024ULL)

#define ZL_GPU_BACKEND_NULL         0U
#define ZL_GPU_BACKEND_HARDWARE     1U

#define ZL_GPU_IDX_U16              1U
#define ZL_GPU_IDX_U32              2U

#define ZL_GPU_SAMPLER_LINEAR       (1U << 0)
#define ZL_GPU_SAMPLER_REPEAT       (1U << 1)
#define ZL_GPU_SAMPLER_ALL_MASK     0x3U

#define ZL_GPU_MAX_UBO_SLOTS        8U
#define ZL_GPU_MAX_TEX_SLOTS        8U
#define ZL_GPU_MAX_UBO_BIND_BYTES   (64U * 1024U)
#define ZL_GPU_UBO_OFFSET_ALIGN     16U
#define ZL_GPU_MAX_INDICES_PER_DRAW 1000000U
#define ZL_GPU_MAX_INDICES_SUBMIT   4000000U
#define ZL_GPU_V2_NULL_BASE_PX      (16ULL * 1024ULL * 1024ULL)
#define ZL_GPU_V2_NULL_SCALE        8ULL
#define ZL_GPU_V2_NULL_MAX_PX       (128ULL * 1024ULL * 1024ULL)
#define ZL_GPU_V2_HW_BASE_PX        (256ULL * 1024ULL * 1024ULL)
#define ZL_GPU_V2_HW_SCALE          64ULL
#define ZL_GPU_V2_HW_MAX_PX         (512ULL * 1024ULL * 1024ULL)

#define ZL_GPU_PIPE_BUILTIN       1U
#define ZL_GPU_PIPE_CUSTOM        2U

#define ZL_GPU_BUILTIN_QUAD_2D    1U
#define ZL_GPU_BUILTIN_MESH_3D    2U
#define ZL_GPU_BUILTIN_OCEAN_3D   3U

#define ZL_GPU_FMT_BGRA8_SRGB     1U
#define ZL_GPU_FMT_RGBA8          2U
#define ZL_GPU_FMT_DEPTH32F       3U

#define ZL_GPU_BUF_VERTEX         (1U << 0)
#define ZL_GPU_BUF_INDEX          (1U << 1)
#define ZL_GPU_BUF_UNIFORM        (1U << 2)
#define ZL_GPU_BUF_STORAGE        (1U << 3)
#define ZL_GPU_BUF_READBACK       (1U << 4)
#define ZL_GPU_BUF_ALL_MASK       0x1fU

#define ZL_GPU_CMD_CREATE_BUF     1U
#define ZL_GPU_CMD_UPLOAD_BUF     2U
#define ZL_GPU_CMD_DESTROY_RES    3U
#define ZL_GPU_CMD_CREATE_TEX2D   4U
#define ZL_GPU_CMD_CREATE_SHADER  5U
#define ZL_GPU_CMD_BEGIN_PASS     6U
#define ZL_GPU_CMD_BIND_PIPE      7U
#define ZL_GPU_CMD_BIND_VB        8U
#define ZL_GPU_CMD_DRAW           9U
#define ZL_GPU_CMD_END_PASS       10U
#define ZL_GPU_CMD_PRESENT        11U
#define ZL_GPU_CMD_BIND_IB        12U
#define ZL_GPU_CMD_DRAW_INDEXED   13U
#define ZL_GPU_CMD_BIND_UBO       14U
#define ZL_GPU_CMD_UPLOAD_TEX2D   15U
#define ZL_GPU_CMD_BIND_TEX2D     16U

#define ZL_GPU_RES_NONE           0U
#define ZL_GPU_RES_BUF            1U
#define ZL_GPU_RES_TEX2D          2U
#define ZL_GPU_RES_PIPE           3U

typedef struct {
    uint32_t id;
    uint32_t kind;
    uint32_t byte_size;
    uint32_t usage;
    uint32_t width;
    uint32_t height;
    uint32_t fmt;
    uint8_t *data;
} ZLGpuResource;

typedef struct {
    uint32_t id;
    uint32_t kind;
    uint32_t byte_size;
    uint32_t usage;
    uint32_t width;
    uint32_t height;
    uint32_t fmt;
    uint32_t gen;
    const uint8_t *existing_data;
    int alive;
} ZLGpuShadowRes;

typedef struct {
    int bound;
    uint32_t res_id;
    uint32_t offset;
    uint32_t stride;
} ZLGpuVbBinding;

typedef struct {
    int bound;
    uint32_t res_id;
    uint32_t offset;
    uint32_t fmt;
    uint32_t elem_size;
} ZLGpuIbBinding;

typedef struct {
    int bound;
    uint32_t res_id;
    uint32_t offset;
    uint32_t byte_size;
} ZLGpuUboBinding;

typedef struct {
    int bound;
    uint32_t res_id;
    uint32_t sampler_flags;
} ZLGpuTexBinding;

#define ZL_GPU_IDX_PAGE_SHIFT       10U
#define ZL_GPU_IDX_PAGE_BYTES       1024U
#define ZL_GPU_IDX_PAGE_HT_CAP      16384U
#define ZL_GPU_IDX_PAGE_MAX         8192U

typedef struct {
    uint32_t res_id;
    uint32_t gen;
    uint32_t page_idx;
    uint8_t *data;
} ZLGpuIdxPageSlot;

typedef struct {
    uint32_t command_count;
    uint32_t draw_count;
    uint32_t pass_count;
    uint32_t present_count;
    uint32_t frames_presented;
    uint32_t live_mem_bytes;
    uint32_t total_shader_bytes;
    uint32_t reserved;
} ZLGpuSubmitResult;

typedef struct {
    int active;
    int allow_unverified_shaders;
    uint32_t backend_kind;
    uint64_t max_mem_bytes;
    uint64_t live_mem_bytes;
    uint64_t total_shader_bytes;
    uint32_t frames_presented;
    uint32_t swapchain_w;
    uint32_t swapchain_h;
    uint8_t *swapchain_pixels;
    size_t swapchain_bytes;
    uint32_t res_count;
    ZLGpuResource resources[ZL_GPU_MAX_RESOURCES];
} ZLGpuContext;

static uint16_t zl_gpu_u16le(const uint8_t *p) {
    uint16_t v = 0;
    memcpy(&v, p, 2U);
    return v;
}

static uint32_t zl_gpu_u32le(const uint8_t *p) {
    uint32_t v = 0;
    memcpy(&v, p, 4U);
    return v;
}

static uint64_t zl_gpu_pixel_budget(const ZLGpuContext *ctx, int stream_version, uint64_t max_pass_px) {
    if (stream_version < 2) return ZL_GPU_MAX_PIXEL_WORK;
    uint64_t sw_px = (uint64_t)ctx->swapchain_w * (uint64_t)ctx->swapchain_h;
    uint64_t ref_px = sw_px > max_pass_px ? sw_px : max_pass_px;
    if (ctx->backend_kind == ZL_GPU_BACKEND_HARDWARE) {
        uint64_t scaled = ref_px * ZL_GPU_V2_HW_SCALE;
        if (scaled < ZL_GPU_V2_HW_BASE_PX) scaled = ZL_GPU_V2_HW_BASE_PX;
        if (scaled > ZL_GPU_V2_HW_MAX_PX) scaled = ZL_GPU_V2_HW_MAX_PX;
        return scaled;
    }
    uint64_t scaled = ref_px * ZL_GPU_V2_NULL_SCALE;
    if (scaled < ZL_GPU_V2_NULL_BASE_PX) scaled = ZL_GPU_V2_NULL_BASE_PX;
    if (scaled > ZL_GPU_V2_NULL_MAX_PX) scaled = ZL_GPU_V2_NULL_MAX_PX;
    return scaled;
}

static ZLGpuIdxPageSlot *zl_gpu_idx_page_find(
    ZLGpuIdxPageSlot *ht,
    uint32_t res_id,
    uint32_t gen,
    uint32_t page_idx
) {
    if (!ht) return NULL;
    uint32_t h = (res_id * 2654435761U ^ gen * 2246822519U ^ page_idx * 3266489917U) & (ZL_GPU_IDX_PAGE_HT_CAP - 1U);
    for (uint32_t probe = 0; probe < ZL_GPU_IDX_PAGE_HT_CAP; probe++) {
        ZLGpuIdxPageSlot *slot = &ht[(h + probe) & (ZL_GPU_IDX_PAGE_HT_CAP - 1U)];
        if (!slot->data) return NULL;
        if (slot->res_id == res_id && slot->gen == gen && slot->page_idx == page_idx) return slot;
    }
    return NULL;
}

static int zl_gpu_idx_apply_upload(
    ZLGpuIdxPageSlot **ht_ptr,
    uint32_t *page_count,
    const ZLGpuShadowRes *s,
    const uint8_t *src,
    uint32_t dst_off,
    uint32_t byte_len
) {
    if (!*ht_ptr) {
        *ht_ptr = (ZLGpuIdxPageSlot *)calloc(ZL_GPU_IDX_PAGE_HT_CAP, sizeof(ZLGpuIdxPageSlot));
        if (!*ht_ptr) return ZL_GPU_ERR_ENOMEM;
    }
    ZLGpuIdxPageSlot *ht = *ht_ptr;
    uint64_t cur = (uint64_t)dst_off;
    uint64_t end = (uint64_t)dst_off + (uint64_t)byte_len;
    while (cur < end) {
        uint32_t page_idx = (uint32_t)(cur >> ZL_GPU_IDX_PAGE_SHIFT);
        uint64_t page_start = (uint64_t)page_idx * (uint64_t)ZL_GPU_IDX_PAGE_BYTES;
        uint32_t off_in_page = (uint32_t)(cur - page_start);
        uint64_t rem = end - cur;
        uint32_t avail_page = ZL_GPU_IDX_PAGE_BYTES - off_in_page;
        uint32_t take = rem < (uint64_t)avail_page ? (uint32_t)rem : avail_page;

        uint32_t h = (s->id * 2654435761U ^ s->gen * 2246822519U ^ page_idx * 3266489917U) & (ZL_GPU_IDX_PAGE_HT_CAP - 1U);
        ZLGpuIdxPageSlot *target = NULL;
        for (uint32_t probe = 0; probe < ZL_GPU_IDX_PAGE_HT_CAP; probe++) {
            ZLGpuIdxPageSlot *slot = &ht[(h + probe) & (ZL_GPU_IDX_PAGE_HT_CAP - 1U)];
            if (!slot->data) {
                if (*page_count >= ZL_GPU_IDX_PAGE_MAX) return ZL_GPU_ERR_ENOMEM;
                uint8_t *page_buf = (uint8_t *)calloc(1U, ZL_GPU_IDX_PAGE_BYTES);
                if (!page_buf) return ZL_GPU_ERR_ENOMEM;
                if (s->existing_data && page_start < (uint64_t)s->byte_size) {
                    uint64_t exist_rem = (uint64_t)s->byte_size - page_start;
                    size_t copy_n = exist_rem < (uint64_t)ZL_GPU_IDX_PAGE_BYTES
                        ? (size_t)exist_rem : (size_t)ZL_GPU_IDX_PAGE_BYTES;
                    memcpy(page_buf, s->existing_data + (size_t)page_start, copy_n);
                }
                slot->res_id = s->id;
                slot->gen = s->gen;
                slot->page_idx = page_idx;
                slot->data = page_buf;
                (*page_count)++;
                target = slot;
                break;
            }
            if (slot->res_id == s->id && slot->gen == s->gen && slot->page_idx == page_idx) {
                target = slot;
                break;
            }
        }
        if (!target) return ZL_GPU_ERR_ENOMEM;
        memcpy(target->data + off_in_page, src + (size_t)(cur - (uint64_t)dst_off), (size_t)take);
        cur += (uint64_t)take;
    }
    return ZL_GPU_ERR_OK;
}

static int zl_gpu_validate_indexed_verts(
    ZLGpuIdxPageSlot *ht,
    const uint8_t *existing_data,
    uint32_t res_id,
    uint32_t res_gen,
    uint64_t byte_start,
    uint64_t byte_end,
    uint32_t elem_size,
    uint32_t base_vertex,
    uint32_t min_vb_verts
) {
    uint64_t cur = byte_start;
    while (cur < byte_end) {
        uint32_t page_idx = (uint32_t)(cur >> ZL_GPU_IDX_PAGE_SHIFT);
        uint64_t page_start = (uint64_t)page_idx * (uint64_t)ZL_GPU_IDX_PAGE_BYTES;
        uint32_t off_in_page = (uint32_t)(cur - page_start);
        uint64_t rem = byte_end - cur;
        uint32_t avail_page = ZL_GPU_IDX_PAGE_BYTES - off_in_page;
        size_t take = rem < (uint64_t)avail_page ? (size_t)rem : (size_t)avail_page;

        ZLGpuIdxPageSlot *slot = zl_gpu_idx_page_find(ht, res_id, res_gen, page_idx);
        const uint8_t *slice = NULL;
        if (slot) {
            slice = slot->data + off_in_page;
        } else if (existing_data) {
            slice = existing_data + (size_t)cur;
        }
        if (slice) {
            if (elem_size == 2U) {
                for (size_t o = 0; o < take; o += 2U) {
                    uint32_t idx = (uint32_t)zl_gpu_u16le(slice + o);
                    if ((uint64_t)base_vertex + (uint64_t)idx >= (uint64_t)min_vb_verts) return 0;
                }
            } else {
                for (size_t o = 0; o < take; o += 4U) {
                    uint32_t idx = zl_gpu_u32le(slice + o);
                    if ((uint64_t)base_vertex + (uint64_t)idx >= (uint64_t)min_vb_verts) return 0;
                }
            }
        }
        cur += (uint64_t)take;
    }
    return 1;
}

static int zl_gpu_init(
    ZLGpuContext *ctx,
    uint32_t sw_w,
    uint32_t sw_h,
    uint64_t max_mem_bytes,
    int allow_unverified_shaders
) {
    memset(ctx, 0, sizeof(*ctx));
    if (sw_w == 0 || sw_h == 0) return ZL_GPU_ERR_EINVAL;
    if (sw_w > ZL_GPU_MAX_TEX_DIM) sw_w = ZL_GPU_MAX_TEX_DIM;
    if (sw_h > ZL_GPU_MAX_TEX_DIM) sw_h = ZL_GPU_MAX_TEX_DIM;
    if (max_mem_bytes == 0) max_mem_bytes = ZL_GPU_DEFAULT_MEM_BUDGET;
    if (max_mem_bytes > ZL_GPU_DEFAULT_MEM_BUDGET) return ZL_GPU_ERR_EINVAL;
    uint64_t sw_bytes = (uint64_t)sw_w * (uint64_t)sw_h * 4ULL;
    uint8_t *pix = (uint8_t *)calloc(1U, (size_t)sw_bytes);
    if (!pix) return ZL_GPU_ERR_ENOMEM;
    ctx->active = 1;
    ctx->allow_unverified_shaders = allow_unverified_shaders ? 1 : 0;
    ctx->max_mem_bytes = max_mem_bytes;
    ctx->swapchain_w = sw_w;
    ctx->swapchain_h = sw_h;
    ctx->swapchain_pixels = pix;
    ctx->swapchain_bytes = (size_t)sw_bytes;
    return ZL_GPU_ERR_OK;
}

static void zl_gpu_destroy(ZLGpuContext *ctx) {
    if (!ctx) return;
    for (uint32_t i = 0; i < ZL_GPU_MAX_RESOURCES; i++) {
        if (ctx->resources[i].data) {
            free(ctx->resources[i].data);
            ctx->resources[i].data = NULL;
        }
    }
    if (ctx->swapchain_pixels) {
        free(ctx->swapchain_pixels);
        ctx->swapchain_pixels = NULL;
    }
    memset(ctx, 0, sizeof(*ctx));
}

static ZLGpuShadowRes *zl_gpu_shadow_find(ZLGpuShadowRes *arr, uint32_t cap, uint32_t id) {
    for (uint32_t i = 0; i < cap; i++) {
        if (arr[i].alive && arr[i].id == id) return &arr[i];
    }
    return NULL;
}

static ZLGpuShadowRes *zl_gpu_shadow_alloc(ZLGpuShadowRes *arr, uint32_t cap) {
    for (uint32_t i = 0; i < cap; i++) {
        if (!arr[i].alive) return &arr[i];
    }
    return NULL;
}

static ZLGpuResource *zl_gpu_res_find(ZLGpuContext *ctx, uint32_t id) {
    for (uint32_t i = 0; i < ZL_GPU_MAX_RESOURCES; i++) {
        if (ctx->resources[i].kind != ZL_GPU_RES_NONE && ctx->resources[i].id == id) {
            return &ctx->resources[i];
        }
    }
    return NULL;
}

static ZLGpuResource *zl_gpu_res_alloc(ZLGpuContext *ctx) {
    for (uint32_t i = 0; i < ZL_GPU_MAX_RESOURCES; i++) {
        if (ctx->resources[i].kind == ZL_GPU_RES_NONE) return &ctx->resources[i];
    }
    return NULL;
}

/* Phase 1: strict whole-stream validation with ZERO state mutations. */
static int zl_gpu_validate_stream(
    const ZLGpuContext *ctx,
    const uint8_t *stream,
    size_t stream_len,
    uint32_t *out_cmds,
    uint32_t *out_draws,
    uint32_t *out_passes,
    uint32_t *out_presents,
    uint32_t *out_new_allocs
) {
    if (!ctx || !ctx->active) return ZL_GPU_ERR_EBADF;
    if (stream_len < ZL_GPU_HDR_BYTES || stream_len > ZL_GPU_MAX_STREAM_BYTES) {
        return ZL_GPU_ERR_EINVAL;
    }
    int stream_version = 0;
    if (memcmp(stream, "ZLGPU1\0\0", 8U) == 0) {
        stream_version = 1;
    } else if (memcmp(stream, "ZLGPU2\0\0", 8U) == 0) {
        stream_version = 2;
    } else {
        return ZL_GPU_ERR_EINVAL;
    }
    uint32_t declared_cmds = zl_gpu_u32le(stream + 8U);
    uint32_t declared_body = zl_gpu_u32le(stream + 12U);
    if (declared_cmds > ZL_GPU_MAX_CMDS) return ZL_GPU_ERR_EINVAL;
    if ((uint64_t)ZL_GPU_HDR_BYTES + (uint64_t)declared_body != (uint64_t)stream_len) return ZL_GPU_ERR_EINVAL;

    ZLGpuShadowRes *shadow = (ZLGpuShadowRes *)calloc(ZL_GPU_MAX_RESOURCES, sizeof(ZLGpuShadowRes));
    if (!shadow) return ZL_GPU_ERR_ENOMEM;

    ZLGpuIdxPageSlot *idx_pages = NULL;
    uint32_t idx_page_count = 0;
    uint32_t next_gen = 1U;

    uint32_t live_count = 0;
    for (uint32_t i = 0; i < ZL_GPU_MAX_RESOURCES; i++) {
        if (ctx->resources[i].kind != ZL_GPU_RES_NONE) {
            shadow[live_count].id = ctx->resources[i].id;
            shadow[live_count].kind = ctx->resources[i].kind;
            shadow[live_count].byte_size = ctx->resources[i].byte_size;
            shadow[live_count].usage = ctx->resources[i].usage;
            shadow[live_count].width = ctx->resources[i].width;
            shadow[live_count].height = ctx->resources[i].height;
            shadow[live_count].fmt = ctx->resources[i].fmt;
            shadow[live_count].gen = next_gen++;
            shadow[live_count].existing_data = ctx->resources[i].data;
            shadow[live_count].alive = 1;
            live_count++;
        }
    }

    uint64_t cur_mem = ctx->live_mem_bytes;
    uint64_t avail_prealloc = (ctx->live_mem_bytes <= ctx->max_mem_bytes)
        ? (ctx->max_mem_bytes - ctx->live_mem_bytes) : 0ULL;
    uint64_t submit_alloc_bytes = 0;
    uint64_t pixel_work = 0;
    uint64_t max_pass_px = 0;
    int in_pass = 0;
    uint32_t active_target_id = 0;
    uint32_t pass_w = 0, pass_h = 0;
    uint32_t bound_pipe_kind = 0, bound_pipe_id = 0;
    ZLGpuVbBinding vbs[4];
    ZLGpuIbBinding ib;
    ZLGpuUboBinding ubos[ZL_GPU_MAX_UBO_SLOTS];
    ZLGpuTexBinding texs[ZL_GPU_MAX_TEX_SLOTS];
    memset(vbs, 0, sizeof(vbs));
    memset(&ib, 0, sizeof(ib));
    memset(ubos, 0, sizeof(ubos));
    memset(texs, 0, sizeof(texs));

    uint32_t cmd_idx = 0, draw_count = 0, pass_count = 0, present_count = 0, new_allocs = 0;
    uint64_t total_indexed_verts = 0;
    size_t pos = ZL_GPU_HDR_BYTES;
    int rc = ZL_GPU_ERR_OK;

    while (pos < stream_len) {
        if (pos + 8U > stream_len) { rc = ZL_GPU_ERR_EINVAL; break; }
        uint32_t op = zl_gpu_u32le(stream + pos);
        uint32_t payload_bytes = zl_gpu_u32le(stream + pos + 4U);
        if (payload_bytes < 4U || (payload_bytes & 3U) != 0U ||
            (size_t)payload_bytes > stream_len - pos - 4U) {
            rc = ZL_GPU_ERR_EINVAL;
            break;
        }
        cmd_idx++;
        if (cmd_idx > declared_cmds) { rc = ZL_GPU_ERR_EINVAL; break; }

        if (op == ZL_GPU_CMD_CREATE_BUF) {
            if (in_pass || payload_bytes != 16U) { rc = ZL_GPU_ERR_EINVAL; break; }
            uint32_t id = zl_gpu_u32le(stream + pos + 8U);
            uint32_t len = zl_gpu_u32le(stream + pos + 12U);
            uint32_t usage = zl_gpu_u32le(stream + pos + 16U);
            if (id == 0 || zl_gpu_shadow_find(shadow, ZL_GPU_MAX_RESOURCES, id) != NULL) {
                rc = ZL_GPU_ERR_EINVAL; break;
            }
            if (live_count >= ZL_GPU_MAX_RESOURCES) { rc = ZL_GPU_ERR_ENOMEM; break; }
            if (len == 0 || usage == 0 || (usage & ~ZL_GPU_BUF_ALL_MASK) != 0U) {
                rc = ZL_GPU_ERR_EINVAL; break;
            }
            if (cur_mem > ctx->max_mem_bytes || (uint64_t)len > ctx->max_mem_bytes - cur_mem ||
                (uint64_t)len > avail_prealloc - submit_alloc_bytes) {
                rc = ZL_GPU_ERR_ENOMEM; break;
            }
            ZLGpuShadowRes *s = zl_gpu_shadow_alloc(shadow, ZL_GPU_MAX_RESOURCES);
            if (!s) { rc = ZL_GPU_ERR_ENOMEM; break; }
            s->id = id; s->kind = ZL_GPU_RES_BUF; s->byte_size = len; s->usage = usage;
            s->width = 0; s->height = 0; s->fmt = 0; s->gen = next_gen++; s->existing_data = NULL; s->alive = 1;
            live_count++; cur_mem += (uint64_t)len; submit_alloc_bytes += (uint64_t)len; new_allocs++;
        } else if (op == ZL_GPU_CMD_UPLOAD_BUF) {
            if (in_pass || payload_bytes < 16U) { rc = ZL_GPU_ERR_EINVAL; break; }
            uint32_t id = zl_gpu_u32le(stream + pos + 8U);
            uint32_t off = zl_gpu_u32le(stream + pos + 12U);
            uint32_t len = zl_gpu_u32le(stream + pos + 16U);
            if ((uint64_t)len > ZL_GPU_MAX_STREAM_BYTES) { rc = ZL_GPU_ERR_EINVAL; break; }
            uint64_t padded = (((uint64_t)len + 3ULL) / 4ULL) * 4ULL;
            if ((uint64_t)payload_bytes != 16ULL + padded) { rc = ZL_GPU_ERR_EINVAL; break; }
            ZLGpuShadowRes *s = zl_gpu_shadow_find(shadow, ZL_GPU_MAX_RESOURCES, id);
            if (!s || s->kind != ZL_GPU_RES_BUF || off > s->byte_size || len > s->byte_size - off) {
                rc = ZL_GPU_ERR_EINVAL; break;
            }
            if (stream_version >= 2 && len > 0 && (s->usage & ZL_GPU_BUF_INDEX) != 0U) {
                int urc = zl_gpu_idx_apply_upload(&idx_pages, &idx_page_count, s, stream + pos + 20U, off, len);
                if (urc != ZL_GPU_ERR_OK) { rc = urc; break; }
            }
        } else if (op == ZL_GPU_CMD_DESTROY_RES) {
            if (in_pass || payload_bytes != 8U) { rc = ZL_GPU_ERR_EINVAL; break; }
            uint32_t id = zl_gpu_u32le(stream + pos + 8U);
            ZLGpuShadowRes *s = zl_gpu_shadow_find(shadow, ZL_GPU_MAX_RESOURCES, id);
            if (!s) { rc = ZL_GPU_ERR_EINVAL; break; }
            cur_mem = (cur_mem >= (uint64_t)s->byte_size) ? (cur_mem - (uint64_t)s->byte_size) : 0ULL;
            s->alive = 0;
            s->existing_data = NULL;
            if (live_count > 0) live_count--;
        } else if (op == ZL_GPU_CMD_CREATE_TEX2D) {
            if (in_pass || payload_bytes != 20U) { rc = ZL_GPU_ERR_EINVAL; break; }
            uint32_t id = zl_gpu_u32le(stream + pos + 8U);
            uint32_t w = zl_gpu_u32le(stream + pos + 12U);
            uint32_t h = zl_gpu_u32le(stream + pos + 16U);
            uint32_t fmt = zl_gpu_u32le(stream + pos + 20U);
            if (id == 0 || zl_gpu_shadow_find(shadow, ZL_GPU_MAX_RESOURCES, id) != NULL) {
                rc = ZL_GPU_ERR_EINVAL; break;
            }
            if (live_count >= ZL_GPU_MAX_RESOURCES) { rc = ZL_GPU_ERR_ENOMEM; break; }
            if (w == 0 || h == 0 || w > ZL_GPU_MAX_TEX_DIM || h > ZL_GPU_MAX_TEX_DIM) {
                rc = ZL_GPU_ERR_EINVAL; break;
            }
            if (fmt != ZL_GPU_FMT_BGRA8_SRGB && fmt != ZL_GPU_FMT_RGBA8 && fmt != ZL_GPU_FMT_DEPTH32F) {
                rc = ZL_GPU_ERR_EINVAL; break;
            }
            uint64_t len64 = (uint64_t)w * (uint64_t)h * 4ULL;
            if (cur_mem > ctx->max_mem_bytes || len64 > ctx->max_mem_bytes - cur_mem ||
                len64 > avail_prealloc - submit_alloc_bytes) {
                rc = ZL_GPU_ERR_ENOMEM; break;
            }
            ZLGpuShadowRes *s = zl_gpu_shadow_alloc(shadow, ZL_GPU_MAX_RESOURCES);
            if (!s) { rc = ZL_GPU_ERR_ENOMEM; break; }
            s->id = id; s->kind = ZL_GPU_RES_TEX2D; s->byte_size = (uint32_t)len64; s->usage = 0;
            s->width = w; s->height = h; s->fmt = fmt; s->gen = next_gen++; s->existing_data = NULL; s->alive = 1;
            live_count++; cur_mem += len64; submit_alloc_bytes += len64; new_allocs++;
        } else if (op == ZL_GPU_CMD_CREATE_SHADER) {
            if (in_pass) { rc = ZL_GPU_ERR_EINVAL; break; }
            if (!ctx->allow_unverified_shaders) { rc = ZL_GPU_ERR_EPERM; break; }
            if (payload_bytes < 16U) { rc = ZL_GPU_ERR_EINVAL; break; }
            uint32_t id = zl_gpu_u32le(stream + pos + 8U);
            uint32_t stage = zl_gpu_u32le(stream + pos + 12U);
            uint32_t slen = zl_gpu_u32le(stream + pos + 16U);
            if (slen == 0 || slen > ZL_GPU_MAX_SHADER_BYTES || stage == 0 || (stage & ~0x3U) != 0U) {
                rc = ZL_GPU_ERR_EINVAL; break;
            }
            uint64_t padded = (((uint64_t)slen + 3ULL) / 4ULL) * 4ULL;
            if ((uint64_t)payload_bytes != 16ULL + padded) { rc = ZL_GPU_ERR_EINVAL; break; }
            if (id == 0 || zl_gpu_shadow_find(shadow, ZL_GPU_MAX_RESOURCES, id) != NULL) {
                rc = ZL_GPU_ERR_EINVAL; break;
            }
            if (live_count >= ZL_GPU_MAX_RESOURCES) { rc = ZL_GPU_ERR_ENOMEM; break; }
            if (cur_mem > ctx->max_mem_bytes || (uint64_t)slen > ctx->max_mem_bytes - cur_mem ||
                (uint64_t)slen > avail_prealloc - submit_alloc_bytes) {
                rc = ZL_GPU_ERR_ENOMEM; break;
            }
            ZLGpuShadowRes *s = zl_gpu_shadow_alloc(shadow, ZL_GPU_MAX_RESOURCES);
            if (!s) { rc = ZL_GPU_ERR_ENOMEM; break; }
            s->id = id; s->kind = ZL_GPU_RES_PIPE; s->byte_size = slen; s->usage = stage;
            s->width = 0; s->height = 0; s->fmt = 0; s->gen = next_gen++; s->existing_data = NULL; s->alive = 1;
            live_count++; cur_mem += (uint64_t)slen; submit_alloc_bytes += (uint64_t)slen; new_allocs++;
        } else if (op == ZL_GPU_CMD_BEGIN_PASS) {
            if (in_pass || payload_bytes != 12U) { rc = ZL_GPU_ERR_EINVAL; break; }
            uint32_t tid = zl_gpu_u32le(stream + pos + 8U);
            if (tid == 0) {
                pass_w = ctx->swapchain_w;
                pass_h = ctx->swapchain_h;
            } else {
                ZLGpuShadowRes *t = zl_gpu_shadow_find(shadow, ZL_GPU_MAX_RESOURCES, tid);
                if (!t || t->kind != ZL_GPU_RES_TEX2D ||
                    (t->fmt != ZL_GPU_FMT_BGRA8_SRGB && t->fmt != ZL_GPU_FMT_RGBA8)) {
                    rc = ZL_GPU_ERR_EINVAL; break;
                }
                pass_w = t->width;
                pass_h = t->height;
            }
            uint64_t work = (uint64_t)pass_w * (uint64_t)pass_h;
            if (work > max_pass_px) max_pass_px = work;
            uint64_t budget = zl_gpu_pixel_budget(ctx, stream_version, max_pass_px);
            if (work > budget - pixel_work) { rc = ZL_GPU_ERR_EINVAL; break; }
            pixel_work += work;
            in_pass = 1;
            active_target_id = tid;
            bound_pipe_kind = 0;
            bound_pipe_id = 0;
            memset(vbs, 0, sizeof(vbs));
            memset(&ib, 0, sizeof(ib));
            memset(ubos, 0, sizeof(ubos));
            memset(texs, 0, sizeof(texs));
            pass_count++;
        } else if (op == ZL_GPU_CMD_BIND_PIPE) {
            if (!in_pass || payload_bytes != 12U) { rc = ZL_GPU_ERR_EINVAL; break; }
            uint32_t pkind = zl_gpu_u32le(stream + pos + 8U);
            uint32_t pid = zl_gpu_u32le(stream + pos + 12U);
            if (pkind == ZL_GPU_PIPE_BUILTIN) {
                if (pid != ZL_GPU_BUILTIN_QUAD_2D && pid != ZL_GPU_BUILTIN_MESH_3D && pid != ZL_GPU_BUILTIN_OCEAN_3D) {
                    rc = ZL_GPU_ERR_EINVAL; break;
                }
            } else if (pkind == ZL_GPU_PIPE_CUSTOM) {
                if (!ctx->allow_unverified_shaders) { rc = ZL_GPU_ERR_EPERM; break; }
                ZLGpuShadowRes *p = zl_gpu_shadow_find(shadow, ZL_GPU_MAX_RESOURCES, pid);
                if (!p || p->kind != ZL_GPU_RES_PIPE) { rc = ZL_GPU_ERR_EINVAL; break; }
            } else {
                rc = ZL_GPU_ERR_EINVAL; break;
            }
            bound_pipe_kind = pkind;
            bound_pipe_id = pid;
        } else if (op == ZL_GPU_CMD_BIND_VB) {
            if (!in_pass || payload_bytes != 20U) { rc = ZL_GPU_ERR_EINVAL; break; }
            uint32_t slot = zl_gpu_u32le(stream + pos + 8U);
            uint32_t id = zl_gpu_u32le(stream + pos + 12U);
            uint32_t off = zl_gpu_u32le(stream + pos + 16U);
            uint32_t stride = zl_gpu_u32le(stream + pos + 20U);
            ZLGpuShadowRes *b = zl_gpu_shadow_find(shadow, ZL_GPU_MAX_RESOURCES, id);
            if (slot >= 4U || stride == 0 || stride > 256U || !b ||
                b->kind != ZL_GPU_RES_BUF || (b->usage & ZL_GPU_BUF_VERTEX) == 0 || off >= b->byte_size) {
                rc = ZL_GPU_ERR_EINVAL; break;
            }
            vbs[slot].bound = 1;
            vbs[slot].res_id = id;
            vbs[slot].offset = off;
            vbs[slot].stride = stride;
        } else if (op == ZL_GPU_CMD_DRAW) {
            if (!in_pass || bound_pipe_kind == 0 || bound_pipe_id == 0 || payload_bytes != 16U) {
                rc = ZL_GPU_ERR_EINVAL; break;
            }
            uint64_t work = (uint64_t)pass_w * (uint64_t)pass_h;
            uint64_t budget = zl_gpu_pixel_budget(ctx, stream_version, max_pass_px);
            if (work > budget - pixel_work) { rc = ZL_GPU_ERR_EINVAL; break; }
            pixel_work += work;
            uint32_t vcount = zl_gpu_u32le(stream + pos + 8U);
            uint32_t icount = zl_gpu_u32le(stream + pos + 12U);
            uint32_t first_v = zl_gpu_u32le(stream + pos + 16U);
            if (vcount == 0 || vcount > ZL_GPU_MAX_VERTS || icount == 0 ||
                icount > ZL_GPU_MAX_INSTANCES || first_v > ZL_GPU_MAX_VERTS) {
                rc = ZL_GPU_ERR_EINVAL; break;
            }
            int vb_ok = 1;
            for (int si = 0; si < 4; si++) {
                if (!vbs[si].bound) continue;
                ZLGpuShadowRes *b = zl_gpu_shadow_find(shadow, ZL_GPU_MAX_RESOURCES, vbs[si].res_id);
                uint64_t end_b = (uint64_t)vbs[si].offset + ((uint64_t)first_v + (uint64_t)vcount) * (uint64_t)vbs[si].stride;
                if (!b || end_b > (uint64_t)b->byte_size) { vb_ok = 0; break; }
            }
            if (!vb_ok) { rc = ZL_GPU_ERR_EINVAL; break; }
            draw_count++;
            if (draw_count > ZL_GPU_MAX_DRAWS) { rc = ZL_GPU_ERR_EINVAL; break; }
        } else if (op == ZL_GPU_CMD_END_PASS) {
            if (!in_pass || payload_bytes != 4U) { rc = ZL_GPU_ERR_EINVAL; break; }
            in_pass = 0;
            active_target_id = 0;
            bound_pipe_kind = 0;
            bound_pipe_id = 0;
            memset(vbs, 0, sizeof(vbs));
            memset(&ib, 0, sizeof(ib));
            memset(ubos, 0, sizeof(ubos));
            memset(texs, 0, sizeof(texs));
        } else if (op == ZL_GPU_CMD_PRESENT) {
            if (in_pass || payload_bytes != 8U) { rc = ZL_GPU_ERR_EINVAL; break; }
            present_count++;
        } else if (op == ZL_GPU_CMD_BIND_IB) {
            if (stream_version < 2 || !in_pass || payload_bytes != 16U) { rc = ZL_GPU_ERR_EINVAL; break; }
            uint32_t id = zl_gpu_u32le(stream + pos + 8U);
            uint32_t off = zl_gpu_u32le(stream + pos + 12U);
            uint32_t fmt = zl_gpu_u32le(stream + pos + 16U);
            uint32_t elem_size = (fmt == ZL_GPU_IDX_U16) ? 2U : (fmt == ZL_GPU_IDX_U32 ? 4U : 0U);
            ZLGpuShadowRes *b = zl_gpu_shadow_find(shadow, ZL_GPU_MAX_RESOURCES, id);
            if (elem_size == 0U || (off & (elem_size - 1U)) != 0U || !b ||
                b->kind != ZL_GPU_RES_BUF || (b->usage & ZL_GPU_BUF_INDEX) == 0U || off >= b->byte_size) {
                rc = ZL_GPU_ERR_EINVAL; break;
            }
            ib.bound = 1;
            ib.res_id = id;
            ib.offset = off;
            ib.fmt = fmt;
            ib.elem_size = elem_size;
        } else if (op == ZL_GPU_CMD_DRAW_INDEXED) {
            if (stream_version < 2 || !in_pass || bound_pipe_kind == 0 || bound_pipe_id == 0 ||
                !ib.bound || payload_bytes != 24U) {
                rc = ZL_GPU_ERR_EINVAL; break;
            }
            uint64_t work = (uint64_t)pass_w * (uint64_t)pass_h;
            uint64_t budget = zl_gpu_pixel_budget(ctx, stream_version, max_pass_px);
            if (work > budget - pixel_work) { rc = ZL_GPU_ERR_EINVAL; break; }
            pixel_work += work;
            uint32_t index_count = zl_gpu_u32le(stream + pos + 8U);
            uint32_t instance_count = zl_gpu_u32le(stream + pos + 12U);
            uint32_t first_index = zl_gpu_u32le(stream + pos + 16U);
            uint32_t base_vertex = zl_gpu_u32le(stream + pos + 20U);
            uint32_t first_instance = zl_gpu_u32le(stream + pos + 24U);
            if (index_count == 0 || index_count > ZL_GPU_MAX_INDICES_PER_DRAW ||
                instance_count == 0 || instance_count > ZL_GPU_MAX_INSTANCES ||
                first_index > ZL_GPU_MAX_INDICES_PER_DRAW ||
                base_vertex > ZL_GPU_MAX_VERTS ||
                first_instance > ZL_GPU_MAX_INSTANCES) {
                rc = ZL_GPU_ERR_EINVAL; break;
            }
            total_indexed_verts += (uint64_t)index_count;
            if (total_indexed_verts > (uint64_t)ZL_GPU_MAX_INDICES_SUBMIT) {
                rc = ZL_GPU_ERR_EINVAL; break;
            }
            ZLGpuShadowRes *ib_buf = zl_gpu_shadow_find(shadow, ZL_GPU_MAX_RESOURCES, ib.res_id);
            uint64_t idx_start = (uint64_t)ib.offset + (uint64_t)first_index * (uint64_t)ib.elem_size;
            uint64_t idx_end = idx_start + (uint64_t)index_count * (uint64_t)ib.elem_size;
            if (!ib_buf || idx_end > (uint64_t)ib_buf->byte_size) {
                rc = ZL_GPU_ERR_EINVAL; break;
            }
            int has_vb = 0;
            uint32_t min_vb_verts = 0xffffffffU;
            int vb_ok = 1;
            for (int si = 0; si < 4; si++) {
                if (!vbs[si].bound) continue;
                has_vb = 1;
                ZLGpuShadowRes *vb = zl_gpu_shadow_find(shadow, ZL_GPU_MAX_RESOURCES, vbs[si].res_id);
                if (!vb || vbs[si].offset >= vb->byte_size) { vb_ok = 0; break; }
                uint32_t cap = (vb->byte_size - vbs[si].offset) / vbs[si].stride;
                if (base_vertex >= cap) { vb_ok = 0; break; }
                if (cap < min_vb_verts) min_vb_verts = cap;
            }
            if (!vb_ok) { rc = ZL_GPU_ERR_EINVAL; break; }
            if (has_vb) {
                if (!zl_gpu_validate_indexed_verts(
                        idx_pages, ib_buf->existing_data,
                        ib_buf->id, ib_buf->gen, idx_start, idx_end, ib.elem_size,
                        base_vertex, min_vb_verts)) {
                    rc = ZL_GPU_ERR_EINVAL; break;
                }
            }
            draw_count++;
            if (draw_count > ZL_GPU_MAX_DRAWS) { rc = ZL_GPU_ERR_EINVAL; break; }
        } else if (op == ZL_GPU_CMD_BIND_UBO) {
            if (stream_version < 2 || !in_pass || payload_bytes != 20U) { rc = ZL_GPU_ERR_EINVAL; break; }
            uint32_t slot = zl_gpu_u32le(stream + pos + 8U);
            uint32_t id = zl_gpu_u32le(stream + pos + 12U);
            uint32_t off = zl_gpu_u32le(stream + pos + 16U);
            uint32_t bsize = zl_gpu_u32le(stream + pos + 20U);
            ZLGpuShadowRes *b = zl_gpu_shadow_find(shadow, ZL_GPU_MAX_RESOURCES, id);
            if (slot >= ZL_GPU_MAX_UBO_SLOTS || bsize == 0U || bsize > ZL_GPU_MAX_UBO_BIND_BYTES ||
                (off & (ZL_GPU_UBO_OFFSET_ALIGN - 1U)) != 0U || !b || b->kind != ZL_GPU_RES_BUF ||
                (b->usage & ZL_GPU_BUF_UNIFORM) == 0U || off > b->byte_size || bsize > b->byte_size - off) {
                rc = ZL_GPU_ERR_EINVAL; break;
            }
            ubos[slot].bound = 1;
            ubos[slot].res_id = id;
            ubos[slot].offset = off;
            ubos[slot].byte_size = bsize;
        } else if (op == ZL_GPU_CMD_UPLOAD_TEX2D) {
            if (stream_version < 2 || in_pass || payload_bytes < 28U) { rc = ZL_GPU_ERR_EINVAL; break; }
            uint32_t id = zl_gpu_u32le(stream + pos + 8U);
            uint32_t dst_x = zl_gpu_u32le(stream + pos + 12U);
            uint32_t dst_y = zl_gpu_u32le(stream + pos + 16U);
            uint32_t w = zl_gpu_u32le(stream + pos + 20U);
            uint32_t h = zl_gpu_u32le(stream + pos + 24U);
            uint32_t len = zl_gpu_u32le(stream + pos + 28U);
            ZLGpuShadowRes *t = zl_gpu_shadow_find(shadow, ZL_GPU_MAX_RESOURCES, id);
            if (!t || t->kind != ZL_GPU_RES_TEX2D) { rc = ZL_GPU_ERR_EINVAL; break; }
            if (w == 0U || h == 0U || w > t->width || h > t->height ||
                dst_x > t->width - w || dst_y > t->height - h) {
                rc = ZL_GPU_ERR_EINVAL; break;
            }
            uint64_t need = (uint64_t)w * (uint64_t)h * 4ULL;
            if ((uint64_t)len > ZL_GPU_MAX_STREAM_BYTES || (uint64_t)len != need ||
                (uint64_t)payload_bytes != 28ULL + (uint64_t)len) {
                rc = ZL_GPU_ERR_EINVAL; break;
            }
        } else if (op == ZL_GPU_CMD_BIND_TEX2D) {
            if (stream_version < 2 || !in_pass || payload_bytes != 16U) { rc = ZL_GPU_ERR_EINVAL; break; }
            uint32_t slot = zl_gpu_u32le(stream + pos + 8U);
            uint32_t id = zl_gpu_u32le(stream + pos + 12U);
            uint32_t sflags = zl_gpu_u32le(stream + pos + 16U);
            ZLGpuShadowRes *t = zl_gpu_shadow_find(shadow, ZL_GPU_MAX_RESOURCES, id);
            if (slot >= ZL_GPU_MAX_TEX_SLOTS || (sflags & ~ZL_GPU_SAMPLER_ALL_MASK) != 0U ||
                !t || t->kind != ZL_GPU_RES_TEX2D) {
                rc = ZL_GPU_ERR_EINVAL; break;
            }
            if (active_target_id != 0U && id == active_target_id) {
                rc = ZL_GPU_ERR_EINVAL; break;
            }
            texs[slot].bound = 1;
            texs[slot].res_id = id;
            texs[slot].sampler_flags = sflags;
        } else {
            rc = ZL_GPU_ERR_EINVAL;
            break;
        }
        pos += 4U + (size_t)payload_bytes;
    }

    if (idx_pages) {
        for (uint32_t pi = 0; pi < ZL_GPU_IDX_PAGE_HT_CAP; pi++) {
            free(idx_pages[pi].data);
        }
        free(idx_pages);
    }
    free(shadow);
    if (rc != ZL_GPU_ERR_OK) return rc;
    if (in_pass || cmd_idx != declared_cmds) return ZL_GPU_ERR_EINVAL;
    *out_cmds = cmd_idx;
    *out_draws = draw_count;
    *out_passes = pass_count;
    *out_presents = present_count;
    *out_new_allocs = new_allocs;
    return ZL_GPU_ERR_OK;
}

static void zl_gpu_render_draw(
    ZLGpuContext *ctx,
    uint8_t *active_target,
    uint32_t active_w,
    uint32_t active_h,
    uint32_t active_fmt,
    uint32_t base_seed,
    const ZLGpuUboBinding *ubos,
    const ZLGpuTexBinding *texs
) {
    uint32_t seed = base_seed;
    for (uint32_t s = 0; s < ZL_GPU_MAX_UBO_SLOTS; s++) {
        if (!ubos[s].bound) continue;
        ZLGpuResource *buf = zl_gpu_res_find(ctx, ubos[s].res_id);
        uint32_t word0 = ubos[s].byte_size >= 4U
            ? zl_gpu_u32le(buf->data + ubos[s].offset)
            : (uint32_t)buf->data[ubos[s].offset];
        seed = seed + (s + 1U) * 131U + ubos[s].res_id * 19U + ubos[s].offset + ubos[s].byte_size + word0;
    }
    for (uint32_t s = 0; s < ZL_GPU_MAX_TEX_SLOTS; s++) {
        if (!texs[s].bound) continue;
        ZLGpuResource *tex = zl_gpu_res_find(ctx, texs[s].res_id);
        uint32_t tex0 = zl_gpu_u32le(tex->data);
        seed = seed + (s + 1U) * 257U + texs[s].res_id * 23U + texs[s].sampler_flags * 11U + tex0;
    }
    int is_rgba = (active_fmt == ZL_GPU_FMT_RGBA8);
    uint32_t seed3 = seed * 3U;
    if (!texs[0].bound) {
        for (uint32_t y = 0; y < active_h; y++) {
            for (uint32_t x = 0; x < active_w; x++) {
                size_t p = ((size_t)y * (size_t)active_w + (size_t)x) * 4U;
                uint8_t b = (uint8_t)((x * 4U + seed) & 0xffU);
                uint8_t g = (uint8_t)((y * 4U + seed3) & 0xffU);
                uint8_t r = (uint8_t)(((x ^ y) * 5U + seed) & 0xffU);
                active_target[p]      = is_rgba ? r : b;
                active_target[p + 1U] = g;
                active_target[p + 2U] = is_rgba ? b : r;
                active_target[p + 3U] = 0xffU;
            }
        }
        return;
    }
    ZLGpuResource *tex0_res = zl_gpu_res_find(ctx, texs[0].res_id);
    uint32_t tw = tex0_res->width;
    uint32_t th = tex0_res->height;
    const uint8_t *td = tex0_res->data;
    int tex_is_rgba = (tex0_res->fmt == ZL_GPU_FMT_RGBA8);
    for (uint32_t y = 0; y < active_h; y++) {
        uint32_t ty = y % th;
        for (uint32_t x = 0; x < active_w; x++) {
            uint32_t tx = x % tw;
            size_t tp = ((size_t)ty * (size_t)tw + (size_t)tx) * 4U;
            uint8_t tr = tex_is_rgba ? td[tp] : td[tp + 2U];
            uint8_t tg = td[tp + 1U];
            uint8_t tb = tex_is_rgba ? td[tp + 2U] : td[tp];
            size_t p = ((size_t)y * (size_t)active_w + (size_t)x) * 4U;
            uint8_t b = (uint8_t)(tb ^ ((x * 4U + seed) & 0xffU));
            uint8_t g = (uint8_t)(tg ^ ((y * 4U + seed3) & 0xffU));
            uint8_t r = (uint8_t)(tr ^ (((x ^ y) * 5U + seed) & 0xffU));
            active_target[p]      = is_rgba ? r : b;
            active_target[p + 1U] = g;
            active_target[p + 2U] = is_rgba ? b : r;
            active_target[p + 3U] = 0xffU;
        }
    }
}

/* Atomic validate + pre-allocate + commit. */
static int zl_gpu_submit(
    ZLGpuContext *ctx,
    const uint8_t *stream,
    size_t stream_len,
    ZLGpuSubmitResult *out_res
) {
    uint32_t cmds = 0, draws = 0, passes = 0, presents = 0, new_allocs = 0;
    int vrc = zl_gpu_validate_stream(ctx, stream, stream_len, &cmds, &draws, &passes, &presents, &new_allocs);
    if (vrc != ZL_GPU_ERR_OK) return vrc;

    /* Pre-allocate all new buffers so OOM cannot cause partial state mutation;
     * enforce cumulative peak preallocation <= ctx->max_mem_bytes as defense-in-depth. */
    uint8_t **pre_bufs = NULL;
    if (new_allocs > 0) {
        pre_bufs = (uint8_t **)calloc(new_allocs, sizeof(uint8_t *));
        if (!pre_bufs) return ZL_GPU_ERR_ENOMEM;
        uint32_t ai = 0;
        uint64_t pre_cap = (ctx->live_mem_bytes <= ctx->max_mem_bytes)
            ? (ctx->max_mem_bytes - ctx->live_mem_bytes) : 0ULL;
        uint64_t pre_total = 0;
        size_t pos = ZL_GPU_HDR_BYTES;
        while (pos < stream_len) {
            uint32_t op = zl_gpu_u32le(stream + pos);
            uint32_t pbytes = zl_gpu_u32le(stream + pos + 4U);
            size_t need = 0;
            if (op == ZL_GPU_CMD_CREATE_BUF) {
                need = (size_t)zl_gpu_u32le(stream + pos + 12U);
            } else if (op == ZL_GPU_CMD_CREATE_TEX2D) {
                need = (size_t)zl_gpu_u32le(stream + pos + 12U) * (size_t)zl_gpu_u32le(stream + pos + 16U) * 4U;
            } else if (op == ZL_GPU_CMD_CREATE_SHADER) {
                need = (size_t)zl_gpu_u32le(stream + pos + 16U);
            }
            if (need > 0) {
                if ((uint64_t)need > pre_cap - pre_total) {
                    for (uint32_t k = 0; k < ai; k++) free(pre_bufs[k]);
                    free(pre_bufs);
                    return ZL_GPU_ERR_ENOMEM;
                }
                pre_bufs[ai] = (uint8_t *)calloc(1U, need);
                if (!pre_bufs[ai]) {
                    for (uint32_t k = 0; k < ai; k++) free(pre_bufs[k]);
                    free(pre_bufs);
                    return ZL_GPU_ERR_ENOMEM;
                }
                pre_total += (uint64_t)need;
                ai++;
            }
            pos += 4U + (size_t)pbytes;
        }
    }

    /* Phase 2: infallible atomic commit (matches `GpuNullBackend.submit` bit-for-bit!). */
    uint8_t *active_target = ctx->swapchain_pixels;
    uint32_t active_w = ctx->swapchain_w;
    uint32_t active_h = ctx->swapchain_h;
    uint32_t active_fmt = ZL_GPU_FMT_BGRA8_SRGB;
    uint32_t bound_pipe_kind = 0, bound_pipe_id = 0;
    ZLGpuIbBinding ib;
    ZLGpuUboBinding ubos[ZL_GPU_MAX_UBO_SLOTS];
    ZLGpuTexBinding texs[ZL_GPU_MAX_TEX_SLOTS];
    memset(&ib, 0, sizeof(ib));
    memset(ubos, 0, sizeof(ubos));
    memset(texs, 0, sizeof(texs));
    uint32_t ai = 0;
    size_t pos = ZL_GPU_HDR_BYTES;

    while (pos < stream_len) {
        uint32_t op = zl_gpu_u32le(stream + pos);
        uint32_t pbytes = zl_gpu_u32le(stream + pos + 4U);
        if (op == ZL_GPU_CMD_CREATE_BUF) {
            uint32_t id = zl_gpu_u32le(stream + pos + 8U);
            uint32_t len = zl_gpu_u32le(stream + pos + 12U);
            uint32_t usage = zl_gpu_u32le(stream + pos + 16U);
            ZLGpuResource *r = zl_gpu_res_alloc(ctx);
            r->id = id; r->kind = ZL_GPU_RES_BUF; r->byte_size = len; r->usage = usage;
            r->width = 0; r->height = 0; r->fmt = 0; r->data = pre_bufs[ai++];
            ctx->live_mem_bytes += (uint64_t)len;
            ctx->res_count++;
        } else if (op == ZL_GPU_CMD_UPLOAD_BUF) {
            uint32_t id = zl_gpu_u32le(stream + pos + 8U);
            uint32_t off = zl_gpu_u32le(stream + pos + 12U);
            uint32_t len = zl_gpu_u32le(stream + pos + 16U);
            ZLGpuResource *r = zl_gpu_res_find(ctx, id);
            if (len > 0) memcpy(r->data + off, stream + pos + 20U, (size_t)len);
        } else if (op == ZL_GPU_CMD_DESTROY_RES) {
            uint32_t id = zl_gpu_u32le(stream + pos + 8U);
            ZLGpuResource *r = zl_gpu_res_find(ctx, id);
            ctx->live_mem_bytes = (ctx->live_mem_bytes >= (uint64_t)r->byte_size)
                ? (ctx->live_mem_bytes - (uint64_t)r->byte_size) : 0ULL;
            free(r->data);
            memset(r, 0, sizeof(*r));
            if (ctx->res_count > 0) ctx->res_count--;
        } else if (op == ZL_GPU_CMD_CREATE_TEX2D) {
            uint32_t id = zl_gpu_u32le(stream + pos + 8U);
            uint32_t w = zl_gpu_u32le(stream + pos + 12U);
            uint32_t h = zl_gpu_u32le(stream + pos + 16U);
            uint32_t fmt = zl_gpu_u32le(stream + pos + 20U);
            uint32_t len = w * h * 4U;
            ZLGpuResource *r = zl_gpu_res_alloc(ctx);
            r->id = id; r->kind = ZL_GPU_RES_TEX2D; r->byte_size = len; r->usage = 0;
            r->width = w; r->height = h; r->fmt = fmt; r->data = pre_bufs[ai++];
            ctx->live_mem_bytes += (uint64_t)len;
            ctx->res_count++;
        } else if (op == ZL_GPU_CMD_CREATE_SHADER) {
            uint32_t id = zl_gpu_u32le(stream + pos + 8U);
            uint32_t stage = zl_gpu_u32le(stream + pos + 12U);
            uint32_t slen = zl_gpu_u32le(stream + pos + 16U);
            ZLGpuResource *r = zl_gpu_res_alloc(ctx);
            uint8_t *buf = pre_bufs[ai++];
            memcpy(buf, stream + pos + 20U, (size_t)slen);
            r->id = id; r->kind = ZL_GPU_RES_PIPE; r->byte_size = slen; r->usage = stage;
            r->width = 0; r->height = 0; r->fmt = 0; r->data = buf;
            ctx->live_mem_bytes += (uint64_t)slen;
            ctx->total_shader_bytes += (uint64_t)slen;
            ctx->res_count++;
        } else if (op == ZL_GPU_CMD_UPLOAD_TEX2D) {
            uint32_t id = zl_gpu_u32le(stream + pos + 8U);
            uint32_t dst_x = zl_gpu_u32le(stream + pos + 12U);
            uint32_t dst_y = zl_gpu_u32le(stream + pos + 16U);
            uint32_t w = zl_gpu_u32le(stream + pos + 20U);
            uint32_t h = zl_gpu_u32le(stream + pos + 24U);
            ZLGpuResource *t = zl_gpu_res_find(ctx, id);
            size_t row_bytes = (size_t)w * 4U;
            for (uint32_t row = 0; row < h; row++) {
                size_t src_off = pos + 32U + (size_t)row * row_bytes;
                size_t dst_off = ((size_t)(dst_y + row) * (size_t)t->width + (size_t)dst_x) * 4U;
                memcpy(t->data + dst_off, stream + src_off, row_bytes);
            }
        } else if (op == ZL_GPU_CMD_BEGIN_PASS) {
            uint32_t tid = zl_gpu_u32le(stream + pos + 8U);
            uint32_t clear = zl_gpu_u32le(stream + pos + 12U);
            size_t tlen = 0;
            if (tid == 0) {
                active_target = ctx->swapchain_pixels;
                active_w = ctx->swapchain_w;
                active_h = ctx->swapchain_h;
                active_fmt = ZL_GPU_FMT_BGRA8_SRGB;
                tlen = ctx->swapchain_bytes;
            } else {
                ZLGpuResource *t = zl_gpu_res_find(ctx, tid);
                active_target = t->data;
                active_w = t->width;
                active_h = t->height;
                active_fmt = t->fmt;
                tlen = (size_t)t->byte_size;
            }
            bound_pipe_kind = 0;
            bound_pipe_id = 0;
            memset(&ib, 0, sizeof(ib));
            memset(ubos, 0, sizeof(ubos));
            memset(texs, 0, sizeof(texs));
            uint8_t cb = (uint8_t)(clear & 0xffU);
            uint8_t cg = (uint8_t)((clear >> 8) & 0xffU);
            uint8_t cr = (uint8_t)((clear >> 16) & 0xffU);
            uint8_t ca = (uint8_t)((clear >> 24) & 0xffU);
            int is_rgba = (active_fmt == ZL_GPU_FMT_RGBA8);
            for (size_t p = 0; p < tlen; p += 4U) {
                active_target[p]      = is_rgba ? cr : cb;
                active_target[p + 1U] = cg;
                active_target[p + 2U] = is_rgba ? cb : cr;
                active_target[p + 3U] = ca;
            }
        } else if (op == ZL_GPU_CMD_BIND_PIPE) {
            bound_pipe_kind = zl_gpu_u32le(stream + pos + 8U);
            bound_pipe_id = zl_gpu_u32le(stream + pos + 12U);
        } else if (op == ZL_GPU_CMD_BIND_IB) {
            ib.bound = 1;
            ib.res_id = zl_gpu_u32le(stream + pos + 8U);
            ib.offset = zl_gpu_u32le(stream + pos + 12U);
            ib.fmt = zl_gpu_u32le(stream + pos + 16U);
            ib.elem_size = (ib.fmt == ZL_GPU_IDX_U16) ? 2U : 4U;
        } else if (op == ZL_GPU_CMD_BIND_UBO) {
            uint32_t slot = zl_gpu_u32le(stream + pos + 8U);
            ubos[slot].bound = 1;
            ubos[slot].res_id = zl_gpu_u32le(stream + pos + 12U);
            ubos[slot].offset = zl_gpu_u32le(stream + pos + 16U);
            ubos[slot].byte_size = zl_gpu_u32le(stream + pos + 20U);
        } else if (op == ZL_GPU_CMD_BIND_TEX2D) {
            uint32_t slot = zl_gpu_u32le(stream + pos + 8U);
            texs[slot].bound = 1;
            texs[slot].res_id = zl_gpu_u32le(stream + pos + 12U);
            texs[slot].sampler_flags = zl_gpu_u32le(stream + pos + 16U);
        } else if (op == ZL_GPU_CMD_DRAW) {
            uint32_t vcount = zl_gpu_u32le(stream + pos + 8U);
            uint32_t seed = (ctx->frames_presented + 1U) * 31U + bound_pipe_kind * 17U + bound_pipe_id * 7U + vcount;
            zl_gpu_render_draw(ctx, active_target, active_w, active_h, active_fmt, seed, ubos, texs);
        } else if (op == ZL_GPU_CMD_DRAW_INDEXED) {
            uint32_t index_count = zl_gpu_u32le(stream + pos + 8U);
            uint32_t first_index = zl_gpu_u32le(stream + pos + 16U);
            uint32_t base_vertex = zl_gpu_u32le(stream + pos + 20U);
            uint32_t first_instance = zl_gpu_u32le(stream + pos + 24U);
            ZLGpuResource *ib_res = zl_gpu_res_find(ctx, ib.res_id);
            size_t idx_off = (size_t)ib.offset + (size_t)first_index * (size_t)ib.elem_size;
            uint32_t idx0 = (ib.elem_size == 2U)
                ? (uint32_t)zl_gpu_u16le(ib_res->data + idx_off)
                : zl_gpu_u32le(ib_res->data + idx_off);
            uint32_t seed = (ctx->frames_presented + 1U) * 31U +
                bound_pipe_kind * 17U + bound_pipe_id * 7U +
                index_count * 3U + first_index * 5U + base_vertex * 13U +
                first_instance * 29U + idx0 * 41U + ib.fmt * 53U;
            zl_gpu_render_draw(ctx, active_target, active_w, active_h, active_fmt, seed, ubos, texs);
        } else if (op == ZL_GPU_CMD_END_PASS) {
            bound_pipe_kind = 0;
            bound_pipe_id = 0;
            memset(&ib, 0, sizeof(ib));
            memset(ubos, 0, sizeof(ubos));
            memset(texs, 0, sizeof(texs));
        } else if (op == ZL_GPU_CMD_PRESENT) {
            ctx->frames_presented++;
        }
        pos += 4U + (size_t)pbytes;
    }

    free(pre_bufs);
    if (out_res) {
        out_res->command_count = cmds;
        out_res->draw_count = draws;
        out_res->pass_count = passes;
        out_res->present_count = presents;
        out_res->frames_presented = ctx->frames_presented;
        out_res->live_mem_bytes = (uint32_t)ctx->live_mem_bytes;
        out_res->total_shader_bytes = (uint32_t)ctx->total_shader_bytes;
        out_res->reserved = 0U;
    }
    return ZL_GPU_ERR_OK;
}

/* Bounded ranged readback: copies strictly min(byte_len, available) bytes (0 bytes on byte_len == 0). */
static int64_t zl_gpu_readback_range(
    ZLGpuContext *ctx,
    uint32_t res_id,
    uint8_t *dst,
    size_t byte_len
) {
    if (!ctx || !ctx->active) return (int64_t)ZL_GPU_ERR_EBADF;
    const uint8_t *src = NULL;
    size_t src_len = 0;
    if (res_id == 0) {
        src = ctx->swapchain_pixels;
        src_len = ctx->swapchain_bytes;
    } else {
        ZLGpuResource *r = zl_gpu_res_find(ctx, res_id);
        if (!r) return (int64_t)ZL_GPU_ERR_EINVAL;
        if (r->kind == ZL_GPU_RES_BUF && (r->usage & ZL_GPU_BUF_READBACK) == 0U) {
            return (int64_t)ZL_GPU_ERR_EINVAL;
        }
        src = r->data;
        src_len = (size_t)r->byte_size;
    }
    if (byte_len == 0 || src_len == 0) return 0;
    size_t take = byte_len < src_len ? byte_len : src_len;
    memcpy(dst, src, take);
    return (int64_t)take;
}

#endif /* ZL_GPU_V1_H */
