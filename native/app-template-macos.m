/*
 * zerolang macOS Apple Silicon (darwin-aarch64) `host-abi-app-v1` host runtime template.
 *
 * Strictly zero third-party dependencies: links only Apple system frameworks
 * (Cocoa, Metal, QuartzCore, AudioToolbox, CommonCrypto).
 *
 * Architecture:
 * - Main thread owns AppKit (NSApplication, NSWindow, CAMetalLayer BGRA8Unorm_sRGB, dialogs).
 * - Dedicated guest worker thread (pthread >= 1 MiB host stack, QOS_CLASS_USER_INTERACTIVE)
 *   maps the fixed `xplat-gui-v1` layout (256 KiB code VA RX, 1 MiB rodata VA R, 16 KiB RO
 *   HostContext[0..63] + HostAppInfo[64..127] + argv/env[128+], 64 KiB RW scratch, 192 KiB
 *   guarded guest stack) and enters the verified AArch64 guest core with FPCR.FZ enabled.
 * - Every enabled host slot (0..46) switches from the 192 KiB guest stack onto the worker's
 *   1 MiB host stack inside an audited assembly trampoline before calling C/ObjC handlers.
 */
#import <Cocoa/Cocoa.h>
#import <Metal/Metal.h>
#import <QuartzCore/CAMetalLayer.h>
#import <AudioToolbox/AudioToolbox.h>
#import <CommonCrypto/CommonDigest.h>

#include <errno.h>
#include <fcntl.h>
#include <libkern/OSCacheControl.h>
#include <mach-o/getsect.h>
#include <mach-o/ldsyms.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "zl-gpu-v1.h"

/* ---- Frozen `xplat-gui-v1` and `host-abi-app-v1` wire constants ---- */
#define ZL_PAGE_SIZE         0x4000u       /* 16 KiB Apple Silicon page */
#define ZL_TRAMP_VA_SIZE     0x4000u       /* 16 KiB RX trampoline page before core */
#define ZL_CORE_VA_MAX       0x40000u      /* 256 KiB RX */
#define ZL_RODATA_VA_MAX     0x100000u     /* 1 MiB R */
#define ZL_CTX_SIZE          0x4000u       /* 16 KiB RO */
#define ZL_SCRATCH_SIZE      0x10000u      /* 64 KiB RW */
#define ZL_GUEST_STACK_SIZE  0x30000u      /* 192 KiB RW + guard pages */
#define ZL_MAX_FB_BYTES      (64u * 1024u * 1024u)
#define ZL_MAX_TITLE_BYTES   256u
#define ZL_HANDLE_CAP        1024u
#define ZL_INPUT_CAP         256u
#define ZL_SLOT_COUNT        64u
#define ZL_APP_SLOT_END      47u
#define ZL_GPU_SLOT_END      51u

#define ZL_PAYLOAD_FLAG_FTZ        1u
#define ZL_PAYLOAD_FLAG_GPU_V1     (1u << 1)
#define ZL_PAYLOAD_FLAG_GPU_SHADER (1u << 2)
#define ZL_PAYLOAD_FLAG_APP_V2     (1u << 3)
#define ZL_PAYLOAD_FLAGS_ALL       (ZL_PAYLOAD_FLAG_FTZ | ZL_PAYLOAD_FLAG_GPU_V1 | ZL_PAYLOAD_FLAG_GPU_SHADER | ZL_PAYLOAD_FLAG_APP_V2)
#define ZL_APP_V2_MAX_WINDOWS      16u
#define ZL_APP_V2_MAX_AUDIOS       16u

#define ZL_ERR_EPERM         (-1LL)
#define ZL_ERR_EBADF         (-9LL)
#define ZL_ERR_ENOMEM        (-12LL)
#define ZL_ERR_EFAULT        (-14LL)
#define ZL_ERR_EINVAL        (-22LL)
#define ZL_ERR_EMFILE        (-24LL)
#define ZL_ERR_ENOSYS        (-38LL)
#define ZL_ERR_ECANCELED     (-125LL)

#define ZL_WIN_FLAG_RESIZABLE   (1u << 0)
#define ZL_WIN_FLAG_FULLSCREEN  (1u << 1)
#define ZL_WIN_FLAG_ALL         (ZL_WIN_FLAG_RESIZABLE | ZL_WIN_FLAG_FULLSCREEN)

#define ZL_SUBOP_CURSOR_SHAPE   (1u << 0)
#define ZL_SUBOP_FULLSCREEN     (1u << 1)
#define ZL_SUBOP_CURSOR_LOCK    (1u << 2)
#define ZL_SUBOP_CLOSE_ACK      (1u << 3)

#define ZL_STATE_FOCUSED        (1u << 0)
#define ZL_STATE_MINIMIZED      (1u << 1)
#define ZL_STATE_FULLSCREEN     (1u << 2)
#define ZL_STATE_RESIZED        (1u << 3)
#define ZL_STATE_CLOSE_REQ      (1u << 4)
#define ZL_STATE_OCCLUDED       (1u << 5)
#define ZL_STATE_OVERFLOW       (1u << 6)

#define ZL_PRESENT_WAIT_VSYNC    (1u << 0)
#define ZL_PRESENT_SCALE_INTEGER (1u << 1)
#define ZL_PRESENT_SCALE_NEAREST (1u << 2)
#define ZL_PRESENT_SCALE_LINEAR  (1u << 3)
#define ZL_PRESENT_NONBLOCKING   (1u << 4)
#define ZL_PRESENT_ALL_MASK      0x1fu

#define ZL_IO_MAX_BYTES          (16ULL * 1024ULL * 1024ULL)

#define ZL_MOD_SHIFT            (1u << 0)
#define ZL_MOD_CTRL             (1u << 1)
#define ZL_MOD_ALT              (1u << 2)
#define ZL_MOD_META             (1u << 3)
#define ZL_MOD_REPEAT           (1u << 4)

#define ZL_INPUT_KEY_DOWN       1u
#define ZL_INPUT_KEY_UP         2u
#define ZL_INPUT_MOUSE_MOVE     4u
#define ZL_INPUT_MOUSE_MOVE_REL 5u
#define ZL_INPUT_MOUSE_BUTTON   6u
#define ZL_INPUT_MOUSE_WHEEL    7u
#define ZL_INPUT_WIN_RESIZE     8u
#define ZL_INPUT_WIN_CLOSE      9u
#define ZL_INPUT_WIN_FOCUS      10u
#define ZL_MOD_LOST             (1u << 5)

#define ZL_AUDIO_FMT_S16_LE     1u
#define ZL_AUDIO_FMT_F32_LE     2u
#define ZL_AUDIO_NO_DEVICE      (1u << 0)

#define ZL_TIMER_WAKE_AUDIO     (1u << 0)
#define ZL_TIMER_WAKE_INPUT     (1u << 1)
#define ZL_WAKE_DEADLINE        (1u << 0)
#define ZL_WAKE_AUDIO           (1u << 1)
#define ZL_WAKE_INPUT           (1u << 2)
#define ZL_WAKE_CLOSE           (1u << 3)
#define ZL_WAKE_RESIZE          (1u << 4)

typedef struct __attribute__((packed)) {
    char     magic[8];          /* "ZLAPPV1\0" */
    uint32_t version;           /* 1 */
    uint32_t flags;             /* bit 0 = ftz_daz */
    uint64_t allowed_slot_mask; /* bits 0..46 */
    uint32_t allowed_sub_ops;   /* bits 0..3 */
    uint32_t core_bytes;
    uint32_t rodata_bytes;
    uint32_t reserved;
    uint8_t  payload_sha256[32];
} ZLPayloadHeader;

typedef struct __attribute__((packed)) {
    uint32_t w;
    uint32_t h;
    uint32_t flags;
    uint32_t min_w;
    uint32_t min_h;
    uint32_t max_w;
    uint32_t max_h;
    uint32_t reserved[5];
} ZLWinDesc;

typedef struct __attribute__((packed)) {
    uint32_t fb_w_px;
    uint32_t fb_h_px;
    uint32_t logical_w;
    uint32_t logical_h;
    uint32_t scale_num;
    uint32_t refresh_mHz;
    uint32_t state_flags;
    uint32_t win_gen;
    uint32_t last_submitted_id;
    uint32_t last_presented_id;
    uint32_t dropped_frames;
    uint32_t reserved0;
    uint64_t last_present_ns;
    uint32_t vblank_period_ns;
    uint32_t reserved1;
    uint8_t  key_bitmap[32];
} ZLWinInfo;

typedef struct __attribute__((packed)) {
    uint32_t w;
    uint32_t h;
    uint32_t stride;
    uint32_t flags;
    uint32_t dmg_x;
    uint32_t dmg_y;
    uint32_t dmg_w;
    uint32_t dmg_h;
} ZLPresentDesc;

typedef struct __attribute__((packed)) {
    uint16_t kind;
    uint16_t mods;
    uint32_t code;
    uint64_t timestamp_ns;
    uint8_t  payload[16];
} ZLInputEvent;

typedef struct __attribute__((packed)) {
    uint32_t sample_rate;
    uint32_t channels;
    uint32_t fmt;
    uint32_t buf_frames;
    uint32_t flags;
    uint32_t reserved;
} ZLAudioDesc;

typedef struct __attribute__((packed)) {
    uint32_t queued_frames;
    uint32_t cap_and_flags;
    uint32_t underruns;
    uint32_t sample_rate;
    uint64_t played_frames;
    uint64_t device_latency_ns;
} ZLAudioStatus;

typedef enum {
    HK_NONE = 0,
    HK_STDIO = 1,
    HK_FILE = 2,
    HK_WINDOW = 3,
    HK_AUDIO = 4,
    HK_GPU = 5,
} ZLHandleKind;

typedef struct {
    int          active;
    int          retired;
    uint16_t     gen;
    ZLHandleKind kind;
    int          fd;
    int          is_save_temp;
    int          win_slot;
    int          audio_slot;
    char         temp_path[1024];
    char         final_path[1024];
} ZLHandleSlot;

/* ---- Global host runtime state ---- */
static mach_timebase_info_data_t g_timebase;
static uint64_t g_allowed_slot_mask = 0;
static uint32_t g_allowed_sub_ops = 0;
static int      g_gpu_enabled = 0;
static int      g_gpu_allow_shaders = 0;
static ZLGpuContext g_gpu_ctx;
static int      g_gpu_open = 0;
static int      g_gpu_win_slot = -1;
static uint32_t g_app_abi_version = 1u;
static uint32_t g_max_windows = 1u;
static uint32_t g_max_audio_streams = 1u;
int             g_ftz_enabled = 1;
void           *g_host_stack_top = NULL;
static int      g_guest_exit_code = 0;
static volatile int g_guest_done = 0;

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_wake_cond = PTHREAD_COND_INITIALIZER;

static ZLHandleSlot g_handles[ZL_HANDLE_CAP];

#define ZL_MAX_ALLOCS 256u
typedef struct {
    int    active;
    void  *addr;
    size_t len;
} ZLAllocEntry;
static ZLAllocEntry g_allocs[ZL_MAX_ALLOCS];
static size_t       g_total_alloc_bytes = 0;

/* Mapped guest address bounds for strict pointer validation before host dereference. */
static uint64_t     g_rodata_base = 0;
static uint64_t     g_rodata_len = 0;
static uint64_t     g_scratch_base = 0;
static uint64_t     g_gstack_base = 0;

/* Window / Metal / Input state (protected by g_lock). */
typedef struct {
    int          active;
    uint32_t     w;
    uint32_t     h;
    uint32_t     fb_w;
    uint32_t     fb_h;
    uint32_t     scale_num;
    uint32_t     refresh_mhz;
    uint32_t     state_flags;
    uint32_t     submitted_id;
    uint32_t     presented_id;
    uint32_t     dropped_frames;
    uint64_t     last_present_ns;
    uint8_t      key_bitmap[32];
    ZLInputEvent input_ring[ZL_INPUT_CAP];
    uint32_t     input_head;
    uint32_t     input_count;
    uint8_t     *stage_pixels;
    uint32_t     stage_w;
    uint32_t     stage_h;
    uint32_t     stage_stride;
    size_t       stage_cap;
    uint32_t     stage_gen;
    uint32_t     upload_tex_w;
    uint32_t     upload_tex_h;
} ZLWinSlot;

static ZLWinSlot    g_windows[ZL_APP_V2_MAX_WINDOWS];
static uint32_t     g_win_open_count = 0;
static int          g_cursor_locked = 0;
static int          g_cursor_lock_win_slot = -1;
static int          g_cursor_hidden = 0;
static uint32_t     g_cursor_shape = 0;

static NSWindow    *g_ns_windows[ZL_APP_V2_MAX_WINDOWS];
static CAMetalLayer *g_metal_layers[ZL_APP_V2_MAX_WINDOWS];
static id<MTLDevice> g_mtl_device = nil;
static id<MTLCommandQueue> g_mtl_queue = nil;
static id<MTLTexture> g_upload_textures[ZL_APP_V2_MAX_WINDOWS];

/* Audio state (CoreAudio SPSC ring or automatic Null Audio Sink fallback). */
typedef struct {
    int          active;
    uint32_t     rate;
    uint32_t     bpf;
    uint32_t     cap_frames;
    uint32_t     queued_frames;
    uint64_t     played_frames;
    uint32_t     underruns;
    uint64_t     last_drain_ns;
    int          null_sink;
} ZLAudioSlot;

static ZLAudioSlot  g_audios[ZL_APP_V2_MAX_AUDIOS];
static uint32_t     g_audio_open_count = 0;

static ZLWinSlot *zl_win_slot_locked(const ZLHandleSlot *s) {
    if (!s || s->kind != HK_WINDOW || s->win_slot < 0 || s->win_slot >= (int)ZL_APP_V2_MAX_WINDOWS) return NULL;
    ZLWinSlot *ws = &g_windows[s->win_slot];
    return ws->active ? ws : NULL;
}

static ZLWinSlot *zl_win_slot_by_idx_locked(int idx) {
    if (idx < 0 || idx >= (int)ZL_APP_V2_MAX_WINDOWS) return NULL;
    ZLWinSlot *ws = &g_windows[idx];
    return ws->active ? ws : NULL;
}

static int zl_alloc_win_slot_locked(void) {
    for (uint32_t i = 0; i < ZL_APP_V2_MAX_WINDOWS; i++) {
        if (!g_windows[i].active) return (int)i;
    }
    return -1;
}

static ZLAudioSlot *zl_audio_slot_locked(const ZLHandleSlot *s) {
    if (!s || s->kind != HK_AUDIO || s->audio_slot < 0 || s->audio_slot >= (int)ZL_APP_V2_MAX_AUDIOS) return NULL;
    ZLAudioSlot *as = &g_audios[s->audio_slot];
    return as->active ? as : NULL;
}

static int zl_alloc_audio_slot_locked(void) {
    for (uint32_t i = 0; i < ZL_APP_V2_MAX_AUDIOS; i++) {
        if (!g_audios[i].active) return (int)i;
    }
    return -1;
}

static uint64_t zl_mono_ns(void) {
    uint64_t t = mach_absolute_time();
    __uint128_t num = (__uint128_t)t * (__uint128_t)g_timebase.numer;
    return (uint64_t)(num / (__uint128_t)g_timebase.denom);
}

static void zl_init_handles(void) {
    memset(g_handles, 0, sizeof(g_handles));
    for (uint32_t i = 0; i < 3; i++) {
        g_handles[i].active = 1;
        g_handles[i].gen = 0;
        g_handles[i].kind = HK_STDIO;
        g_handles[i].fd = (int)i;
    }
    for (uint32_t i = 3; i < ZL_HANDLE_CAP; i++) {
        g_handles[i].gen = 1;
        g_handles[i].fd = -1;
        g_handles[i].win_slot = -1;
        g_handles[i].audio_slot = -1;
    }
}

static ZLHandleSlot *zl_resolve_handle(uint32_t h) {
    uint32_t idx = h & 0xffffu;
    uint32_t gen = (h >> 16) & 0xffffu;
    if (idx >= ZL_HANDLE_CAP) return NULL;
    ZLHandleSlot *s = &g_handles[idx];
    if (!s->active || s->retired) return NULL;
    if (idx <= 2) return gen == 0 ? s : NULL;
    return (gen != 0 && s->gen == (uint16_t)gen) ? s : NULL;
}

static int64_t zl_alloc_handle(ZLHandleKind kind, ZLHandleSlot **out_slot) {
    for (uint32_t i = 3; i < ZL_HANDLE_CAP; i++) {
        if (!g_handles[i].active && !g_handles[i].retired) {
            ZLHandleSlot *s = &g_handles[i];
            s->active = 1;
            s->kind = kind;
            s->fd = -1;
            s->is_save_temp = 0;
            s->temp_path[0] = '\0';
            s->final_path[0] = '\0';
            if (out_slot) *out_slot = s;
            return (int64_t)(((uint32_t)s->gen << 16) | i);
        }
    }
    return ZL_ERR_EMFILE;
}

static void zl_retire_handle(ZLHandleSlot *s) {
    s->active = 0;
    s->kind = HK_NONE;
    s->fd = -1;
    s->win_slot = -1;
    s->audio_slot = -1;
    if (s->gen == 0xffffu) {
        s->retired = 1;
    } else {
        s->gen++;
    }
}

static void zl_push_input_locked(ZLWinSlot *ws, const ZLInputEvent *ev) {
    if (!ws) return;
    if (ev->kind == ZL_INPUT_WIN_CLOSE) {
        ws->state_flags |= ZL_STATE_CLOSE_REQ;
    }
    if (ws->input_count >= ZL_INPUT_CAP) {
        uint32_t drop_pos = ZL_INPUT_CAP;
        for (uint32_t i = 0; i < ws->input_count; i++) {
            uint32_t idx = (ws->input_head + i) % ZL_INPUT_CAP;
            if (ws->input_ring[idx].kind == ZL_INPUT_MOUSE_MOVE) {
                drop_pos = i;
                break;
            }
        }
        if (drop_pos < ws->input_count) {
            for (uint32_t i = drop_pos; i + 1 < ws->input_count; i++) {
                uint32_t dst = (ws->input_head + i) % ZL_INPUT_CAP;
                uint32_t src = (ws->input_head + i + 1) % ZL_INPUT_CAP;
                ws->input_ring[dst] = ws->input_ring[src];
            }
            ws->input_count--;
        }
        ws->state_flags |= ZL_STATE_OVERFLOW;
    }
    if (ws->input_count < ZL_INPUT_CAP) {
        uint32_t tail = (ws->input_head + ws->input_count) % ZL_INPUT_CAP;
        ws->input_ring[tail] = *ev;
        ws->input_count++;
    }
    pthread_cond_broadcast(&g_wake_cond);
}

static int zl_range_within(uint64_t addr, uint64_t len, uint64_t base, uint64_t size) {
    if (base == 0 || size == 0 || addr < base) return 0;
    uint64_t off = addr - base;
    return off <= size && len <= size - off;
}

static int zl_guest_range_writable(uint64_t addr, uint64_t len) {
    if (len == 0) return 1;
    if (addr == 0 || addr > UINT64_MAX - len) return 0;
    if (zl_range_within(addr, len, g_scratch_base, ZL_SCRATCH_SIZE)) return 1;
    if (zl_range_within(addr, len, g_gstack_base, ZL_GUEST_STACK_SIZE)) return 1;
    pthread_mutex_lock(&g_lock);
    int ok = 0;
    for (uint32_t i = 0; i < ZL_MAX_ALLOCS; i++) {
        if (g_allocs[i].active &&
            zl_range_within(addr, len, (uint64_t)(uintptr_t)g_allocs[i].addr, (uint64_t)g_allocs[i].len)) {
            ok = 1;
            break;
        }
    }
    pthread_mutex_unlock(&g_lock);
    return ok;
}

static int zl_guest_range_readable(uint64_t addr, uint64_t len) {
    if (len == 0) return 1;
    if (zl_guest_range_writable(addr, len)) return 1;
    if (g_rodata_len > 0 && zl_range_within(addr, len, g_rodata_base, g_rodata_len)) return 1;
    return 0;
}

static uint64_t zl_wall_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* Maps macOS Carbon/AppKit virtual keycodes to USB HID Usage Page 0x07 (0..255). */
static uint32_t zl_macos_keycode_to_hid(uint16_t kc) {
    switch (kc) {
        case 0x00: return 0x04u; /* A */
        case 0x0B: return 0x05u; /* B */
        case 0x08: return 0x06u; /* C */
        case 0x02: return 0x07u; /* D */
        case 0x0E: return 0x08u; /* E */
        case 0x03: return 0x09u; /* F */
        case 0x05: return 0x0Au; /* G */
        case 0x04: return 0x0Bu; /* H */
        case 0x22: return 0x0Cu; /* I */
        case 0x26: return 0x0Du; /* J */
        case 0x28: return 0x0Eu; /* K */
        case 0x25: return 0x0Fu; /* L */
        case 0x2E: return 0x10u; /* M */
        case 0x2D: return 0x11u; /* N */
        case 0x1F: return 0x12u; /* O */
        case 0x23: return 0x13u; /* P */
        case 0x0C: return 0x14u; /* Q */
        case 0x0F: return 0x15u; /* R */
        case 0x01: return 0x16u; /* S */
        case 0x11: return 0x17u; /* T */
        case 0x20: return 0x18u; /* U */
        case 0x09: return 0x19u; /* V */
        case 0x0D: return 0x1Au; /* W */
        case 0x07: return 0x1Bu; /* X */
        case 0x10: return 0x1Cu; /* Y */
        case 0x06: return 0x1Du; /* Z */
        case 0x12: return 0x1Eu; /* 1 */
        case 0x13: return 0x1Fu; /* 2 */
        case 0x14: return 0x20u; /* 3 */
        case 0x15: return 0x21u; /* 4 */
        case 0x17: return 0x22u; /* 5 */
        case 0x16: return 0x23u; /* 6 */
        case 0x1A: return 0x24u; /* 7 */
        case 0x1C: return 0x25u; /* 8 */
        case 0x19: return 0x26u; /* 9 */
        case 0x1D: return 0x27u; /* 0 */
        case 0x24: return 0x28u; /* Return */
        case 0x35: return 0x29u; /* Escape */
        case 0x33: return 0x2Au; /* BackSpace */
        case 0x30: return 0x2Bu; /* Tab */
        case 0x31: return 0x2Cu; /* Space */
        case 0x1B: return 0x2Du; /* - */
        case 0x18: return 0x2Eu; /* = */
        case 0x21: return 0x2Fu; /* [ */
        case 0x1E: return 0x30u; /* ] */
        case 0x2A: return 0x31u; /* \ */
        case 0x29: return 0x33u; /* ; */
        case 0x27: return 0x34u; /* ' */
        case 0x32: return 0x35u; /* ` */
        case 0x2B: return 0x36u; /* , */
        case 0x2F: return 0x37u; /* . */
        case 0x2C: return 0x38u; /* / */
        case 0x39: return 0x39u; /* CapsLock */
        case 0x7A: return 0x3Au; /* F1 */
        case 0x78: return 0x3Bu; /* F2 */
        case 0x63: return 0x3Cu; /* F3 */
        case 0x76: return 0x3Du; /* F4 */
        case 0x60: return 0x3Eu; /* F5 */
        case 0x61: return 0x3Fu; /* F6 */
        case 0x62: return 0x40u; /* F7 */
        case 0x64: return 0x41u; /* F8 */
        case 0x65: return 0x42u; /* F9 */
        case 0x6D: return 0x43u; /* F10 */
        case 0x67: return 0x44u; /* F11 */
        case 0x6F: return 0x45u; /* F12 */
        case 0x73: return 0x4Au; /* Home */
        case 0x74: return 0x4Bu; /* PageUp */
        case 0x75: return 0x4Cu; /* ForwardDelete */
        case 0x77: return 0x4Du; /* End */
        case 0x79: return 0x4Eu; /* PageDown */
        case 0x7C: return 0x4Fu; /* Right */
        case 0x7B: return 0x50u; /* Left */
        case 0x7D: return 0x51u; /* Down */
        case 0x7E: return 0x52u; /* Up */
        case 0x3B: return 0xE0u; /* LControl */
        case 0x38: return 0xE1u; /* LShift */
        case 0x3A: return 0xE2u; /* LOption */
        case 0x37: return 0xE3u; /* LCommand */
        case 0x3E: return 0xE4u; /* RControl */
        case 0x3C: return 0xE5u; /* RShift */
        case 0x3D: return 0xE6u; /* ROption */
        case 0x36: return 0xE7u; /* RCommand */
        default:   return 0u;
    }
}

static uint16_t zl_nsmods_to_mods(NSEventModifierFlags fl) {
    uint16_t m = 0;
    if (fl & NSEventModifierFlagShift)   m |= ZL_MOD_SHIFT;
    if (fl & NSEventModifierFlagControl) m |= ZL_MOD_CTRL;
    if (fl & NSEventModifierFlagOption)  m |= ZL_MOD_ALT;
    if (fl & NSEventModifierFlagCommand) m |= ZL_MOD_META;
    return m;
}

static void zl_drain_audio_slot_locked(ZLAudioSlot *as, uint64_t now_ns) {
    if (!as || !as->active || !as->null_sink || as->rate == 0) return;
    if (now_ns <= as->last_drain_ns) return;
    uint64_t elapsed_ns = now_ns - as->last_drain_ns;
    /* Overflow-safe (elapsed_ns * as->rate) / 1e9 via quotient+remainder split: */
    uint64_t rate = (uint64_t)as->rate;
    uint64_t whole_s = elapsed_ns / 1000000000ULL;
    uint64_t rem_ns  = elapsed_ns % 1000000000ULL;
    uint64_t due = (whole_s > (uint64_t)as->queued_frames + 1ULL)
        ? ((uint64_t)as->queued_frames + 1ULL)
        : (whole_s * rate + (rem_ns * rate) / 1000000000ULL);
    if (due == 0) return;
    as->last_drain_ns = now_ns;
    if (due <= as->queued_frames) {
        as->queued_frames -= (uint32_t)due;
        as->played_frames += due;
    } else {
        as->played_frames += as->queued_frames;
        as->queued_frames = 0;
        as->underruns++;
    }
}

static void zl_drain_all_audio_locked(uint64_t now_ns) {
    for (uint32_t i = 0; i < ZL_APP_V2_MAX_AUDIOS; i++) {
        if (g_audios[i].active) zl_drain_audio_slot_locked(&g_audios[i], now_ns);
    }
}

static int zl_any_audio_ready_locked(void) {
    for (uint32_t i = 0; i < ZL_APP_V2_MAX_AUDIOS; i++) {
        if (g_audios[i].active && g_audios[i].queued_frames * 2u <= g_audios[i].cap_frames) {
            return 1;
        }
    }
    return 0;
}

static int zl_release_cursor_lock_main(int wslot) {
    int was_locked = 0;
    pthread_mutex_lock(&g_lock);
    if (g_cursor_locked && (wslot < 0 || g_cursor_lock_win_slot == wslot)) {
        was_locked = 1;
        g_cursor_locked = 0;
        g_cursor_lock_win_slot = -1;
    }
    pthread_mutex_unlock(&g_lock);
    if (was_locked) {
        CGAssociateMouseAndMouseCursorPosition(true);
        if (g_cursor_hidden) {
            [NSCursor unhide];
            g_cursor_hidden = 0;
        }
    }
    return was_locked;
}

/* ---- Cocoa Window Delegate & Interactive Metal View ---- */
@interface ZLMetalView : NSView
@property (nonatomic, assign) int winSlot;
@end

@implementation ZLMetalView
- (BOOL)acceptsFirstResponder { return YES; }

- (void)keyDown:(NSEvent *)event {
    uint32_t hid = zl_macos_keycode_to_hid(event.keyCode);
    uint16_t mods = zl_nsmods_to_mods(event.modifierFlags);
    if (event.isARepeat) mods |= ZL_MOD_REPEAT;
    int wslot = self.winSlot;
    pthread_mutex_lock(&g_lock);
    ZLWinSlot *ws = zl_win_slot_by_idx_locked(wslot);
    if (ws) {
        if (hid > 0u && hid < 256u) ws->key_bitmap[hid >> 3] |= (uint8_t)(1u << (hid & 7u));
        ZLInputEvent ev;
        memset(&ev, 0, sizeof(ev));
        ev.kind = ZL_INPUT_KEY_DOWN;
        ev.mods = mods;
        ev.code = hid;
        ev.timestamp_ns = zl_mono_ns();
        zl_push_input_locked(ws, &ev);
    }
    pthread_mutex_unlock(&g_lock);
}

- (void)keyUp:(NSEvent *)event {
    uint32_t hid = zl_macos_keycode_to_hid(event.keyCode);
    uint16_t mods = zl_nsmods_to_mods(event.modifierFlags);
    int wslot = self.winSlot;
    pthread_mutex_lock(&g_lock);
    ZLWinSlot *ws = zl_win_slot_by_idx_locked(wslot);
    if (ws) {
        if (hid > 0u && hid < 256u) ws->key_bitmap[hid >> 3] &= (uint8_t)~(1u << (hid & 7u));
        ZLInputEvent ev;
        memset(&ev, 0, sizeof(ev));
        ev.kind = ZL_INPUT_KEY_UP;
        ev.mods = mods;
        ev.code = hid;
        ev.timestamp_ns = zl_mono_ns();
        zl_push_input_locked(ws, &ev);
    }
    pthread_mutex_unlock(&g_lock);
}

- (void)flagsChanged:(NSEvent *)event {
    uint32_t hid = zl_macos_keycode_to_hid(event.keyCode);
    if (hid == 0u || hid >= 256u) return;
    NSEventModifierFlags fl = event.modifierFlags;
    /* Use macOS device-dependent lower-16-bit modifier masks (NX_DEVICE*KEYMASK) so releasing
     * left Shift/Ctrl/Option/Cmd while the right-side key remains held reports KEY_UP accurately. */
    uint32_t dev_mask = 0u;
    NSEventModifierFlags group_mask = 0u;
    if (hid == 0xE1u) { dev_mask = 0x0002u; group_mask = NSEventModifierFlagShift; }
    else if (hid == 0xE5u) { dev_mask = 0x0004u; group_mask = NSEventModifierFlagShift; }
    else if (hid == 0xE0u) { dev_mask = 0x0001u; group_mask = NSEventModifierFlagControl; }
    else if (hid == 0xE4u) { dev_mask = 0x2000u; group_mask = NSEventModifierFlagControl; }
    else if (hid == 0xE2u) { dev_mask = 0x0020u; group_mask = NSEventModifierFlagOption; }
    else if (hid == 0xE6u) { dev_mask = 0x0040u; group_mask = NSEventModifierFlagOption; }
    else if (hid == 0xE3u) { dev_mask = 0x0008u; group_mask = NSEventModifierFlagCommand; }
    else if (hid == 0xE7u) { dev_mask = 0x0010u; group_mask = NSEventModifierFlagCommand; }
    else if (hid == 0x39u) { group_mask = NSEventModifierFlagCapsLock; }
    else { return; }

    int wslot = self.winSlot;
    pthread_mutex_lock(&g_lock);
    ZLWinSlot *ws = zl_win_slot_by_idx_locked(wslot);
    if (!ws) {
        pthread_mutex_unlock(&g_lock);
        return;
    }
    int prev = (ws->key_bitmap[hid >> 3] & (1u << (hid & 7u))) != 0;
    int down = 0;
    if (dev_mask != 0u) {
        if ((fl & group_mask) == 0) down = 0;
        else if ((fl & 0xffffu) != 0u) down = (fl & dev_mask) != 0u;
        else down = !prev;
    } else {
        down = (fl & group_mask) != 0;
    }
    if (down == prev) {
        pthread_mutex_unlock(&g_lock);
        return;
    }
    if (down) ws->key_bitmap[hid >> 3] |= (uint8_t)(1u << (hid & 7u));
    else ws->key_bitmap[hid >> 3] &= (uint8_t)~(1u << (hid & 7u));
    ZLInputEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = down ? ZL_INPUT_KEY_DOWN : ZL_INPUT_KEY_UP;
    ev.mods = zl_nsmods_to_mods(fl);
    ev.code = hid;
    ev.timestamp_ns = zl_mono_ns();
    zl_push_input_locked(ws, &ev);
    pthread_mutex_unlock(&g_lock);
}

- (void)zlPushMouseMove:(NSEvent *)event {
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    CGFloat h = self.bounds.size.height;
    int32_t x = (int32_t)pt.x;
    int32_t y = (int32_t)(h - pt.y);
    int32_t dx = (int32_t)event.deltaX;
    int32_t dy = (int32_t)event.deltaY;
    int wslot = self.winSlot;
    pthread_mutex_lock(&g_lock);
    ZLWinSlot *ws = zl_win_slot_by_idx_locked(wslot);
    if (ws) {
        ZLInputEvent ev;
        memset(&ev, 0, sizeof(ev));
        ev.mods = zl_nsmods_to_mods(event.modifierFlags);
        ev.timestamp_ns = zl_mono_ns();
        if (g_cursor_locked && g_cursor_lock_win_slot == wslot) {
            ev.kind = ZL_INPUT_MOUSE_MOVE_REL;
            int32_t dxy[2] = { dx, dy };
            memcpy(ev.payload, dxy, sizeof(dxy));
        } else {
            ev.kind = ZL_INPUT_MOUSE_MOVE;
            int32_t xy[2] = { x, y };
            memcpy(ev.payload, xy, sizeof(xy));
        }
        zl_push_input_locked(ws, &ev);
    }
    pthread_mutex_unlock(&g_lock);
}

- (void)zlPushMouseButton:(NSEvent *)event button:(uint32_t)btn down:(int32_t)down {
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    CGFloat h = self.bounds.size.height;
    int32_t p[3] = { (int32_t)pt.x, (int32_t)(h - pt.y), down };
    int wslot = self.winSlot;
    pthread_mutex_lock(&g_lock);
    ZLWinSlot *ws = zl_win_slot_by_idx_locked(wslot);
    if (ws) {
        ZLInputEvent ev;
        memset(&ev, 0, sizeof(ev));
        ev.kind = ZL_INPUT_MOUSE_BUTTON;
        ev.mods = zl_nsmods_to_mods(event.modifierFlags);
        ev.code = btn;
        ev.timestamp_ns = zl_mono_ns();
        memcpy(ev.payload, p, sizeof(p));
        zl_push_input_locked(ws, &ev);
    }
    pthread_mutex_unlock(&g_lock);
}

- (void)mouseMoved:(NSEvent *)event { [self zlPushMouseMove:event]; }
- (void)mouseDragged:(NSEvent *)event { [self zlPushMouseMove:event]; }
- (void)rightMouseDragged:(NSEvent *)event { [self zlPushMouseMove:event]; }
- (void)otherMouseDragged:(NSEvent *)event { [self zlPushMouseMove:event]; }
- (void)mouseDown:(NSEvent *)event { [self zlPushMouseButton:event button:0u down:1]; }
- (void)mouseUp:(NSEvent *)event { [self zlPushMouseButton:event button:0u down:0]; }
- (void)rightMouseDown:(NSEvent *)event { [self zlPushMouseButton:event button:1u down:1]; }
- (void)rightMouseUp:(NSEvent *)event { [self zlPushMouseButton:event button:1u down:0]; }
- (void)otherMouseDown:(NSEvent *)event { [self zlPushMouseButton:event button:2u down:1]; }
- (void)otherMouseUp:(NSEvent *)event { [self zlPushMouseButton:event button:2u down:0]; }

- (void)scrollWheel:(NSEvent *)event {
    int32_t wh[2] = { (int32_t)(event.scrollingDeltaX * 120.0), (int32_t)(event.scrollingDeltaY * 120.0) };
    int wslot = self.winSlot;
    pthread_mutex_lock(&g_lock);
    ZLWinSlot *ws = zl_win_slot_by_idx_locked(wslot);
    if (ws) {
        ZLInputEvent ev;
        memset(&ev, 0, sizeof(ev));
        ev.kind = ZL_INPUT_MOUSE_WHEEL;
        ev.mods = zl_nsmods_to_mods(event.modifierFlags);
        ev.timestamp_ns = zl_mono_ns();
        memcpy(ev.payload, wh, sizeof(wh));
        zl_push_input_locked(ws, &ev);
    }
    pthread_mutex_unlock(&g_lock);
}
@end

@interface ZLWindowDelegate : NSObject <NSWindowDelegate>
@property (nonatomic, assign) int winSlot;
@end

@implementation ZLWindowDelegate
- (BOOL)windowShouldClose:(NSWindow *)sender {
    (void)sender;
    int wslot = self.winSlot;
    pthread_mutex_lock(&g_lock);
    ZLWinSlot *ws = zl_win_slot_by_idx_locked(wslot);
    if (ws) {
        ws->state_flags |= ZL_STATE_CLOSE_REQ;
        ZLInputEvent ev;
        memset(&ev, 0, sizeof(ev));
        ev.kind = ZL_INPUT_WIN_CLOSE;
        ev.timestamp_ns = zl_mono_ns();
        zl_push_input_locked(ws, &ev);
    }
    pthread_mutex_unlock(&g_lock);
    return NO;
}

- (void)windowDidResize:(NSNotification *)notification {
    NSWindow *w = (NSWindow *)notification.object;
    NSRect content = [w contentRectForFrameRect:w.frame];
    CGFloat scale = w.backingScaleFactor > 0.0 ? w.backingScaleFactor : 1.0;
    int wslot = self.winSlot;
    pthread_mutex_lock(&g_lock);
    ZLWinSlot *ws = zl_win_slot_by_idx_locked(wslot);
    if (ws) {
        ws->w = (uint32_t)content.size.width;
        ws->h = (uint32_t)content.size.height;
        ws->fb_w = (uint32_t)(content.size.width * scale);
        ws->fb_h = (uint32_t)(content.size.height * scale);
        ws->scale_num = (uint32_t)(scale * 1000.0 + 0.5);
        ws->state_flags |= ZL_STATE_RESIZED;
        if (g_metal_layers[wslot] != nil) {
            g_metal_layers[wslot].contentsScale = scale;
            g_metal_layers[wslot].drawableSize = CGSizeMake(ws->fb_w, ws->fb_h);
        }
        ZLInputEvent ev;
        memset(&ev, 0, sizeof(ev));
        ev.kind = ZL_INPUT_WIN_RESIZE;
        ev.timestamp_ns = zl_mono_ns();
        memcpy(&ev.payload[0], &ws->fb_w, 4);
        memcpy(&ev.payload[4], &ws->fb_h, 4);
        zl_push_input_locked(ws, &ev);
    }
    pthread_mutex_unlock(&g_lock);
}

- (void)windowDidResignKey:(NSNotification *)notification {
    (void)notification;
    int wslot = self.winSlot;
    (void)zl_release_cursor_lock_main(wslot);
    pthread_mutex_lock(&g_lock);
    ZLWinSlot *ws = zl_win_slot_by_idx_locked(wslot);
    if (ws) {
        ws->state_flags &= ~ZL_STATE_FOCUSED;
        uint64_t now = zl_mono_ns();
        for (uint32_t code = 0; code < 256; code++) {
            if (ws->key_bitmap[code >> 3] & (1u << (code & 7u))) {
                ws->key_bitmap[code >> 3] &= (uint8_t)~(1u << (code & 7u));
                ZLInputEvent ev;
                memset(&ev, 0, sizeof(ev));
                ev.kind = ZL_INPUT_KEY_UP;
                ev.code = code;
                ev.timestamp_ns = now;
                zl_push_input_locked(ws, &ev);
            }
        }
        ZLInputEvent fev;
        memset(&fev, 0, sizeof(fev));
        fev.kind = ZL_INPUT_WIN_FOCUS;
        fev.code = 0;
        fev.timestamp_ns = now;
        zl_push_input_locked(ws, &fev);
    }
    pthread_mutex_unlock(&g_lock);
}

- (void)windowDidBecomeKey:(NSNotification *)notification {
    (void)notification;
    int wslot = self.winSlot;
    pthread_mutex_lock(&g_lock);
    ZLWinSlot *ws = zl_win_slot_by_idx_locked(wslot);
    if (ws) {
        ws->state_flags |= ZL_STATE_FOCUSED;
        ZLInputEvent fev;
        memset(&fev, 0, sizeof(fev));
        fev.kind = ZL_INPUT_WIN_FOCUS;
        fev.code = 1;
        fev.timestamp_ns = zl_mono_ns();
        zl_push_input_locked(ws, &fev);
    }
    pthread_mutex_unlock(&g_lock);
}
@end

static ZLWindowDelegate *g_win_delegates[ZL_APP_V2_MAX_WINDOWS];

static void zl_metal_present_staged(int wslot, uint32_t submitted_id, uint32_t flags) {
    @autoreleasepool {
        if (wslot < 0 || wslot >= (int)ZL_APP_V2_MAX_WINDOWS) return;
        CAMetalLayer *layer = g_metal_layers[wslot];
        if (layer == nil || g_mtl_device == nil || g_mtl_queue == nil) return;

        uint32_t w = 0, h = 0, stride = 0;
        uint8_t *copy_buf = NULL;
        pthread_mutex_lock(&g_lock);
        ZLWinSlot *ws = zl_win_slot_by_idx_locked(wslot);
        if (ws && ws->stage_pixels != NULL && ws->stage_w > 0 && ws->stage_h > 0) {
            w = ws->stage_w;
            h = ws->stage_h;
            stride = ws->stage_stride;
            size_t total = (size_t)stride * (size_t)h;
            copy_buf = (uint8_t *)malloc(total);
            if (copy_buf != NULL) memcpy(copy_buf, ws->stage_pixels, total);
        }
        pthread_mutex_unlock(&g_lock);
        if (copy_buf == NULL) return;

        id<CAMetalDrawable> drawable = [layer nextDrawable];
        if (drawable == nil) {
            free(copy_buf);
            if (flags & ZL_PRESENT_WAIT_VSYNC) {
                struct timespec ts = { 0, 16666667L };
                nanosleep(&ts, NULL);
            }
            pthread_mutex_lock(&g_lock);
            ZLWinSlot *ws2 = zl_win_slot_by_idx_locked(wslot);
            if (ws2) {
                ws2->presented_id = submitted_id;
                ws2->last_present_ns = zl_mono_ns();
            }
            pthread_mutex_unlock(&g_lock);
            return;
        }

        uint32_t out_w = (uint32_t)drawable.texture.width;
        uint32_t out_h = (uint32_t)drawable.texture.height;
        int want_int  = (flags & ZL_PRESENT_SCALE_INTEGER) != 0;
        int want_near = (flags & ZL_PRESENT_SCALE_NEAREST) != 0;
        int want_lin  = (flags & ZL_PRESENT_SCALE_LINEAR) != 0;
        uint32_t upload_w = w, upload_h = h, upload_stride = stride;
        uint8_t *upload_buf = copy_buf;
        uint8_t *scaled_buf = NULL;

        if ((want_int || want_near || want_lin) && out_w > 0 && out_h > 0 &&
            out_w <= 16384u && out_h <= 16384u && (out_w != w || out_h != h)) {
            uint64_t out_bytes = (uint64_t)out_w * (uint64_t)out_h * 4ULL;
            if (out_bytes <= ZL_MAX_FB_BYTES) {
                scaled_buf = (uint8_t *)malloc((size_t)out_bytes);
                if (scaled_buf != NULL) {
                    for (uint64_t p = 0; p < (uint64_t)out_w * (uint64_t)out_h; p++) {
                        scaled_buf[p * 4 + 0] = 0x1bu;
                        scaled_buf[p * 4 + 1] = 0x16u;
                        scaled_buf[p * 4 + 2] = 0x14u;
                        scaled_buf[p * 4 + 3] = 0xffu;
                    }
                    uint32_t dst_w = out_w, dst_h = out_h, off_x = 0, off_y = 0;
                    if (want_int) {
                        uint32_t kx = out_w / w;
                        uint32_t ky = out_h / h;
                        uint32_t k = kx < ky ? kx : ky;
                        if (k >= 1u) {
                            dst_w = w * k;
                            dst_h = h * k;
                            off_x = (out_w - dst_w) / 2u;
                            off_y = (out_h - dst_h) / 2u;
                        }
                    }
                    if (want_lin && !want_int && !want_near) {
                        for (uint32_t y = 0; y < dst_h; y++) {
                            uint64_t sy_fp = ((uint64_t)y * (uint64_t)(h > 1u ? h - 1u : 0u) << 16) /
                                             (uint64_t)(dst_h > 1u ? dst_h - 1u : 1u);
                            uint32_t y0 = (uint32_t)(sy_fp >> 16);
                            uint32_t y1 = y0 + 1u < h ? y0 + 1u : y0;
                            uint32_t fy = (uint32_t)(sy_fp & 0xffffu);
                            uint32_t iy = 65536u - fy;
                            const uint8_t *row0 = copy_buf + (size_t)y0 * stride;
                            const uint8_t *row1 = copy_buf + (size_t)y1 * stride;
                            uint8_t *drow = scaled_buf + ((size_t)(off_y + y) * out_w + off_x) * 4u;
                            for (uint32_t x = 0; x < dst_w; x++) {
                                uint64_t sx_fp = ((uint64_t)x * (uint64_t)(w > 1u ? w - 1u : 0u) << 16) /
                                                 (uint64_t)(dst_w > 1u ? dst_w - 1u : 1u);
                                uint32_t x0 = (uint32_t)(sx_fp >> 16);
                                uint32_t x1 = x0 + 1u < w ? x0 + 1u : x0;
                                uint32_t fx = (uint32_t)(sx_fp & 0xffffu);
                                uint32_t ix = 65536u - fx;
                                for (uint32_t c = 0; c < 3u; c++) {
                                    uint64_t top = (uint64_t)row0[x0 * 4u + c] * ix + (uint64_t)row0[x1 * 4u + c] * fx;
                                    uint64_t bot = (uint64_t)row1[x0 * 4u + c] * ix + (uint64_t)row1[x1 * 4u + c] * fx;
                                    drow[x * 4u + c] = (uint8_t)((top * iy + bot * fy + (1ULL << 31)) >> 32);
                                }
                                drow[x * 4u + 3u] = 0xffu;
                            }
                        }
                    } else {
                        for (uint32_t y = 0; y < dst_h; y++) {
                            uint32_t sy = (uint32_t)(((uint64_t)y * h) / dst_h);
                            const uint8_t *srow = copy_buf + (size_t)sy * stride;
                            uint8_t *drow = scaled_buf + ((size_t)(off_y + y) * out_w + off_x) * 4u;
                            for (uint32_t x = 0; x < dst_w; x++) {
                                uint32_t sx = (uint32_t)(((uint64_t)x * w) / dst_w);
                                memcpy(drow + x * 4u, srow + sx * 4u, 4u);
                            }
                        }
                    }
                    upload_w = out_w;
                    upload_h = out_h;
                    upload_stride = out_w * 4u;
                    upload_buf = scaled_buf;
                }
            }
        }

        if (g_upload_textures[wslot] == nil || g_windows[wslot].upload_tex_w != upload_w || g_windows[wslot].upload_tex_h != upload_h) {
            MTLTextureDescriptor *td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm_sRGB
                                                                                          width:upload_w
                                                                                         height:upload_h
                                                                                      mipmapped:NO];
            td.usage = MTLTextureUsageShaderRead;
            td.storageMode = MTLStorageModeShared;
            g_upload_textures[wslot] = [g_mtl_device newTextureWithDescriptor:td];
            g_windows[wslot].upload_tex_w = upload_w;
            g_windows[wslot].upload_tex_h = upload_h;
        }
        id<MTLTexture> upload_tex = g_upload_textures[wslot];
        if (upload_tex != nil) {
            [upload_tex replaceRegion:MTLRegionMake2D(0, 0, upload_w, upload_h)
                          mipmapLevel:0
                            withBytes:upload_buf
                          bytesPerRow:upload_stride];
        }
        free(scaled_buf);
        free(copy_buf);

        id<MTLCommandBuffer> cmd = [g_mtl_queue commandBuffer];
        id<MTLBlitCommandEncoder> blit = [cmd blitCommandEncoder];
        NSUInteger cw = (NSUInteger)upload_w < drawable.texture.width ? (NSUInteger)upload_w : drawable.texture.width;
        NSUInteger ch = (NSUInteger)upload_h < drawable.texture.height ? (NSUInteger)upload_h : drawable.texture.height;
        [blit copyFromTexture:upload_tex
                  sourceSlice:0
                  sourceLevel:0
                 sourceOrigin:MTLOriginMake(0, 0, 0)
                   sourceSize:MTLSizeMake(cw, ch, 1)
                    toTexture:drawable.texture
             destinationSlice:0
             destinationLevel:0
            destinationOrigin:MTLOriginMake(0, 0, 0)];
        [blit endEncoding];

        [drawable addPresentedHandler:^(id<MTLDrawable> d) {
            uint64_t p_ns = d.presentedTime > 0.0
                ? (uint64_t)(d.presentedTime * 1000000000.0)
                : zl_mono_ns();
            pthread_mutex_lock(&g_lock);
            ZLWinSlot *ws3 = zl_win_slot_by_idx_locked(wslot);
            if (ws3) {
                if (submitted_id > ws3->presented_id) ws3->presented_id = submitted_id;
                ws3->last_present_ns = p_ns;
            }
            pthread_mutex_unlock(&g_lock);
        }];
        [cmd presentDrawable:drawable];
        [cmd commit];
        if (flags & ZL_PRESENT_WAIT_VSYNC) {
            [cmd waitUntilScheduled];
        }
    }
}

/* ---- C/ObjC Host Dispatch (runs strictly on the 1 MiB host stack!) ---- */
int64_t zl_host_dispatch(uint32_t slot, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    uint32_t max_slot = g_gpu_enabled ? ZL_GPU_SLOT_END : ZL_APP_SLOT_END;
    if (slot >= max_slot || ((g_allowed_slot_mask >> slot) & 1ULL) == 0) {
        __builtin_trap();
    }
    switch (slot) {
        case 0: { /* host_exit(code) */
            g_guest_exit_code = (int)(a0 & 0xffu);
            g_guest_done = 1;
            dispatch_async(dispatch_get_main_queue(), ^{
                for (uint32_t wi = 0; wi < ZL_APP_V2_MAX_WINDOWS; wi++) {
                    if (g_ns_windows[wi] != nil) {
                        [g_ns_windows[wi] orderOut:nil];
                        g_ns_windows[wi] = nil;
                    }
                    g_metal_layers[wi] = nil;
                    g_upload_textures[wi] = nil;
                    g_win_delegates[wi] = nil;
                }
                [NSApp stop:nil];
                NSEvent *wake = [NSEvent otherEventWithType:NSEventTypeApplicationDefined
                                                   location:NSZeroPoint
                                              modifierFlags:0
                                                  timestamp:0
                                               windowNumber:0
                                                    context:nil
                                                    subtype:0
                                                      data1:0
                                                      data2:0];
                [NSApp postEvent:wake atStart:YES];
            });
            pthread_exit(NULL);
        }
        case 1: { /* host_read(h, buf, len) */
            if (a2 > ZL_IO_MAX_BYTES) return ZL_ERR_EINVAL;
            if (!zl_guest_range_writable(a1, a2)) return ZL_ERR_EFAULT;
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            int fd = (s && (s->kind == HK_FILE || (s->kind == HK_STDIO && s->fd == 0))) ? s->fd : -1;
            pthread_mutex_unlock(&g_lock);
            if (fd < 0) return ZL_ERR_EBADF;
            if (a2 == 0) return 0;
            ssize_t n = read(fd, (void *)(uintptr_t)a1, (size_t)a2);
            return n < 0 ? (int64_t)(-errno) : (int64_t)n;
        }
        case 2: { /* host_write(h, buf, len) */
            if (a2 > ZL_IO_MAX_BYTES) return ZL_ERR_EINVAL;
            if (!zl_guest_range_readable(a1, a2)) return ZL_ERR_EFAULT;
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            int fd = (s && (s->kind == HK_FILE || (s->kind == HK_STDIO && (s->fd == 1 || s->fd == 2)))) ? s->fd : -1;
            pthread_mutex_unlock(&g_lock);
            if (fd < 0) return ZL_ERR_EBADF;
            if (a2 == 0) return 0;
            ssize_t n = write(fd, (const void *)(uintptr_t)a1, (size_t)a2);
            return n < 0 ? (int64_t)(-errno) : (int64_t)n;
        }
        case 3: { /* host_close(h) - FILE handles only (refuses WINDOW/AUDIO/STDIO!) */
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            if (!s || s->kind != HK_FILE) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EBADF;
            }
            int fd = s->fd;
            int is_save = s->is_save_temp;
            char tmp[1024], dst[1024];
            memcpy(tmp, s->temp_path, sizeof(tmp));
            memcpy(dst, s->final_path, sizeof(dst));
            zl_retire_handle(s);
            pthread_mutex_unlock(&g_lock);
            if (is_save) {
                int fs_rc = fsync(fd);
                int fs_err = errno;
                int cl_rc = close(fd);
                int cl_err = errno;
                if (fs_rc != 0 || cl_rc != 0) {
                    unlink(tmp);
                    return (int64_t)(-(fs_rc != 0 ? fs_err : cl_err));
                }
                if (rename(tmp, dst) != 0) {
                    int rn_err = errno;
                    unlink(tmp);
                    return (int64_t)(-rn_err);
                }
                return 0;
            }
            close(fd);
            return 0;
        }
        case 4: { /* host_mem_alloc(len) */
            if (a0 == 0 || a0 > ZL_MAX_FB_BYTES) return a0 == 0 ? ZL_ERR_EINVAL : ZL_ERR_ENOMEM;
            size_t len = ((size_t)a0 + ZL_PAGE_SIZE - 1u) & ~(size_t)(ZL_PAGE_SIZE - 1u);
            pthread_mutex_lock(&g_lock);
            int slot_i = -1;
            for (uint32_t i = 0; i < ZL_MAX_ALLOCS; i++) {
                if (!g_allocs[i].active) { slot_i = (int)i; break; }
            }
            if (slot_i < 0 || g_total_alloc_bytes + len > ZL_MAX_FB_BYTES) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_ENOMEM;
            }
            void *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
            if (p == MAP_FAILED) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_ENOMEM;
            }
            g_allocs[slot_i].active = 1;
            g_allocs[slot_i].addr = p;
            g_allocs[slot_i].len = len;
            g_total_alloc_bytes += len;
            pthread_mutex_unlock(&g_lock);
            return (int64_t)(uintptr_t)p;
        }
        case 5: { /* host_mem_free(ptr, len) - strictly validates against live g_allocs! */
            if (a0 == 0 || a1 == 0 || a1 > ZL_MAX_FB_BYTES) return ZL_ERR_EINVAL;
            size_t len = ((size_t)a1 + ZL_PAGE_SIZE - 1u) & ~(size_t)(ZL_PAGE_SIZE - 1u);
            void *ptr = (void *)(uintptr_t)a0;
            pthread_mutex_lock(&g_lock);
            int found = -1;
            for (uint32_t i = 0; i < ZL_MAX_ALLOCS; i++) {
                if (g_allocs[i].active && g_allocs[i].addr == ptr && len <= g_allocs[i].len) {
                    found = (int)i;
                    break;
                }
            }
            if (found < 0) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EINVAL;
            }
            size_t mapped = g_allocs[found].len;
            g_allocs[found].active = 0;
            g_allocs[found].addr = NULL;
            g_allocs[found].len = 0;
            g_total_alloc_bytes -= mapped;
            pthread_mutex_unlock(&g_lock);
            return munmap(ptr, mapped) == 0 ? 0 : ZL_ERR_EINVAL;
        }
        case 6: { /* host_clock_mono_ns() */
            return (int64_t)zl_mono_ns();
        }
        case 7: { /* host_clock_wall_ns() */
            return (int64_t)zl_wall_ns();
        }
        case 8: { /* host_sleep_ns(ns) */
            uint64_t ns = a0 > 10000000000ULL ? 10000000000ULL : a0;
            struct timespec ts = { (time_t)(ns / 1000000000ULL), (long)(ns % 1000000000ULL) };
            nanosleep(&ts, NULL);
            return 0;
        }
        case 33: { /* host_win_create(desc, title, title_len) */
            if (!zl_guest_range_readable(a0, sizeof(ZLWinDesc))) return ZL_ERR_EFAULT;
            if (a2 > ZL_MAX_TITLE_BYTES) return ZL_ERR_EINVAL;
            if (a2 > 0 && !zl_guest_range_readable(a1, a2)) return ZL_ERR_EFAULT;
            ZLWinDesc d;
            memcpy(&d, (const void *)(uintptr_t)a0, sizeof(d));
            if (d.w < 16u || d.w > 16384u || d.h < 16u || d.h > 16384u || (d.flags & ~ZL_WIN_FLAG_ALL) != 0) {
                return ZL_ERR_EINVAL;
            }
            if ((d.flags & ZL_WIN_FLAG_FULLSCREEN) && !(g_allowed_sub_ops & ZL_SUBOP_FULLSCREEN)) {
                return ZL_ERR_EPERM;
            }
            char title_buf[ZL_MAX_TITLE_BYTES + 1];
            memset(title_buf, 0, sizeof(title_buf));
            if (a2 > 0 && a1 != 0) memcpy(title_buf, (const void *)(uintptr_t)a1, (size_t)a2);

            pthread_mutex_lock(&g_lock);
            if (g_win_open_count >= g_max_windows) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EMFILE;
            }
            int wslot = zl_alloc_win_slot_locked();
            if (wslot < 0) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EMFILE;
            }
            ZLHandleSlot *hs = NULL;
            int64_t h = zl_alloc_handle(HK_WINDOW, &hs);
            if (h < 0) {
                pthread_mutex_unlock(&g_lock);
                return h;
            }
            hs->win_slot = wslot;
            ZLWinSlot *ws = &g_windows[wslot];
            uint8_t *saved_stage = ws->stage_pixels;
            size_t saved_cap = ws->stage_cap;
            memset(ws, 0, sizeof(*ws));
            ws->active = 1;
            ws->stage_pixels = saved_stage;
            ws->stage_cap = saved_cap;
            ws->w = d.w;
            ws->h = d.h;
            ws->fb_w = d.w;
            ws->fb_h = d.h;
            ws->scale_num = 1000;
            ws->refresh_mhz = 60000;
            ws->state_flags = ZL_STATE_FOCUSED | ((d.flags & ZL_WIN_FLAG_FULLSCREEN) ? ZL_STATE_FULLSCREEN : 0u);
            g_win_open_count++;
            if (g_win_open_count == 1u) {
                g_cursor_locked = 0;
                g_cursor_lock_win_slot = -1;
                g_cursor_shape = 0;
            }
            pthread_mutex_unlock(&g_lock);

            uint32_t w = d.w, ht = d.h, wflags = d.flags;
            NSString *nsTitle = [NSString stringWithUTF8String:title_buf] ?: @"zerolang";
            dispatch_sync(dispatch_get_main_queue(), ^{
                @autoreleasepool {
                    NSWindowStyleMask style = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable;
                    if (wflags & ZL_WIN_FLAG_RESIZABLE) style |= NSWindowStyleMaskResizable;
                    NSRect rect = NSMakeRect(100 + (CGFloat)(wslot * 24), 100 + (CGFloat)(wslot * 24), (CGFloat)w, (CGFloat)ht);
                    NSWindow *win = [[NSWindow alloc] initWithContentRect:rect
                                                                styleMask:style
                                                                  backing:NSBackingStoreBuffered
                                                                    defer:NO];
                    ZLWindowDelegate *del = [[ZLWindowDelegate alloc] init];
                    del.winSlot = wslot;
                    g_ns_windows[wslot] = win;
                    g_win_delegates[wslot] = del;
                    [win setDelegate:del];
                    [win setTitle:nsTitle];
                    [win setAcceptsMouseMovedEvents:YES];
                    ZLMetalView *cv = [[ZLMetalView alloc] initWithFrame:NSMakeRect(0, 0, (CGFloat)w, (CGFloat)ht)];
                    cv.winSlot = wslot;
                    [cv setWantsLayer:YES];
                    [win setContentView:cv];
                    [win makeFirstResponder:cv];
                    if (g_mtl_device == nil) {
                        g_mtl_device = MTLCreateSystemDefaultDevice();
                        if (g_mtl_device != nil) {
                            g_mtl_queue = [g_mtl_device newCommandQueue];
                        }
                    }
                    if (g_mtl_device != nil) {
                        CAMetalLayer *ml = [CAMetalLayer layer];
                        ml.device = g_mtl_device;
                        ml.pixelFormat = MTLPixelFormatBGRA8Unorm_sRGB;
                        ml.framebufferOnly = NO;
                        ml.displaySyncEnabled = YES;
                        CGFloat scale = win.backingScaleFactor > 0.0 ? win.backingScaleFactor : 1.0;
                        ml.contentsScale = scale;
                        ml.drawableSize = CGSizeMake((CGFloat)w * scale, (CGFloat)ht * scale);
                        g_metal_layers[wslot] = ml;
                        [cv setLayer:ml];
                        pthread_mutex_lock(&g_lock);
                        ZLWinSlot *ws2 = zl_win_slot_by_idx_locked(wslot);
                        if (ws2) {
                            ws2->fb_w = (uint32_t)((CGFloat)w * scale);
                            ws2->fb_h = (uint32_t)((CGFloat)ht * scale);
                            ws2->scale_num = (uint32_t)(scale * 1000.0 + 0.5);
                        }
                        pthread_mutex_unlock(&g_lock);
                    }
                    [win makeKeyAndOrderFront:nil];
                    if (wflags & ZL_WIN_FLAG_FULLSCREEN) {
                        [win setCollectionBehavior:NSWindowCollectionBehaviorFullScreenPrimary];
                        [win toggleFullScreen:nil];
                    }
                }
            });
            return h;
        }
        case 34: { /* host_win_destroy(win_h) */
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            ZLWinSlot *ws = zl_win_slot_locked(s);
            if (!s || !ws) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EBADF;
            }
            int wslot = s->win_slot;
            ws->active = 0;
            ws->stage_w = 0;
            ws->stage_h = 0;
            ws->stage_stride = 0;
            if (g_win_open_count > 0u) g_win_open_count--;
            if (g_gpu_open && g_gpu_win_slot == wslot) {
                zl_gpu_destroy(&g_gpu_ctx);
                g_gpu_open = 0;
                g_gpu_win_slot = -1;
                for (uint32_t gi = 0; gi < ZL_HANDLE_CAP; gi++) {
                    if (g_handles[gi].active && g_handles[gi].kind == HK_GPU) zl_retire_handle(&g_handles[gi]);
                }
            }
            int remaining_wins = (int)g_win_open_count;
            zl_retire_handle(s);
            pthread_mutex_unlock(&g_lock);
            dispatch_sync(dispatch_get_main_queue(), ^{
                int released_lock = zl_release_cursor_lock_main(wslot);
                if (remaining_wins == 0 || released_lock) {
                    if (g_cursor_hidden) {
                        [NSCursor unhide];
                        g_cursor_hidden = 0;
                    }
                    g_cursor_shape = 0;
                    [[NSCursor arrowCursor] set];
                }
                if (g_ns_windows[wslot] != nil) {
                    [g_ns_windows[wslot] setDelegate:nil];
                    [g_ns_windows[wslot] orderOut:nil];
                    g_ns_windows[wslot] = nil;
                }
                g_win_delegates[wslot] = nil;
                g_metal_layers[wslot] = nil;
                g_upload_textures[wslot] = nil;
            });
            return 0;
        }
        case 35: { /* host_win_info(win_h, out[96]) */
            if (!zl_guest_range_writable(a1, sizeof(ZLWinInfo))) return ZL_ERR_EFAULT;
            ZLWinInfo *out = (ZLWinInfo *)(uintptr_t)a1;
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            ZLWinSlot *ws = zl_win_slot_locked(s);
            if (!s || !ws) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EBADF;
            }
            memset(out, 0, sizeof(*out));
            out->fb_w_px = ws->fb_w;
            out->fb_h_px = ws->fb_h;
            out->logical_w = ws->w;
            out->logical_h = ws->h;
            out->scale_num = ws->scale_num;
            out->refresh_mHz = ws->refresh_mhz;
            out->state_flags = ws->state_flags;
            out->win_gen = s->gen;
            out->last_submitted_id = ws->submitted_id;
            out->last_presented_id = ws->presented_id;
            out->dropped_frames = ws->dropped_frames;
            out->last_present_ns = ws->last_present_ns;
            out->vblank_period_ns = 16666667u;
            memcpy(out->key_bitmap, ws->key_bitmap, 32);
            ws->state_flags &= ~ZL_STATE_RESIZED;
            pthread_mutex_unlock(&g_lock);
            return 0;
        }
        case 36: { /* host_win_present(win_h, desc[32], pixels, pixel_bytes) */
            if (!zl_guest_range_readable(a1, sizeof(ZLPresentDesc))) return ZL_ERR_EFAULT;
            ZLPresentDesc d;
            memcpy(&d, (const void *)(uintptr_t)a1, sizeof(d));
            if (d.w == 0 || d.h == 0 || d.w > 16384u || d.h > 16384u ||
                d.stride < d.w * 4u || (d.stride & 3u) != 0 || (d.flags & ~ZL_PRESENT_ALL_MASK) != 0) {
                return ZL_ERR_EINVAL;
            }
            uint64_t need = (uint64_t)d.stride * (uint64_t)d.h;
            if (need > ZL_MAX_FB_BYTES || need > a3) return ZL_ERR_EINVAL;
            if (!zl_guest_range_readable(a2, need)) return ZL_ERR_EFAULT;
            const uint8_t *pix = (const uint8_t *)(uintptr_t)a2;

            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            ZLWinSlot *ws = zl_win_slot_locked(s);
            if (!s || !ws) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EBADF;
            }
            int wslot = s->win_slot;
            if ((size_t)need > ws->stage_cap) {
                uint8_t *nb = (uint8_t *)realloc(ws->stage_pixels, (size_t)need);
                if (!nb) {
                    pthread_mutex_unlock(&g_lock);
                    return ZL_ERR_ENOMEM;
                }
                ws->stage_pixels = nb;
                ws->stage_cap = (size_t)need;
            }
            memcpy(ws->stage_pixels, pix, (size_t)need);
            ws->stage_w = d.w;
            ws->stage_h = d.h;
            ws->stage_stride = d.stride;
            ws->stage_gen++;
            uint32_t sid = ++ws->submitted_id;
            pthread_mutex_unlock(&g_lock);

            zl_metal_present_staged(wslot, sid, d.flags);
            return 0;
        }
        case 37: { /* host_win_set_title(win_h, title, title_len) */
            if (a2 > ZL_MAX_TITLE_BYTES) return ZL_ERR_EINVAL;
            if (a2 > 0 && !zl_guest_range_readable(a1, a2)) return ZL_ERR_EFAULT;
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            ZLWinSlot *ws = zl_win_slot_locked(s);
            int wslot = (s && ws) ? s->win_slot : -1;
            pthread_mutex_unlock(&g_lock);
            if (wslot < 0) return ZL_ERR_EBADF;
            char buf[ZL_MAX_TITLE_BYTES + 1];
            memset(buf, 0, sizeof(buf));
            if (a2 > 0 && a1 != 0) memcpy(buf, (const void *)(uintptr_t)a1, (size_t)a2);
            NSString *t = [NSString stringWithUTF8String:buf] ?: @"zerolang";
            dispatch_async(dispatch_get_main_queue(), ^{
                if (g_ns_windows[wslot] != nil) [g_ns_windows[wslot] setTitle:t];
            });
            return 0;
        }
        case 38: { /* host_win_set_mode(win_h, mode_op, val) */
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            ZLWinSlot *ws = zl_win_slot_locked(s);
            int wslot = (s && ws) ? s->win_slot : -1;
            int is_focused = ws ? ((ws->state_flags & ZL_STATE_FOCUSED) != 0) : 0;
            pthread_mutex_unlock(&g_lock);
            if (wslot < 0) return ZL_ERR_EBADF;
            uint32_t bit = 0;
            if (a1 == 1) bit = ZL_SUBOP_CURSOR_SHAPE;
            else if (a1 == 2) bit = ZL_SUBOP_FULLSCREEN;
            else if (a1 == 3) bit = ZL_SUBOP_CURSOR_LOCK;
            else if (a1 == 4) bit = ZL_SUBOP_CLOSE_ACK;
            else return ZL_ERR_EINVAL;
            if ((g_allowed_sub_ops & bit) == 0) return ZL_ERR_EPERM;
            if (a1 == 1) { /* CURSOR_SHAPE */
                if (a2 > 4u) return ZL_ERR_EINVAL;
                uint32_t shape = (uint32_t)a2;
                dispatch_sync(dispatch_get_main_queue(), ^{
                    g_cursor_shape = shape;
                    if (shape == 4u) {
                        if (!g_cursor_hidden) { [NSCursor hide]; g_cursor_hidden = 1; }
                    } else {
                        if (g_cursor_hidden && !g_cursor_locked) { [NSCursor unhide]; g_cursor_hidden = 0; }
                        if (shape == 0u) [[NSCursor arrowCursor] set];
                        else if (shape == 1u) [[NSCursor IBeamCursor] set];
                        else if (shape == 2u) [[NSCursor pointingHandCursor] set];
                        else [[NSCursor crosshairCursor] set];
                    }
                });
                return 0;
            }
            if (a1 == 2) { /* FULLSCREEN */
                int want_fs = (a2 != 0);
                dispatch_sync(dispatch_get_main_queue(), ^{
                    NSWindow *win = g_ns_windows[wslot];
                    if (win != nil) {
                        BOOL is_fs = (win.styleMask & NSWindowStyleMaskFullScreen) != 0;
                        if ((want_fs && !is_fs) || (!want_fs && is_fs)) {
                            [win toggleFullScreen:nil];
                        }
                    }
                });
                pthread_mutex_lock(&g_lock);
                ZLWinSlot *ws2 = zl_win_slot_by_idx_locked(wslot);
                if (ws2) {
                    if (want_fs) ws2->state_flags |= ZL_STATE_FULLSCREEN;
                    else ws2->state_flags &= ~ZL_STATE_FULLSCREEN;
                }
                pthread_mutex_unlock(&g_lock);
                return 0;
            }
            if (a1 == 3) { /* CURSOR_LOCK (focus-checked) */
                if (a2 != 0) {
                    if (!is_focused) return ZL_ERR_EPERM;
                    __block int64_t lock_rc = 0;
                    dispatch_sync(dispatch_get_main_queue(), ^{
                        NSWindow *win = g_ns_windows[wslot];
                        if (win == nil || ![win isKeyWindow]) {
                            pthread_mutex_lock(&g_lock);
                            ZLWinSlot *ws2 = zl_win_slot_by_idx_locked(wslot);
                            if (ws2) ws2->state_flags &= ~ZL_STATE_FOCUSED;
                            pthread_mutex_unlock(&g_lock);
                            lock_rc = ZL_ERR_EPERM;
                            return;
                        }
                        CGAssociateMouseAndMouseCursorPosition(false);
                        if (!g_cursor_hidden) { [NSCursor hide]; g_cursor_hidden = 1; }
                        pthread_mutex_lock(&g_lock);
                        g_cursor_locked = 1;
                        g_cursor_lock_win_slot = wslot;
                        pthread_mutex_unlock(&g_lock);
                    });
                    return lock_rc;
                } else {
                    dispatch_sync(dispatch_get_main_queue(), ^{
                        (void)zl_release_cursor_lock_main(wslot);
                    });
                    return 0;
                }
            }
            /* a1 == 4: CLOSE_ACK */
            pthread_mutex_lock(&g_lock);
            ZLWinSlot *ws3 = zl_win_slot_by_idx_locked(wslot);
            if (ws3) ws3->state_flags &= ~ZL_STATE_CLOSE_REQ;
            pthread_mutex_unlock(&g_lock);
            return 0;
        }
        case 39: { /* host_input_poll(win_h, out, max) */
            uint32_t max_n = a2 > ZL_INPUT_CAP ? ZL_INPUT_CAP : (uint32_t)a2;
            if (max_n > 0 && !zl_guest_range_writable(a1, (uint64_t)max_n * sizeof(ZLInputEvent))) return ZL_ERR_EFAULT;
            ZLInputEvent *out = (ZLInputEvent *)(uintptr_t)a1;
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            ZLWinSlot *ws = zl_win_slot_locked(s);
            if (!s || !ws) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EBADF;
            }
            uint32_t n = ws->input_count < max_n ? ws->input_count : max_n;
            uint16_t lost = (ws->state_flags & ZL_STATE_OVERFLOW) ? (uint16_t)ZL_MOD_LOST : 0u;
            for (uint32_t i = 0; i < n; i++) {
                out[i] = ws->input_ring[ws->input_head];
                out[i].mods |= lost;
                ws->input_head = (ws->input_head + 1u) % ZL_INPUT_CAP;
                ws->input_count--;
            }
            if (n > 0) ws->state_flags &= ~ZL_STATE_OVERFLOW;
            pthread_mutex_unlock(&g_lock);
            return (int64_t)n;
        }
        case 40: { /* host_audio_open(desc[24]) */
            if (!zl_guest_range_readable(a0, sizeof(ZLAudioDesc))) return ZL_ERR_EFAULT;
            ZLAudioDesc d;
            memcpy(&d, (const void *)(uintptr_t)a0, sizeof(d));
            if (d.sample_rate < 8000u || d.sample_rate > 192000u || d.channels != 2u ||
                (d.fmt != ZL_AUDIO_FMT_S16_LE && d.fmt != ZL_AUDIO_FMT_F32_LE) ||
                d.buf_frames < 64u || d.buf_frames > 65536u || d.reserved != 0) {
                return ZL_ERR_EINVAL;
            }
            pthread_mutex_lock(&g_lock);
            if (g_audio_open_count >= g_max_audio_streams) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EMFILE;
            }
            int aslot = zl_alloc_audio_slot_locked();
            if (aslot < 0) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EMFILE;
            }
            ZLHandleSlot *hs = NULL;
            int64_t h = zl_alloc_handle(HK_AUDIO, &hs);
            if (h < 0) {
                pthread_mutex_unlock(&g_lock);
                return h;
            }
            hs->audio_slot = aslot;
            ZLAudioSlot *as = &g_audios[aslot];
            memset(as, 0, sizeof(*as));
            as->active = 1;
            as->rate = d.sample_rate;
            as->bpf = d.channels * (d.fmt == ZL_AUDIO_FMT_F32_LE ? 4u : 2u);
            as->cap_frames = d.buf_frames;
            as->last_drain_ns = zl_mono_ns();
            as->null_sink = 1;
            g_audio_open_count++;
            pthread_mutex_unlock(&g_lock);
            return h;
        }
        case 41: { /* host_audio_write(audio_h, samples, byte_len) */
            if (a2 > ZL_IO_MAX_BYTES) return ZL_ERR_EINVAL;
            if (a2 > 0 && !zl_guest_range_readable(a1, a2)) return ZL_ERR_EFAULT;
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            ZLAudioSlot *as = zl_audio_slot_locked(s);
            if (!s || !as || as->bpf == 0u) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EBADF;
            }
            uint64_t now = zl_mono_ns();
            zl_drain_audio_slot_locked(as, now);
            uint32_t req_frames = (uint32_t)(a2 / as->bpf);
            uint32_t avail = as->cap_frames > as->queued_frames ? (as->cap_frames - as->queued_frames) : 0;
            uint32_t take = req_frames < avail ? req_frames : avail;
            if (as->queued_frames == 0 && take > 0) as->last_drain_ns = now;
            as->queued_frames += take;
            int64_t accepted = (int64_t)take * (int64_t)as->bpf;
            pthread_mutex_unlock(&g_lock);
            return accepted;
        }
        case 42: { /* host_audio_status(audio_h, out[32]) */
            if (!zl_guest_range_writable(a1, sizeof(ZLAudioStatus))) return ZL_ERR_EFAULT;
            ZLAudioStatus *out = (ZLAudioStatus *)(uintptr_t)a1;
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            ZLAudioSlot *as = zl_audio_slot_locked(s);
            if (!s || !as) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EBADF;
            }
            zl_drain_audio_slot_locked(as, zl_mono_ns());
            out->queued_frames = as->queued_frames;
            uint32_t fl = as->null_sink ? ZL_AUDIO_NO_DEVICE : 0u;
            out->cap_and_flags = (as->cap_frames & 0x00ffffffu) | (fl << 24);
            out->underruns = as->underruns;
            out->sample_rate = as->rate;
            out->played_frames = as->played_frames;
            out->device_latency_ns = as->null_sink ? 0ULL : 5000000ULL;
            pthread_mutex_unlock(&g_lock);
            return 0;
        }
        case 43: { /* host_audio_close(audio_h) */
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            ZLAudioSlot *as = zl_audio_slot_locked(s);
            if (!s || !as) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EBADF;
            }
            as->active = 0;
            if (g_audio_open_count > 0u) g_audio_open_count--;
            zl_retire_handle(s);
            pthread_mutex_unlock(&g_lock);
            return 0;
        }
        case 44: { /* host_timer_wait_until(win_h, deadline_ns, flags) */
            if (a2 & ~(uint64_t)(ZL_TIMER_WAKE_AUDIO | ZL_TIMER_WAKE_INPUT)) return ZL_ERR_EINVAL;
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            ZLWinSlot *ws = zl_win_slot_locked(s);
            if (!s || !ws) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EBADF;
            }
            int wake_in = (a2 & ZL_TIMER_WAKE_INPUT) != 0;
            int wake_au = (a2 & ZL_TIMER_WAKE_AUDIO) != 0;
            uint64_t now = zl_mono_ns();
            zl_drain_all_audio_locked(now);
            int audio_ready = wake_au && zl_any_audio_ready_locked();
            while (!(ws->state_flags & ZL_STATE_CLOSE_REQ) &&
                   !(wake_in && ws->input_count > 0) &&
                   !audio_ready &&
                   now < a1) {
                uint64_t target_ns = a1;
                if (wake_au) {
                    for (uint32_t ai = 0; ai < ZL_APP_V2_MAX_AUDIOS; ai++) {
                        ZLAudioSlot *as = &g_audios[ai];
                        if (as->active && as->rate > 0u && as->queued_frames > as->cap_frames / 2u) {
                            uint32_t to_drain = as->queued_frames - (as->cap_frames / 2u);
                            uint64_t dns = ((uint64_t)to_drain * 1000000000ULL + as->rate - 1ULL) / as->rate;
                            if (dns <= UINT64_MAX - now && now + dns < target_ns) target_ns = now + dns;
                        }
                    }
                }
                uint64_t wait_ns = target_ns > now ? (target_ns - now) : 0;
                if (wait_ns == 0) break;
                struct timespec absts;
                clock_gettime(CLOCK_REALTIME, &absts);
                uint64_t nsec = (uint64_t)absts.tv_nsec + wait_ns;
                absts.tv_sec += (time_t)(nsec / 1000000000ULL);
                absts.tv_nsec = (long)(nsec % 1000000000ULL);
                pthread_cond_timedwait(&g_wake_cond, &g_lock, &absts);
                now = zl_mono_ns();
                zl_drain_all_audio_locked(now);
                audio_ready = wake_au && zl_any_audio_ready_locked();
            }
            now = zl_mono_ns();
            zl_drain_all_audio_locked(now);
            uint64_t reason = 0;
            if (ws->state_flags & ZL_STATE_CLOSE_REQ) reason |= ZL_WAKE_CLOSE;
            if (wake_in && ws->input_count > 0) reason |= ZL_WAKE_INPUT;
            if (wake_au && zl_any_audio_ready_locked()) {
                reason |= ZL_WAKE_AUDIO;
            }
            if (now >= a1 || reason == 0) reason |= ZL_WAKE_DEADLINE;
            pthread_mutex_unlock(&g_lock);
            return (int64_t)reason;
        }
        case 45:
        case 46: {
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *ws = zl_resolve_handle((uint32_t)a0);
            pthread_mutex_unlock(&g_lock);
            if (!ws || ws->kind != HK_WINDOW) return ZL_ERR_EBADF;
            __block int fd = -1;
            char tmp_path[1024];
            char dst_path[1024];
            tmp_path[0] = '\0';
            dst_path[0] = '\0';
            char *tmp_ptr = tmp_path;
            char *dst_ptr = dst_path;
            int is_save = (slot == 46);
            dispatch_sync(dispatch_get_main_queue(), ^{
                @autoreleasepool {
                    if (!is_save) {
                        NSOpenPanel *panel = [NSOpenPanel openPanel];
                        if ([panel runModal] == NSModalResponseOK && panel.URL != nil) {
                            const char *p = panel.URL.fileSystemRepresentation;
                            struct stat lst;
                            if (lstat(p, &lst) == 0 && S_ISREG(lst.st_mode)) {
                                int ofd = open(p, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
                                if (ofd >= 0) {
                                    struct stat st;
                                    if (fstat(ofd, &st) == 0 && S_ISREG(st.st_mode) &&
                                        st.st_dev == lst.st_dev && st.st_ino == lst.st_ino) {
                                        int fl = fcntl(ofd, F_GETFL);
                                        if (fl >= 0) (void)fcntl(ofd, F_SETFL, fl & ~O_NONBLOCK);
                                        fd = ofd;
                                    } else {
                                        close(ofd);
                                    }
                                }
                            }
                        }
                    } else {
                        NSSavePanel *panel = [NSSavePanel savePanel];
                        if ([panel runModal] == NSModalResponseOK && panel.URL != nil) {
                            const char *p = panel.URL.fileSystemRepresentation;
                            struct stat lst;
                            int target_ok = (lstat(p, &lst) == 0) ? S_ISREG(lst.st_mode) : (errno == ENOENT);
                            int n1 = snprintf(dst_ptr, 1024, "%s", p);
                            int n2 = snprintf(tmp_ptr, 1024, "%s.zltmp.XXXXXX", p);
                            if (target_ok && n1 > 0 && n1 < 1024 && n2 > 0 && n2 < 1024) {
                                fd = mkstemp(tmp_ptr);
                                if (fd >= 0) (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
                            }
                        }
                    }
                }
            });
            if (fd < 0) return ZL_ERR_ECANCELED;
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *fs = NULL;
            int64_t fh = zl_alloc_handle(HK_FILE, &fs);
            if (fh < 0) {
                pthread_mutex_unlock(&g_lock);
                close(fd);
                if (is_save) unlink(tmp_path);
                return fh;
            }
            fs->fd = fd;
            fs->is_save_temp = is_save;
            if (is_save) {
                memcpy(fs->temp_path, tmp_path, sizeof(fs->temp_path));
                memcpy(fs->final_path, dst_path, sizeof(fs->final_path));
            }
            pthread_mutex_unlock(&g_lock);
            return fh;
        }
        case 47: { /* host_gpu_init(win_h, desc[32]) */
            if (!g_gpu_enabled) return ZL_ERR_ENOSYS;
            if (!zl_guest_range_readable(a1, ZL_GPU_INIT_DESC_BYTES)) return ZL_ERR_EFAULT;
            uint8_t desc[ZL_GPU_INIT_DESC_BYTES];
            memcpy(desc, (const void *)(uintptr_t)a1, sizeof(desc));
            uint32_t req_mem = zl_gpu_u32le(desc);
            uint32_t flags = zl_gpu_u32le(desc + 4u);
            if (flags != 0u) return ZL_ERR_EINVAL;
            for (size_t ri = 8u; ri < ZL_GPU_INIT_DESC_BYTES; ri += 4u) {
                if (zl_gpu_u32le(desc + ri) != 0u) return ZL_ERR_EINVAL;
            }
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *win = zl_resolve_handle((uint32_t)a0);
            ZLWinSlot *ws = zl_win_slot_locked(win);
            if (!win || !ws) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EBADF;
            }
            if (g_gpu_open) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EMFILE;
            }
            uint32_t sw_w = ws->w > 0 ? ws->w : ws->fb_w;
            uint32_t sw_h = ws->h > 0 ? ws->h : ws->fb_h;
            int irc = zl_gpu_init(&g_gpu_ctx, sw_w, sw_h, (uint64_t)req_mem, g_gpu_allow_shaders);
            if (irc != ZL_GPU_ERR_OK) {
                pthread_mutex_unlock(&g_lock);
                return (int64_t)irc;
            }
            int64_t h = zl_alloc_handle(HK_GPU, NULL);
            if (h < 0) {
                zl_gpu_destroy(&g_gpu_ctx);
                pthread_mutex_unlock(&g_lock);
                return h;
            }
            g_gpu_open = 1;
            g_gpu_win_slot = win->win_slot;
            pthread_mutex_unlock(&g_lock);
            return h;
        }
        case 48: { /* host_gpu_submit(gpu_h, stream, stream_len, out_result[32]) */
            if (!g_gpu_enabled) return ZL_ERR_ENOSYS;
            if (a2 == 0 || a2 > ZL_GPU_MAX_STREAM_BYTES) return ZL_ERR_EINVAL;
            if (!zl_guest_range_readable(a1, a2) || !zl_guest_range_writable(a3, ZL_GPU_SUBMIT_RES_BYTES)) return ZL_ERR_EFAULT;
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            if (!s || s->kind != HK_GPU || !g_gpu_open) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EBADF;
            }
            ZLGpuSubmitResult res;
            memset(&res, 0, sizeof(res));
            int src = zl_gpu_submit(&g_gpu_ctx, (const uint8_t *)(uintptr_t)a1, (size_t)a2, &res);
            if (src != ZL_GPU_ERR_OK) {
                pthread_mutex_unlock(&g_lock);
                return (int64_t)src;
            }
            uint32_t present_sid = 0;
            int present_wslot = g_gpu_win_slot;
            ZLWinSlot *ws = zl_win_slot_by_idx_locked(present_wslot);
            if (ws && res.present_count > 0 && g_gpu_ctx.swapchain_pixels && g_gpu_ctx.swapchain_bytes <= ZL_MAX_FB_BYTES) {
                if (g_gpu_ctx.swapchain_bytes > ws->stage_cap) {
                    uint8_t *nb = (uint8_t *)realloc(ws->stage_pixels, g_gpu_ctx.swapchain_bytes);
                    if (nb) {
                        ws->stage_pixels = nb;
                        ws->stage_cap = g_gpu_ctx.swapchain_bytes;
                    }
                }
                if (ws->stage_pixels && g_gpu_ctx.swapchain_bytes <= ws->stage_cap) {
                    memcpy(ws->stage_pixels, g_gpu_ctx.swapchain_pixels, g_gpu_ctx.swapchain_bytes);
                    ws->stage_w = g_gpu_ctx.swapchain_w;
                    ws->stage_h = g_gpu_ctx.swapchain_h;
                    ws->stage_stride = g_gpu_ctx.swapchain_w * 4u;
                    ws->stage_gen++;
                    present_sid = ++ws->submitted_id;
                }
            }
            pthread_mutex_unlock(&g_lock);
            if (present_sid > 0 && present_wslot >= 0) {
                /* Scale logical-sized GPU swapchain frames to fill Retina/HiDPI Metal drawables. */
                zl_metal_present_staged(present_wslot, present_sid, ZL_PRESENT_SCALE_NEAREST);
            }
            memcpy((void *)(uintptr_t)a3, &res, sizeof(res));
            return 0;
        }
        case 49: { /* host_gpu_readback(gpu_h, res_id, out_buf, byte_len) */
            if (!g_gpu_enabled) return ZL_ERR_ENOSYS;
            if (a1 > 0xffffffffULL || a3 > ZL_GPU_MAX_STREAM_BYTES) return ZL_ERR_EINVAL;
            if (a3 > 0 && !zl_guest_range_writable(a2, a3)) return ZL_ERR_EFAULT;
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            if (!s || s->kind != HK_GPU || !g_gpu_open) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EBADF;
            }
            int64_t rrc = zl_gpu_readback_range(&g_gpu_ctx, (uint32_t)a1, (uint8_t *)(uintptr_t)a2, (size_t)a3);
            pthread_mutex_unlock(&g_lock);
            return rrc;
        }
        case 50: { /* host_gpu_destroy(gpu_h) */
            if (!g_gpu_enabled) return ZL_ERR_ENOSYS;
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            if (!s || s->kind != HK_GPU) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EBADF;
            }
            zl_gpu_destroy(&g_gpu_ctx);
            g_gpu_open = 0;
            g_gpu_win_slot = -1;
            zl_retire_handle(s);
            pthread_mutex_unlock(&g_lock);
            return 0;
        }
        default:
            return ZL_ERR_ENOSYS;
    }
}

/* ---- Audited AArch64 Host-Stack Switch Trampoline (192 KiB guest stack <-> 1 MiB host stack) ---- */
extern void zl_host_stack_switch(void);
extern void zl_enter_guest_asm(void *core_va, void *ctx_va, void *guest_sp_top, int ftz_on, void **host_sp_slot);

void zl_guest_returned_unexpectedly(void) {
    g_guest_exit_code = 1;
    g_guest_done = 1;
    dispatch_async(dispatch_get_main_queue(), ^{ [NSApp stop:nil]; });
    pthread_exit(NULL);
}

__asm__(
    ".text\n"
    ".p2align 4\n"
    ".globl _zl_enter_guest_asm\n"
    "_zl_enter_guest_asm:\n"
    "  mov x9, sp\n"
    "  str x9, [x4]\n"
    "  cbz w3, 1f\n"
    "  mrs x10, fpcr\n"
    "  orr x10, x10, #(1 << 24)\n"
    "  msr fpcr, x10\n"
    "1:\n"
    "  adrp x30, _zl_guest_return_landing@PAGE\n"
    "  add x30, x30, _zl_guest_return_landing@PAGEOFF\n"
    "  mov sp, x2\n"
    "  mov x16, x0\n"
    "  mov x0, x1\n"
    "  br x16\n"
    "\n"
    ".p2align 4\n"
    ".globl _zl_guest_return_landing\n"
    "_zl_guest_return_landing:\n"
    /* If a guest core executes `ret` instead of `host_exit`, restore the 1 MiB host stack first! */
    "  adrp x17, _g_host_stack_top@PAGE\n"
    "  ldr x17, [x17, _g_host_stack_top@PAGEOFF]\n"
    "  mov sp, x17\n"
    "  bl _zl_guest_returned_unexpectedly\n"
    "  brk #1\n"
    "\n"
    ".p2align 4\n"
    ".globl _zl_host_stack_switch\n"
    "_zl_host_stack_switch:\n"
    "  adrp x17, _g_host_stack_top@PAGE\n"
    "  ldr x17, [x17, _g_host_stack_top@PAGEOFF]\n"
    "  sub x17, x17, #192\n"
    "  mov x9, sp\n"
    "  stp x9, x30, [x17, #0]\n"
    "  stp x19, x20, [x17, #16]\n"
    "  stp x21, x22, [x17, #32]\n"
    "  stp x23, x24, [x17, #48]\n"
    "  stp x25, x26, [x17, #64]\n"
    "  stp x27, x28, [x17, #80]\n"
    "  str x29, [x17, #96]\n"
    "  stp d8, d9, [x17, #112]\n"
    "  stp d10, d11, [x17, #128]\n"
    "  stp d12, d13, [x17, #144]\n"
    "  stp d14, d15, [x17, #160]\n"
    "  mov sp, x17\n"
    "  mov x4, x3\n"
    "  mov x3, x2\n"
    "  mov x2, x1\n"
    "  mov x1, x0\n"
    "  mov w0, w16\n"
    "  bl _zl_host_dispatch\n"
    "  adrp x10, _g_ftz_enabled@PAGE\n"
    "  ldr w10, [x10, _g_ftz_enabled@PAGEOFF]\n"
    "  cbz w10, 2f\n"
    "  mrs x11, fpcr\n"
    "  orr x11, x11, #(1 << 24)\n"
    "  msr fpcr, x11\n"
    "2:\n"
    "  mov x17, sp\n"
    "  ldp d8, d9, [x17, #112]\n"
    "  ldp d10, d11, [x17, #128]\n"
    "  ldp d12, d13, [x17, #144]\n"
    "  ldp d14, d15, [x17, #160]\n"
    "  ldr x29, [x17, #96]\n"
    "  ldp x19, x20, [x17, #16]\n"
    "  ldp x21, x22, [x17, #32]\n"
    "  ldp x23, x24, [x17, #48]\n"
    "  ldp x25, x26, [x17, #64]\n"
    "  ldp x27, x28, [x17, #80]\n"
    "  ldp x9, x30, [x17, #0]\n"
    "  mov sp, x9\n"
    "  ret\n"
);

/* ---- Guest worker thread entry ---- */
typedef struct {
    const uint8_t *payload;
    size_t         payload_len;
    int            argc;
    char         **argv;
} ZLWorkerArgs;

static void *zl_guest_worker_main(void *arg) {
    ZLWorkerArgs *wa = (ZLWorkerArgs *)arg;
    if (wa->payload_len < sizeof(ZLPayloadHeader)) {
        fprintf(stderr, "zerolang-app: truncated payload\n");
        g_guest_exit_code = 2;
        goto stop_app;
    }
    ZLPayloadHeader hdr;
    memcpy(&hdr, wa->payload, sizeof(hdr));
    int has_gpu = (hdr.flags & ZL_PAYLOAD_FLAG_GPU_V1) != 0u;
    int has_gpu_shader = (hdr.flags & ZL_PAYLOAD_FLAG_GPU_SHADER) != 0u;
    int has_app_v2 = (hdr.flags & ZL_PAYLOAD_FLAG_APP_V2) != 0u;
    uint32_t max_win_cfg = 1u;
    uint32_t max_aud_cfg = 1u;
    int caps_ok = 1;
    if (!has_app_v2) {
        if (hdr.reserved != 0u) caps_ok = 0;
    } else {
        if ((hdr.reserved >> 16) != 0u) caps_ok = 0;
        max_win_cfg = hdr.reserved & 0xffu;
        max_aud_cfg = (hdr.reserved >> 8) & 0xffu;
        if (max_win_cfg < 1u || max_win_cfg > ZL_APP_V2_MAX_WINDOWS ||
            max_aud_cfg < 1u || max_aud_cfg > ZL_APP_V2_MAX_AUDIOS) {
            caps_ok = 0;
        }
    }
    uint32_t slot_end = has_gpu ? ZL_GPU_SLOT_END : ZL_APP_SLOT_END;
    if (memcmp(hdr.magic, "ZLAPPV1\0", 8) != 0 || hdr.version != 1u ||
        (hdr.flags & ~ZL_PAYLOAD_FLAGS_ALL) != 0u ||
        (has_gpu_shader && !has_gpu) ||
        !caps_ok ||
        (hdr.allowed_slot_mask >> slot_end) != 0ULL ||
        hdr.core_bytes == 0 || hdr.core_bytes > ZL_CORE_VA_MAX ||
        hdr.rodata_bytes > ZL_RODATA_VA_MAX ||
        (uint64_t)hdr.core_bytes + (uint64_t)hdr.rodata_bytes > (uint64_t)(wa->payload_len - sizeof(hdr))) {
        fprintf(stderr, "zerolang-app: invalid payload header\n");
        g_guest_exit_code = 2;
        goto stop_app;
    }
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(wa->payload + sizeof(hdr), (CC_LONG)(hdr.core_bytes + hdr.rodata_bytes), digest);
    if (memcmp(digest, hdr.payload_sha256, CC_SHA256_DIGEST_LENGTH) != 0) {
        fprintf(stderr, "zerolang-app: payload SHA-256 mismatch\n");
        g_guest_exit_code = 2;
        goto stop_app;
    }

    g_allowed_slot_mask = hdr.allowed_slot_mask;
    g_allowed_sub_ops = hdr.allowed_sub_ops;
    g_ftz_enabled = (hdr.flags & 1u) != 0;
    g_gpu_enabled = has_gpu;
    g_gpu_allow_shaders = has_gpu_shader;
    g_app_abi_version = has_app_v2 ? 2u : 1u;
    g_max_windows = max_win_cfg;
    g_max_audio_streams = max_aud_cfg;

    const size_t total_va = ZL_TRAMP_VA_SIZE + ZL_CORE_VA_MAX + ZL_RODATA_VA_MAX +
                            ZL_CTX_SIZE + ZL_PAGE_SIZE + ZL_SCRATCH_SIZE;
    uint8_t *base = (uint8_t *)mmap(NULL, total_va, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (base == MAP_FAILED) {
        g_guest_exit_code = 2;
        goto stop_app;
    }

    uint8_t *tramp_va   = base;
    uint8_t *core_va    = base + ZL_TRAMP_VA_SIZE;
    uint8_t *rodata_va  = core_va + ZL_CORE_VA_MAX;
    uint8_t *ctx_va     = rodata_va + ZL_RODATA_VA_MAX;
    uint8_t *scratch_va = ctx_va + ZL_CTX_SIZE + ZL_PAGE_SIZE;

    if (mprotect(tramp_va, ZL_TRAMP_VA_SIZE, PROT_READ | PROT_WRITE) != 0) { g_guest_exit_code = 2; goto stop_app; }
    uint32_t *twords = (uint32_t *)tramp_va;
    for (size_t i = 0; i < ZL_TRAMP_VA_SIZE / 4u; i++) twords[i] = 0xd4200020u;

    uint64_t switch_addr = (uint64_t)(uintptr_t)&zl_host_stack_switch;
    twords[0] = 0x58000051u; /* ldr x17, +8 */
    twords[1] = 0xd61f0220u; /* br x17 */
    memcpy(&twords[2], &switch_addr, 8);

    for (uint32_t slot = 0; slot < ZL_SLOT_COUNT; slot++) {
        uint8_t *slot_ptr = core_va - 16u * (slot + 1u);
        uint32_t *sw = (uint32_t *)slot_ptr;
        if (slot < slot_end && ((g_allowed_slot_mask >> slot) & 1ULL)) {
            int64_t disp = (int64_t)(tramp_va - (slot_ptr + 4u));
            uint32_t imm26 = (uint32_t)((disp >> 2) & 0x03ffffff);
            sw[0] = 0xd2800010u | (slot << 5);
            sw[1] = 0x14000000u | imm26;
            sw[2] = 0xd4200020u;
            sw[3] = 0xd4200020u;
        }
    }
    sys_icache_invalidate(tramp_va, ZL_TRAMP_VA_SIZE);
    if (mprotect(tramp_va, ZL_TRAMP_VA_SIZE, PROT_READ | PROT_EXEC) != 0) { g_guest_exit_code = 2; goto stop_app; }

    size_t core_map = ((size_t)hdr.core_bytes + ZL_PAGE_SIZE - 1u) & ~(size_t)(ZL_PAGE_SIZE - 1u);
    if (mprotect(core_va, core_map, PROT_READ | PROT_WRITE) != 0) { g_guest_exit_code = 2; goto stop_app; }
    memcpy(core_va, wa->payload + sizeof(hdr), hdr.core_bytes);
    sys_icache_invalidate(core_va, core_map);
    if (mprotect(core_va, core_map, PROT_READ | PROT_EXEC) != 0) { g_guest_exit_code = 2; goto stop_app; }

    if (hdr.rodata_bytes > 0) {
        size_t ro_map = ((size_t)hdr.rodata_bytes + ZL_PAGE_SIZE - 1u) & ~(size_t)(ZL_PAGE_SIZE - 1u);
        if (mprotect(rodata_va, ro_map, PROT_READ | PROT_WRITE) != 0) { g_guest_exit_code = 2; goto stop_app; }
        memcpy(rodata_va, wa->payload + sizeof(hdr) + hdr.core_bytes, hdr.rodata_bytes);
        if (mprotect(rodata_va, ro_map, PROT_READ) != 0) { g_guest_exit_code = 2; goto stop_app; }
    }

    if (mprotect(scratch_va, ZL_SCRATCH_SIZE, PROT_READ | PROT_WRITE) != 0) { g_guest_exit_code = 2; goto stop_app; }

    if (mprotect(ctx_va, ZL_CTX_SIZE, PROT_READ | PROT_WRITE) != 0) { g_guest_exit_code = 2; goto stop_app; }
    memset(ctx_va, 0, ZL_CTX_SIZE);
    uint32_t abi_ver = 1u;
    uint32_t ctx_flags = g_ftz_enabled ? 1u : 0u;
    uint64_t scratch_addr = (uint64_t)(uintptr_t)scratch_va;
    uint64_t scratch_len = ZL_SCRATCH_SIZE;
    memcpy(ctx_va + 0, &abi_ver, 4);
    memcpy(ctx_va + 4, &ctx_flags, 4);
    memcpy(ctx_va + 40, &scratch_addr, 8);
    memcpy(ctx_va + 48, &scratch_len, 8);

    uint32_t app_ver = g_app_abi_version, max_win = g_max_windows, max_aud = g_max_audio_streams;
    uint64_t max_fb = ZL_MAX_FB_BYTES;
    uint64_t actual_ro = hdr.rodata_bytes;
    uint64_t actual_code = hdr.core_bytes;
    memcpy(ctx_va + 64, &app_ver, 4);
    memcpy(ctx_va + 68, &max_win, 4);
    memcpy(ctx_va + 72, &max_aud, 4);
    memcpy(ctx_va + 80, &max_fb, 8);
    memcpy(ctx_va + 88, &actual_ro, 8);
    memcpy(ctx_va + 96, &actual_code, 8);
    if (mprotect(ctx_va, ZL_CTX_SIZE, PROT_READ) != 0) { g_guest_exit_code = 2; goto stop_app; }

    uint8_t *stack_region = (uint8_t *)mmap(NULL, ZL_GUEST_STACK_SIZE + 2u * ZL_PAGE_SIZE,
                                            PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (stack_region == MAP_FAILED) {
        g_guest_exit_code = 2;
        goto stop_app;
    }
    uint8_t *guest_stack_base = stack_region + ZL_PAGE_SIZE;
    if (mprotect(guest_stack_base, ZL_GUEST_STACK_SIZE, PROT_READ | PROT_WRITE) != 0) { g_guest_exit_code = 2; goto stop_app; }
    void *guest_sp_top = guest_stack_base + ZL_GUEST_STACK_SIZE;

    g_rodata_base = (uint64_t)(uintptr_t)rodata_va;
    g_rodata_len = (uint64_t)hdr.rodata_bytes;
    g_scratch_base = (uint64_t)(uintptr_t)scratch_va;
    g_gstack_base = (uint64_t)(uintptr_t)guest_stack_base;

    zl_enter_guest_asm(core_va, ctx_va, guest_sp_top, g_ftz_enabled, &g_host_stack_top);

stop_app:
    g_guest_done = 1;
    dispatch_async(dispatch_get_main_queue(), ^{ [NSApp stop:nil]; });
    return NULL;
}

int main(int argc, char **argv) {
    mach_timebase_info(&g_timebase);
    zl_init_handles();

    /*
     * Strictly fail-closed payload loading: execute ONLY a verified embedded Mach-O
     * `__ZEROLANG,__payload` section whose SHA-256 matches the packer-pinned 32-byte
     * `__ZEROLANG,__pin` section (never arbitrary external `--payload` files!).
     */
    unsigned long sect_size = 0;
    const uint8_t *payload = getsectiondata(&_mh_execute_header, "__ZEROLANG", "__payload", &sect_size);
    unsigned long pin_size = 0;
    const uint8_t *pin = getsectiondata(&_mh_execute_header, "__ZEROLANG", "__pin", &pin_size);
    if (payload == NULL || sect_size < sizeof(ZLPayloadHeader) || pin == NULL || pin_size != CC_SHA256_DIGEST_LENGTH) {
        fprintf(stderr, "zerolang-app: missing pinned embedded __ZEROLANG,__payload/__pin sections\n");
        return 2;
    }
    uint8_t whole_digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(payload, (CC_LONG)sect_size, whole_digest);
    if (memcmp(whole_digest, pin, CC_SHA256_DIGEST_LENGTH) != 0) {
        fprintf(stderr, "zerolang-app: embedded payload SHA-256 disagrees with pinned __ZEROLANG,__pin digest\n");
        return 2;
    }
    size_t payload_len = (size_t)sect_size;

    @autoreleasepool {
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
        [NSApp finishLaunching];

        ZLWorkerArgs wa = { payload, payload_len, argc, argv };
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, 1024u * 1024u);
        pthread_attr_set_qos_class_np(&attr, QOS_CLASS_USER_INTERACTIVE, 0);
        pthread_t worker;
        if (pthread_create(&worker, &attr, zl_guest_worker_main, &wa) != 0) {
            pthread_attr_destroy(&attr);
            return 2;
        }
        pthread_attr_destroy(&attr);

        while (!g_guest_done) {
            @autoreleasepool {
                NSEvent *ev = [NSApp nextEventMatchingMask:NSEventMaskAny
                                                 untilDate:[NSDate dateWithTimeIntervalSinceNow:0.016]
                                                    inMode:NSDefaultRunLoopMode
                                                   dequeue:YES];
                if (ev != nil) {
                    [NSApp sendEvent:ev];
                }
                [NSApp updateWindows];
            }
        }
        pthread_join(worker, NULL);
    }

    for (uint32_t wi = 0; wi < ZL_APP_V2_MAX_WINDOWS; wi++) {
        free(g_windows[wi].stage_pixels);
        g_windows[wi].stage_pixels = NULL;
        g_windows[wi].stage_cap = 0;
    }
    return g_guest_exit_code;
}
