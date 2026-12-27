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

#define ZL_PRESENT_WAIT_VSYNC   (1u << 0)
#define ZL_PRESENT_ALL_MASK     0x1fu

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
} ZLHandleKind;

typedef struct {
    int          active;
    int          retired;
    uint16_t     gen;
    ZLHandleKind kind;
    int          fd;
    int          is_save_temp;
    char         temp_path[1024];
    char         final_path[1024];
} ZLHandleSlot;

/* ---- Global host runtime state ---- */
static mach_timebase_info_data_t g_timebase;
static uint64_t g_allowed_slot_mask = 0;
static uint32_t g_allowed_sub_ops = 0;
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

/* Window / Metal / Input state (protected by g_lock). */
static int          g_win_open = 0;
static uint32_t     g_win_handle = 0;
static uint32_t     g_win_w = 0, g_win_h = 0;
static uint32_t     g_win_fb_w = 0, g_win_fb_h = 0;
static uint32_t     g_win_scale_num = 1000;
static uint32_t     g_win_refresh_mhz = 60000;
static uint32_t     g_win_state_flags = ZL_STATE_FOCUSED;
static uint32_t     g_win_submitted_id = 0;
static uint32_t     g_win_presented_id = 0;
static uint32_t     g_win_dropped_frames = 0;
static uint64_t     g_win_last_present_ns = 0;
static uint8_t      g_key_bitmap[32];
static ZLInputEvent g_input_ring[ZL_INPUT_CAP];
static uint32_t     g_input_head = 0, g_input_count = 0;

static uint8_t     *g_stage_pixels = NULL;
static uint32_t     g_stage_w = 0, g_stage_h = 0, g_stage_stride = 0;
static size_t       g_stage_cap = 0;
static uint32_t     g_stage_gen = 0;

static NSWindow    *g_ns_window = nil;
static CAMetalLayer *g_metal_layer = nil;
static id<MTLDevice> g_mtl_device = nil;
static id<MTLCommandQueue> g_mtl_queue = nil;
static id<MTLTexture> g_upload_tex = nil;
static uint32_t     g_upload_tex_w = 0, g_upload_tex_h = 0;

/* Audio state (CoreAudio SPSC ring or automatic Null Audio Sink fallback). */
static int          g_audio_open = 0;
static uint32_t     g_audio_handle = 0;
static uint32_t     g_audio_rate = 48000;
static uint32_t     g_audio_bpf = 4;
static uint32_t     g_audio_cap_frames = 1024;
static uint32_t     g_audio_queued_frames = 0;
static uint64_t     g_audio_played_frames = 0;
static uint32_t     g_audio_underruns = 0;
static uint64_t     g_audio_last_drain_ns = 0;
static int          g_audio_null_sink = 1;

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
    if (s->gen == 0xffffu) {
        s->retired = 1;
    } else {
        s->gen++;
    }
}

static void zl_push_input_locked(const ZLInputEvent *ev) {
    if (ev->kind == ZL_INPUT_WIN_CLOSE) {
        g_win_state_flags |= ZL_STATE_CLOSE_REQ;
    }
    if (g_input_count >= ZL_INPUT_CAP) {
        uint32_t drop_pos = ZL_INPUT_CAP;
        for (uint32_t i = 0; i < g_input_count; i++) {
            uint32_t idx = (g_input_head + i) % ZL_INPUT_CAP;
            if (g_input_ring[idx].kind == ZL_INPUT_MOUSE_MOVE) {
                drop_pos = i;
                break;
            }
        }
        if (drop_pos < g_input_count) {
            for (uint32_t i = drop_pos; i + 1 < g_input_count; i++) {
                uint32_t dst = (g_input_head + i) % ZL_INPUT_CAP;
                uint32_t src = (g_input_head + i + 1) % ZL_INPUT_CAP;
                g_input_ring[dst] = g_input_ring[src];
            }
            g_input_count--;
        }
        g_win_state_flags |= ZL_STATE_OVERFLOW;
    }
    if (g_input_count < ZL_INPUT_CAP) {
        uint32_t tail = (g_input_head + g_input_count) % ZL_INPUT_CAP;
        g_input_ring[tail] = *ev;
        g_input_count++;
    }
    pthread_cond_broadcast(&g_wake_cond);
}

static void zl_drain_null_audio_locked(uint64_t now_ns) {
    if (!g_audio_open || !g_audio_null_sink) return;
    if (now_ns <= g_audio_last_drain_ns) return;
    uint64_t elapsed_ns = now_ns - g_audio_last_drain_ns;
    uint64_t due = (elapsed_ns * (uint64_t)g_audio_rate) / 1000000000ULL;
    if (due == 0) return;
    g_audio_last_drain_ns = now_ns;
    if (due <= g_audio_queued_frames) {
        g_audio_queued_frames -= (uint32_t)due;
        g_audio_played_frames += due;
    } else {
        g_audio_played_frames += g_audio_queued_frames;
        g_audio_queued_frames = 0;
        g_audio_underruns++;
    }
}

/* ---- Cocoa Window Delegate & Metal View ---- */
@interface ZLWindowDelegate : NSObject <NSWindowDelegate>
@end

@implementation ZLWindowDelegate
- (BOOL)windowShouldClose:(NSWindow *)sender {
    (void)sender;
    pthread_mutex_lock(&g_lock);
    ZLInputEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = ZL_INPUT_WIN_CLOSE;
    ev.timestamp_ns = zl_mono_ns();
    zl_push_input_locked(&ev);
    pthread_mutex_unlock(&g_lock);
    return NO;
}

- (void)windowDidResize:(NSNotification *)notification {
    NSWindow *w = (NSWindow *)notification.object;
    NSRect content = [w contentRectForFrameRect:w.frame];
    CGFloat scale = w.backingScaleFactor > 0.0 ? w.backingScaleFactor : 1.0;
    pthread_mutex_lock(&g_lock);
    g_win_w = (uint32_t)content.size.width;
    g_win_h = (uint32_t)content.size.height;
    g_win_fb_w = (uint32_t)(content.size.width * scale);
    g_win_fb_h = (uint32_t)(content.size.height * scale);
    g_win_scale_num = (uint32_t)(scale * 1000.0 + 0.5);
    g_win_state_flags |= ZL_STATE_RESIZED;
    if (g_metal_layer != nil) {
        g_metal_layer.contentsScale = scale;
        g_metal_layer.drawableSize = CGSizeMake(g_win_fb_w, g_win_fb_h);
    }
    ZLInputEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = ZL_INPUT_WIN_RESIZE;
    ev.timestamp_ns = zl_mono_ns();
    memcpy(&ev.payload[0], &g_win_fb_w, 4);
    memcpy(&ev.payload[4], &g_win_fb_h, 4);
    zl_push_input_locked(&ev);
    pthread_mutex_unlock(&g_lock);
}

- (void)windowDidResignKey:(NSNotification *)notification {
    (void)notification;
    pthread_mutex_lock(&g_lock);
    g_win_state_flags &= ~ZL_STATE_FOCUSED;
    uint64_t now = zl_mono_ns();
    for (uint32_t code = 0; code < 256; code++) {
        if (g_key_bitmap[code >> 3] & (1u << (code & 7u))) {
            g_key_bitmap[code >> 3] &= (uint8_t)~(1u << (code & 7u));
            ZLInputEvent ev;
            memset(&ev, 0, sizeof(ev));
            ev.kind = ZL_INPUT_KEY_UP;
            ev.code = code;
            ev.timestamp_ns = now;
            zl_push_input_locked(&ev);
        }
    }
    ZLInputEvent fev;
    memset(&fev, 0, sizeof(fev));
    fev.kind = ZL_INPUT_WIN_FOCUS;
    fev.code = 0;
    fev.timestamp_ns = now;
    zl_push_input_locked(&fev);
    pthread_mutex_unlock(&g_lock);
}

- (void)windowDidBecomeKey:(NSNotification *)notification {
    (void)notification;
    pthread_mutex_lock(&g_lock);
    g_win_state_flags |= ZL_STATE_FOCUSED;
    ZLInputEvent fev;
    memset(&fev, 0, sizeof(fev));
    fev.kind = ZL_INPUT_WIN_FOCUS;
    fev.code = 1;
    fev.timestamp_ns = zl_mono_ns();
    zl_push_input_locked(&fev);
    pthread_mutex_unlock(&g_lock);
}
@end

static ZLWindowDelegate *g_win_delegate = nil;

static void zl_metal_present_staged(uint32_t submitted_id, uint32_t flags) {
    @autoreleasepool {
        if (g_metal_layer == nil || g_mtl_device == nil || g_mtl_queue == nil) return;

        uint32_t w = 0, h = 0, stride = 0;
        uint8_t *copy_buf = NULL;
        pthread_mutex_lock(&g_lock);
        if (g_stage_pixels != NULL && g_stage_w > 0 && g_stage_h > 0) {
            w = g_stage_w;
            h = g_stage_h;
            stride = g_stage_stride;
            size_t total = (size_t)stride * (size_t)h;
            copy_buf = (uint8_t *)malloc(total);
            if (copy_buf != NULL) memcpy(copy_buf, g_stage_pixels, total);
        }
        pthread_mutex_unlock(&g_lock);
        if (copy_buf == NULL) return;

        if (g_upload_tex == nil || g_upload_tex_w != w || g_upload_tex_h != h) {
            MTLTextureDescriptor *td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm_sRGB
                                                                                          width:w
                                                                                         height:h
                                                                                      mipmapped:NO];
            td.usage = MTLTextureUsageShaderRead;
            td.storageMode = MTLStorageModeShared;
            g_upload_tex = [g_mtl_device newTextureWithDescriptor:td];
            g_upload_tex_w = w;
            g_upload_tex_h = h;
        }
        if (g_upload_tex != nil) {
            [g_upload_tex replaceRegion:MTLRegionMake2D(0, 0, w, h)
                            mipmapLevel:0
                              withBytes:copy_buf
                            bytesPerRow:stride];
        }
        free(copy_buf);

        id<CAMetalDrawable> drawable = [g_metal_layer nextDrawable];
        if (drawable == nil) {
            if (flags & ZL_PRESENT_WAIT_VSYNC) {
                struct timespec ts = { 0, 16666667L };
                nanosleep(&ts, NULL);
            }
            pthread_mutex_lock(&g_lock);
            g_win_presented_id = submitted_id;
            g_win_last_present_ns = zl_mono_ns();
            pthread_mutex_unlock(&g_lock);
            return;
        }

        id<MTLCommandBuffer> cmd = [g_mtl_queue commandBuffer];
        id<MTLBlitCommandEncoder> blit = [cmd blitCommandEncoder];
        NSUInteger cw = (NSUInteger)w < drawable.texture.width ? (NSUInteger)w : drawable.texture.width;
        NSUInteger ch = (NSUInteger)h < drawable.texture.height ? (NSUInteger)h : drawable.texture.height;
        [blit copyFromTexture:g_upload_tex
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
            if (submitted_id > g_win_presented_id) g_win_presented_id = submitted_id;
            g_win_last_present_ns = p_ns;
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
    if (slot >= ZL_APP_SLOT_END || ((g_allowed_slot_mask >> slot) & 1ULL) == 0) {
        __builtin_trap();
    }
    switch (slot) {
        case 0: { /* host_exit(code) */
            g_guest_exit_code = (int)(a0 & 0xffu);
            g_guest_done = 1;
            dispatch_async(dispatch_get_main_queue(), ^{
                if (g_ns_window != nil) {
                    [g_ns_window orderOut:nil];
                    g_ns_window = nil;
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
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            int fd = (s && (s->kind == HK_FILE || (s->kind == HK_STDIO && s->fd == 0))) ? s->fd : -1;
            pthread_mutex_unlock(&g_lock);
            if (fd < 0) return ZL_ERR_EBADF;
            ssize_t n = read(fd, (void *)(uintptr_t)a1, (size_t)a2);
            return n < 0 ? (int64_t)(-errno) : (int64_t)n;
        }
        case 2: { /* host_write(h, buf, len) */
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            int fd = (s && (s->kind == HK_FILE || (s->kind == HK_STDIO && (s->fd == 1 || s->fd == 2)))) ? s->fd : -1;
            pthread_mutex_unlock(&g_lock);
            if (fd < 0) return ZL_ERR_EBADF;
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
        case 8: { /* host_sleep_ns(ns) */
            uint64_t ns = a0 > 10000000000ULL ? 10000000000ULL : a0;
            struct timespec ts = { (time_t)(ns / 1000000000ULL), (long)(ns % 1000000000ULL) };
            nanosleep(&ts, NULL);
            return 0;
        }
        case 33: { /* host_win_create(desc, title, title_len) */
            const ZLWinDesc *d = (const ZLWinDesc *)(uintptr_t)a0;
            if (!d || a2 > ZL_MAX_TITLE_BYTES) return ZL_ERR_EINVAL;
            if (d->w == 0 || d->h == 0 || (d->flags & ~ZL_WIN_FLAG_ALL) != 0) return ZL_ERR_EINVAL;
            if ((d->flags & ZL_WIN_FLAG_FULLSCREEN) && !(g_allowed_sub_ops & ZL_SUBOP_FULLSCREEN)) {
                return ZL_ERR_EPERM;
            }
            char title_buf[ZL_MAX_TITLE_BYTES + 1];
            memset(title_buf, 0, sizeof(title_buf));
            if (a2 > 0 && a1 != 0) memcpy(title_buf, (const void *)(uintptr_t)a1, (size_t)a2);

            pthread_mutex_lock(&g_lock);
            if (g_win_open) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EMFILE;
            }
            int64_t h = zl_alloc_handle(HK_WINDOW, NULL);
            if (h < 0) {
                pthread_mutex_unlock(&g_lock);
                return h;
            }
            g_win_open = 1;
            g_win_handle = (uint32_t)h;
            g_win_w = d->w;
            g_win_h = d->h;
            g_win_fb_w = d->w;
            g_win_fb_h = d->h;
            g_win_scale_num = 1000;
            g_win_state_flags = ZL_STATE_FOCUSED;
            g_win_submitted_id = 0;
            g_win_presented_id = 0;
            g_win_dropped_frames = 0;
            g_win_last_present_ns = 0;
            memset(g_key_bitmap, 0, sizeof(g_key_bitmap));
            g_input_head = 0;
            g_input_count = 0;
            pthread_mutex_unlock(&g_lock);

            uint32_t w = d->w, ht = d->h, wflags = d->flags;
            NSString *nsTitle = [NSString stringWithUTF8String:title_buf] ?: @"zerolang";
            dispatch_sync(dispatch_get_main_queue(), ^{
                @autoreleasepool {
                    NSWindowStyleMask style = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable;
                    if (wflags & ZL_WIN_FLAG_RESIZABLE) style |= NSWindowStyleMaskResizable;
                    NSRect rect = NSMakeRect(100, 100, (CGFloat)w, (CGFloat)ht);
                    g_ns_window = [[NSWindow alloc] initWithContentRect:rect
                                                              styleMask:style
                                                                backing:NSBackingStoreBuffered
                                                                  defer:NO];
                    g_win_delegate = [[ZLWindowDelegate alloc] init];
                    [g_ns_window setDelegate:g_win_delegate];
                    [g_ns_window setTitle:nsTitle];
                    NSView *cv = [g_ns_window contentView];
                    [cv setWantsLayer:YES];
                    g_mtl_device = MTLCreateSystemDefaultDevice();
                    if (g_mtl_device != nil) {
                        g_mtl_queue = [g_mtl_device newCommandQueue];
                        g_metal_layer = [CAMetalLayer layer];
                        g_metal_layer.device = g_mtl_device;
                        g_metal_layer.pixelFormat = MTLPixelFormatBGRA8Unorm_sRGB;
                        g_metal_layer.framebufferOnly = NO;
                        g_metal_layer.displaySyncEnabled = YES;
                        CGFloat scale = g_ns_window.backingScaleFactor > 0.0 ? g_ns_window.backingScaleFactor : 1.0;
                        g_metal_layer.contentsScale = scale;
                        g_metal_layer.drawableSize = CGSizeMake((CGFloat)w * scale, (CGFloat)ht * scale);
                        [cv setLayer:g_metal_layer];
                        pthread_mutex_lock(&g_lock);
                        g_win_fb_w = (uint32_t)((CGFloat)w * scale);
                        g_win_fb_h = (uint32_t)((CGFloat)ht * scale);
                        g_win_scale_num = (uint32_t)(scale * 1000.0 + 0.5);
                        pthread_mutex_unlock(&g_lock);
                    }
                    [g_ns_window makeKeyAndOrderFront:nil];
                }
            });
            return h;
        }
        case 34: { /* host_win_destroy(win_h) */
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            if (!s || s->kind != HK_WINDOW) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EBADF;
            }
            g_win_open = 0;
            g_win_handle = 0;
            zl_retire_handle(s);
            pthread_mutex_unlock(&g_lock);
            dispatch_sync(dispatch_get_main_queue(), ^{
                if (g_ns_window != nil) {
                    [g_ns_window setDelegate:nil];
                    [g_ns_window orderOut:nil];
                    g_ns_window = nil;
                }
                g_metal_layer = nil;
                g_upload_tex = nil;
            });
            return 0;
        }
        case 35: { /* host_win_info(win_h, out[96]) */
            ZLWinInfo *out = (ZLWinInfo *)(uintptr_t)a1;
            if (!out) return ZL_ERR_EFAULT;
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            if (!s || s->kind != HK_WINDOW) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EBADF;
            }
            memset(out, 0, sizeof(*out));
            out->fb_w_px = g_win_fb_w;
            out->fb_h_px = g_win_fb_h;
            out->logical_w = g_win_w;
            out->logical_h = g_win_h;
            out->scale_num = g_win_scale_num;
            out->refresh_mHz = g_win_refresh_mhz;
            out->state_flags = g_win_state_flags;
            out->win_gen = s->gen;
            out->last_submitted_id = g_win_submitted_id;
            out->last_presented_id = g_win_presented_id;
            out->dropped_frames = g_win_dropped_frames;
            out->last_present_ns = g_win_last_present_ns;
            out->vblank_period_ns = 16666667u;
            memcpy(out->key_bitmap, g_key_bitmap, 32);
            pthread_mutex_unlock(&g_lock);
            return 0;
        }
        case 36: { /* host_win_present(win_h, desc[32], pixels, pixel_bytes) */
            const ZLPresentDesc *d = (const ZLPresentDesc *)(uintptr_t)a1;
            const uint8_t *pix = (const uint8_t *)(uintptr_t)a2;
            if (!d || !pix) return ZL_ERR_EFAULT;
            if (d->w == 0 || d->h == 0 || d->w > 16384u || d->h > 16384u ||
                d->stride < d->w * 4u || (d->flags & ~ZL_PRESENT_ALL_MASK) != 0) {
                return ZL_ERR_EINVAL;
            }
            uint64_t need = (uint64_t)d->stride * (uint64_t)d->h;
            if (need > ZL_MAX_FB_BYTES || need > a3) return ZL_ERR_EINVAL;

            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            if (!s || s->kind != HK_WINDOW) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EBADF;
            }
            if ((size_t)need > g_stage_cap) {
                uint8_t *nb = (uint8_t *)realloc(g_stage_pixels, (size_t)need);
                if (!nb) {
                    pthread_mutex_unlock(&g_lock);
                    return ZL_ERR_ENOMEM;
                }
                g_stage_pixels = nb;
                g_stage_cap = (size_t)need;
            }
            memcpy(g_stage_pixels, pix, (size_t)need);
            g_stage_w = d->w;
            g_stage_h = d->h;
            g_stage_stride = d->stride;
            g_stage_gen++;
            uint32_t sid = ++g_win_submitted_id;
            pthread_mutex_unlock(&g_lock);

            zl_metal_present_staged(sid, d->flags);
            return 0;
        }
        case 37: { /* host_win_set_title(win_h, title, title_len) */
            if (a2 > ZL_MAX_TITLE_BYTES) return ZL_ERR_EINVAL;
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            pthread_mutex_unlock(&g_lock);
            if (!s || s->kind != HK_WINDOW) return ZL_ERR_EBADF;
            char buf[ZL_MAX_TITLE_BYTES + 1];
            memset(buf, 0, sizeof(buf));
            if (a2 > 0 && a1 != 0) memcpy(buf, (const void *)(uintptr_t)a1, (size_t)a2);
            NSString *t = [NSString stringWithUTF8String:buf] ?: @"zerolang";
            dispatch_async(dispatch_get_main_queue(), ^{
                if (g_ns_window != nil) [g_ns_window setTitle:t];
            });
            return 0;
        }
        case 38: { /* host_win_set_mode(win_h, mode_op, val) */
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            pthread_mutex_unlock(&g_lock);
            if (!s || s->kind != HK_WINDOW) return ZL_ERR_EBADF;
            uint32_t bit = 0;
            if (a1 == 1) bit = ZL_SUBOP_CURSOR_SHAPE;
            else if (a1 == 2) bit = ZL_SUBOP_FULLSCREEN;
            else if (a1 == 3) bit = ZL_SUBOP_CURSOR_LOCK;
            else if (a1 == 4) bit = ZL_SUBOP_CLOSE_ACK;
            else return ZL_ERR_EINVAL;
            if ((g_allowed_sub_ops & bit) == 0) return ZL_ERR_EPERM;
            return 0;
        }
        case 39: { /* host_input_poll(win_h, out, max) */
            ZLInputEvent *out = (ZLInputEvent *)(uintptr_t)a1;
            uint32_t max_n = a2 > ZL_INPUT_CAP ? ZL_INPUT_CAP : (uint32_t)a2;
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            if (!s || s->kind != HK_WINDOW) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EBADF;
            }
            uint32_t n = g_input_count < max_n ? g_input_count : max_n;
            uint16_t lost = (g_win_state_flags & ZL_STATE_OVERFLOW) ? (uint16_t)ZL_MOD_LOST : 0u;
            for (uint32_t i = 0; i < n; i++) {
                out[i] = g_input_ring[g_input_head];
                out[i].mods |= lost;
                g_input_head = (g_input_head + 1u) % ZL_INPUT_CAP;
                g_input_count--;
            }
            if (n > 0) g_win_state_flags &= ~ZL_STATE_OVERFLOW;
            pthread_mutex_unlock(&g_lock);
            return (int64_t)n;
        }
        case 40: { /* host_audio_open(desc[24]) */
            const ZLAudioDesc *d = (const ZLAudioDesc *)(uintptr_t)a0;
            if (!d) return ZL_ERR_EFAULT;
            if (d->sample_rate < 8000u || d->sample_rate > 192000u || d->channels != 2u ||
                (d->fmt != ZL_AUDIO_FMT_S16_LE && d->fmt != ZL_AUDIO_FMT_F32_LE) ||
                d->buf_frames < 64u || d->buf_frames > 65536u) {
                return ZL_ERR_EINVAL;
            }
            pthread_mutex_lock(&g_lock);
            if (g_audio_open) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EMFILE;
            }
            int64_t h = zl_alloc_handle(HK_AUDIO, NULL);
            if (h < 0) {
                pthread_mutex_unlock(&g_lock);
                return h;
            }
            g_audio_open = 1;
            g_audio_handle = (uint32_t)h;
            g_audio_rate = d->sample_rate;
            g_audio_bpf = d->channels * (d->fmt == ZL_AUDIO_FMT_F32_LE ? 4u : 2u);
            g_audio_cap_frames = d->buf_frames;
            g_audio_queued_frames = 0;
            g_audio_played_frames = 0;
            g_audio_underruns = 0;
            g_audio_last_drain_ns = zl_mono_ns();
            g_audio_null_sink = 1;
            pthread_mutex_unlock(&g_lock);
            return h;
        }
        case 41: { /* host_audio_write(audio_h, samples, byte_len) */
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            if (!s || s->kind != HK_AUDIO) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EBADF;
            }
            uint64_t now = zl_mono_ns();
            zl_drain_null_audio_locked(now);
            uint32_t req_frames = (uint32_t)(a2 / g_audio_bpf);
            uint32_t avail = g_audio_cap_frames > g_audio_queued_frames ? (g_audio_cap_frames - g_audio_queued_frames) : 0;
            uint32_t take = req_frames < avail ? req_frames : avail;
            if (g_audio_queued_frames == 0 && take > 0) g_audio_last_drain_ns = now;
            g_audio_queued_frames += take;
            int64_t accepted = (int64_t)take * (int64_t)g_audio_bpf;
            pthread_mutex_unlock(&g_lock);
            return accepted;
        }
        case 42: { /* host_audio_status(audio_h, out[32]) */
            ZLAudioStatus *out = (ZLAudioStatus *)(uintptr_t)a1;
            if (!out) return ZL_ERR_EFAULT;
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            if (!s || s->kind != HK_AUDIO) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EBADF;
            }
            zl_drain_null_audio_locked(zl_mono_ns());
            out->queued_frames = g_audio_queued_frames;
            uint32_t fl = g_audio_null_sink ? ZL_AUDIO_NO_DEVICE : 0u;
            out->cap_and_flags = (g_audio_cap_frames & 0x00ffffffu) | (fl << 24);
            out->underruns = g_audio_underruns;
            out->sample_rate = g_audio_rate;
            out->played_frames = g_audio_played_frames;
            out->device_latency_ns = g_audio_null_sink ? 0ULL : 5000000ULL;
            pthread_mutex_unlock(&g_lock);
            return 0;
        }
        case 43: { /* host_audio_close(audio_h) */
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            if (!s || s->kind != HK_AUDIO) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EBADF;
            }
            g_audio_open = 0;
            g_audio_handle = 0;
            zl_retire_handle(s);
            pthread_mutex_unlock(&g_lock);
            return 0;
        }
        case 44: { /* host_timer_wait_until(win_h, deadline_ns, flags) */
            if (a2 & ~(uint64_t)(ZL_TIMER_WAKE_AUDIO | ZL_TIMER_WAKE_INPUT)) return ZL_ERR_EINVAL;
            pthread_mutex_lock(&g_lock);
            ZLHandleSlot *s = zl_resolve_handle((uint32_t)a0);
            if (!s || s->kind != HK_WINDOW) {
                pthread_mutex_unlock(&g_lock);
                return ZL_ERR_EBADF;
            }
            uint64_t now = zl_mono_ns();
            zl_drain_null_audio_locked(now);
            int wake_in = (a2 & ZL_TIMER_WAKE_INPUT) != 0;
            int wake_au = (a2 & ZL_TIMER_WAKE_AUDIO) != 0;
            int audio_ready = wake_au && g_audio_open && (g_audio_queued_frames * 2u <= g_audio_cap_frames);
            if (!(g_win_state_flags & ZL_STATE_CLOSE_REQ) &&
                !(wake_in && g_input_count > 0) &&
                !audio_ready &&
                now < a1) {
                uint64_t target_ns = a1;
                if (wake_au && g_audio_open && g_audio_queued_frames > g_audio_cap_frames / 2u) {
                    uint32_t to_drain = g_audio_queued_frames - (g_audio_cap_frames / 2u);
                    uint64_t dns = ((uint64_t)to_drain * 1000000000ULL + g_audio_rate - 1ULL) / g_audio_rate;
                    if (now + dns < target_ns) target_ns = now + dns;
                }
                uint64_t wait_ns = target_ns > now ? (target_ns - now) : 0;
                if (wait_ns > 0) {
                    struct timespec absts;
                    clock_gettime(CLOCK_REALTIME, &absts);
                    uint64_t nsec = (uint64_t)absts.tv_nsec + wait_ns;
                    absts.tv_sec += (time_t)(nsec / 1000000000ULL);
                    absts.tv_nsec = (long)(nsec % 1000000000ULL);
                    pthread_cond_timedwait(&g_wake_cond, &g_lock, &absts);
                }
            }
            now = zl_mono_ns();
            zl_drain_null_audio_locked(now);
            uint64_t reason = 0;
            if (g_win_state_flags & ZL_STATE_CLOSE_REQ) reason |= ZL_WAKE_CLOSE;
            if (wake_in && g_input_count > 0) reason |= ZL_WAKE_INPUT;
            if (wake_au && g_audio_open && g_audio_queued_frames * 2u <= g_audio_cap_frames) {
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
                            fd = open(panel.URL.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
                        }
                    } else {
                        NSSavePanel *panel = [NSSavePanel savePanel];
                        if ([panel runModal] == NSModalResponseOK && panel.URL != nil) {
                            const char *p = panel.URL.fileSystemRepresentation;
                            int n1 = snprintf(dst_ptr, 1024, "%s", p);
                            int n2 = snprintf(tmp_ptr, 1024, "%s.zltmp.XXXXXX", p);
                            if (n1 > 0 && n1 < 1024 && n2 > 0 && n2 < 1024) {
                                fd = mkstemp(tmp_ptr);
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
    if (memcmp(hdr.magic, "ZLAPPV1\0", 8) != 0 || hdr.version != 1u ||
        hdr.reserved != 0u ||
        (hdr.allowed_slot_mask >> ZL_APP_SLOT_END) != 0ULL ||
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
        if (slot < ZL_APP_SLOT_END && ((g_allowed_slot_mask >> slot) & 1ULL)) {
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

    uint32_t app_ver = 1u, max_win = 1u, max_aud = 1u;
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

    free(g_stage_pixels);
    return g_guest_exit_code;
}
