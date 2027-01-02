/*
 * zerolang Linux x86-64 (linux-x86_64) `host-abi-app-v1` interactive host runtime template.
 *
 * Strictly zero compile-time or link-time third-party dependencies: POSIX/libc only
 * (C11, -Wall -Wextra -Werror; interactive X11/XWayland windowing loaded dynamically via
 * `dlopen("libX11.so.6")` when `DISPLAY` is available, with deterministic offscreen fallback
 * on headless hosts).
 * - Executes ONLY an embedded ELF section payload (`.zlapp_payload`) whose SHA-256 matches
 *   the pinned 32-byte `.zlapp_pin` section. No `--payload` external file execution.
 * - Fails closed on reserved/unknown header flags, slot masks (>= 47), sub-op masks, or
 *   non-zero reserved header fields.
 * - Enforces single fixed `xplat-gui-v1` virtual layout with `PROT_NONE` guard pages,
 *   W^X `core` (`PROT_READ|PROT_EXEC`), RO `rodata` at `core + 0x1000000`, `scratch` at
 *   `core + 0x5000000`, RO `HostContext` (`+4` FTZ_ACTIVE, `+40/+48` scratch, `+64` HostAppInfo),
 *   and 192 KiB isolated guest stack <-> 1 MiB host stack trampoline restoring MXCSR on return.
 * - Validates guest pointer ranges on every host call, tracks live `host_mem_alloc` ranges
 *   (`<= 64 MiB`) with overflow-safe `host_mem_free`, enforces 64-bit tagged handle generation
 *   retirement without reuse, implements all 14 `host-abi-app-v1` slots (`33..46`) + base
 *   slots `7..8` (`host_clock_wall_ns`, `host_sleep_ns`), maps X11 keysyms to USB HID Usage
 *   Page 0x07, clears held keys on FocusOut, loops on wakeup in slot 44 (`poll`/`clock_nanosleep`),
 *   and checks `fsync` + `close` before atomic save `rename`.
 */
#define _POSIX_C_SOURCE 200809L

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "zl-gpu-v1.h"

#define ZL_PAGE_SIZE         4096ULL
#define ZL_THUNKS_BYTES      4096ULL
#define ZL_CORE_MAX_BYTES    0x1000000ULL /* 16 MiB */
#define ZL_RODATA_MAX_BYTES  0x4000000ULL /* 64 MiB */
#define ZL_SCRATCH_BYTES     0x10000ULL   /* 64 KiB, the length the verifier substitutes for HostContext+48 */
#define ZL_MAX_FB_BYTES      (64ULL * 1024ULL * 1024ULL)
#define ZL_GUEST_STACK_SIZE  (192ULL * 1024ULL)
#define ZL_HOST_STACK_SIZE   (1024ULL * 1024ULL)
#define ZL_MAX_SLOTS         52
#define ZL_ALLOC_CAP         128
#define ZL_ALLOC_BUDGET      (64ULL * 1024ULL * 1024ULL)
#define ZL_IO_MAX_BYTES      (16ULL * 1024ULL * 1024ULL)
#define ZL_MAX_PATH_BYTES    240U
#define ZL_MAX_OPEN_FILES    64
#define ZL_HANDLE_CAP        128
#define ZL_HANDLE_MAX_GEN    0xffU
#define ZL_INPUT_CAP         256U
#define ZL_MAX_TITLE_BYTES   256U
#define ZL_PAYLOAD_HDR_SIZE  72ULL
#define ZL_PAYLOAD_MAX_BYTES (ZL_PAYLOAD_HDR_SIZE + ZL_CORE_MAX_BYTES + ZL_RODATA_MAX_BYTES)
#define ZL_PAYLOAD_FLAG_FTZ        1U
#define ZL_PAYLOAD_FLAG_GPU_V1     (1U << 1)
#define ZL_PAYLOAD_FLAG_GPU_SHADER (1U << 2)
#define ZL_PAYLOAD_FLAGS_ALL       (ZL_PAYLOAD_FLAG_FTZ | ZL_PAYLOAD_FLAG_GPU_V1 | ZL_PAYLOAD_FLAG_GPU_SHADER)
#define ZL_SLOT_MASK_HI_ALL        0x00087fffU /* slots 32..46 + 51 (host_mmap_ro) without GPU_V1 */
#define ZL_SLOT_MASK_HI_GPU_ALL    0x000fffffU /* slots 32..51 with GPU_V1; 52..63 forbidden */
#define ZL_SUB_OP_MASK_ALL         0x0fU       /* bits 0..3 */

/* Portable `host_open` flags (`src/xplat/host-abi.ts`). */
#define ZL_OPEN_RDONLY      0x0001U
#define ZL_OPEN_ACCESS_MASK 0x0003U
#define ZL_OPEN_NOFOLLOW    0x0100U
#define ZL_OPEN_ALL_MASK    0x01f3U

/* Shared `app-v1` constants (`src/xplat/app-v1.ts` & macOS/Windows). */
#define ZL_WIN_FLAG_RESIZABLE   (1U << 0)
#define ZL_WIN_FLAG_FULLSCREEN  (1U << 1)
#define ZL_WIN_FLAG_ALL         (ZL_WIN_FLAG_RESIZABLE | ZL_WIN_FLAG_FULLSCREEN)

#define ZL_SUBOP_CURSOR_SHAPE   (1U << 0)
#define ZL_SUBOP_FULLSCREEN     (1U << 1)
#define ZL_SUBOP_CURSOR_LOCK    (1U << 2)
#define ZL_SUBOP_CLOSE_ACK      (1U << 3)

#define ZL_STATE_FOCUSED        (1U << 0)
#define ZL_STATE_MINIMIZED      (1U << 1)
#define ZL_STATE_FULLSCREEN     (1U << 2)
#define ZL_STATE_RESIZED        (1U << 3)
#define ZL_STATE_CLOSE_REQ      (1U << 4)
#define ZL_STATE_OCCLUDED       (1U << 5)
#define ZL_STATE_OVERFLOW       (1U << 6)

#define ZL_PRESENT_WAIT_VSYNC    (1U << 0)
#define ZL_PRESENT_SCALE_INTEGER (1U << 1)
#define ZL_PRESENT_SCALE_NEAREST (1U << 2)
#define ZL_PRESENT_SCALE_LINEAR  (1U << 3)
#define ZL_PRESENT_NONBLOCKING   (1U << 4)
#define ZL_PRESENT_ALL_MASK      0x1fU

#define ZL_INPUT_KEY_DOWN       1U
#define ZL_INPUT_KEY_UP         2U
#define ZL_INPUT_MOUSE_MOVE     4U
#define ZL_INPUT_MOUSE_MOVE_REL 5U
#define ZL_INPUT_MOUSE_BUTTON   6U
#define ZL_INPUT_MOUSE_WHEEL    7U
#define ZL_INPUT_WIN_RESIZE     8U
#define ZL_INPUT_WIN_CLOSE      9U
#define ZL_INPUT_WIN_FOCUS      10U
#define ZL_MOD_SHIFT            (1U << 0)
#define ZL_MOD_CTRL             (1U << 1)
#define ZL_MOD_ALT              (1U << 2)
#define ZL_MOD_META             (1U << 3)
#define ZL_MOD_LOST             (1U << 5)

#define ZL_AUDIO_FMT_S16_LE          1U
#define ZL_AUDIO_FMT_F32_LE          2U
#define ZL_AUDIO_FLAG_WAKE_WATERMARK (1U << 0)
#define ZL_AUDIO_NO_DEVICE           (1U << 0)

#define ZL_TIMER_WAKE_AUDIO  (1U << 0)
#define ZL_TIMER_WAKE_INPUT  (1U << 1)
#define ZL_WAKE_DEADLINE     (1U << 0)
#define ZL_WAKE_AUDIO        (1U << 1)
#define ZL_WAKE_INPUT        (1U << 2)
#define ZL_WAKE_CLOSE        (1U << 3)

#define ZL_HTAG_FD           1U
#define ZL_HTAG_WINDOW       5U
#define ZL_HTAG_AUDIO        6U
#define ZL_HTAG_GPU          7U
#define ZL_HTAG_SAVE_FILE    9U

/* ---- Wire-format structs matching `src/xplat/app-v1.ts` byte-for-byte ---- */
typedef struct __attribute__((packed)) {
    char magic[8];
    uint32_t version;
    uint32_t flags;
    uint32_t slot_mask_lo;
    uint32_t slot_mask_hi;
    uint32_t sub_op_mask;
    uint32_t core_len;
    uint32_t rodata_len;
    uint32_t reserved;
    uint8_t body_sha256[32];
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

/* ---- Minimal dynamic Xlib ABI (zero compile-time X11 headers or -lX11 needed) ---- */
typedef void ZL_XDisplay;
typedef unsigned long ZL_XID;
typedef ZL_XID ZL_XWindow;
typedef ZL_XID ZL_XAtom;
typedef ZL_XID ZL_XCursor;
typedef ZL_XID ZL_XPixmap;
typedef unsigned long ZL_XKeySym;
typedef void *ZL_XGC;
typedef void *ZL_XVisual;

typedef struct {
    unsigned long pixel;
    unsigned short red, green, blue;
    char flags;
    char pad;
} ZL_XColor;

typedef struct {
    int width, height;
    int xoffset;
    int format;
    char *data;
    int byte_order;
    int bitmap_unit;
    int bitmap_bit_order;
    int bitmap_pad;
    int depth;
    int bytes_per_line;
    int bits_per_pixel;
    unsigned long red_mask;
    unsigned long green_mask;
    unsigned long blue_mask;
    char *obdata;
    struct {
        void *create_image;
        int (*destroy_image)(void *);
        unsigned long (*get_pixel)(void *, int, int);
        int (*put_pixel)(void *, int, int, unsigned long);
        void *(*sub_image)(void *, int, int, unsigned int, unsigned int);
        int (*add_pixel)(void *, long);
    } f;
} ZL_XImage;

typedef struct {
    int type;
    unsigned long serial;
    int send_event;
    ZL_XDisplay *display;
    ZL_XWindow window;
    ZL_XWindow root;
    ZL_XWindow subwindow;
    unsigned long time;
    int x, y;
    int x_root, y_root;
    unsigned int state;
    unsigned int keycode_or_button;
    int same_screen;
} ZL_XKeyOrButtonEvent;

typedef struct {
    int type;
    unsigned long serial;
    int send_event;
    ZL_XDisplay *display;
    ZL_XWindow event;
    ZL_XWindow window;
    int x, y;
    int width, height;
    int border_width;
    ZL_XWindow above;
    int override_redirect;
} ZL_XConfigureEvent;

typedef struct {
    int type;
    unsigned long serial;
    int send_event;
    ZL_XDisplay *display;
    ZL_XWindow window;
    ZL_XAtom message_type;
    int format;
    union {
        char b[20];
        short s[10];
        long l[5];
    } data;
} ZL_XClientMessageEvent;

typedef union {
    int type;
    ZL_XKeyOrButtonEvent xkey;
    ZL_XKeyOrButtonEvent xbutton;
    ZL_XKeyOrButtonEvent xmotion;
    ZL_XConfigureEvent xconfigure;
    ZL_XClientMessageEvent xclient;
    long pad[24]; /* Standard 64-bit Xlib XEvent = 192 bytes */
} ZL_XEvent;

typedef struct {
    void *lib;
    ZL_XDisplay *(*XOpenDisplay)(const char *);
    int (*XCloseDisplay)(ZL_XDisplay *);
    int (*XDefaultScreen)(ZL_XDisplay *);
    ZL_XWindow (*XRootWindow)(ZL_XDisplay *, int);
    ZL_XVisual (*XDefaultVisual)(ZL_XDisplay *, int);
    int (*XDefaultDepth)(ZL_XDisplay *, int);
    ZL_XGC (*XDefaultGC)(ZL_XDisplay *, int);
    int (*XConnectionNumber)(ZL_XDisplay *);
    ZL_XWindow (*XCreateSimpleWindow)(ZL_XDisplay *, ZL_XWindow, int, int, unsigned int, unsigned int, unsigned int, unsigned long, unsigned long);
    int (*XDestroyWindow)(ZL_XDisplay *, ZL_XWindow);
    int (*XSelectInput)(ZL_XDisplay *, ZL_XWindow, long);
    int (*XMapWindow)(ZL_XDisplay *, ZL_XWindow);
    int (*XStoreName)(ZL_XDisplay *, ZL_XWindow, const char *);
    ZL_XAtom (*XInternAtom)(ZL_XDisplay *, const char *, int);
    int (*XSetWMProtocols)(ZL_XDisplay *, ZL_XWindow, ZL_XAtom *, int);
    int (*XSendEvent)(ZL_XDisplay *, ZL_XWindow, int, long, ZL_XEvent *);
    int (*XFlush)(ZL_XDisplay *);
    int (*XPending)(ZL_XDisplay *);
    int (*XNextEvent)(ZL_XDisplay *, ZL_XEvent *);
    ZL_XKeySym (*XLookupKeysym)(ZL_XKeyOrButtonEvent *, int);
    ZL_XImage *(*XCreateImage)(ZL_XDisplay *, ZL_XVisual, unsigned int, int, int, char *, unsigned int, unsigned int, int, int);
    int (*XPutImage)(ZL_XDisplay *, ZL_XWindow, ZL_XGC, ZL_XImage *, int, int, int, int, unsigned int, unsigned int);
    int (*XGrabPointer)(ZL_XDisplay *, ZL_XWindow, int, unsigned int, int, int, ZL_XWindow, ZL_XCursor, unsigned long);
    int (*XUngrabPointer)(ZL_XDisplay *, unsigned long);
    int (*XWarpPointer)(ZL_XDisplay *, ZL_XWindow, ZL_XWindow, int, int, unsigned int, unsigned int, int, int);
    ZL_XCursor (*XCreateFontCursor)(ZL_XDisplay *, unsigned int);
    int (*XDefineCursor)(ZL_XDisplay *, ZL_XWindow, ZL_XCursor);
    int (*XUndefineCursor)(ZL_XDisplay *, ZL_XWindow);
    int (*XFreeCursor)(ZL_XDisplay *, ZL_XCursor);
    ZL_XPixmap (*XCreateBitmapFromData)(ZL_XDisplay *, ZL_XID, const char *, unsigned int, unsigned int);
    ZL_XCursor (*XCreatePixmapCursor)(ZL_XDisplay *, ZL_XPixmap, ZL_XPixmap, ZL_XColor *, ZL_XColor *, unsigned int, unsigned int);
    int (*XFreePixmap)(ZL_XDisplay *, ZL_XPixmap);
    int (*XGetInputFocus)(ZL_XDisplay *, ZL_XWindow *, int *);
    unsigned long (*XNextRequest)(ZL_XDisplay *);
} ZL_X11Api;

/* Standard X11 event type & mask constants. */
#define ZL_X_KeyPress          2
#define ZL_X_KeyRelease        3
#define ZL_X_ButtonPress       4
#define ZL_X_ButtonRelease     5
#define ZL_X_MotionNotify      6
#define ZL_X_FocusIn           9
#define ZL_X_FocusOut          10
#define ZL_X_Expose            12
#define ZL_X_ConfigureNotify   22
#define ZL_X_ClientMessage     33

#define ZL_X_KeyPressMask      (1L << 0)
#define ZL_X_KeyReleaseMask    (1L << 1)
#define ZL_X_ButtonPressMask   (1L << 2)
#define ZL_X_ButtonReleaseMask (1L << 3)
#define ZL_X_PointerMotionMask (1L << 6)
#define ZL_X_ExposureMask      (1L << 15)
#define ZL_X_StructureMask     (1L << 17)
#define ZL_X_SubstructRedir    (1L << 20)
#define ZL_X_SubstructNotify   (1L << 19)
#define ZL_X_FocusChangeMask   (1L << 21)

typedef struct {
    uint64_t base;
    uint64_t len;
    uint64_t map_base;
    uint64_t map_len;
    int readonly;
    int live;
} ZLAllocRec;

typedef struct {
    int used;
    int retired;
    uint32_t tag;
    uint32_t gen;
    int fd;
    int dir_fd;
    char tmp_name[256];
    char dst_name[256];
    uint32_t win_w;
    uint32_t win_h;
    uint32_t fb_len;
    uint8_t *fb_pixels;
    uint32_t audio_cap_frames;
    uint32_t audio_queued_frames;
    uint32_t audio_bytes_per_frame;
    uint32_t audio_underruns;
    uint64_t audio_played_frames;
    uint64_t audio_last_ns;
    uint32_t audio_rate;
} ZLHandle;

/* Embedded pinned payload & 32-byte SHA-256 pin (non-zero sentinels force SHT_PROGBITS on disk;
 * `volatile` prevents -O2 from constant-folding patched ELF section contents). */
__attribute__((section(".zlapp_pin"), used, aligned(8)))
static volatile uint8_t g_pinned_payload_sha256[32] = {
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff
};

__attribute__((section(".zlapp_payload_meta"), used, aligned(8)))
static volatile uint64_t g_embedded_payload_len = 0xffffffffffffffffULL;

__attribute__((section(".zlapp_payload"), used, aligned(16)))
static volatile uint8_t g_embedded_payload[ZL_PAYLOAD_MAX_BYTES] = { 0x5a };

/* ---- Minimal audited SHA-256 (FIPS 180-4) ---- */
static uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32U - n)); }

static void sha256_compute(const uint8_t *data, size_t len, uint8_t out[32]) {
    static const uint32_t K[64] = {
        0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
        0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
        0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
        0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
        0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
        0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
        0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
        0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
    };
    uint32_t h[8] = {
        0x6a09e667U,0xbb67ae85U,0x3c6ef372U,0xa54ff53aU,0x510e527fU,0x9b05688cU,0x1f83d9abU,0x5be0cd19U
    };
    uint64_t total_bits = (uint64_t)len * 8ULL;
    size_t padded = ((len + 9U + 63U) / 64U) * 64U;
    uint8_t block[64];
    for (size_t off = 0; off < padded; off += 64U) {
        memset(block, 0, 64U);
        if (off < len) {
            size_t take = (len - off < 64U) ? (len - off) : 64U;
            memcpy(block, data + off, take);
            if (take < 64U) block[take] = 0x80U;
        } else if (off == len) {
            block[0] = 0x80U;
        }
        if (off + 64U == padded) {
            for (int i = 0; i < 8; i++) block[63 - i] = (uint8_t)((total_bits >> (i * 8)) & 0xffU);
        }
        uint32_t w[64];
        for (int i = 0; i < 16; i++) {
            w[i] = ((uint32_t)block[i*4] << 24) | ((uint32_t)block[i*4+1] << 16) |
                   ((uint32_t)block[i*4+2] << 8) | (uint32_t)block[i*4+3];
        }
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
            uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }
    for (int i = 0; i < 8; i++) {
        out[i*4]   = (uint8_t)(h[i] >> 24);
        out[i*4+1] = (uint8_t)(h[i] >> 16);
        out[i*4+2] = (uint8_t)(h[i] >> 8);
        out[i*4+3] = (uint8_t)(h[i]);
    }
}

static int ct_memeq32(const uint8_t a[32], const uint8_t b[32]) {
    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static int is_unpinned32(const uint8_t a[32]) {
    uint8_t acc0 = 0;
    uint8_t accf = 0;
    for (int i = 0; i < 32; i++) {
        acc0 |= a[i];
        accf |= (uint8_t)(a[i] ^ 0xffU);
    }
    return acc0 == 0 || accf == 0;
}

/* ---- Runtime state ---- */
__attribute__((used)) uint64_t g_host_stack_top = 0;
__attribute__((used)) uint64_t g_saved_host_rsp = 0;
static uint64_t g_slot_mask = 0;
static uint32_t g_sub_op_mask = 0;
static int g_gpu_enabled = 0;
static int g_gpu_allow_shaders = 0;
static ZLGpuContext g_gpu_ctx;
static int g_gpu_open = 0;
static int g_guest_exit_code = 0;
static uint64_t g_rodata_base = 0;
static uint64_t g_rodata_len = 0;
static uint64_t g_scratch_base = 0;
static uint64_t g_gstack_base = 0;
static ZLAllocRec g_allocs[ZL_ALLOC_CAP];
static uint64_t g_alloc_bytes = 0;
static ZLHandle g_handles[ZL_HANDLE_CAP];
static int g_open_files = 0;
static int g_bundle_dir_fd = -1;

/* Window / X11 / Presentation / Input / Audio state. */
static ZL_X11Api g_x11;
static ZL_XDisplay *g_x_dpy = NULL;
static int g_x_screen = 0;
static ZL_XWindow g_x_win = 0;
static ZL_XAtom g_x_wm_delete = 0;
static ZL_XAtom g_x_net_wm_state = 0;
static ZL_XAtom g_x_net_wm_fullscreen = 0;
static ZL_XCursor g_x_cursor = 0;
static ZL_XCursor g_x_blank_cursor = 0;
static int g_cursor_locked = 0;
static int g_cursor_warp_pending = 0;
static unsigned long g_cursor_warp_serial = 0UL;
static int g_cursor_warp_x = 0;
static int g_cursor_warp_y = 0;
static int g_cursor_last_x = 0;
static int g_cursor_last_y = 0;
static uint32_t g_cursor_shape = 0;
static int g_win_open = 0;
static int g_audio_open = 0;
static uint32_t g_win_logical_w = 0, g_win_logical_h = 0;
static uint32_t g_win_fb_w = 0, g_win_fb_h = 0;
static uint32_t g_win_scale_num = 1000U;
static uint32_t g_win_refresh_mhz = 60000U;
static uint32_t g_win_state_flags = ZL_STATE_FOCUSED;
static uint32_t g_win_submitted_id = 0;
static uint32_t g_win_presented_id = 0;
static uint32_t g_win_dropped_frames = 0;
static uint64_t g_win_last_present_ns = 0;
static uint8_t  g_key_bitmap[32];
static ZLInputEvent g_input_ring[ZL_INPUT_CAP];
static uint32_t g_input_head = 0, g_input_count = 0;
static int g_input_queued = 0;
static uint8_t *g_stage_pixels = NULL;
static uint32_t g_stage_w = 0, g_stage_h = 0, g_stage_stride = 0, g_stage_flags = 0;
static size_t   g_stage_cap = 0;

static int range_within(uint64_t addr, uint64_t len, uint64_t base, uint64_t size) {
    if (base == 0 || size == 0 || addr < base) return 0;
    uint64_t off = addr - base;
    return off <= size && len <= size - off;
}

/* Fail-closed guest-owned buffer validation: prevents host stack/global/HostContext exfiltration. */
static int guest_range_writable(uint64_t addr, uint64_t len) {
    if (len == 0) return 1;
    if (range_within(addr, len, g_scratch_base, ZL_SCRATCH_BYTES)) return 1;
    if (range_within(addr, len, g_gstack_base, ZL_GUEST_STACK_SIZE)) return 1;
    for (int i = 0; i < ZL_ALLOC_CAP; i++) {
        if (g_allocs[i].live && !g_allocs[i].readonly &&
            range_within(addr, len, g_allocs[i].base, g_allocs[i].len)) {
            return 1;
        }
    }
    return 0;
}

static int guest_range_readable(uint64_t addr, uint64_t len) {
    if (len == 0) return 1;
    if (guest_range_writable(addr, len)) return 1;
    if (g_rodata_len > 0 && range_within(addr, len, g_rodata_base, g_rodata_len)) return 1;
    for (int i = 0; i < ZL_ALLOC_CAP; i++) {
        if (g_allocs[i].live && g_allocs[i].readonly &&
            range_within(addr, len, g_allocs[i].base, g_allocs[i].len)) {
            return 1;
        }
    }
    return 0;
}

static uint64_t mono_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t wall_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint32_t pack_handle(uint32_t tag, uint32_t gen, uint32_t idx) {
    return ((tag & 0x7fU) << 24) | ((gen & 0xffU) << 16) | (idx & 0xffffU);
}

static ZLHandle *resolve_handle(uint64_t raw_h, uint32_t expect_tag) {
    if ((raw_h >> 32) != 0) return NULL;
    uint32_t h = (uint32_t)raw_h;
    uint32_t idx = h & 0xffffU;
    uint32_t gen = (h >> 16) & 0xffU;
    uint32_t tag = (h >> 24) & 0x7fU;
    if (idx >= ZL_HANDLE_CAP || gen == 0) return NULL;
    ZLHandle *slot = &g_handles[idx];
    if (!slot->used || slot->retired || slot->gen != gen || slot->tag != tag) return NULL;
    if (expect_tag != 0 && slot->tag != expect_tag) return NULL;
    return slot;
}

static int64_t alloc_handle(uint32_t tag, ZLHandle **out_slot) {
    int is_file = (tag == ZL_HTAG_FD || tag == ZL_HTAG_SAVE_FILE);
    if (is_file && g_open_files >= ZL_MAX_OPEN_FILES) return -EMFILE;
    for (uint32_t i = 3U; i < ZL_HANDLE_CAP; i++) {
        ZLHandle *s = &g_handles[i];
        if (!s->used && !s->retired) {
            uint32_t gen = s->gen;
            if (gen == 0 || gen > ZL_HANDLE_MAX_GEN) {
                s->retired = 1;
                continue;
            }
            memset(s, 0, sizeof(*s));
            s->used = 1;
            s->tag = tag;
            s->gen = gen;
            s->fd = -1;
            s->dir_fd = -1;
            if (is_file) g_open_files++;
            if (out_slot) *out_slot = s;
            return (int64_t)(uint64_t)pack_handle(tag, gen, i);
        }
    }
    return -EMFILE;
}

static void retire_handle_slot(ZLHandle *s) {
    if (s->used && (s->tag == ZL_HTAG_FD || s->tag == ZL_HTAG_SAVE_FILE) && g_open_files > 0) {
        g_open_files--;
    }
    if (s->dir_fd >= 0) {
        close(s->dir_fd);
        s->dir_fd = -1;
    }
    s->used = 0;
    s->tag = 0;
    s->fd = -1;
    s->fb_pixels = NULL;
    s->fb_len = 0;
    memset(s->tmp_name, 0, sizeof(s->tmp_name));
    memset(s->dst_name, 0, sizeof(s->dst_name));
    if (s->gen >= ZL_HANDLE_MAX_GEN) {
        s->retired = 1;
    } else {
        s->gen += 1U;
    }
}

static void cleanup_uncommitted_resources(void) {
    for (int i = 0; i < ZL_HANDLE_CAP; i++) {
        ZLHandle *s = &g_handles[i];
        if (!s->used) continue;
        if (s->tag == ZL_HTAG_SAVE_FILE) {
            if (s->fd >= 0) {
                close(s->fd);
                s->fd = -1;
            }
            if (s->dir_fd >= 0) {
                if (s->tmp_name[0] != '\0') (void)unlinkat(s->dir_fd, s->tmp_name, 0);
                close(s->dir_fd);
                s->dir_fd = -1;
            }
        } else if (s->tag == ZL_HTAG_FD && s->fd >= 3) {
            close(s->fd);
            s->fd = -1;
        }
    }
    if (g_x_dpy && g_cursor_locked) {
        g_x11.XUngrabPointer(g_x_dpy, 0UL);
        g_x11.XFlush(g_x_dpy);
        g_cursor_locked = 0;
    }
    if (g_bundle_dir_fd >= 0) {
        close(g_bundle_dir_fd);
        g_bundle_dir_fd = -1;
    }
}

/* ---- Bundle-confined read-only asset path validation & step-by-step openat ---- */
static void init_bundle_dir(void) {
    char exe_buf[4096];
    ssize_t n = readlink("/proc/self/exe", exe_buf, sizeof(exe_buf) - 1U);
    if (n <= 0 || (size_t)n >= sizeof(exe_buf)) return;
    exe_buf[n] = '\0';
    char *slash = strrchr(exe_buf, '/');
    if (!slash) return;
    if (slash == exe_buf) exe_buf[1] = '\0';
    else *slash = '\0';
    g_bundle_dir_fd = open(exe_buf, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
}

static int is_strict_utf8(const uint8_t *buf, size_t len) {
    size_t i = 0;
    while (i < len) {
        uint8_t b0 = buf[i];
        if (b0 < 0x80U) {
            i += 1U;
        } else if (b0 >= 0xc2U && b0 <= 0xdfU) {
            if (i + 1U >= len || (buf[i + 1U] & 0xc0U) != 0x80U) return 0;
            i += 2U;
        } else if (b0 >= 0xe0U && b0 <= 0xefU) {
            if (i + 2U >= len || (buf[i + 1U] & 0xc0U) != 0x80U || (buf[i + 2U] & 0xc0U) != 0x80U) return 0;
            if (b0 == 0xe0U && buf[i + 1U] < 0xa0U) return 0;
            if (b0 == 0xedU && buf[i + 1U] >= 0xa0U) return 0;
            i += 3U;
        } else if (b0 >= 0xf0U && b0 <= 0xf4U) {
            if (i + 3U >= len || (buf[i + 1U] & 0xc0U) != 0x80U ||
                (buf[i + 2U] & 0xc0U) != 0x80U || (buf[i + 3U] & 0xc0U) != 0x80U) return 0;
            if (b0 == 0xf0U && buf[i + 1U] < 0x90U) return 0;
            if (b0 == 0xf4U && buf[i + 1U] >= 0x90U) return 0;
            i += 4U;
        } else {
            return 0;
        }
    }
    return 1;
}

static int is_win_reserved_stem(const char *seg, size_t seg_len) {
    size_t stem_len = seg_len;
    for (size_t i = 0; i < seg_len; i++) {
        if (seg[i] == '.') { stem_len = i; break; }
    }
    if (stem_len != 3U && stem_len != 4U) return 0;
    char up[5];
    for (size_t i = 0; i < stem_len; i++) {
        unsigned char c = (unsigned char)seg[i];
        up[i] = (c >= 'a' && c <= 'z') ? (char)(c - ('a' - 'A')) : (char)c;
    }
    up[stem_len] = '\0';
    if (stem_len == 3U) {
        return strcmp(up, "CON") == 0 || strcmp(up, "PRN") == 0 ||
               strcmp(up, "AUX") == 0 || strcmp(up, "NUL") == 0;
    }
    if ((memcmp(up, "COM", 3) == 0 || memcmp(up, "LPT", 3) == 0) &&
        up[3] >= '1' && up[3] <= '9') {
        return 1;
    }
    return 0;
}

static int validate_asset_rel_path(const uint8_t *buf, size_t len) {
    if (len == 0) return -EINVAL;
    if (len > ZL_MAX_PATH_BYTES) return -ENAMETOOLONG;
    if (buf[0] == '/') return -EACCES;
    for (size_t i = 0; i < len; i++) {
        uint8_t b = buf[i];
        if (b == 0U || b < 0x20U || b == 0x7fU) return -EINVAL;
        if (b == '\\' || b == ':') return -EACCES;
    }
    if (!is_strict_utf8(buf, len)) return -EINVAL;
    if (buf[len - 1U] == '/') return -EINVAL;
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '/') pos++;
        size_t seg_len = pos - start;
        if (seg_len == 0) return -EINVAL;
        if (seg_len == 2U && buf[start] == '.' && buf[start + 1U] == '.') return -EACCES;
        if (seg_len == 1U && buf[start] == '.') return -EINVAL;
        if (buf[start + seg_len - 1U] == '.' || buf[start + seg_len - 1U] == ' ') return -EINVAL;
        if (is_win_reserved_stem((const char *)(buf + start), seg_len)) return -EINVAL;
        if (pos < len && buf[pos] == '/') pos++;
    }
    return 0;
}

static int open_bundle_asset_ro(const char *rel_path, size_t len) {
    if (g_bundle_dir_fd < 0) return -ENOENT;
    int cur_fd = g_bundle_dir_fd;
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && rel_path[pos] != '/') pos++;
        size_t seg_len = pos - start;
        int is_last = (pos >= len);
        char seg[ZL_MAX_PATH_BYTES + 1U];
        if (seg_len == 0 || seg_len > ZL_MAX_PATH_BYTES) {
            if (cur_fd != g_bundle_dir_fd) close(cur_fd);
            return -EINVAL;
        }
        memcpy(seg, rel_path + start, seg_len);
        seg[seg_len] = '\0';
        if (!is_last) {
            int next_fd = openat(cur_fd, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            int err = errno;
            if (cur_fd != g_bundle_dir_fd) close(cur_fd);
            if (next_fd < 0) {
                if (err == ELOOP) return -EACCES;
                return -err;
            }
            cur_fd = next_fd;
            pos++; /* skip '/' */
        } else {
            int fd = openat(cur_fd, seg, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            int err = errno;
            if (cur_fd != g_bundle_dir_fd) close(cur_fd);
            if (fd < 0) {
                if (err == ELOOP) return -EACCES;
                return -err;
            }
            struct stat st;
            if (fstat(fd, &st) != 0) {
                int ferr = errno;
                close(fd);
                return -ferr;
            }
            if (S_ISDIR(st.st_mode)) {
                close(fd);
                return -EISDIR;
            }
            if (!S_ISREG(st.st_mode)) {
                close(fd);
                return -EACCES;
            }
            int fl = fcntl(fd, F_GETFL);
            if (fl >= 0) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
            return fd;
        }
    }
    if (cur_fd != g_bundle_dir_fd) close(cur_fd);
    return -EINVAL;
}

/* ---- Overflow-safe Null Audio Sink drain ---- */
static void drain_audio(ZLHandle *a, uint64_t now_ns) {
    if (!a || !a->used || a->tag != ZL_HTAG_AUDIO || a->audio_rate == 0) return;
    if (now_ns <= a->audio_last_ns) return;
    uint64_t dt_ns = now_ns - a->audio_last_ns;
    /* Overflow-safe (dt_ns * audio_rate) / 1e9 via quotient+remainder split: */
    uint64_t rate = (uint64_t)a->audio_rate;
    uint64_t whole_s = dt_ns / 1000000000ULL;
    uint64_t rem_ns = dt_ns % 1000000000ULL;
    uint64_t drained = (whole_s > (uint64_t)a->audio_queued_frames)
        ? (uint64_t)a->audio_queued_frames
        : (whole_s * rate + (rem_ns * rate) / 1000000000ULL);
    if (drained > 0) {
        uint32_t take = (drained >= (uint64_t)a->audio_queued_frames)
            ? a->audio_queued_frames : (uint32_t)drained;
        a->audio_queued_frames -= take;
        a->audio_played_frames += (uint64_t)take;
        a->audio_last_ns = now_ns;
    }
}

static int any_audio_ready(uint64_t now_ns) {
    for (int i = 0; i < ZL_HANDLE_CAP; i++) {
        if (g_handles[i].used && g_handles[i].tag == ZL_HTAG_AUDIO) {
            drain_audio(&g_handles[i], now_ns);
            if (g_handles[i].audio_queued_frames <= g_handles[i].audio_cap_frames / 2U) {
                return 1;
            }
        }
    }
    return 0;
}

/* ---- Input ring & X11 KeySym -> USB HID Usage Page 0x07 translation ---- */
static void push_input(uint16_t kind, uint16_t mods, uint32_t code, const void *payload, size_t plen) {
    if (g_input_count >= ZL_INPUT_CAP) {
        g_win_state_flags |= ZL_STATE_OVERFLOW;
        return;
    }
    uint32_t tail = (g_input_head + g_input_count) % ZL_INPUT_CAP;
    ZLInputEvent *ev = &g_input_ring[tail];
    memset(ev, 0, sizeof(*ev));
    ev->kind = kind;
    ev->mods = mods;
    ev->code = code;
    ev->timestamp_ns = mono_ns();
    if (payload && plen > 0) {
        memcpy(ev->payload, payload, plen > 16U ? 16U : plen);
    }
    g_input_count++;
    g_input_queued = 1;
}

static uint16_t x11_state_to_mods(unsigned int st) {
    uint16_t m = 0;
    if (st & (1U << 0)) m |= ZL_MOD_SHIFT;
    if (st & (1U << 2)) m |= ZL_MOD_CTRL;
    if (st & (1U << 3)) m |= ZL_MOD_ALT;
    if (st & (1U << 6)) m |= ZL_MOD_META;
    return m;
}

static uint32_t x11_keysym_to_hid(ZL_XKeySym ks) {
    if (ks >= 'a' && ks <= 'z') return (uint32_t)(0x04U + (ks - 'a'));
    if (ks >= 'A' && ks <= 'Z') return (uint32_t)(0x04U + (ks - 'A'));
    if (ks >= '1' && ks <= '9') return (uint32_t)(0x1EU + (ks - '1'));
    if (ks == '0') return 0x27U;
    if (ks >= 0xffbeU && ks <= 0xffc9U) return (uint32_t)(0x3AU + (ks - 0xffbeU)); /* F1..F12 */
    switch (ks) {
    case 0xff0dU: return 0x28U; /* Return */
    case 0xff1bU: return 0x29U; /* Escape */
    case 0xff08U: return 0x2AU; /* BackSpace */
    case 0xff09U: return 0x2BU; /* Tab */
    case 0x0020U: return 0x2CU; /* space */
    case '-':     return 0x2DU;
    case '=':     return 0x2EU;
    case '[':     return 0x2FU;
    case ']':     return 0x30U;
    case '\\':    return 0x31U;
    case ';':     return 0x33U;
    case '\'':    return 0x34U;
    case '`':     return 0x35U;
    case ',':     return 0x36U;
    case '.':     return 0x37U;
    case '/':     return 0x38U;
    case 0xffe5U: return 0x39U; /* Caps_Lock */
    case 0xff63U: return 0x49U; /* Insert */
    case 0xff50U: return 0x4AU; /* Home */
    case 0xff55U: return 0x4BU; /* Page_Up */
    case 0xffffU: return 0x4CU; /* Delete */
    case 0xff57U: return 0x4DU; /* End */
    case 0xff56U: return 0x4EU; /* Page_Down */
    case 0xff53U: return 0x4FU; /* Right */
    case 0xff51U: return 0x50U; /* Left */
    case 0xff54U: return 0x51U; /* Down */
    case 0xff52U: return 0x52U; /* Up */
    case 0xffe3U: return 0xE0U; /* Control_L */
    case 0xffe1U: return 0xE1U; /* Shift_L */
    case 0xffe9U: return 0xE2U; /* Alt_L */
    case 0xffebU: return 0xE3U; /* Super_L */
    case 0xffe4U: return 0xE4U; /* Control_R */
    case 0xffe2U: return 0xE5U; /* Shift_R */
    case 0xffeaU: return 0xE6U; /* Alt_R */
    case 0xffecU: return 0xE7U; /* Super_R */
    default:      return 0U;
    }
}

/* ---- Dynamic X11/XWayland loader, blit, fullscreen, and event pump ---- */
static int load_x11_api(void) {
    if (g_x11.lib) return 1;
    const char *disp = getenv("DISPLAY");
    if (!disp || disp[0] == '\0') return 0;
    void *lib = dlopen("libX11.so.6", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) return 0;
#define ZL_XSYM(field) do { \
        *(void **)(&g_x11.field) = dlsym(lib, #field); \
        if (!g_x11.field) { dlclose(lib); memset(&g_x11, 0, sizeof(g_x11)); return 0; } \
    } while (0)
    ZL_XSYM(XOpenDisplay);
    ZL_XSYM(XCloseDisplay);
    ZL_XSYM(XDefaultScreen);
    ZL_XSYM(XRootWindow);
    ZL_XSYM(XDefaultVisual);
    ZL_XSYM(XDefaultDepth);
    ZL_XSYM(XDefaultGC);
    ZL_XSYM(XConnectionNumber);
    ZL_XSYM(XCreateSimpleWindow);
    ZL_XSYM(XDestroyWindow);
    ZL_XSYM(XSelectInput);
    ZL_XSYM(XMapWindow);
    ZL_XSYM(XStoreName);
    ZL_XSYM(XInternAtom);
    ZL_XSYM(XSetWMProtocols);
    ZL_XSYM(XSendEvent);
    ZL_XSYM(XFlush);
    ZL_XSYM(XPending);
    ZL_XSYM(XNextEvent);
    ZL_XSYM(XLookupKeysym);
    ZL_XSYM(XCreateImage);
    ZL_XSYM(XPutImage);
    ZL_XSYM(XGrabPointer);
    ZL_XSYM(XUngrabPointer);
    ZL_XSYM(XWarpPointer);
    ZL_XSYM(XCreateFontCursor);
    ZL_XSYM(XDefineCursor);
    ZL_XSYM(XUndefineCursor);
    ZL_XSYM(XFreeCursor);
    ZL_XSYM(XCreateBitmapFromData);
    ZL_XSYM(XCreatePixmapCursor);
    ZL_XSYM(XFreePixmap);
    ZL_XSYM(XGetInputFocus);
#undef ZL_XSYM
    *(void **)(&g_x11.XNextRequest) = dlsym(lib, "XNextRequest");
    g_x11.lib = lib;
    return 1;
}

static void pump_x11_events(void);

static ZL_XCursor x11_ensure_blank_cursor(void) {
    if (!g_x_dpy || !g_x_win) return 0;
    if (g_x_blank_cursor) return g_x_blank_cursor;
    static const char zero_bits[1] = { 0 };
    ZL_XPixmap pm = g_x11.XCreateBitmapFromData(g_x_dpy, g_x_win, zero_bits, 1U, 1U);
    if (!pm) return 0;
    ZL_XColor black;
    memset(&black, 0, sizeof(black));
    g_x_blank_cursor = g_x11.XCreatePixmapCursor(g_x_dpy, pm, pm, &black, &black, 0U, 0U);
    g_x11.XFreePixmap(g_x_dpy, pm);
    return g_x_blank_cursor;
}

static void x11_apply_cursor_shape(uint32_t shape) {
    g_cursor_shape = shape;
    if (!g_x_dpy || !g_x_win) return;
    if (g_x_cursor) {
        g_x11.XFreeCursor(g_x_dpy, g_x_cursor);
        g_x_cursor = 0;
    }
    if (shape == 0U) {
        g_x11.XUndefineCursor(g_x_dpy, g_x_win);
    } else if (shape == 4U) {
        ZL_XCursor blank = x11_ensure_blank_cursor();
        if (blank) g_x11.XDefineCursor(g_x_dpy, g_x_win, blank);
    } else {
        /* Standard X11 cursorfont glyphs: I-beam=152, hand2=60, crosshair=34. */
        unsigned int glyph = (shape == 1U) ? 152U : (shape == 2U) ? 60U : 34U;
        g_x_cursor = g_x11.XCreateFontCursor(g_x_dpy, glyph);
        if (g_x_cursor) g_x11.XDefineCursor(g_x_dpy, g_x_win, g_x_cursor);
    }
    g_x11.XFlush(g_x_dpy);
}

static void x11_issue_cursor_warp(int cx, int cy) {
    g_cursor_warp_serial = g_x11.XNextRequest ? g_x11.XNextRequest(g_x_dpy) : 0UL;
    g_cursor_warp_x = cx;
    g_cursor_warp_y = cy;
    g_cursor_warp_pending = 1;
    g_x11.XWarpPointer(g_x_dpy, 0UL, g_x_win, 0, 0, 0U, 0U, cx, cy);
    g_x11.XFlush(g_x_dpy);
}

static int x11_apply_cursor_lock(int enable) {
    if (enable) {
        pump_x11_events();
        if ((g_win_state_flags & ZL_STATE_FOCUSED) == 0U) {
            return -EPERM;
        }
        if (!g_x_dpy || !g_x_win) {
            g_cursor_locked = 1;
            return 0;
        }
        if (!g_x11.XGetInputFocus) {
            return -EPERM;
        }
        {
            ZL_XWindow focus_win = 0;
            int revert = 0;
            g_x11.XGetInputFocus(g_x_dpy, &focus_win, &revert);
            if (focus_win != g_x_win) {
                g_win_state_flags &= ~ZL_STATE_FOCUSED;
                return -EPERM;
            }
        }
        ZL_XCursor blank = x11_ensure_blank_cursor();
        unsigned int mask = (unsigned int)(ZL_X_ButtonPressMask | ZL_X_ButtonReleaseMask | ZL_X_PointerMotionMask);
        int rc = g_x11.XGrabPointer(g_x_dpy, g_x_win, 1, mask, 1 /* GrabModeAsync */, 1,
                                    g_x_win, blank, 0UL /* CurrentTime */);
        if (rc != 0 /* GrabSuccess */) return -EBUSY;
        g_cursor_locked = 1;
        int cx = (int)(g_win_fb_w / 2U);
        int cy = (int)(g_win_fb_h / 2U);
        g_cursor_last_x = cx;
        g_cursor_last_y = cy;
        x11_issue_cursor_warp(cx, cy);
        return 0;
    } else {
        g_cursor_locked = 0;
        g_cursor_warp_pending = 0;
        g_cursor_warp_serial = 0UL;
        if (g_x_dpy && g_x_win) {
            g_x11.XUngrabPointer(g_x_dpy, 0UL);
            x11_apply_cursor_shape(g_cursor_shape);
            g_x11.XFlush(g_x_dpy);
        }
        return 0;
    }
}

static void x11_send_fullscreen(int enable) {
    if (!g_x_dpy || !g_x_win || !g_x_net_wm_state || !g_x_net_wm_fullscreen) return;
    ZL_XEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.xclient.type = ZL_X_ClientMessage;
    ev.xclient.window = g_x_win;
    ev.xclient.message_type = g_x_net_wm_state;
    ev.xclient.format = 32;
    ev.xclient.data.l[0] = enable ? 1L : 0L; /* _NET_WM_STATE_ADD / _NET_WM_STATE_REMOVE */
    ev.xclient.data.l[1] = (long)g_x_net_wm_fullscreen;
    ev.xclient.data.l[2] = 0L;
    ev.xclient.data.l[3] = 1L;
    g_x11.XSendEvent(g_x_dpy, g_x11.XRootWindow(g_x_dpy, g_x_screen), 0,
                     ZL_X_SubstructRedir | ZL_X_SubstructNotify, &ev);
    g_x11.XFlush(g_x_dpy);
}

static void x11_blit_staged(void) {
    if (!g_x_dpy || !g_x_win || !g_stage_pixels || g_stage_w == 0 || g_stage_h == 0) return;
    if (g_stage_w > 16384U || g_stage_h > 16384U || g_stage_stride < g_stage_w * 4U) return;
    uint64_t stage_bytes = (uint64_t)g_stage_stride * (uint64_t)g_stage_h;
    if (stage_bytes == 0 || stage_bytes > ZL_MAX_FB_BYTES || stage_bytes > (uint64_t)g_stage_cap) return;
    int depth = g_x11.XDefaultDepth(g_x_dpy, g_x_screen);
    if (depth < 24) return;

    uint32_t out_w = g_win_fb_w > 0 ? g_win_fb_w : g_stage_w;
    uint32_t out_h = g_win_fb_h > 0 ? g_win_fb_h : g_stage_h;
    if (out_w == 0 || out_h == 0 || out_w > 16384U || out_h > 16384U) return;
    int want_int = (g_stage_flags & ZL_PRESENT_SCALE_INTEGER) != 0;
    int want_near = (g_stage_flags & ZL_PRESENT_SCALE_NEAREST) != 0;
    int want_lin = (g_stage_flags & ZL_PRESENT_SCALE_LINEAR) != 0;

    if (!want_int && !want_near && !want_lin) {
        size_t sz = (size_t)g_stage_stride * (size_t)g_stage_h;
        char *copy = (char *)malloc(sz);
        if (!copy) return;
        memcpy(copy, g_stage_pixels, sz);
        ZL_XImage *img = g_x11.XCreateImage(
            g_x_dpy, g_x11.XDefaultVisual(g_x_dpy, g_x_screen), (unsigned int)depth,
            2 /* ZPixmap */, 0, copy, g_stage_w, g_stage_h, 32, (int)g_stage_stride);
        if (!img) { free(copy); return; }
        g_x11.XPutImage(g_x_dpy, g_x_win, g_x11.XDefaultGC(g_x_dpy, g_x_screen), img,
                        0, 0, 0, 0, g_stage_w, g_stage_h);
        g_x11.XFlush(g_x_dpy);
        if (img->f.destroy_image) img->f.destroy_image(img);
        else free(copy);
        return;
    }

    uint64_t out_bytes = (uint64_t)out_w * (uint64_t)out_h * 4ULL;
    if (out_bytes == 0 || out_bytes > ZL_MAX_FB_BYTES) return;
    uint8_t *dst = (uint8_t *)malloc((size_t)out_bytes);
    if (!dst) return;
    /* Fill letterbox border with dark #14161b BGRX. */
    for (uint64_t p = 0; p < (uint64_t)out_w * (uint64_t)out_h; p++) {
        dst[p * 4 + 0] = 0x1bU;
        dst[p * 4 + 1] = 0x16U;
        dst[p * 4 + 2] = 0x14U;
        dst[p * 4 + 3] = 0xffU;
    }

    uint32_t dst_w = out_w;
    uint32_t dst_h = out_h;
    uint32_t off_x = 0;
    uint32_t off_y = 0;
    if (want_int) {
        uint32_t kx = out_w / g_stage_w;
        uint32_t ky = out_h / g_stage_h;
        uint32_t k = kx < ky ? kx : ky;
        if (k >= 1U) {
            dst_w = g_stage_w * k;
            dst_h = g_stage_h * k;
            off_x = (out_w - dst_w) / 2U;
            off_y = (out_h - dst_h) / 2U;
        }
    }

    if (want_lin && !want_int && !want_near) {
        /* Bilinear BGRA8 resample (`SCALE_LINEAR`). */
        for (uint32_t y = 0; y < dst_h; y++) {
            uint64_t sy_fp = ((uint64_t)y * (uint64_t)(g_stage_h > 1U ? g_stage_h - 1U : 0U) << 16) /
                             (uint64_t)(dst_h > 1U ? dst_h - 1U : 1U);
            uint32_t y0 = (uint32_t)(sy_fp >> 16);
            uint32_t y1 = y0 + 1U < g_stage_h ? y0 + 1U : y0;
            uint32_t fy = (uint32_t)(sy_fp & 0xffffU);
            uint32_t iy = 65536U - fy;
            const uint8_t *row0 = g_stage_pixels + (size_t)y0 * g_stage_stride;
            const uint8_t *row1 = g_stage_pixels + (size_t)y1 * g_stage_stride;
            uint8_t *drow = dst + ((size_t)(off_y + y) * out_w + off_x) * 4U;
            for (uint32_t x = 0; x < dst_w; x++) {
                uint64_t sx_fp = ((uint64_t)x * (uint64_t)(g_stage_w > 1U ? g_stage_w - 1U : 0U) << 16) /
                                 (uint64_t)(dst_w > 1U ? dst_w - 1U : 1U);
                uint32_t x0 = (uint32_t)(sx_fp >> 16);
                uint32_t x1 = x0 + 1U < g_stage_w ? x0 + 1U : x0;
                uint32_t fx = (uint32_t)(sx_fp & 0xffffU);
                uint32_t ix = 65536U - fx;
                for (uint32_t c = 0; c < 3U; c++) {
                    uint64_t top = (uint64_t)row0[x0 * 4U + c] * ix + (uint64_t)row0[x1 * 4U + c] * fx;
                    uint64_t bot = (uint64_t)row1[x0 * 4U + c] * ix + (uint64_t)row1[x1 * 4U + c] * fx;
                    drow[x * 4U + c] = (uint8_t)((top * iy + bot * fy + (1ULL << 31)) >> 32);
                }
                drow[x * 4U + 3U] = 0xffU;
            }
        }
    } else {
        /* Exact nearest-neighbor / integer-multiple resample (`SCALE_INTEGER` / `SCALE_NEAREST`). */
        for (uint32_t y = 0; y < dst_h; y++) {
            uint32_t sy = (uint32_t)(((uint64_t)y * g_stage_h) / dst_h);
            const uint8_t *srow = g_stage_pixels + (size_t)sy * g_stage_stride;
            uint8_t *drow = dst + ((size_t)(off_y + y) * out_w + off_x) * 4U;
            for (uint32_t x = 0; x < dst_w; x++) {
                uint32_t sx = (uint32_t)(((uint64_t)x * g_stage_w) / dst_w);
                memcpy(drow + x * 4U, srow + sx * 4U, 4U);
            }
        }
    }

    ZL_XImage *img = g_x11.XCreateImage(
        g_x_dpy, g_x11.XDefaultVisual(g_x_dpy, g_x_screen), (unsigned int)depth,
        2 /* ZPixmap */, 0, (char *)dst, out_w, out_h, 32, (int)(out_w * 4U));
    if (!img) { free(dst); return; }
    g_x11.XPutImage(g_x_dpy, g_x_win, g_x11.XDefaultGC(g_x_dpy, g_x_screen), img,
                    0, 0, 0, 0, out_w, out_h);
    g_x11.XFlush(g_x_dpy);
    if (img->f.destroy_image) img->f.destroy_image(img);
    else free(dst);
}

static void pump_x11_events(void) {
    if (!g_x_dpy || !g_x_win) return;
    int budget = 4096;
    while (budget-- > 0 && g_x11.XPending(g_x_dpy) > 0) {
        ZL_XEvent ev;
        memset(&ev, 0, sizeof(ev));
        g_x11.XNextEvent(g_x_dpy, &ev);
        switch (ev.type) {
        case ZL_X_Expose:
            x11_blit_staged();
            break;
        case ZL_X_KeyPress:
        case ZL_X_KeyRelease: {
            int down = (ev.type == ZL_X_KeyPress);
            ZL_XKeySym ks = g_x11.XLookupKeysym(&ev.xkey, 0);
            uint32_t hid = x11_keysym_to_hid(ks);
            if (hid > 0U && hid < 256U) {
                if (down) g_key_bitmap[hid >> 3] |= (uint8_t)(1U << (hid & 7U));
                else g_key_bitmap[hid >> 3] &= (uint8_t)~(1U << (hid & 7U));
            }
            push_input(down ? ZL_INPUT_KEY_DOWN : ZL_INPUT_KEY_UP,
                       x11_state_to_mods(ev.xkey.state), hid, NULL, 0U);
            break;
        }
        case ZL_X_FocusIn:
            g_win_state_flags |= ZL_STATE_FOCUSED;
            push_input(ZL_INPUT_WIN_FOCUS, 0U, 1U, NULL, 0U);
            break;
        case ZL_X_FocusOut:
            g_win_state_flags &= ~ZL_STATE_FOCUSED;
            memset(g_key_bitmap, 0, sizeof(g_key_bitmap));
            if (g_cursor_locked) x11_apply_cursor_lock(0);
            push_input(ZL_INPUT_WIN_FOCUS, 0U, 0U, NULL, 0U);
            break;
        case ZL_X_MotionNotify: {
            if (g_cursor_locked) {
                int cx = (int)(g_win_fb_w / 2U);
                int cy = (int)(g_win_fb_h / 2U);
                int is_warp_reply = g_cursor_warp_pending &&
                    ev.xmotion.x == g_cursor_warp_x && ev.xmotion.y == g_cursor_warp_y &&
                    (g_cursor_warp_serial == 0UL ||
                     (long)(ev.xmotion.serial - g_cursor_warp_serial) >= 0L);
                if (is_warp_reply) {
                    g_cursor_warp_pending = 0;
                    g_cursor_warp_serial = 0UL;
                    g_cursor_last_x = ev.xmotion.x;
                    g_cursor_last_y = ev.xmotion.y;
                } else {
                    int32_t dx = ev.xmotion.x - g_cursor_last_x;
                    int32_t dy = ev.xmotion.y - g_cursor_last_y;
                    g_cursor_last_x = ev.xmotion.x;
                    g_cursor_last_y = ev.xmotion.y;
                    if (dx != 0 || dy != 0) {
                        int32_t dxy[2] = { dx, dy };
                        push_input(ZL_INPUT_MOUSE_MOVE_REL, x11_state_to_mods(ev.xmotion.state), 0U, dxy, sizeof(dxy));
                    }
                    if (!g_cursor_warp_pending && (ev.xmotion.x != cx || ev.xmotion.y != cy)) {
                        x11_issue_cursor_warp(cx, cy);
                    }
                }
            } else {
                int32_t xy[2] = { ev.xmotion.x, ev.xmotion.y };
                push_input(ZL_INPUT_MOUSE_MOVE, x11_state_to_mods(ev.xmotion.state), 0U, xy, sizeof(xy));
            }
            break;
        }
        case ZL_X_ButtonPress:
        case ZL_X_ButtonRelease: {
            unsigned int b = ev.xbutton.keycode_or_button;
            if (ev.type == ZL_X_ButtonPress && (b == 4U || b == 5U)) {
                int32_t wh[2] = { 0, (b == 4U) ? 120 : -120 };
                push_input(ZL_INPUT_MOUSE_WHEEL, x11_state_to_mods(ev.xbutton.state), 0U, wh, sizeof(wh));
            } else if (b >= 1U && b <= 3U) {
                uint32_t btn = (b == 1U) ? 0U : (b == 3U) ? 1U : 2U;
                int32_t p[3] = { ev.xbutton.x, ev.xbutton.y, (ev.type == ZL_X_ButtonPress) ? 1 : 0 };
                push_input(ZL_INPUT_MOUSE_BUTTON, x11_state_to_mods(ev.xbutton.state), btn, p, sizeof(p));
            }
            break;
        }
        case ZL_X_ConfigureNotify: {
            uint32_t nw = ev.xconfigure.width > 0 ? (uint32_t)ev.xconfigure.width : 1U;
            uint32_t nh = ev.xconfigure.height > 0 ? (uint32_t)ev.xconfigure.height : 1U;
            if (nw > 16384U) nw = 16384U;
            if (nh > 16384U) nh = 16384U;
            if (nw != g_win_fb_w || nh != g_win_fb_h) {
                g_win_fb_w = nw;
                g_win_fb_h = nh;
                g_win_logical_w = nw;
                g_win_logical_h = nh;
                g_win_state_flags |= ZL_STATE_RESIZED;
                uint32_t p[4] = { nw, nh, g_win_scale_num, 0U };
                push_input(ZL_INPUT_WIN_RESIZE, 0U, 0U, p, sizeof(p));
            }
            break;
        }
        case ZL_X_ClientMessage:
            if ((ZL_XAtom)ev.xclient.data.l[0] == g_x_wm_delete) {
                g_win_state_flags |= ZL_STATE_CLOSE_REQ;
                push_input(ZL_INPUT_WIN_CLOSE, 0U, 0U, NULL, 0U);
            }
            break;
        default:
            break;
        }
    }
}

static int path_has_dotdot(const char *path, size_t len) {
    size_t i = 0;
    while (i < len) {
        while (i < len && path[i] == '/') i++;
        size_t start = i;
        while (i < len && path[i] != '/') i++;
        if (i - start == 2U && path[start] == '.' && path[start + 1U] == '.') {
            return 1;
        }
    }
    return 0;
}

static int split_parent_and_base(const char *chosen, char dir_out[512], char base_out[256]) {
    if (!chosen || chosen[0] != '/') return -EINVAL;
    size_t len = strlen(chosen);
    if (len == 0 || len >= 512U || path_has_dotdot(chosen, len)) return -EINVAL;
    const char *slash = strrchr(chosen, '/');
    if (!slash) return -EINVAL;
    const char *base = slash + 1;
    size_t base_len = strlen(base);
    if (base_len == 0 || base_len >= 256U ||
        (base_len == 1U && base[0] == '.') ||
        (base_len == 2U && base[0] == '.' && base[1] == '.')) {
        return -EINVAL;
    }
    size_t dir_len = (size_t)(slash - chosen);
    if (dir_len == 0) {
        dir_out[0] = '/';
        dir_out[1] = '\0';
    } else {
        if (dir_len >= 512U) return -ENAMETOOLONG;
        memcpy(dir_out, chosen, dir_len);
        dir_out[dir_len] = '\0';
    }
    memcpy(base_out, base, base_len + 1U);
    return 0;
}

static int fill_random_hex12(char out[13]) {
    static const char hex[] = "0123456789abcdef";
    uint8_t rnd[6];
    int got_rnd = 0;
    int ufd = open("/dev/urandom", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (ufd >= 0) {
        ssize_t n = read(ufd, rnd, sizeof(rnd));
        close(ufd);
        if (n == (ssize_t)sizeof(rnd)) got_rnd = 1;
    }
    if (!got_rnd) {
        uint64_t mix = mono_ns() ^ ((uint64_t)(uint32_t)getpid() << 20);
        for (int i = 0; i < 6; i++) {
            mix ^= mix >> 12;
            mix ^= mix << 25;
            mix ^= mix >> 27;
            rnd[i] = (uint8_t)((mix * 2685821657736338717ULL) >> 56);
        }
    }
    for (int i = 0; i < 6; i++) {
        out[i * 2] = hex[(rnd[i] >> 4) & 0x0fU];
        out[i * 2 + 1] = hex[rnd[i] & 0x0fU];
    }
    out[12] = '\0';
    return 0;
}

/* Strip ONLY the single terminating '\n' appended by zenity/kdialog, never arbitrary
 * trailing CR/LF characters that belong to the chosen filename itself. */
static int parse_dialog_chooser_output(char out_path[512], size_t got, int truncated) {
    if (truncated) return -ENAMETOOLONG;
    if (got == 0 || got > 512U) return -ECANCELED;
    if (got == 512U) {
        if (out_path[511] != '\n') return -ENAMETOOLONG;
        got = 511U;
    } else if (out_path[got - 1U] == '\n') {
        got--;
    }
    out_path[got] = '\0';
    if (got == 0 || out_path[0] != '/' || memchr(out_path, '\0', got) != NULL ||
        path_has_dotdot(out_path, got)) {
        return -ECANCELED;
    }
    return 0;
}

static int open_verified_dialog_read_file(const char *chosen) {
    char dir_buf[512];
    char base_buf[256];
    int s_rc = split_parent_and_base(chosen, dir_buf, base_buf);
    if (s_rc < 0) return s_rc;
    int dir_fd = open(dir_buf, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd < 0) return -errno;
    struct stat lst;
    if (fstatat(dir_fd, base_buf, &lst, AT_SYMLINK_NOFOLLOW) != 0) {
        int e = errno;
        close(dir_fd);
        return -e;
    }
    if (!S_ISREG(lst.st_mode)) {
        close(dir_fd);
        return -EINVAL;
    }
    int fd = openat(dir_fd, base_buf, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    int open_err = errno;
    close(dir_fd);
    if (fd < 0) return -open_err;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_dev != lst.st_dev || st.st_ino != lst.st_ino) {
        close(fd);
        return -EINVAL;
    }
    int fl = fcntl(fd, F_GETFL);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    return fd;
}

static int open_verified_dialog_save_pinned(
    const char *chosen,
    int *out_dir_fd,
    char tmp_name_out[256],
    char dst_name_out[256],
    char tmp_full_out[512]
) {
    char dir_buf[512];
    char base_buf[256];
    int s_rc = split_parent_and_base(chosen, dir_buf, base_buf);
    if (s_rc < 0) return s_rc;
    if (strlen(base_buf) + 20U >= 256U) return -ENAMETOOLONG;

    int dir_fd = open(dir_buf, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd < 0) return -errno;

    struct stat lst;
    if (fstatat(dir_fd, base_buf, &lst, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(lst.st_mode)) {
            close(dir_fd);
            return -EINVAL;
        }
    } else if (errno != ENOENT) {
        int e = errno;
        close(dir_fd);
        return -e;
    }

    int fd = -1;
    char tmp_name[256];
    for (int attempt = 0; attempt < 16; attempt++) {
        char rand_hex[13];
        fill_random_hex12(rand_hex);
        int wn = snprintf(tmp_name, sizeof(tmp_name), "%s.zltmp.%s", base_buf, rand_hex);
        if (wn <= 0 || (size_t)wn >= sizeof(tmp_name)) {
            close(dir_fd);
            return -ENAMETOOLONG;
        }
        fd = openat(dir_fd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) break;
        if (errno != EEXIST) {
            int e = errno;
            close(dir_fd);
            return -e;
        }
    }
    if (fd < 0) {
        close(dir_fd);
        return -EEXIST;
    }
    if (tmp_full_out) {
        int fn = (dir_buf[0] == '/' && dir_buf[1] == '\0')
            ? snprintf(tmp_full_out, 512U, "/%s", tmp_name)
            : snprintf(tmp_full_out, 512U, "%s/%s", dir_buf, tmp_name);
        if (fn <= 0 || (size_t)fn >= 512U) {
            close(fd);
            (void)unlinkat(dir_fd, tmp_name, 0);
            close(dir_fd);
            return -ENAMETOOLONG;
        }
    }
    if (tmp_name_out) snprintf(tmp_name_out, 256U, "%s", tmp_name);
    if (dst_name_out) snprintf(dst_name_out, 256U, "%s", base_buf);
    if (out_dir_fd) *out_dir_fd = dir_fd;
    else close(dir_fd);
    return fd;
}

/* Brokered open/save file dialog via system zenity/kdialog (strict fork+execv, zero shell). */
static int run_brokered_dialog(int is_save, char out_path[512]) {
    out_path[0] = '\0';
    const char *d1 = getenv("DISPLAY");
    const char *d2 = getenv("WAYLAND_DISPLAY");
    if ((!d1 || d1[0] == '\0') && (!d2 || d2[0] == '\0')) return -ECANCELED;
    const char *tool = NULL;
    if (access("/usr/bin/zenity", X_OK) == 0) tool = "/usr/bin/zenity";
    else if (access("/usr/bin/kdialog", X_OK) == 0) tool = "/usr/bin/kdialog";
    if (!tool) return -ECANCELED;

    int pfd[2];
    if (pipe(pfd) != 0) return -errno;
    (void)fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(pfd[1], F_SETFD, FD_CLOEXEC);
    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        close(pfd[0]);
        close(pfd[1]);
        return -e;
    }
    if (pid == 0) {
        close(pfd[0]);
        if (dup2(pfd[1], STDOUT_FILENO) < 0) _exit(127);
        close(pfd[1]);
        if (g_x_dpy && g_x11.XConnectionNumber) {
            int xfd = g_x11.XConnectionNumber(g_x_dpy);
            if (xfd >= 3) (void)close(xfd);
        }
        for (int i = 0; i < ZL_HANDLE_CAP; i++) {
            if (g_handles[i].used) {
                if (g_handles[i].fd >= 3) (void)close(g_handles[i].fd);
                if (g_handles[i].dir_fd >= 3) (void)close(g_handles[i].dir_fd);
            }
        }
        long max_fd = sysconf(_SC_OPEN_MAX);
        if (max_fd < 3 || max_fd > 4096) max_fd = 1024;
        for (int fd = 3; fd < (int)max_fd; fd++) (void)close(fd);
        if (strstr(tool, "zenity")) {
            char *const argv_open[] = { "zenity", "--file-selection", NULL };
            char *const argv_save[] = { "zenity", "--file-selection", "--save", "--confirm-overwrite", NULL };
            execv(tool, is_save ? argv_save : argv_open);
        } else {
            char *const argv_open[] = { "kdialog", "--getopenfilename", NULL };
            char *const argv_save[] = { "kdialog", "--getsavefilename", NULL };
            execv(tool, is_save ? argv_save : argv_open);
        }
        _exit(127);
    }
    close(pfd[1]);
    size_t got = 0;
    int truncated = 0;
    int read_err = 0;
    while (got < 512U) {
        ssize_t n = read(pfd[0], out_path + got, 512U - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            read_err = errno;
            break;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    if (read_err == 0 && got == 512U) {
        char extra = 0;
        ssize_t en = 0;
        do {
            en = read(pfd[0], &extra, 1);
        } while (en < 0 && errno == EINTR);
        if (en < 0) read_err = errno;
        else if (en > 0 || out_path[511] != '\n') truncated = 1;
    }
    close(pfd[0]);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    if (read_err != 0) return -read_err;
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0 || got == 0) return -ECANCELED;
    return parse_dialog_chooser_output(out_path, got, truncated);
}

/* ---- Host dispatch (executed on isolated 1 MiB host stack) ---- */
int64_t zl_host_dispatch(uint64_t slot, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    if (slot >= ZL_MAX_SLOTS || ((g_slot_mask >> slot) & 1ULL) == 0) {
        _exit(132); /* SIGILL-equivalent refusal for disabled slot */
    }
    switch (slot) {
    case 0: /* host_exit(code) */
        cleanup_uncommitted_resources();
        g_guest_exit_code = (int)(a0 & 0xffU);
        _exit(g_guest_exit_code);
    case 1: { /* host_read(fd, buf, len) */
        int fd = (a0 == 0) ? STDIN_FILENO : -1;
        if (fd < 0) {
            ZLHandle *s = resolve_handle(a0, ZL_HTAG_FD);
            if (!s || s->fd < 3) return -EBADF;
            fd = s->fd;
        }
        if (a2 > ZL_IO_MAX_BYTES) return -EINVAL;
        if (!guest_range_writable(a1, a2)) return -EFAULT;
        if (a2 == 0) return 0;
        ssize_t n = read(fd, (void *)(uintptr_t)a1, (size_t)a2);
        return (n < 0) ? -errno : (int64_t)n;
    }
    case 2: { /* host_write(fd, buf, len) */
        int fd = (a0 == 1) ? STDOUT_FILENO : (a0 == 2) ? STDERR_FILENO : -1;
        if (fd < 0) {
            ZLHandle *s = resolve_handle(a0, ZL_HTAG_SAVE_FILE);
            if (!s || s->fd < 3) return -EBADF;
            fd = s->fd;
        }
        if (a2 > ZL_IO_MAX_BYTES) return -EINVAL;
        if (!guest_range_readable(a1, a2)) return -EFAULT;
        if (a2 == 0) return 0;
        ssize_t n = write(fd, (const void *)(uintptr_t)a1, (size_t)a2);
        return (n < 0) ? -errno : (int64_t)n;
    }
    case 3: { /* host_close(h): strictly permits FILE/SAVE_FILE handles (refuses WINDOW/AUDIO/stdio with -EBADF). */
        ZLHandle *s = resolve_handle(a0, 0);
        if (!s || (s->tag != ZL_HTAG_FD && s->tag != ZL_HTAG_SAVE_FILE) || s->fd < 3) return -EBADF;
        int rc = 0;
        if (s->tag == ZL_HTAG_SAVE_FILE) {
            int fs_rc = fsync(s->fd);
            int fs_err = errno;
            int cl_rc = close(s->fd);
            int cl_err = errno;
            s->fd = -1;
            if (s->dir_fd < 0) {
                rc = -EBADF;
            } else if (fs_rc != 0 || cl_rc != 0) {
                (void)unlinkat(s->dir_fd, s->tmp_name, 0);
                rc = -(fs_rc != 0 ? fs_err : cl_err);
            } else {
                struct stat dst_lst;
                if (fstatat(s->dir_fd, s->dst_name, &dst_lst, AT_SYMLINK_NOFOLLOW) == 0 &&
                    !S_ISREG(dst_lst.st_mode)) {
                    (void)unlinkat(s->dir_fd, s->tmp_name, 0);
                    rc = -EINVAL;
                } else if (renameat(s->dir_fd, s->tmp_name, s->dir_fd, s->dst_name) != 0) {
                    int rn_err = errno;
                    (void)unlinkat(s->dir_fd, s->tmp_name, 0);
                    rc = -rn_err;
                }
            }
        } else {
            if (close(s->fd) != 0) rc = -errno;
            s->fd = -1;
        }
        retire_handle_slot(s);
        return rc;
    }
    case 4: { /* host_mem_alloc(len) */
        if (a0 == 0 || a0 > ZL_ALLOC_BUDGET) return -EINVAL;
        uint64_t pg_len = (a0 + ZL_PAGE_SIZE - 1ULL) & ~(ZL_PAGE_SIZE - 1ULL);
        if (pg_len == 0 || g_alloc_bytes > ZL_ALLOC_BUDGET || pg_len > ZL_ALLOC_BUDGET - g_alloc_bytes) {
            return -ENOMEM;
        }
        int free_i = -1;
        for (int i = 0; i < ZL_ALLOC_CAP; i++) {
            if (!g_allocs[i].live) { free_i = i; break; }
        }
        if (free_i < 0) return -ENOMEM;
        void *p = mmap(NULL, (size_t)pg_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) return -ENOMEM;
        g_allocs[free_i].base = (uint64_t)(uintptr_t)p;
        g_allocs[free_i].len = pg_len;
        g_allocs[free_i].map_base = (uint64_t)(uintptr_t)p;
        g_allocs[free_i].map_len = pg_len;
        g_allocs[free_i].readonly = 0;
        g_allocs[free_i].live = 1;
        g_alloc_bytes += pg_len;
        return (int64_t)(uintptr_t)p;
    }
    case 5: { /* host_mem_free(ptr, len) */
        if (a0 == 0 || a1 == 0 || a1 > ZL_ALLOC_BUDGET) return -EINVAL;
        for (int i = 0; i < ZL_ALLOC_CAP; i++) {
            if (g_allocs[i].live && g_allocs[i].base == a0) {
                if (g_allocs[i].readonly) {
                    if (a1 != g_allocs[i].len) return -EINVAL;
                    if (munmap((void *)(uintptr_t)g_allocs[i].map_base, (size_t)g_allocs[i].map_len) != 0) {
                        return -errno;
                    }
                    g_alloc_bytes -= g_allocs[i].map_len;
                } else {
                    uint64_t pg_len = (a1 + ZL_PAGE_SIZE - 1ULL) & ~(ZL_PAGE_SIZE - 1ULL);
                    if (pg_len != g_allocs[i].len) return -EINVAL;
                    if (munmap((void *)(uintptr_t)g_allocs[i].base, (size_t)g_allocs[i].len) != 0) {
                        return -errno;
                    }
                    g_alloc_bytes -= g_allocs[i].len;
                }
                memset(&g_allocs[i], 0, sizeof(g_allocs[i]));
                return 0;
            }
        }
        return -EINVAL;
    }
    case 6: /* host_clock_mono_ns() */
        return (int64_t)mono_ns();
    case 7: /* host_clock_wall_ns() */
        return (int64_t)wall_ns();
    case 8: { /* host_sleep_ns(ns) */
        if (a0 == 0) return 0;
        uint64_t clamped = a0 > 3600000000000ULL ? 3600000000000ULL : a0;
        struct timespec ts;
        ts.tv_sec = (time_t)(clamped / 1000000000ULL);
        ts.tv_nsec = (long)(clamped % 1000000000ULL);
        while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {}
        return 0;
    }
    case 12: { /* host_open(path, plen, flags, mode): read-only app-bundle asset open */
        if (a1 == 0ULL) return -EINVAL;
        if (a1 > (uint64_t)ZL_MAX_PATH_BYTES) return -ENAMETOOLONG;
        if (!guest_range_readable(a0, a1)) return -EFAULT;
        if ((a2 >> 32) != 0ULL) return -EINVAL;
        uint32_t flags = (uint32_t)a2;
        if ((flags & ~ZL_OPEN_ALL_MASK) != 0U || (flags & ZL_OPEN_ACCESS_MASK) == 0U) {
            return -EINVAL;
        }
        if ((flags & ZL_OPEN_ACCESS_MASK) != ZL_OPEN_RDONLY ||
            (flags & ~(ZL_OPEN_RDONLY | ZL_OPEN_NOFOLLOW)) != 0U) {
            return -EACCES;
        }
        char path_buf[ZL_MAX_PATH_BYTES + 1U];
        memcpy(path_buf, (const void *)(uintptr_t)a0, (size_t)a1);
        path_buf[a1] = '\0';
        int pv = validate_asset_rel_path((const uint8_t *)path_buf, (size_t)a1);
        if (pv < 0) return (int64_t)pv;
        if (g_open_files >= ZL_MAX_OPEN_FILES) return -EMFILE;
        int fd = open_bundle_asset_ro(path_buf, (size_t)a1);
        if (fd < 0) return (int64_t)fd;
        ZLHandle *s = NULL;
        int64_t h = alloc_handle(ZL_HTAG_FD, &s);
        if (h < 0) {
            close(fd);
            return h;
        }
        s->fd = fd;
        return h;
    }
    case 25: { /* host_seek(h, off, whence) */
        ZLHandle *s = resolve_handle(a0, 0);
        if (!s || (s->tag != ZL_HTAG_FD && s->tag != ZL_HTAG_SAVE_FILE) || s->fd < 3) return -EBADF;
        int w = 0;
        if (a2 == 0ULL) w = SEEK_SET;
        else if (a2 == 1ULL) w = SEEK_CUR;
        else if (a2 == 2ULL) w = SEEK_END;
        else return -EINVAL;
        off_t res = lseek(s->fd, (off_t)(int64_t)a1, w);
        return (res < 0) ? (int64_t)(-errno) : (int64_t)res;
    }
    case 33: { /* host_win_create(desc[48], title, title_len) */
        if (!guest_range_readable(a0, sizeof(ZLWinDesc))) return -EFAULT;
        if (a2 > ZL_MAX_TITLE_BYTES) return -EINVAL;
        if (a2 > 0 && !guest_range_readable(a1, a2)) return -EFAULT;
        ZLWinDesc d;
        memcpy(&d, (const void *)(uintptr_t)a0, sizeof(d));
        if (d.w < 16U || d.w > 16384U || d.h < 16U || d.h > 16384U || (d.flags & ~ZL_WIN_FLAG_ALL) != 0 ||
            d.reserved[0] != 0 || d.reserved[1] != 0 || d.reserved[2] != 0 || d.reserved[3] != 0 || d.reserved[4] != 0) {
            return -EINVAL;
        }
        if ((d.flags & ZL_WIN_FLAG_FULLSCREEN) && !(g_sub_op_mask & ZL_SUBOP_FULLSCREEN)) {
            return -EPERM;
        }
        if (g_win_open) return -EMFILE;

        char title[ZL_MAX_TITLE_BYTES + 1];
        memset(title, 0, sizeof(title));
        if (a2 > 0) memcpy(title, (const void *)(uintptr_t)a1, (size_t)a2);
        else strcpy(title, "zerolang");

        ZLHandle *slot_ptr = NULL;
        int64_t h = alloc_handle(ZL_HTAG_WINDOW, &slot_ptr);
        if (h < 0) return h;
        slot_ptr->win_w = d.w;
        slot_ptr->win_h = d.h;

        g_win_open = 1;
        g_win_logical_w = d.w;
        g_win_logical_h = d.h;
        g_win_fb_w = d.w;
        g_win_fb_h = d.h;
        g_win_scale_num = 1000U;
        g_win_refresh_mhz = 60000U;
        g_win_state_flags = ZL_STATE_FOCUSED | ((d.flags & ZL_WIN_FLAG_FULLSCREEN) ? ZL_STATE_FULLSCREEN : 0U);
        g_win_submitted_id = 0;
        g_win_presented_id = 0;
        g_win_dropped_frames = 0;
        g_win_last_present_ns = 0;
        g_input_head = 0;
        g_input_count = 0;
        g_input_queued = 0;
        g_stage_w = 0;
        g_stage_h = 0;
        g_stage_stride = 0;
        g_stage_flags = 0;
        memset(g_key_bitmap, 0, sizeof(g_key_bitmap));

        if (load_x11_api()) {
            g_x_dpy = g_x11.XOpenDisplay(NULL);
            if (g_x_dpy) {
                int xfd = g_x11.XConnectionNumber(g_x_dpy);
                if (xfd >= 0) (void)fcntl(xfd, F_SETFD, FD_CLOEXEC);
                g_x_screen = g_x11.XDefaultScreen(g_x_dpy);
                ZL_XWindow root = g_x11.XRootWindow(g_x_dpy, g_x_screen);
                g_x_win = g_x11.XCreateSimpleWindow(g_x_dpy, root, 0, 0, d.w, d.h, 0, 0UL, 0x14161bUL);
                if (!g_x_win) {
                    g_x11.XCloseDisplay(g_x_dpy);
                    g_x_dpy = NULL;
                } else {
                    g_x11.XStoreName(g_x_dpy, g_x_win, title);
                    g_x11.XSelectInput(
                        g_x_dpy, g_x_win,
                        ZL_X_ExposureMask | ZL_X_KeyPressMask | ZL_X_KeyReleaseMask |
                        ZL_X_ButtonPressMask | ZL_X_ButtonReleaseMask | ZL_X_PointerMotionMask |
                        ZL_X_StructureMask | ZL_X_FocusChangeMask);
                    g_x_wm_delete = g_x11.XInternAtom(g_x_dpy, "WM_DELETE_WINDOW", 0);
                    g_x_net_wm_state = g_x11.XInternAtom(g_x_dpy, "_NET_WM_STATE", 0);
                    g_x_net_wm_fullscreen = g_x11.XInternAtom(g_x_dpy, "_NET_WM_STATE_FULLSCREEN", 0);
                    if (g_x_wm_delete) g_x11.XSetWMProtocols(g_x_dpy, g_x_win, &g_x_wm_delete, 1);
                    g_x11.XMapWindow(g_x_dpy, g_x_win);
                    if (d.flags & ZL_WIN_FLAG_FULLSCREEN) x11_send_fullscreen(1);
                    g_x11.XFlush(g_x_dpy);
                }
            }
        }
        return h;
    }
    case 34: { /* host_win_destroy(win_h) */
        ZLHandle *s = resolve_handle(a0, ZL_HTAG_WINDOW);
        if (!s) return -EBADF;
        if (g_x_dpy) {
            if (g_cursor_locked) { g_x11.XUngrabPointer(g_x_dpy, 0UL); g_cursor_locked = 0; }
            if (g_x_cursor) { g_x11.XFreeCursor(g_x_dpy, g_x_cursor); g_x_cursor = 0; }
            if (g_x_blank_cursor) { g_x11.XFreeCursor(g_x_dpy, g_x_blank_cursor); g_x_blank_cursor = 0; }
            if (g_x_win) { g_x11.XDestroyWindow(g_x_dpy, g_x_win); g_x_win = 0; }
            g_x11.XCloseDisplay(g_x_dpy);
            g_x_dpy = NULL;
        }
        g_cursor_locked = 0;
        g_cursor_warp_pending = 0;
        g_cursor_warp_serial = 0UL;
        g_cursor_shape = 0;
        g_stage_w = 0;
        g_stage_h = 0;
        g_stage_stride = 0;
        g_stage_flags = 0;
        g_win_open = 0;
        if (g_gpu_open) {
            zl_gpu_destroy(&g_gpu_ctx);
            g_gpu_open = 0;
            for (int gi = 0; gi < ZL_HANDLE_CAP; gi++) {
                if (g_handles[gi].used && g_handles[gi].tag == ZL_HTAG_GPU) retire_handle_slot(&g_handles[gi]);
            }
        }
        retire_handle_slot(s);
        return 0;
    }
    case 35: { /* host_win_info(win_h, out[96]) */
        if (!guest_range_writable(a1, sizeof(ZLWinInfo))) return -EFAULT;
        ZLHandle *s = resolve_handle(a0, ZL_HTAG_WINDOW);
        if (!s) return -EBADF;
        pump_x11_events();
        ZLWinInfo out;
        memset(&out, 0, sizeof(out));
        out.fb_w_px = g_win_fb_w;
        out.fb_h_px = g_win_fb_h;
        out.logical_w = g_win_logical_w;
        out.logical_h = g_win_logical_h;
        out.scale_num = g_win_scale_num;
        out.refresh_mHz = g_win_refresh_mhz;
        out.state_flags = g_win_state_flags;
        out.win_gen = s->gen;
        out.last_submitted_id = g_win_submitted_id;
        out.last_presented_id = g_win_presented_id;
        out.dropped_frames = g_win_dropped_frames;
        out.last_present_ns = g_win_last_present_ns;
        out.vblank_period_ns = 16666667U;
        memcpy(out.key_bitmap, g_key_bitmap, 32U);
        g_win_state_flags &= ~ZL_STATE_RESIZED;
        memcpy((void *)(uintptr_t)a1, &out, sizeof(out));
        return 0;
    }
    case 36: { /* host_win_present(win_h, desc[32], pixels, pixel_bytes) */
        if (!guest_range_readable(a1, sizeof(ZLPresentDesc))) return -EFAULT;
        ZLPresentDesc d;
        memcpy(&d, (const void *)(uintptr_t)a1, sizeof(d));
        if (d.w == 0 || d.h == 0 || d.w > 16384U || d.h > 16384U ||
            d.stride < d.w * 4U || (d.stride & 3U) != 0 || (d.flags & ~ZL_PRESENT_ALL_MASK) != 0) {
            return -EINVAL;
        }
        uint64_t need = (uint64_t)d.stride * (uint64_t)d.h;
        if (need > ZL_MAX_FB_BYTES || need > a3) return -EINVAL;
        if (!guest_range_readable(a2, need)) return -EFAULT;
        ZLHandle *s = resolve_handle(a0, ZL_HTAG_WINDOW);
        if (!s) return -EBADF;
        if ((size_t)need > g_stage_cap) {
            uint8_t *nb = (uint8_t *)realloc(g_stage_pixels, (size_t)need);
            if (!nb) return -ENOMEM;
            g_stage_pixels = nb;
            g_stage_cap = (size_t)need;
        }
        memcpy(g_stage_pixels, (const void *)(uintptr_t)a2, (size_t)need);
        g_stage_w = d.w;
        g_stage_h = d.h;
        g_stage_stride = d.stride;
        g_stage_flags = d.flags;
        uint32_t sid = ++g_win_submitted_id;
        x11_blit_staged();
        if ((d.flags & ZL_PRESENT_WAIT_VSYNC) && !(d.flags & ZL_PRESENT_NONBLOCKING) && g_win_last_present_ns > 0) {
            uint64_t vblank_ns = g_win_refresh_mhz > 0 ? (1000000000000ULL / g_win_refresh_mhz) : 16666667ULL;
            if (vblank_ns <= UINT64_MAX - g_win_last_present_ns) {
                uint64_t next_vblank = g_win_last_present_ns + vblank_ns;
                uint64_t now = mono_ns();
                if (now < next_vblank) {
                    struct timespec ts;
                    ts.tv_sec = (time_t)(next_vblank / 1000000000ULL);
                    ts.tv_nsec = (long)(next_vblank % 1000000000ULL);
                    while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL) == EINTR) {}
                }
            }
        }
        g_win_presented_id = sid;
        g_win_last_present_ns = mono_ns();
        pump_x11_events();
        return 0;
    }
    case 37: { /* host_win_set_title(win_h, title, title_len) */
        if (a2 > ZL_MAX_TITLE_BYTES) return -EINVAL;
        if (a2 > 0 && !guest_range_readable(a1, a2)) return -EFAULT;
        ZLHandle *s = resolve_handle(a0, ZL_HTAG_WINDOW);
        if (!s) return -EBADF;
        char title[ZL_MAX_TITLE_BYTES + 1];
        memset(title, 0, sizeof(title));
        if (a2 > 0) memcpy(title, (const void *)(uintptr_t)a1, (size_t)a2);
        if (g_x_dpy && g_x_win) {
            g_x11.XStoreName(g_x_dpy, g_x_win, title);
            g_x11.XFlush(g_x_dpy);
        }
        return 0;
    }
    case 38: { /* host_win_set_mode(win_h, mode_op, val) */
        ZLHandle *s = resolve_handle(a0, ZL_HTAG_WINDOW);
        if (!s) return -EBADF;
        uint32_t bit = 0;
        if (a1 == 1ULL) bit = ZL_SUBOP_CURSOR_SHAPE;
        else if (a1 == 2ULL) bit = ZL_SUBOP_FULLSCREEN;
        else if (a1 == 3ULL) bit = ZL_SUBOP_CURSOR_LOCK;
        else if (a1 == 4ULL) bit = ZL_SUBOP_CLOSE_ACK;
        else return -EINVAL;
        if ((g_sub_op_mask & bit) == 0) return -EPERM;
        if (a1 == 1ULL) {
            if (a2 > 4ULL) return -EINVAL;
            x11_apply_cursor_shape((uint32_t)a2);
        } else if (a1 == 2ULL) {
            int on = (a2 != 0);
            if (on) g_win_state_flags |= ZL_STATE_FULLSCREEN;
            else g_win_state_flags &= ~ZL_STATE_FULLSCREEN;
            x11_send_fullscreen(on);
        } else if (a1 == 3ULL) {
            return x11_apply_cursor_lock(a2 != 0);
        } else if (a1 == 4ULL) {
            g_win_state_flags &= ~ZL_STATE_CLOSE_REQ;
        }
        return 0;
    }
    case 39: { /* host_input_poll(win_h, out, max) */
        uint32_t max_n = a2 > (uint64_t)ZL_INPUT_CAP ? ZL_INPUT_CAP : (uint32_t)a2;
        if (max_n > 0 && !guest_range_writable(a1, (uint64_t)max_n * sizeof(ZLInputEvent))) return -EFAULT;
        ZLHandle *s = resolve_handle(a0, ZL_HTAG_WINDOW);
        if (!s) return -EBADF;
        pump_x11_events();
        uint32_t n = g_input_count < max_n ? g_input_count : max_n;
        uint16_t lost = (g_win_state_flags & ZL_STATE_OVERFLOW) ? (uint16_t)ZL_MOD_LOST : 0U;
        ZLInputEvent *out = (ZLInputEvent *)(uintptr_t)a1;
        for (uint32_t i = 0; i < n; i++) {
            out[i] = g_input_ring[g_input_head];
            out[i].mods |= lost;
            g_input_head = (g_input_head + 1U) % ZL_INPUT_CAP;
            g_input_count--;
        }
        if (n > 0) g_win_state_flags &= ~ZL_STATE_OVERFLOW;
        if (g_input_count == 0) g_input_queued = 0;
        return (int64_t)n;
    }
    case 40: { /* host_audio_open(desc[24]) */
        if (!guest_range_readable(a0, sizeof(ZLAudioDesc))) return -EFAULT;
        ZLAudioDesc d;
        memcpy(&d, (const void *)(uintptr_t)a0, sizeof(d));
        if (d.sample_rate < 8000U || d.sample_rate > 192000U || d.channels != 2U ||
            (d.fmt != ZL_AUDIO_FMT_S16_LE && d.fmt != ZL_AUDIO_FMT_F32_LE) ||
            d.buf_frames < 64U || d.buf_frames > 65536U ||
            (d.flags & ~ZL_AUDIO_FLAG_WAKE_WATERMARK) != 0U || d.reserved != 0) {
            return -EINVAL;
        }
        if (g_audio_open) return -EMFILE;
        ZLHandle *slot_ptr = NULL;
        int64_t h = alloc_handle(ZL_HTAG_AUDIO, &slot_ptr);
        if (h < 0) return h;
        slot_ptr->audio_rate = d.sample_rate;
        slot_ptr->audio_bytes_per_frame = d.channels * (d.fmt == ZL_AUDIO_FMT_F32_LE ? 4U : 2U);
        slot_ptr->audio_cap_frames = d.buf_frames;
        slot_ptr->audio_queued_frames = 0;
        slot_ptr->audio_underruns = 0;
        slot_ptr->audio_played_frames = 0;
        slot_ptr->audio_last_ns = mono_ns();
        g_audio_open = 1;
        return h;
    }
    case 41: { /* host_audio_write(audio_h, samples, byte_len) */
        if (a2 > ZL_IO_MAX_BYTES) return -EINVAL;
        if (a2 > 0 && !guest_range_readable(a1, a2)) return -EFAULT;
        ZLHandle *s = resolve_handle(a0, ZL_HTAG_AUDIO);
        if (!s || s->audio_bytes_per_frame == 0) return -EBADF;
        uint64_t now = mono_ns();
        drain_audio(s, now);
        uint32_t req_frames = (uint32_t)(a2 / (uint64_t)s->audio_bytes_per_frame);
        uint32_t avail = s->audio_cap_frames > s->audio_queued_frames
            ? (s->audio_cap_frames - s->audio_queued_frames) : 0U;
        uint32_t take = req_frames < avail ? req_frames : avail;
        if (s->audio_queued_frames == 0 && take > 0) s->audio_last_ns = now;
        s->audio_queued_frames += take;
        return (int64_t)take * (int64_t)s->audio_bytes_per_frame;
    }
    case 42: { /* host_audio_status(audio_h, out[32]) */
        if (!guest_range_writable(a1, sizeof(ZLAudioStatus))) return -EFAULT;
        ZLHandle *s = resolve_handle(a0, ZL_HTAG_AUDIO);
        if (!s) return -EBADF;
        drain_audio(s, mono_ns());
        ZLAudioStatus out;
        out.queued_frames = s->audio_queued_frames;
        out.cap_and_flags = (s->audio_cap_frames & 0x00ffffffU) | (ZL_AUDIO_NO_DEVICE << 24);
        out.underruns = s->audio_underruns;
        out.sample_rate = s->audio_rate;
        out.played_frames = s->audio_played_frames;
        out.device_latency_ns = 0ULL;
        memcpy((void *)(uintptr_t)a1, &out, sizeof(out));
        return 0;
    }
    case 43: { /* host_audio_close(audio_h) */
        ZLHandle *s = resolve_handle(a0, ZL_HTAG_AUDIO);
        if (!s) return -EBADF;
        g_audio_open = 0;
        retire_handle_slot(s);
        return 0;
    }
    case 44: { /* host_timer_wait_until(win_h, deadline_ns, flags) */
        if (a0 != 0 && !resolve_handle(a0, ZL_HTAG_WINDOW)) return -EBADF;
        if ((a2 & ~(uint64_t)(ZL_TIMER_WAKE_AUDIO | ZL_TIMER_WAKE_INPUT)) != 0) return -EINVAL;
        int wake_au = (a2 & ZL_TIMER_WAKE_AUDIO) != 0;
        int wake_in = (a2 & ZL_TIMER_WAKE_INPUT) != 0;
        pump_x11_events();
        uint64_t now = mono_ns();
        while (!(g_win_state_flags & ZL_STATE_CLOSE_REQ) &&
               !(wake_in && g_input_queued) &&
               !(wake_au && any_audio_ready(now)) &&
               a1 > now) {
            uint64_t target_ns = a1;
            if (wake_au) {
                for (int i = 0; i < ZL_HANDLE_CAP; i++) {
                    if (g_handles[i].used && g_handles[i].tag == ZL_HTAG_AUDIO &&
                        g_handles[i].audio_rate > 0 &&
                        g_handles[i].audio_queued_frames > g_handles[i].audio_cap_frames / 2U) {
                        uint32_t to_drain = g_handles[i].audio_queued_frames - (g_handles[i].audio_cap_frames / 2U);
                        uint64_t dns = ((uint64_t)to_drain * 1000000000ULL + g_handles[i].audio_rate - 1ULL) / g_handles[i].audio_rate;
                        if (dns <= UINT64_MAX - now && now + dns < target_ns) target_ns = now + dns;
                    }
                }
            }
            uint64_t wait_ns = target_ns > now ? (target_ns - now) : 0ULL;
            if (wait_ns == 0) break;
            if (g_x_dpy && g_x_win) {
                struct pollfd pfd;
                pfd.fd = g_x11.XConnectionNumber(g_x_dpy);
                pfd.events = POLLIN;
                pfd.revents = 0;
                uint64_t ms64 = (wait_ns + 999999ULL) / 1000000ULL;
                int timeout_ms = ms64 > 60000ULL ? 60000 : (int)ms64;
                int prc = poll(&pfd, 1, timeout_ms);
                if (prc > 0) pump_x11_events();
            } else {
                uint64_t sec = target_ns / 1000000000ULL;
                if (sec > (uint64_t)INT64_MAX) return -EINVAL;
                struct timespec ts;
                ts.tv_sec = (time_t)sec;
                ts.tv_nsec = (long)(target_ns % 1000000000ULL);
                while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL) == EINTR) {}
            }
            now = mono_ns();
        }
        now = mono_ns();
        uint64_t reason = 0;
        if (g_win_state_flags & ZL_STATE_CLOSE_REQ) reason |= ZL_WAKE_CLOSE;
        if (wake_au && any_audio_ready(now)) reason |= ZL_WAKE_AUDIO;
        if (wake_in && g_input_queued) reason |= ZL_WAKE_INPUT;
        if (now >= a1 || reason == 0) reason |= ZL_WAKE_DEADLINE;
        return (int64_t)reason;
    }
    case 45: /* host_dialog_open(win_h, desc[32]) */
    case 46: { /* host_dialog_save(win_h, desc[32]) */
        if (!resolve_handle(a0, ZL_HTAG_WINDOW)) return -EBADF;
        if (!guest_range_readable(a1, 32ULL)) return -EFAULT;
        char chosen[512];
        int drc = run_brokered_dialog(slot == 46, chosen);
        if (drc < 0) return drc;
        if (slot == 45) {
            int fd = open_verified_dialog_read_file(chosen);
            if (fd < 0) return fd;
            ZLHandle *s = NULL;
            int64_t h = alloc_handle(ZL_HTAG_FD, &s);
            if (h < 0) { close(fd); return h; }
            s->fd = fd;
            return h;
        } else {
            int dir_fd = -1;
            char tmp_name[256];
            char dst_name[256];
            int fd = open_verified_dialog_save_pinned(chosen, &dir_fd, tmp_name, dst_name, NULL);
            if (fd < 0) return fd;
            ZLHandle *s = NULL;
            int64_t h = alloc_handle(ZL_HTAG_SAVE_FILE, &s);
            if (h < 0) {
                close(fd);
                if (dir_fd >= 0) {
                    (void)unlinkat(dir_fd, tmp_name, 0);
                    close(dir_fd);
                }
                return h;
            }
            s->fd = fd;
            s->dir_fd = dir_fd;
            snprintf(s->tmp_name, sizeof(s->tmp_name), "%s", tmp_name);
            snprintf(s->dst_name, sizeof(s->dst_name), "%s", dst_name);
            return h;
        }
    }
    case 47: { /* host_gpu_init(win_h, desc[32]) */
        if (!g_gpu_enabled) return -ENOSYS;
        ZLHandle *win = resolve_handle(a0, ZL_HTAG_WINDOW);
        if (!win) return -EBADF;
        if (!guest_range_readable(a1, ZL_GPU_INIT_DESC_BYTES)) return -EFAULT;
        if (g_gpu_open) return -EMFILE;
        uint8_t desc[ZL_GPU_INIT_DESC_BYTES];
        memcpy(desc, (const void *)(uintptr_t)a1, sizeof(desc));
        uint32_t req_mem = zl_gpu_u32le(desc);
        uint32_t flags = zl_gpu_u32le(desc + 4U);
        if (flags != 0U) return -EINVAL;
        for (size_t ri = 8U; ri < ZL_GPU_INIT_DESC_BYTES; ri += 4U) {
            if (zl_gpu_u32le(desc + ri) != 0U) return -EINVAL;
        }
        int irc = zl_gpu_init(&g_gpu_ctx, g_win_fb_w > 0 ? g_win_fb_w : win->win_w,
                              g_win_fb_h > 0 ? g_win_fb_h : win->win_h,
                              (uint64_t)req_mem, g_gpu_allow_shaders);
        if (irc != ZL_GPU_ERR_OK) return (int64_t)irc;
        ZLHandle *s = NULL;
        int64_t h = alloc_handle(ZL_HTAG_GPU, &s);
        if (h < 0) {
            zl_gpu_destroy(&g_gpu_ctx);
            return h;
        }
        g_gpu_open = 1;
        return h;
    }
    case 48: { /* host_gpu_submit(gpu_h, stream, stream_len, out_result[32]) */
        if (!g_gpu_enabled) return -ENOSYS;
        if (!resolve_handle(a0, ZL_HTAG_GPU) || !g_gpu_open) return -EBADF;
        if (a2 == 0 || a2 > ZL_GPU_MAX_STREAM_BYTES) return -EINVAL;
        if (!guest_range_readable(a1, a2) || !guest_range_writable(a3, ZL_GPU_SUBMIT_RES_BYTES)) return -EFAULT;
        ZLGpuSubmitResult res;
        memset(&res, 0, sizeof(res));
        int src = zl_gpu_submit(&g_gpu_ctx, (const uint8_t *)(uintptr_t)a1, (size_t)a2, &res);
        if (src != ZL_GPU_ERR_OK) return (int64_t)src;
        if (res.present_count > 0 && g_gpu_ctx.swapchain_pixels && g_gpu_ctx.swapchain_bytes <= ZL_MAX_FB_BYTES) {
            if (g_gpu_ctx.swapchain_bytes > g_stage_cap) {
                uint8_t *nb = (uint8_t *)realloc(g_stage_pixels, g_gpu_ctx.swapchain_bytes);
                if (nb) {
                    g_stage_pixels = nb;
                    g_stage_cap = g_gpu_ctx.swapchain_bytes;
                }
            }
            if (g_stage_pixels && g_gpu_ctx.swapchain_bytes <= g_stage_cap) {
                memcpy(g_stage_pixels, g_gpu_ctx.swapchain_pixels, g_gpu_ctx.swapchain_bytes);
                g_stage_w = g_gpu_ctx.swapchain_w;
                g_stage_h = g_gpu_ctx.swapchain_h;
                g_stage_stride = g_gpu_ctx.swapchain_w * 4U;
                g_stage_flags = ZL_PRESENT_SCALE_NEAREST;
                uint32_t sid = ++g_win_submitted_id;
                x11_blit_staged();
                g_win_presented_id = sid;
                g_win_last_present_ns = mono_ns();
            }
        }
        memcpy((void *)(uintptr_t)a3, &res, sizeof(res));
        return 0;
    }
    case 49: { /* host_gpu_readback(gpu_h, res_id, out_buf, byte_len) */
        if (!g_gpu_enabled) return -ENOSYS;
        if (!resolve_handle(a0, ZL_HTAG_GPU) || !g_gpu_open) return -EBADF;
        if (a1 > 0xffffffffULL || a3 > ZL_GPU_MAX_STREAM_BYTES) return -EINVAL;
        if (a3 > 0 && !guest_range_writable(a2, a3)) return -EFAULT;
        return zl_gpu_readback_range(&g_gpu_ctx, (uint32_t)a1, (uint8_t *)(uintptr_t)a2, (size_t)a3);
    }
    case 50: { /* host_gpu_destroy(gpu_h) */
        if (!g_gpu_enabled) return -ENOSYS;
        ZLHandle *s = resolve_handle(a0, ZL_HTAG_GPU);
        if (!s) return -EBADF;
        zl_gpu_destroy(&g_gpu_ctx);
        g_gpu_open = 0;
        retire_handle_slot(s);
        return 0;
    }
    case 51: { /* host_mmap_ro(h, off, len, flags) */
        ZLHandle *s = resolve_handle(a0, ZL_HTAG_FD);
        if (!s || s->fd < 3) return -EBADF;
        if (a3 != 0ULL) return -EINVAL;
        if (a2 == 0ULL) return -EINVAL;
        if (a2 > ZL_ALLOC_BUDGET) return -ENOMEM;
        struct stat st;
        if (fstat(s->fd, &st) != 0) return (int64_t)(-errno);
        if (!S_ISREG(st.st_mode) || st.st_size < 0) return -EINVAL;
        uint64_t fsize = (uint64_t)st.st_size;
        if (a1 > fsize || a2 > fsize - a1) return -EINVAL;
        uint64_t aligned_off = a1 & ~(ZL_PAGE_SIZE - 1ULL);
        uint64_t delta = a1 - aligned_off;
        if (a2 > ZL_ALLOC_BUDGET - delta) return -ENOMEM;
        uint64_t map_len = (delta + a2 + ZL_PAGE_SIZE - 1ULL) & ~(ZL_PAGE_SIZE - 1ULL);
        if (map_len == 0 || g_alloc_bytes > ZL_ALLOC_BUDGET || map_len > ZL_ALLOC_BUDGET - g_alloc_bytes) {
            return -ENOMEM;
        }
        int free_i = -1;
        for (int i = 0; i < ZL_ALLOC_CAP; i++) {
            if (!g_allocs[i].live) { free_i = i; break; }
        }
        if (free_i < 0) return -ENOMEM;
        void *p = mmap(NULL, (size_t)map_len, PROT_READ, MAP_PRIVATE, s->fd, (off_t)aligned_off);
        if (p == MAP_FAILED) return -ENOMEM;
        uint64_t guest_ptr = (uint64_t)(uintptr_t)p + delta;
        if ((int64_t)guest_ptr < 0) {
            munmap(p, (size_t)map_len);
            return -ENOMEM;
        }
        g_allocs[free_i].base = guest_ptr;
        g_allocs[free_i].len = a2;
        g_allocs[free_i].map_base = (uint64_t)(uintptr_t)p;
        g_allocs[free_i].map_len = map_len;
        g_allocs[free_i].readonly = 1;
        g_allocs[free_i].live = 1;
        g_alloc_bytes += map_len;
        return (int64_t)guest_ptr;
    }
    default:
        return -ENOSYS;
    }
}

/* ---- Audited x86-64 host-stack trampoline & guest entry ---- */
__asm__(
    ".text\n"
    ".globl zl_thunk_common\n"
    "zl_thunk_common:\n"
    /* Stack on entry from thunk: [rsp]=slot_index, [rsp+8]=guest_ret_addr.
     * Guest SysV args in rdi(a0), rsi(a1), rdx(a2), rcx(a3). */
    "  popq %r11\n"                 /* r11 = slot index */
    "  pushq %rbx\n"
    "  pushq %rbp\n"
    "  pushq %r12\n"
    "  pushq %r13\n"
    "  pushq %r14\n"
    "  pushq %r15\n"
    "  movq %rsp, %rbx\n"           /* save guest rsp in callee-saved rbx */
    "  movq g_host_stack_top(%rip), %rsp\n"
    "  andq $-16, %rsp\n"           /* 16-byte align host stack */
    /* Rearrange args for zl_host_dispatch(slot=rdi, a0=rsi, a1=rdx, a2=rcx, a3=r8) */
    "  movq %rcx, %r8\n"
    "  movq %rdx, %rcx\n"
    "  movq %rsi, %rdx\n"
    "  movq %rdi, %rsi\n"
    "  movq %r11, %rdi\n"
    "  cld\n"                       /* SysV ABI requires DF=0 before entering C */
    "  call zl_host_dispatch\n"
    "  movq %rbx, %rsp\n"           /* restore guest rsp */
    "  popq %r15\n"
    "  popq %r14\n"
    "  popq %r13\n"
    "  popq %r12\n"
    "  popq %rbp\n"
    "  popq %rbx\n"
    "  ret\n"
    "\n"
    ".globl zl_enter_guest_x64\n"
    /* int zl_enter_guest_x64(void *core_entry, void *ctx, void *guest_sp, uint32_t ftz)
     * Saves caller MXCSR and restores it on normal guest return. */
    "zl_enter_guest_x64:\n"
    "  pushq %rbx\n"
    "  pushq %rbp\n"
    "  pushq %r12\n"
    "  pushq %r13\n"
    "  pushq %r14\n"
    "  pushq %r15\n"
    "  subq $16, %rsp\n"
    "  stmxcsr 0(%rsp)\n"           /* save caller MXCSR */
    "  movl 0(%rsp), %eax\n"
    "  andl $~0x8040, %eax\n"
    "  testl %ecx, %ecx\n"
    "  jz 1f\n"
    "  orl $0x8040, %eax\n"
    "1:\n"
    "  movl %eax, 4(%rsp)\n"
    "  ldmxcsr 4(%rsp)\n"
    "  movq %rsp, g_saved_host_rsp(%rip)\n"
    "  movq %rdi, %rax\n"           /* core_entry */
    "  movq %rsi, %rdi\n"           /* HostContext* in rdi */
    "  movq %rdx, %rsp\n"           /* switch to 192 KiB isolated guest stack */
    "  call *%rax\n"                /* guest normal return lands directly below! */
    "  movq g_saved_host_rsp(%rip), %rsp\n"
    "  ldmxcsr 0(%rsp)\n"           /* restore caller MXCSR */
    "  addq $16, %rsp\n"
    "  popq %r15\n"
    "  popq %r14\n"
    "  popq %r13\n"
    "  popq %r12\n"
    "  popq %rbp\n"
    "  popq %rbx\n"
    "  ret\n"
);

extern void zl_thunk_common(void);
extern int zl_enter_guest_x64(void *core_entry, void *ctx, void *guest_sp, uint32_t ftz);

static void emit_x64_thunk(uint8_t *dst, int slot, int enabled) {
    memset(dst, 0xCC, 16);
    if (!enabled) {
        dst[0] = 0x0F; dst[1] = 0x0B; /* ud2 */
        return;
    }
    /* push imm8 (slot); movabs rax, &zl_thunk_common; jmp rax (2 + 10 + 2 = 14 B <= 16 B) */
    dst[0] = 0x6A;
    dst[1] = (uint8_t)slot;
    dst[2] = 0x48;
    dst[3] = 0xB8;
    uint64_t target = (uint64_t)(uintptr_t)&zl_thunk_common;
    memcpy(dst + 4, &target, 8);
    dst[12] = 0xFF;
    dst[13] = 0xE0;
}

int main(void) {
    for (int i = 0; i < ZL_HANDLE_CAP; i++) {
        g_handles[i].gen = 1U;
        g_handles[i].fd = -1;
        g_handles[i].dir_fd = -1;
    }
    init_bundle_dir();

    /* 1. Fail-closed verification of pinned embedded payload ONLY. */
    uint8_t pinned_sha[32];
    for (int i = 0; i < 32; i++) pinned_sha[i] = g_pinned_payload_sha256[i];
    uint64_t pay_len = g_embedded_payload_len;
    if (is_unpinned32(pinned_sha) || pay_len < ZL_PAYLOAD_HDR_SIZE ||
        pay_len > sizeof(g_embedded_payload)) {
        fprintf(stderr, "zlapp: missing or unpinned embedded payload\n");
        return 2;
    }
    uint8_t *pay_buf = malloc((size_t)pay_len);
    if (!pay_buf) return 3;
    for (size_t i = 0; i < (size_t)pay_len; i++) pay_buf[i] = g_embedded_payload[i];

    uint8_t actual_sha[32];
    sha256_compute(pay_buf, (size_t)pay_len, actual_sha);
    if (!ct_memeq32(actual_sha, pinned_sha)) {
        free(pay_buf);
        fprintf(stderr, "zlapp: embedded payload SHA-256 pin mismatch\n");
        return 2;
    }

    ZLPayloadHeader hdr;
    memcpy(&hdr, pay_buf, sizeof(hdr));
    int has_gpu = (hdr.flags & ZL_PAYLOAD_FLAG_GPU_V1) != 0U;
    int has_gpu_shader = (hdr.flags & ZL_PAYLOAD_FLAG_GPU_SHADER) != 0U;
    uint32_t hi_allowed = has_gpu ? ZL_SLOT_MASK_HI_GPU_ALL : ZL_SLOT_MASK_HI_ALL;
    if (memcmp(hdr.magic, "ZLAPPV1\0", 8) != 0 ||
        hdr.version != 1U ||
        (hdr.flags & ~ZL_PAYLOAD_FLAGS_ALL) != 0U ||
        (has_gpu_shader && !has_gpu) ||
        (hdr.slot_mask_hi & ~hi_allowed) != 0U ||
        (hdr.sub_op_mask & ~ZL_SUB_OP_MASK_ALL) != 0U ||
        hdr.reserved != 0U ||
        hdr.core_len == 0U || hdr.core_len > ZL_CORE_MAX_BYTES ||
        hdr.rodata_len > ZL_RODATA_MAX_BYTES ||
        ZL_PAYLOAD_HDR_SIZE + (uint64_t)hdr.core_len + (uint64_t)hdr.rodata_len != pay_len) {
        free(pay_buf);
        fprintf(stderr, "zlapp: invalid ZLAPPV1 header\n");
        return 2;
    }
    uint8_t body_sha[32];
    sha256_compute(pay_buf + ZL_PAYLOAD_HDR_SIZE, (size_t)((uint64_t)hdr.core_len + (uint64_t)hdr.rodata_len), body_sha);
    if (!ct_memeq32(body_sha, hdr.body_sha256)) {
        free(pay_buf);
        fprintf(stderr, "zlapp: ZLAPPV1 body SHA-256 mismatch\n");
        return 2;
    }

    g_slot_mask = ((uint64_t)hdr.slot_mask_hi << 32) | (uint64_t)hdr.slot_mask_lo;
    g_sub_op_mask = hdr.sub_op_mask;
    g_gpu_enabled = has_gpu;
    g_gpu_allow_shaders = has_gpu_shader;

    /* 2. Map fixed `xplat-gui-v1` virtual layout with guard pages (`PROT_NONE`). */
    size_t total_span = (size_t)(ZL_PAGE_SIZE + ZL_THUNKS_BYTES + ZL_CORE_MAX_BYTES +
                                 ZL_RODATA_MAX_BYTES + ZL_SCRATCH_BYTES + ZL_PAGE_SIZE);
    uint8_t *arena = mmap(NULL, total_span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (arena == MAP_FAILED) {
        free(pay_buf);
        return 3;
    }

    uint8_t *thunks_va  = arena + ZL_PAGE_SIZE;
    uint8_t *core_va    = thunks_va + ZL_THUNKS_BYTES;
    uint8_t *rodata_va  = core_va + ZL_CORE_MAX_BYTES;      /* core + 0x1000000 (16 MiB) */
    uint8_t *scratch_va = rodata_va + ZL_RODATA_MAX_BYTES;  /* core + 0x5000000 (80 MiB) */

    size_t core_pg_len = (size_t)(((uint64_t)hdr.core_len + ZL_PAGE_SIZE - 1ULL) & ~(ZL_PAGE_SIZE - 1ULL));
    size_t rodata_pg_len = (hdr.rodata_len > 0U)
        ? (size_t)(((uint64_t)hdr.rodata_len + ZL_PAGE_SIZE - 1ULL) & ~(ZL_PAGE_SIZE - 1ULL))
        : 0U;

    if (mprotect(thunks_va, ZL_THUNKS_BYTES, PROT_READ | PROT_WRITE) != 0 ||
        mprotect(core_va, core_pg_len, PROT_READ | PROT_WRITE) != 0 ||
        (rodata_pg_len > 0U && mprotect(rodata_va, rodata_pg_len, PROT_READ | PROT_WRITE) != 0) ||
        mprotect(scratch_va, ZL_SCRATCH_BYTES, PROT_READ | PROT_WRITE) != 0) {
        free(pay_buf);
        return 3;
    }

    memset(thunks_va, 0xCC, ZL_THUNKS_BYTES);
    for (int s = 0; s < ZL_MAX_SLOTS; s++) {
        uint8_t *slot_va = core_va - (size_t)(16 * (s + 1));
        emit_x64_thunk(slot_va, s, (int)((g_slot_mask >> s) & 1ULL));
    }
    /* Trap-pad the unused tail of the final code page (`0xCC` int3); unmapped pages stay PROT_NONE. */
    memset(core_va, 0xCC, core_pg_len);
    memcpy(core_va, pay_buf + ZL_PAYLOAD_HDR_SIZE, hdr.core_len);
    if (hdr.rodata_len > 0U) {
        memcpy(rodata_va, pay_buf + ZL_PAYLOAD_HDR_SIZE + hdr.core_len, hdr.rodata_len);
    }
    free(pay_buf);

    /* Enforce W^X strictly fail-closed! Unused tail pages of core & rodata remain PROT_NONE. */
    if (mprotect(thunks_va, ZL_THUNKS_BYTES, PROT_READ | PROT_EXEC) != 0 ||
        mprotect(core_va, core_pg_len, PROT_READ | PROT_EXEC) != 0 ||
        (rodata_pg_len > 0U && mprotect(rodata_va, rodata_pg_len, PROT_READ) != 0)) {
        return 3;
    }

    /* 3. Map RO HostContext (+4 FTZ_ACTIVE, +40/+48 scratch, +64 HostAppInfo) + isolated stacks. */
    uint8_t *ctx_page = mmap(NULL, ZL_PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *gstack = mmap(NULL, ZL_PAGE_SIZE + ZL_GUEST_STACK_SIZE + ZL_PAGE_SIZE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *hstack = mmap(NULL, ZL_PAGE_SIZE + ZL_HOST_STACK_SIZE + ZL_PAGE_SIZE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ctx_page == MAP_FAILED || gstack == MAP_FAILED || hstack == MAP_FAILED) return 3;
    if (mprotect(gstack + ZL_PAGE_SIZE, ZL_GUEST_STACK_SIZE, PROT_READ | PROT_WRITE) != 0 ||
        mprotect(hstack + ZL_PAGE_SIZE, ZL_HOST_STACK_SIZE, PROT_READ | PROT_WRITE) != 0) {
        return 3;
    }

    g_rodata_base = (uint64_t)(uintptr_t)rodata_va;
    g_rodata_len = (uint64_t)hdr.rodata_len;
    g_scratch_base = (uint64_t)(uintptr_t)scratch_va;
    g_gstack_base = (uint64_t)(uintptr_t)(gstack + ZL_PAGE_SIZE);

    uint32_t ftz = (hdr.flags & ZL_PAYLOAD_FLAG_FTZ) ? 1U : 0U;
    uint32_t *ctx32 = (uint32_t *)ctx_page;
    uint64_t *ctx64 = (uint64_t *)ctx_page;
    ctx32[0] = 1U;                              /* +0: abi_version */
    ctx32[1] = ftz;                             /* +4: flags (bit 0 = FTZ_ACTIVE) */
    ctx64[1] = 0ULL;                            /* +8: argc */
    ctx64[2] = 0ULL;                            /* +16: argv */
    ctx64[3] = 0ULL;                            /* +24: envc */
    ctx64[4] = 0ULL;                            /* +32: envp */
    ctx64[5] = (uint64_t)(uintptr_t)scratch_va; /* +40: scratch_ptr */
    ctx64[6] = ZL_SCRATCH_BYTES;                /* +48: scratch_len */
    ctx64[7] = 0ULL;                            /* +56: reserved */
    /* Shared HostAppInfo at +64 (matching `native/app-template-macos.m` & `native/app-template-win32.c`):
     * +64 app_version, +68 max_windows, +72 max_audios, +80 max_framebuffer_bytes,
     * +88 actual_rodata, +96 actual_code; +128 stays free for host-placed argv/env tables. */
    uint32_t app_ver = 1U, max_win = 1U, max_aud = 1U;
    uint64_t max_fb = ZL_MAX_FB_BYTES;
    uint64_t actual_ro = (uint64_t)hdr.rodata_len;
    uint64_t actual_code = (uint64_t)hdr.core_len;
    memcpy(ctx_page + 64, &app_ver, 4);
    memcpy(ctx_page + 68, &max_win, 4);
    memcpy(ctx_page + 72, &max_aud, 4);
    memcpy(ctx_page + 80, &max_fb, 8);
    memcpy(ctx_page + 88, &actual_ro, 8);
    memcpy(ctx_page + 96, &actual_code, 8);
    /* Profile-extension metadata clear of HostAppInfo (+64..+103) and argv/env (+128): */
    ctx64[13] = g_slot_mask;                    /* +104: capability mask */
    ctx64[14] = 1ULL;                           /* +112: os_id = Linux */
    if (mprotect(ctx_page, ZL_PAGE_SIZE, PROT_READ) != 0) return 3;

    g_host_stack_top = (uint64_t)(uintptr_t)(hstack + ZL_PAGE_SIZE + ZL_HOST_STACK_SIZE);
    void *guest_sp = (void *)(gstack + ZL_PAGE_SIZE + ZL_GUEST_STACK_SIZE);

    int ret = zl_enter_guest_x64(core_va, ctx_page, guest_sp, ftz);
    cleanup_uncommitted_resources();
    if (g_x_dpy) {
        if (g_x_win) g_x11.XDestroyWindow(g_x_dpy, g_x_win);
        g_x11.XCloseDisplay(g_x_dpy);
    }
    return ret & 0xff;
}
