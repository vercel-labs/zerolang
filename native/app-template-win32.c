/*
 * zerolang Windows x86-64 (win32-x86_64) `host-abi-app-v1` interactive host runtime template.
 *
 * Strictly zero third-party dependencies: standard Win32 API only
 * (kernel32.lib, user32.lib, gdi32.lib; dwmapi.dll and comdlg32.dll loaded via
 * `LOAD_LIBRARY_SEARCH_SYSTEM32` after `SetDefaultDllDirectories`).
 * - Executes ONLY an embedded PE section payload (`.zlpay`) whose SHA-256 matches the
 *   pinned 32-byte `.zlpin` section. No `--payload` external file execution.
 * - Runs the EXACT SAME OS-free SysV x86-64 guest core bytes as Linux by bridging SysV
 *   guest registers (`rdi, rsi, rdx, rcx`) <-> Win64 host calls across an isolated
 *   192 KiB guest stack <-> 1 MiB host stack trampoline with safe normal return.
 * - Enforces single fixed `xplat-gui-v1` virtual layout with `PAGE_NOACCESS` guard pages,
 *   W^X `VirtualProtect` (`PAGE_EXECUTE_READ` / `PAGE_READONLY`), RO `HostContext` (4 KiB,
 *   `HostAppInfo` at `+64`), Per-Monitor DPI v2, dedicated Win32 UI thread (`CreateWindowExW`,
 *   immersive dark titlebar, `StretchDIBits` presentation, full keyboard/mouse/resize/close
 *   input ring), high-res waitable timers + condition variable wakeups with immediate
 *   `audio_ready`/`input_ready`/`close_req` checks, overflow-safe Null Audio Sink, brokered
 *   open/save file dialogs with checked atomic `FlushFileBuffers` + `CloseHandle` +
 *   `MoveFileExW`, live `g_allocs[]` table (`<= 64 MiB`), non-wrapping handle retirement,
 *   and strict guest-memory bounds validation on every host call pointer argument.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "zl-gpu-v1.h"

#ifndef CREATE_WAITABLE_TIMER_HIGH_RESOLUTION
#define CREATE_WAITABLE_TIMER_HIGH_RESOLUTION 0x00000002
#endif
#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif
#ifndef DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
#define DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 ((HANDLE)(intptr_t)-4)
#endif
#ifndef WM_DPICHANGED
#define WM_DPICHANGED 0x02E0
#endif

#define ZL_PAGE_SIZE         4096ULL
#define ZL_THUNKS_BYTES      4096ULL
#define ZL_CORE_MAX_BYTES    0x40000ULL   /* 256 KiB */
#define ZL_RODATA_MAX_BYTES  0x100000ULL  /* 1 MiB */
#define ZL_SCRATCH_BYTES     0x10000ULL   /* 64 KiB, the length the verifier substitutes for HostContext+48 */
#define ZL_GUEST_STACK_SIZE  (192ULL * 1024ULL)
#define ZL_HOST_STACK_SIZE   (1024ULL * 1024ULL)
#define ZL_MAX_SLOTS         51
#define ZL_ALLOC_CAP         128
#define ZL_ALLOC_BUDGET      (64ULL * 1024ULL * 1024ULL)
#define ZL_HANDLE_CAP        256
#define ZL_INPUT_CAP         256U
#define ZL_IO_MAX_BYTES      (16ULL * 1024ULL * 1024ULL)
#define ZL_MAX_TITLE_BYTES   256U
#define ZL_PAYLOAD_HDR_SIZE  72ULL
#define ZL_PAYLOAD_MAX_BYTES (ZL_PAYLOAD_HDR_SIZE + ZL_CORE_MAX_BYTES + ZL_RODATA_MAX_BYTES)
#define ZL_PAYLOAD_FLAG_FTZ        1U
#define ZL_PAYLOAD_FLAG_GPU_V1     (1U << 1)
#define ZL_PAYLOAD_FLAG_GPU_SHADER (1U << 2)
#define ZL_PAYLOAD_FLAG_APP_V2     (1U << 3)
#define ZL_PAYLOAD_FLAGS_ALL       (ZL_PAYLOAD_FLAG_FTZ | ZL_PAYLOAD_FLAG_GPU_V1 | ZL_PAYLOAD_FLAG_GPU_SHADER | ZL_PAYLOAD_FLAG_APP_V2)
#define ZL_APP_V2_MAX_WINDOWS      16U
#define ZL_APP_V2_MAX_AUDIOS       16U

#define ZL_MAX_FB_BYTES      (64ULL * 1024ULL * 1024ULL)

/* Portable negative errno codes matching `app-template-macos.m` & `app-template-linux.c`. */
#define ZL_ERR_EPERM         (-1LL)
#define ZL_ERR_EIO           (-5LL)
#define ZL_ERR_EBADF         (-9LL)
#define ZL_ERR_ENOMEM        (-12LL)
#define ZL_ERR_EFAULT        (-14LL)
#define ZL_ERR_EINVAL        (-22LL)
#define ZL_ERR_EMFILE        (-24LL)
#define ZL_ERR_ENOSYS        (-38LL)
#define ZL_ERR_ECANCELED     (-125LL)

/* Window / sub-op / state / present / input / audio / timer constants (`src/xplat/app-v1.ts`). */
#define ZL_WIN_FLAG_RESIZABLE   (1U << 0)
#define ZL_WIN_FLAG_FULLSCREEN  (1U << 1)
#define ZL_WIN_FLAG_ALL         (ZL_WIN_FLAG_RESIZABLE | ZL_WIN_FLAG_FULLSCREEN)

#define ZL_SUBOP_CURSOR_SHAPE   (1U << 0)
#define ZL_SUBOP_FULLSCREEN     (1U << 1)
#define ZL_SUBOP_CURSOR_LOCK    (1U << 2)
#define ZL_SUBOP_CLOSE_ACK      (1U << 3)
#define ZL_SUBOP_ALL            0x0fU

#define ZL_STATE_FOCUSED        (1U << 0)
#define ZL_STATE_MINIMIZED      (1U << 1)
#define ZL_STATE_FULLSCREEN     (1U << 2)
#define ZL_STATE_RESIZED        (1U << 3)
#define ZL_STATE_CLOSE_REQ      (1U << 4)
#define ZL_STATE_OCCLUDED       (1U << 5)
#define ZL_STATE_OVERFLOW       (1U << 6)

#define ZL_PRESENT_WAIT_VSYNC   (1U << 0)
#define ZL_PRESENT_SCALE_INT    (1U << 2)
#define ZL_PRESENT_ALL_MASK     0x1fU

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
#define ZL_MOD_REPEAT           (1U << 4)
#define ZL_MOD_LOST             (1U << 5)

#define ZL_AUDIO_FMT_S16_LE     1U
#define ZL_AUDIO_FMT_F32_LE     2U
#define ZL_AUDIO_NO_DEVICE      (1U << 0)

/* Shared `app-v1` timer bits (`native/app-template-macos.m`): request bits and reason bits
 * are separate masks, so a request for input is not the same value as an input wake reason. */
#define ZL_TIMER_WAKE_AUDIO (1U << 0)
#define ZL_TIMER_WAKE_INPUT (1U << 1)
#define ZL_WAKE_DEADLINE    (1U << 0)
#define ZL_WAKE_AUDIO       (1U << 1)
#define ZL_WAKE_INPUT       (1U << 2)
#define ZL_WAKE_CLOSE       (1U << 3)
#define ZL_WAKE_RESIZE      (1U << 4)

#define ZL_HTAG_FD          1U
#define ZL_HTAG_WINDOW      5U
#define ZL_HTAG_AUDIO       6U
#define ZL_HTAG_GPU         7U
#define ZL_HTAG_SAVE_FILE   9U

/* Dedicated UI thread control messages. */
#define WM_ZL_CREATE_WIN    (WM_APP + 1)
#define WM_ZL_DESTROY_WIN   (WM_APP + 2)
#define WM_ZL_PRESENT       (WM_APP + 3)
#define WM_ZL_SET_TITLE     (WM_APP + 4)
#define WM_ZL_SET_MODE      (WM_APP + 5)
#define WM_ZL_DIALOG        (WM_APP + 6)

#pragma pack(push, 1)
typedef struct {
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

typedef struct {
    uint32_t w;
    uint32_t h;
    uint32_t flags;
    uint32_t min_w;
    uint32_t min_h;
    uint32_t max_w;
    uint32_t max_h;
    uint32_t reserved[5];
} ZLWinDesc;

typedef struct {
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

typedef struct {
    uint32_t w;
    uint32_t h;
    uint32_t stride;
    uint32_t flags;
    uint32_t dmg_x;
    uint32_t dmg_y;
    uint32_t dmg_w;
    uint32_t dmg_h;
} ZLPresentDesc;

typedef struct {
    uint16_t kind;
    uint16_t mods;
    uint32_t code;
    uint64_t timestamp_ns;
    uint8_t  payload[16];
} ZLInputEvent;

typedef struct {
    uint32_t sample_rate;
    uint32_t channels;
    uint32_t fmt;
    uint32_t buf_frames;
    uint32_t flags;
    uint32_t reserved;
} ZLAudioDesc;

typedef struct {
    uint32_t queued_frames;
    uint32_t cap_and_flags;
    uint32_t underruns;
    uint32_t sample_rate;
    uint64_t played_frames;
    uint64_t device_latency_ns;
} ZLAudioStatus;
#pragma pack(pop)

/* Minimal local OPENFILENAMEW definition so comdlg32.dll is loaded strictly from System32. */
typedef struct {
    DWORD        lStructSize;
    HWND         hwndOwner;
    HINSTANCE    hInstance;
    LPCWSTR      lpstrFilter;
    LPWSTR       lpstrCustomFilter;
    DWORD        nMaxCustFilter;
    DWORD        nFilterIndex;
    LPWSTR       lpstrFile;
    DWORD        nMaxFile;
    LPWSTR       lpstrFileTitle;
    DWORD        nMaxFileTitle;
    LPCWSTR      lpstrInitialDir;
    LPCWSTR      lpstrTitle;
    DWORD        Flags;
    WORD         nFileOffset;
    WORD         nFileExtension;
    LPCWSTR      lpstrDefExt;
    LPARAM       lCustData;
    void        *lpfnHook;
    LPCWSTR      lpTemplateName;
    void        *pvReserved;
    DWORD        dwReserved;
    DWORD        FlagsEx;
} ZLOpenFileNameW;

typedef BOOL (WINAPI *PFN_GetOpenFileNameW)(ZLOpenFileNameW *);
typedef BOOL (WINAPI *PFN_GetSaveFileNameW)(ZLOpenFileNameW *);
typedef HRESULT (WINAPI *PFN_DwmSetWindowAttribute)(HWND, DWORD, LPCVOID, DWORD);
typedef UINT (WINAPI *PFN_GetDpiForWindow)(HWND);
typedef BOOL (WINAPI *PFN_SetProcessDpiAwarenessContext)(HANDLE);
typedef BOOL (WINAPI *PFN_SetDefaultDllDirectories)(DWORD);

typedef struct {
    uint64_t base;
    uint64_t len;
    int live;
} ZLAllocRec;

typedef struct {
    int used;
    int retired;
    uint32_t tag;
    uint32_t gen;
    HANDLE hfile;
    wchar_t tmp_path[MAX_PATH];
    wchar_t dst_path[MAX_PATH];
    HWND hwnd;
    int win_slot;
    uint32_t win_w;
    uint32_t win_h;
    uint32_t audio_cap_frames;
    uint32_t audio_queued_frames;
    uint32_t audio_bytes_per_frame;
    uint32_t audio_rate;
    uint32_t audio_underruns;
    uint64_t audio_played_frames;
    uint64_t audio_last_ns;
} ZLHandle;

typedef struct {
    int win_slot;
    uint32_t w;
    uint32_t h;
    uint32_t flags;
    wchar_t title[ZL_MAX_TITLE_BYTES + 1];
    HWND out_hwnd;
    uint32_t out_fb_w;
    uint32_t out_fb_h;
    uint32_t out_scale_num;
    uint32_t out_refresh_mhz;
    int out_fullscreen;
} ZLWinCreateReq;

typedef struct {
    HWND owner_hwnd;
    int is_save;
    wchar_t path[MAX_PATH];
    int accepted;
} ZLDialogReq;

typedef struct {
    int win_slot;
    uint32_t op;
    uint32_t val;
    int ok;
} ZLModeReq;

/* Embedded pinned payload sections (non-zero sentinels ensure initialized PE data on disk;
 * `volatile` prevents -O2 from constant-folding patched section bytes). */
#if defined(_MSC_VER)
#pragma section(".zlpin", read, write)
__declspec(allocate(".zlpin")) static volatile uint8_t g_pinned_payload_sha256[32] = {
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff
};
#pragma section(".zlmeta", read, write)
__declspec(allocate(".zlmeta")) static volatile uint64_t g_embedded_payload_len = 0xffffffffffffffffULL;
#pragma section(".zlpay", read, write)
__declspec(allocate(".zlpay")) static volatile uint8_t g_embedded_payload[ZL_PAYLOAD_MAX_BYTES] = { 0x5a };
#else
__attribute__((section(".zlpin"), used, aligned(8)))
static volatile uint8_t g_pinned_payload_sha256[32] = {
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff
};
__attribute__((section(".zlmeta"), used, aligned(8)))
static volatile uint64_t g_embedded_payload_len = 0xffffffffffffffffULL;
__attribute__((section(".zlpay"), used, aligned(16)))
static volatile uint8_t g_embedded_payload[ZL_PAYLOAD_MAX_BYTES] = { 0x5a };
#endif

/* ---- Audited FIPS 180-4 SHA-256 ---- */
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
    uint8_t acc0 = 0, accf = 0;
    for (int i = 0; i < 32; i++) {
        acc0 |= a[i];
        accf |= (uint8_t)(a[i] ^ 0xffU);
    }
    return acc0 == 0 || accf == 0;
}

/* ---- Runtime state ---- */
uint64_t g_host_stack_top = 0;
uint64_t g_saved_host_rsp = 0;
static uint64_t g_slot_mask = 0;
static uint32_t g_sub_op_mask = 0;
static int g_gpu_enabled = 0;
static int g_gpu_allow_shaders = 0;
static ZLGpuContext g_gpu_ctx;
static int g_gpu_open = 0;
static int g_gpu_win_slot = -1;
static uint32_t g_app_abi_version = 1U;
static uint32_t g_max_windows = 1U;
static uint32_t g_max_audio_streams = 1U;
static LARGE_INTEGER g_qpc_freq;

/* Mapped guest address bounds for strict pointer validation before host dereference. */
static uint64_t g_rodata_base = 0;
static uint64_t g_rodata_len = 0;
static uint64_t g_scratch_base = 0;
static uint64_t g_gstack_base = 0;
static uint64_t g_ctx_base = 0;

static ZLAllocRec g_allocs[ZL_ALLOC_CAP];
static uint64_t g_alloc_bytes = 0;
static ZLHandle g_handles[ZL_HANDLE_CAP];

static CRITICAL_SECTION g_lock;
static CONDITION_VARIABLE g_wake_cv;

/* Dedicated UI thread & window / presentation / input state (protected by g_lock). */
static HANDLE g_ui_thread = NULL;
static DWORD g_ui_tid = 0;
static HWND g_ui_ctrl_hwnd = NULL;
static HANDLE g_ui_ready_evt = NULL;

typedef struct {
    int active;
    HWND hwnd;
    uint32_t logical_w;
    uint32_t logical_h;
    uint32_t fb_w;
    uint32_t fb_h;
    uint32_t scale_num;
    uint32_t refresh_mhz;
    uint32_t state_flags;
    uint32_t submitted_id;
    uint32_t presented_id;
    uint32_t dropped_frames;
    uint64_t last_present_ns;
    uint8_t  key_bitmap[32];
    ZLInputEvent input_ring[ZL_INPUT_CAP];
    uint32_t input_head;
    uint32_t input_count;
    int input_queued;
    uint8_t *stage_pixels;
    uint32_t stage_w;
    uint32_t stage_h;
    uint32_t stage_stride;
    uint32_t stage_flags;
    uint32_t stage_sid;
    size_t   stage_cap;
    WINDOWPLACEMENT saved_wp;
    DWORD saved_style;
    int cursor_locked;
} ZLWinSlot;

static ZLWinSlot g_windows[ZL_APP_V2_MAX_WINDOWS];
static uint32_t g_win_open_count = 0;
static uint32_t g_audio_open_count = 0;
static uint32_t g_save_seq = 0;

static ZLWinSlot *win_slot_for_handle_locked(const ZLHandle *s) {
    if (!s || s->win_slot < 0 || s->win_slot >= (int)ZL_APP_V2_MAX_WINDOWS) return NULL;
    ZLWinSlot *ws = &g_windows[s->win_slot];
    return ws->active ? ws : NULL;
}

static ZLWinSlot *find_win_by_hwnd_locked(HWND hwnd) {
    if (!hwnd) return NULL;
    for (uint32_t i = 0; i < ZL_APP_V2_MAX_WINDOWS; i++) {
        if (g_windows[i].active && g_windows[i].hwnd == hwnd) return &g_windows[i];
    }
    return NULL;
}

static int alloc_win_slot_locked(void) {
    for (uint32_t i = 0; i < ZL_APP_V2_MAX_WINDOWS; i++) {
        if (!g_windows[i].active) return (int)i;
    }
    return -1;
}

static uint64_t mono_ns(void) {
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    uint64_t sec = (uint64_t)c.QuadPart / (uint64_t)g_qpc_freq.QuadPart;
    uint64_t rem = (uint64_t)c.QuadPart % (uint64_t)g_qpc_freq.QuadPart;
    return sec * 1000000000ULL + (rem * 1000000000ULL) / (uint64_t)g_qpc_freq.QuadPart;
}

/* ---- Strict guest memory range validation ---- */
static int range_in(uint64_t addr, uint64_t len, uint64_t base, uint64_t size) {
    if (size == 0 || addr < base) return 0;
    if (addr > UINT64_MAX - len) return 0;
    return (addr - base) <= size && len <= (size - (addr - base));
}

static int guest_range_writable(uint64_t addr, uint64_t len) {
    if (len == 0) return 1;
    if (addr == 0 || addr > UINT64_MAX - len) return 0;
    if (range_in(addr, len, g_scratch_base, ZL_SCRATCH_BYTES)) return 1;
    if (range_in(addr, len, g_gstack_base, ZL_GUEST_STACK_SIZE)) return 1;
    for (int i = 0; i < ZL_ALLOC_CAP; i++) {
        if (g_allocs[i].live && range_in(addr, len, g_allocs[i].base, g_allocs[i].len)) return 1;
    }
    return 0;
}

static int guest_range_readable(uint64_t addr, uint64_t len) {
    if (guest_range_writable(addr, len)) return 1;
    if (len > 0 && range_in(addr, len, g_rodata_base, g_rodata_len)) return 1;
    if (len > 0 && range_in(addr, len, g_ctx_base, 128ULL)) return 1;
    return 0;
}

/* ---- Handle table with non-wrapping generation retirement ---- */
static ZLHandle *resolve_handle(uint64_t raw_h, uint32_t expect_tag) {
    if ((raw_h & 0xffffffff00000000ULL) != 0) return NULL;
    uint32_t h = (uint32_t)raw_h;
    uint32_t idx = h & 0xffffU;
    uint32_t gen = (h >> 16) & 0xffU;
    uint32_t tag = (h >> 24) & 0x7fU;
    if (idx >= ZL_HANDLE_CAP || gen == 0) return NULL;
    ZLHandle *s = &g_handles[idx];
    if (!s->used || s->retired || s->gen != gen || s->tag != tag) return NULL;
    if (expect_tag != 0 && s->tag != expect_tag) return NULL;
    return s;
}

static int64_t alloc_handle(uint32_t tag, ZLHandle **out_slot) {
    for (uint32_t i = 3U; i < ZL_HANDLE_CAP; i++) {
        ZLHandle *s = &g_handles[i];
        if (!s->used && !s->retired) {
            uint32_t next_gen = s->gen + 1U;
            if (next_gen > 255U) {
                s->retired = 1;
                continue;
            }
            memset(s, 0, sizeof(*s));
            s->used = 1;
            s->tag = tag;
            s->gen = next_gen;
            if (out_slot) *out_slot = s;
            uint32_t packed = ((tag & 0x7fU) << 24) | ((next_gen & 0xffU) << 16) | (i & 0xffffU);
            return (int64_t)(uint64_t)packed;
        }
    }
    return ZL_ERR_EMFILE;
}

static void retire_handle_slot(ZLHandle *s) {
    uint32_t gen = s->gen;
    int retired = (gen >= 255U) ? 1 : 0;
    memset(s, 0, sizeof(*s));
    s->gen = gen;
    s->retired = retired;
}

/* ---- Overflow-safe Null Audio Sink drain ---- */
static void drain_audio(ZLHandle *a, uint64_t now_ns) {
    if (!a || !a->used || a->tag != ZL_HTAG_AUDIO || a->audio_rate == 0) return;
    if (now_ns <= a->audio_last_ns) return;
    uint64_t dt_ns = now_ns - a->audio_last_ns;
    uint64_t rate = (uint64_t)a->audio_rate;
    uint64_t whole_s = dt_ns / 1000000000ULL;
    uint64_t rem_ns  = dt_ns % 1000000000ULL;
    uint64_t drained = (whole_s > (uint64_t)a->audio_queued_frames)
        ? (uint64_t)a->audio_queued_frames
        : (whole_s * rate + (rem_ns * rate) / 1000000000ULL);
    if (drained > 0) {
        uint32_t take = (drained >= (uint64_t)a->audio_queued_frames)
            ? a->audio_queued_frames
            : (uint32_t)drained;
        a->audio_queued_frames -= take;
        a->audio_played_frames += (uint64_t)take;
        a->audio_last_ns = now_ns;
    }
}

static int any_audio_ready_locked(uint64_t now_ns) {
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

/* ---- Input ring helper (caller holds g_lock) ---- */
static void push_input_locked(ZLWinSlot *ws, uint16_t kind, uint16_t mods, uint32_t code, const void *payload, size_t plen) {
    if (!ws) return;
    if (ws->input_count >= ZL_INPUT_CAP) {
        ws->state_flags |= ZL_STATE_OVERFLOW;
        return;
    }
    uint32_t tail = (ws->input_head + ws->input_count) % ZL_INPUT_CAP;
    ZLInputEvent *ev = &ws->input_ring[tail];
    memset(ev, 0, sizeof(*ev));
    ev->kind = kind;
    ev->mods = mods;
    ev->code = code;
    ev->timestamp_ns = mono_ns();
    if (payload && plen > 0) {
        memcpy(ev->payload, payload, plen > 16U ? 16U : plen);
    }
    ws->input_count++;
    ws->input_queued = 1;
    WakeAllConditionVariable(&g_wake_cv);
}

static uint16_t current_mods(void) {
    uint16_t m = 0;
    if (GetKeyState(VK_SHIFT) & 0x8000) m |= ZL_MOD_SHIFT;
    if (GetKeyState(VK_CONTROL) & 0x8000) m |= ZL_MOD_CTRL;
    if (GetKeyState(VK_MENU) & 0x8000) m |= ZL_MOD_ALT;
    if ((GetKeyState(VK_LWIN) | GetKeyState(VK_RWIN)) & 0x8000) m |= ZL_MOD_META;
    return m;
}

/* Maps Win32 virtual-key + lParam (scancode/extended bit) to USB HID Usage Page 0x07 (0..255). */
static uint32_t win32_vk_to_hid(WPARAM vk, LPARAM lParam) {
    if (vk >= 'A' && vk <= 'Z') return (uint32_t)(0x04U + (vk - 'A'));
    if (vk >= '1' && vk <= '9') return (uint32_t)(0x1EU + (vk - '1'));
    if (vk == '0') return 0x27U;
    if (vk >= VK_F1 && vk <= VK_F12) return (uint32_t)(0x3AU + (vk - VK_F1));
    if (vk >= VK_NUMPAD1 && vk <= VK_NUMPAD9) return (uint32_t)(0x59U + (vk - VK_NUMPAD1));
    int ext = ((lParam & (1L << 24)) != 0);
    switch (vk) {
    case VK_RETURN:     return ext ? 0x58U : 0x28U;
    case VK_ESCAPE:     return 0x29U;
    case VK_BACK:       return 0x2AU;
    case VK_TAB:        return 0x2BU;
    case VK_SPACE:      return 0x2CU;
    case VK_OEM_MINUS:  return 0x2DU;
    case VK_OEM_PLUS:   return 0x2EU;
    case VK_OEM_4:      return 0x2FU; /* [ */
    case VK_OEM_6:      return 0x30U; /* ] */
    case VK_OEM_5:      return 0x31U; /* \ */
    case VK_OEM_1:      return 0x33U; /* ; */
    case VK_OEM_7:      return 0x34U; /* ' */
    case VK_OEM_3:      return 0x35U; /* ` */
    case VK_OEM_COMMA:  return 0x36U;
    case VK_OEM_PERIOD: return 0x37U;
    case VK_OEM_2:      return 0x38U; /* / */
    case VK_CAPITAL:    return 0x39U;
    case VK_SNAPSHOT:   return 0x46U;
    case VK_SCROLL:     return 0x47U;
    case VK_PAUSE:      return 0x48U;
    case VK_INSERT:     return 0x49U;
    case VK_HOME:       return 0x4AU;
    case VK_PRIOR:      return 0x4BU; /* Page Up */
    case VK_DELETE:     return 0x4CU;
    case VK_END:        return 0x4DU;
    case VK_NEXT:       return 0x4EU; /* Page Down */
    case VK_RIGHT:      return 0x4FU;
    case VK_LEFT:       return 0x50U;
    case VK_DOWN:       return 0x51U;
    case VK_UP:         return 0x52U;
    case VK_NUMLOCK:    return 0x53U;
    case VK_DIVIDE:     return 0x54U;
    case VK_MULTIPLY:   return 0x55U;
    case VK_SUBTRACT:   return 0x56U;
    case VK_ADD:        return 0x57U;
    case VK_NUMPAD0:    return 0x62U;
    case VK_DECIMAL:    return 0x63U;
    case VK_CONTROL:    return ext ? 0xE4U : 0xE0U;
    case VK_LCONTROL:   return 0xE0U;
    case VK_RCONTROL:   return 0xE4U;
    case VK_SHIFT: {
        UINT sc = (UINT)((lParam >> 16) & 0xffU);
        return MapVirtualKeyW(sc, 3 /* MAPVK_VSC_TO_VK_EX */) == VK_RSHIFT ? 0xE5U : 0xE1U;
    }
    case VK_LSHIFT:     return 0xE1U;
    case VK_RSHIFT:     return 0xE5U;
    case VK_MENU:       return ext ? 0xE6U : 0xE2U;
    case VK_LMENU:      return 0xE2U;
    case VK_RMENU:      return 0xE6U;
    case VK_LWIN:       return 0xE3U;
    case VK_RWIN:       return 0xE7U;
    default:            return 0U;
    }
}

/* ---- Dedicated Win32 UI thread ---- */
static void apply_dark_titlebar(HWND hwnd) {
    HMODULE dwm = LoadLibraryExW(L"dwmapi.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!dwm) return;
    PFN_DwmSetWindowAttribute pDwm = (PFN_DwmSetWindowAttribute)(void *)GetProcAddress(dwm, "DwmSetWindowAttribute");
    if (pDwm) {
        BOOL dark = TRUE;
        pDwm(hwnd, 20U /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &dark, sizeof(dark));
    }
    FreeLibrary(dwm);
}

static uint32_t query_window_dpi_scale(HWND hwnd) {
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (u32) {
        PFN_GetDpiForWindow pDpi = (PFN_GetDpiForWindow)(void *)GetProcAddress(u32, "GetDpiForWindow");
        if (pDpi && hwnd) {
            UINT dpi = pDpi(hwnd);
            if (dpi >= 48U && dpi <= 960U) {
                return (uint32_t)((dpi * 1000U + 48U) / 96U);
            }
        }
    }
    return 1000U;
}

static uint32_t query_refresh_mhz(void) {
    DEVMODEW dm;
    memset(&dm, 0, sizeof(dm));
    dm.dmSize = sizeof(dm);
    if (EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm) && dm.dmDisplayFrequency > 0) {
        return (uint32_t)dm.dmDisplayFrequency * 1000U;
    }
    return 60000U;
}

static LRESULT CALLBACK zl_wnd_proc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);
        int cw = rc.right - rc.left;
        int ch = rc.bottom - rc.top;
        EnterCriticalSection(&g_lock);
        ZLWinSlot *ws = find_win_by_hwnd_locked(hwnd);
        if (ws && ws->stage_pixels && ws->stage_w > 0 && ws->stage_h > 0 && cw > 0 && ch > 0) {
            BITMAPINFO bmi;
            memset(&bmi, 0, sizeof(bmi));
            bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            bmi.bmiHeader.biWidth = (LONG)(ws->stage_stride / 4U);
            bmi.bmiHeader.biHeight = -(LONG)ws->stage_h; /* top-down BGRA8 */
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = BI_RGB;
            SetStretchBltMode(hdc, (ws->stage_flags & ZL_PRESENT_SCALE_INT) ? COLORONCOLOR : HALFTONE);
            StretchDIBits(hdc, 0, 0, cw, ch, 0, 0, (int)ws->stage_w, (int)ws->stage_h,
                          ws->stage_pixels, &bmi, DIB_RGB_COLORS, SRCCOPY);
            ws->presented_id = ws->stage_sid;
            ws->last_present_ns = mono_ns();
        }
        LeaveCriticalSection(&g_lock);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_ERASEBKGND:
        return 1;
    case WM_SIZE: {
        uint32_t nw = (uint32_t)LOWORD(lParam);
        uint32_t nh = (uint32_t)HIWORD(lParam);
        uint32_t sc = query_window_dpi_scale(hwnd);
        EnterCriticalSection(&g_lock);
        ZLWinSlot *ws = find_win_by_hwnd_locked(hwnd);
        if (ws) {
            ws->fb_w = nw;
            ws->fb_h = nh;
            ws->scale_num = sc;
            ws->logical_w = (nw * 1000U) / (sc ? sc : 1000U);
            ws->logical_h = (nh * 1000U) / (sc ? sc : 1000U);
            if (wParam == SIZE_MINIMIZED) ws->state_flags |= ZL_STATE_MINIMIZED;
            else ws->state_flags &= ~ZL_STATE_MINIMIZED;
            ws->state_flags |= ZL_STATE_RESIZED;
            uint32_t p[4] = { nw, nh, sc, 0U };
            push_input_locked(ws, ZL_INPUT_WIN_RESIZE, 0U, 0U, p, sizeof(p));
        }
        LeaveCriticalSection(&g_lock);
        return 0;
    }
    case WM_CLOSE: {
        EnterCriticalSection(&g_lock);
        ZLWinSlot *ws = find_win_by_hwnd_locked(hwnd);
        if (ws) {
            ws->state_flags |= ZL_STATE_CLOSE_REQ;
            push_input_locked(ws, ZL_INPUT_WIN_CLOSE, 0U, 0U, NULL, 0U);
        }
        LeaveCriticalSection(&g_lock);
        return 0; /* Guest acknowledges close via host_win_destroy or host_exit. */
    }
    case WM_SETFOCUS:
    case WM_KILLFOCUS: {
        uint32_t focused = (msg == WM_SETFOCUS) ? 1U : 0U;
        int release_clip = 0;
        EnterCriticalSection(&g_lock);
        ZLWinSlot *ws = find_win_by_hwnd_locked(hwnd);
        if (ws) {
            if (focused) {
                ws->state_flags |= ZL_STATE_FOCUSED;
            } else {
                ws->state_flags &= ~ZL_STATE_FOCUSED;
                memset(ws->key_bitmap, 0, sizeof(ws->key_bitmap));
                if (ws->cursor_locked) {
                    ws->cursor_locked = 0;
                    release_clip = 1;
                }
            }
            push_input_locked(ws, ZL_INPUT_WIN_FOCUS, 0U, focused, NULL, 0U);
        }
        LeaveCriticalSection(&g_lock);
        if (release_clip) ClipCursor(NULL);
        return 0;
    }
    case WM_KEYDOWN:
    case WM_KEYUP:
    case WM_SYSKEYDOWN:
    case WM_SYSKEYUP: {
        int down = (msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN);
        uint32_t hid = win32_vk_to_hid(wParam, lParam);
        uint16_t mods = current_mods();
        if (down && (lParam & (1L << 30))) mods |= ZL_MOD_REPEAT;
        EnterCriticalSection(&g_lock);
        ZLWinSlot *ws = find_win_by_hwnd_locked(hwnd);
        if (ws) {
            if (hid > 0U && hid < 256U) {
                if (down) ws->key_bitmap[hid >> 3] |= (uint8_t)(1U << (hid & 7U));
                else ws->key_bitmap[hid >> 3] &= (uint8_t)~(1U << (hid & 7U));
            }
            push_input_locked(ws, down ? ZL_INPUT_KEY_DOWN : ZL_INPUT_KEY_UP, mods, hid, NULL, 0U);
        }
        LeaveCriticalSection(&g_lock);
        return 0;
    }
    case WM_MOUSEMOVE: {
        int32_t xy[2] = { (int32_t)(short)LOWORD(lParam), (int32_t)(short)HIWORD(lParam) };
        EnterCriticalSection(&g_lock);
        ZLWinSlot *ws = find_win_by_hwnd_locked(hwnd);
        if (ws) push_input_locked(ws, ZL_INPUT_MOUSE_MOVE, current_mods(), 0U, xy, sizeof(xy));
        LeaveCriticalSection(&g_lock);
        return 0;
    }
    case WM_LBUTTONDOWN: case WM_LBUTTONUP:
    case WM_RBUTTONDOWN: case WM_RBUTTONUP:
    case WM_MBUTTONDOWN: case WM_MBUTTONUP: {
        uint32_t btn = (msg == WM_LBUTTONDOWN || msg == WM_LBUTTONUP) ? 0U
                     : (msg == WM_RBUTTONDOWN || msg == WM_RBUTTONUP) ? 1U : 2U;
        uint32_t down = (msg == WM_LBUTTONDOWN || msg == WM_RBUTTONDOWN || msg == WM_MBUTTONDOWN) ? 1U : 0U;
        int32_t p[3] = { (int32_t)(short)LOWORD(lParam), (int32_t)(short)HIWORD(lParam), (int32_t)down };
        EnterCriticalSection(&g_lock);
        ZLWinSlot *ws = find_win_by_hwnd_locked(hwnd);
        if (ws) push_input_locked(ws, ZL_INPUT_MOUSE_BUTTON, current_mods(), btn, p, sizeof(p));
        LeaveCriticalSection(&g_lock);
        return 0;
    }
    case WM_MOUSEWHEEL: {
        int32_t dy = (int32_t)(short)HIWORD(wParam);
        int32_t p[2] = { 0, dy };
        EnterCriticalSection(&g_lock);
        ZLWinSlot *ws = find_win_by_hwnd_locked(hwnd);
        if (ws) push_input_locked(ws, ZL_INPUT_MOUSE_WHEEL, current_mods(), 0U, p, sizeof(p));
        LeaveCriticalSection(&g_lock);
        return 0;
    }
    default:
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}

static LRESULT CALLBACK zl_ctrl_proc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_ZL_CREATE_WIN: {
        ZLWinCreateReq *req = (ZLWinCreateReq *)(uintptr_t)lParam;
        ZLWinSlot *ws = (req->win_slot >= 0 && req->win_slot < (int)ZL_APP_V2_MAX_WINDOWS)
            ? &g_windows[req->win_slot] : NULL;
        DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        if (req->flags & ZL_WIN_FLAG_RESIZABLE) style |= WS_THICKFRAME | WS_MAXIMIZEBOX;
        RECT rc = { 0, 0, (LONG)req->w, (LONG)req->h };
        AdjustWindowRectEx(&rc, style, FALSE, 0);
        HWND w = CreateWindowExW(
            0, L"ZerolangAppWindow", req->title, style,
            CW_USEDEFAULT, CW_USEDEFAULT, rc.right - rc.left, rc.bottom - rc.top,
            NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (w) {
            apply_dark_titlebar(w);
            if ((req->flags & ZL_WIN_FLAG_FULLSCREEN) && ws) {
                ws->saved_wp.length = sizeof(ws->saved_wp);
                GetWindowPlacement(w, &ws->saved_wp);
                ws->saved_style = (DWORD)GetWindowLongPtrW(w, GWL_STYLE);
                MONITORINFO mi;
                memset(&mi, 0, sizeof(mi));
                mi.cbSize = sizeof(mi);
                if (GetMonitorInfoW(MonitorFromWindow(w, MONITOR_DEFAULTTOPRIMARY), &mi)) {
                    SetWindowLongPtrW(w, GWL_STYLE, (LONG_PTR)(ws->saved_style & ~(DWORD)WS_OVERLAPPEDWINDOW));
                    SetWindowPos(w, HWND_TOP, mi.rcMonitor.left, mi.rcMonitor.top,
                                 mi.rcMonitor.right - mi.rcMonitor.left, mi.rcMonitor.bottom - mi.rcMonitor.top,
                                 SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
                    req->out_fullscreen = 1;
                }
            }
            ShowWindow(w, SW_SHOW);
            UpdateWindow(w);
            RECT cr;
            GetClientRect(w, &cr);
            req->out_hwnd = w;
            req->out_fb_w = (uint32_t)(cr.right > cr.left ? cr.right - cr.left : (LONG)req->w);
            req->out_fb_h = (uint32_t)(cr.bottom > cr.top ? cr.bottom - cr.top : (LONG)req->h);
            req->out_scale_num = query_window_dpi_scale(w);
            req->out_refresh_mhz = query_refresh_mhz();
        }
        return 0;
    }
    case WM_ZL_DESTROY_WIN: {
        HWND target = (HWND)(uintptr_t)lParam;
        int was_locked = (wParam != 0);
        if (target) {
            if (was_locked) ClipCursor(NULL);
            DestroyWindow(target);
        }
        return 0;
    }
    case WM_ZL_PRESENT: {
        HWND target = (HWND)(uintptr_t)lParam;
        if (target) {
            InvalidateRect(target, NULL, FALSE);
            UpdateWindow(target);
        }
        return 0;
    }
    case WM_ZL_SET_TITLE: {
        HWND target = (HWND)(uintptr_t)wParam;
        wchar_t *t = (wchar_t *)(uintptr_t)lParam;
        if (target && t) SetWindowTextW(target, t);
        return 0;
    }
    case WM_ZL_SET_MODE: {
        ZLModeReq *req = (ZLModeReq *)(uintptr_t)lParam;
        req->ok = 1;
        ZLWinSlot *ws = (req->win_slot >= 0 && req->win_slot < (int)ZL_APP_V2_MAX_WINDOWS && g_windows[req->win_slot].active)
            ? &g_windows[req->win_slot] : NULL;
        HWND target = ws ? ws->hwnd : NULL;
        if (!ws || !target) { req->ok = 0; return 0; }
        if (req->op == 2U) { /* FULLSCREEN */
            EnterCriticalSection(&g_lock);
            int is_fs = (ws->state_flags & ZL_STATE_FULLSCREEN) != 0;
            LeaveCriticalSection(&g_lock);
            if (req->val && !is_fs) {
                ws->saved_wp.length = sizeof(ws->saved_wp);
                GetWindowPlacement(target, &ws->saved_wp);
                ws->saved_style = (DWORD)GetWindowLongPtrW(target, GWL_STYLE);
                MONITORINFO mi;
                memset(&mi, 0, sizeof(mi));
                mi.cbSize = sizeof(mi);
                if (GetMonitorInfoW(MonitorFromWindow(target, MONITOR_DEFAULTTOPRIMARY), &mi)) {
                    SetWindowLongPtrW(target, GWL_STYLE, (LONG_PTR)(ws->saved_style & ~(DWORD)WS_OVERLAPPEDWINDOW));
                    SetWindowPos(target, HWND_TOP, mi.rcMonitor.left, mi.rcMonitor.top,
                                 mi.rcMonitor.right - mi.rcMonitor.left, mi.rcMonitor.bottom - mi.rcMonitor.top,
                                 SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
                    EnterCriticalSection(&g_lock);
                    ws->state_flags |= ZL_STATE_FULLSCREEN;
                    LeaveCriticalSection(&g_lock);
                }
            } else if (!req->val && is_fs) {
                SetWindowLongPtrW(target, GWL_STYLE, (LONG_PTR)ws->saved_style);
                SetWindowPlacement(target, &ws->saved_wp);
                SetWindowPos(target, NULL, 0, 0, 0, 0,
                             SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
                EnterCriticalSection(&g_lock);
                ws->state_flags &= ~ZL_STATE_FULLSCREEN;
                LeaveCriticalSection(&g_lock);
            }
        } else if (req->op == 3U) { /* CURSOR_LOCK */
            if (req->val) {
                RECT cr;
                GetClientRect(target, &cr);
                ClientToScreen(target, (POINT *)&cr.left);
                ClientToScreen(target, (POINT *)&cr.right);
                EnterCriticalSection(&g_lock);
                for (uint32_t wi = 0; wi < ZL_APP_V2_MAX_WINDOWS; wi++) g_windows[wi].cursor_locked = 0;
                ws->cursor_locked = 1;
                LeaveCriticalSection(&g_lock);
                ClipCursor(&cr);
            } else {
                int was_locked = 0;
                EnterCriticalSection(&g_lock);
                was_locked = ws->cursor_locked;
                ws->cursor_locked = 0;
                LeaveCriticalSection(&g_lock);
                if (was_locked) ClipCursor(NULL);
            }
        } else if (req->op == 4U) { /* CLOSE_ACK */
            EnterCriticalSection(&g_lock);
            ws->state_flags &= ~ZL_STATE_CLOSE_REQ;
            LeaveCriticalSection(&g_lock);
        }
        return 0;
    }
    case WM_ZL_DIALOG: {
        ZLDialogReq *req = (ZLDialogReq *)(uintptr_t)lParam;
        req->accepted = 0;
        HMODULE cd = LoadLibraryExW(L"comdlg32.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!cd) return 0;
        ZLOpenFileNameW ofn;
        memset(&ofn, 0, sizeof(ofn));
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = req->owner_hwnd;
        ofn.lpstrFile = req->path;
        ofn.nMaxFile = MAX_PATH;
        ofn.Flags = req->is_save ? (0x00000002U | 0x00000800U) : (0x00001000U | 0x00000800U);
        if (!req->is_save) {
            PFN_GetOpenFileNameW pOpen = (PFN_GetOpenFileNameW)(void *)GetProcAddress(cd, "GetOpenFileNameW");
            if (pOpen && pOpen(&ofn)) req->accepted = 1;
        } else {
            PFN_GetSaveFileNameW pSave = (PFN_GetSaveFileNameW)(void *)GetProcAddress(cd, "GetSaveFileNameW");
            if (pSave && pSave(&ofn)) req->accepted = 1;
        }
        FreeLibrary(cd);
        return 0;
    }
    default:
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}

static DWORD WINAPI zl_ui_thread_main(LPVOID param) {
    (void)param;
    HINSTANCE hinst = GetModuleHandleW(NULL);
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = zl_wnd_proc;
    wc.hInstance = hinst;
    wc.hCursor = LoadCursorW(NULL, MAKEINTRESOURCEW(32512) /* IDC_ARROW */);
    wc.lpszClassName = L"ZerolangAppWindow";
    RegisterClassExW(&wc);

    WNDCLASSEXW cc;
    memset(&cc, 0, sizeof(cc));
    cc.cbSize = sizeof(cc);
    cc.lpfnWndProc = zl_ctrl_proc;
    cc.hInstance = hinst;
    cc.lpszClassName = L"ZerolangCtrlWindow";
    RegisterClassExW(&cc);

    g_ui_ctrl_hwnd = CreateWindowExW(0, L"ZerolangCtrlWindow", L"", 0, 0, 0, 0, 0,
                                     HWND_MESSAGE, NULL, hinst, NULL);
    SetEvent(g_ui_ready_evt);

    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    return 0;
}

static int ensure_ui_thread(void) {
    if (g_ui_ctrl_hwnd) return 1;
    if (!g_ui_ready_evt) g_ui_ready_evt = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!g_ui_ready_evt) return 0;
    if (!g_ui_thread) {
        g_ui_thread = CreateThread(NULL, 0, zl_ui_thread_main, NULL, 0, &g_ui_tid);
        if (!g_ui_thread) return 0;
        WaitForSingleObject(g_ui_ready_evt, 5000U);
    }
    return g_ui_ctrl_hwnd != NULL;
}

/* ---- Host dispatch (executed on isolated 1 MiB host stack in Win64 ABI) ---- */
int64_t zl_host_dispatch(uint64_t slot, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    if (slot >= ZL_MAX_SLOTS || ((g_slot_mask >> slot) & 1ULL) == 0) {
        ExitProcess(132);
    }
    switch (slot) {
    case 0: /* host_exit(code) */
        ExitProcess((UINT)(a0 & 0xffU));
    case 1: { /* host_read(fd, buf, len) */
        HANDLE h = INVALID_HANDLE_VALUE;
        if (a0 == 0) {
            h = GetStdHandle(STD_INPUT_HANDLE);
        } else {
            ZLHandle *s = resolve_handle(a0, ZL_HTAG_FD);
            if (!s || !s->hfile || s->hfile == INVALID_HANDLE_VALUE) return ZL_ERR_EBADF;
            h = s->hfile;
        }
        if (a2 > ZL_IO_MAX_BYTES) return ZL_ERR_EINVAL;
        if (!guest_range_writable(a1, a2)) return ZL_ERR_EFAULT;
        if (a2 == 0) return 0;
        DWORD got = 0;
        if (!ReadFile(h, (LPVOID)(uintptr_t)a1, (DWORD)a2, &got, NULL)) {
            if (GetLastError() == ERROR_BROKEN_PIPE) return 0;
            return ZL_ERR_EIO;
        }
        return (int64_t)got;
    }
    case 2: { /* host_write(fd, buf, len) */
        HANDLE h = INVALID_HANDLE_VALUE;
        if (a0 == 1) h = GetStdHandle(STD_OUTPUT_HANDLE);
        else if (a0 == 2) h = GetStdHandle(STD_ERROR_HANDLE);
        else {
            ZLHandle *s = resolve_handle(a0, ZL_HTAG_SAVE_FILE);
            if (!s || !s->hfile || s->hfile == INVALID_HANDLE_VALUE) return ZL_ERR_EBADF;
            h = s->hfile;
        }
        if (a2 > ZL_IO_MAX_BYTES) return ZL_ERR_EINVAL;
        if (!guest_range_readable(a1, a2)) return ZL_ERR_EFAULT;
        if (a2 == 0) return 0;
        DWORD wrote = 0;
        if (!WriteFile(h, (LPCVOID)(uintptr_t)a1, (DWORD)a2, &wrote, NULL)) return ZL_ERR_EIO;
        return (int64_t)wrote;
    }
    case 3: { /* host_close(h): strictly permits FILE/SAVE_FILE handles (refuses WINDOW/AUDIO/stdio). */
        ZLHandle *s = resolve_handle(a0, 0);
        if (!s || (s->tag != ZL_HTAG_FD && s->tag != ZL_HTAG_SAVE_FILE)) return ZL_ERR_EBADF;
        int64_t rc = 0;
        if (s->tag == ZL_HTAG_SAVE_FILE) {
            BOOL fl = FlushFileBuffers(s->hfile);
            BOOL cl = CloseHandle(s->hfile);
            if (!fl || !cl) {
                DeleteFileW(s->tmp_path);
                rc = ZL_ERR_EIO;
            } else if (!MoveFileExW(s->tmp_path, s->dst_path, MOVEFILE_REPLACE_EXISTING)) {
                DeleteFileW(s->tmp_path);
                rc = ZL_ERR_EIO;
            }
        } else {
            if (!CloseHandle(s->hfile)) rc = ZL_ERR_EIO;
        }
        retire_handle_slot(s);
        return rc;
    }
    case 4: { /* host_mem_alloc(len) */
        if (a0 == 0 || a0 > ZL_ALLOC_BUDGET) return ZL_ERR_EINVAL;
        uint64_t pg_len = (a0 + ZL_PAGE_SIZE - 1ULL) & ~(ZL_PAGE_SIZE - 1ULL);
        if (pg_len == 0 || g_alloc_bytes > ZL_ALLOC_BUDGET || pg_len > ZL_ALLOC_BUDGET - g_alloc_bytes) {
            return ZL_ERR_ENOMEM;
        }
        int free_i = -1;
        for (int i = 0; i < ZL_ALLOC_CAP; i++) {
            if (!g_allocs[i].live) { free_i = i; break; }
        }
        if (free_i < 0) return ZL_ERR_ENOMEM;
        void *p = VirtualAlloc(NULL, (SIZE_T)pg_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!p) return ZL_ERR_ENOMEM;
        g_allocs[free_i].base = (uint64_t)(uintptr_t)p;
        g_allocs[free_i].len = pg_len;
        g_allocs[free_i].live = 1;
        g_alloc_bytes += pg_len;
        return (int64_t)(uintptr_t)p;
    }
    case 5: { /* host_mem_free(ptr, len) */
        if (a0 == 0 || a1 == 0 || a1 > ZL_ALLOC_BUDGET) return ZL_ERR_EINVAL;
        for (int i = 0; i < ZL_ALLOC_CAP; i++) {
            if (g_allocs[i].live && g_allocs[i].base == a0) {
                uint64_t pg_len = (a1 + ZL_PAGE_SIZE - 1ULL) & ~(ZL_PAGE_SIZE - 1ULL);
                if (pg_len != g_allocs[i].len) return ZL_ERR_EINVAL;
                VirtualFree((LPVOID)(uintptr_t)g_allocs[i].base, 0, MEM_RELEASE);
                g_alloc_bytes -= g_allocs[i].len;
                g_allocs[i].base = 0;
                g_allocs[i].len = 0;
                g_allocs[i].live = 0;
                return 0;
            }
        }
        return ZL_ERR_EINVAL;
    }
    case 6: /* host_clock_mono_ns() */
        return (int64_t)mono_ns();
    case 7: { /* host_clock_wall_ns() */
        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        uint64_t t100 = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
        const uint64_t epoch_diff = 116444736000000000ULL;
        return t100 >= epoch_diff ? (int64_t)((t100 - epoch_diff) * 100ULL) : 0LL;
    }
    case 8: { /* host_sleep_ns(ns) */
        if (a0 == 0) return 0;
        uint64_t clamped = a0 > 3600000000000ULL ? 3600000000000ULL : a0;
        HANDLE tmr = CreateWaitableTimerExW(NULL, NULL, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
        if (!tmr) tmr = CreateWaitableTimerW(NULL, TRUE, NULL);
        if (tmr) {
            LARGE_INTEGER due;
            uint64_t d100 = clamped / 100ULL;
            if (d100 == 0) d100 = 1ULL;
            due.QuadPart = -(LONGLONG)d100;
            if (SetWaitableTimer(tmr, &due, 0, NULL, NULL, FALSE)) {
                WaitForSingleObject(tmr, INFINITE);
            }
            CloseHandle(tmr);
        }
        return 0;
    }
    case 33: { /* host_win_create(desc[48], title, title_len) */
        if (!guest_range_readable(a0, sizeof(ZLWinDesc))) return ZL_ERR_EFAULT;
        if (a2 > ZL_MAX_TITLE_BYTES) return ZL_ERR_EINVAL;
        if (a2 > 0 && !guest_range_readable(a1, a2)) return ZL_ERR_EFAULT;
        ZLWinDesc d;
        memcpy(&d, (const void *)(uintptr_t)a0, sizeof(d));
        if (d.w < 16U || d.w > 16384U || d.h < 16U || d.h > 16384U || (d.flags & ~ZL_WIN_FLAG_ALL) != 0) {
            return ZL_ERR_EINVAL;
        }
        if ((d.flags & ZL_WIN_FLAG_FULLSCREEN) && !(g_sub_op_mask & ZL_SUBOP_FULLSCREEN)) {
            return ZL_ERR_EPERM;
        }
        EnterCriticalSection(&g_lock);
        if (g_win_open_count >= g_max_windows) {
            LeaveCriticalSection(&g_lock);
            return ZL_ERR_EMFILE;
        }
        int wslot_idx = alloc_win_slot_locked();
        if (wslot_idx < 0) {
            LeaveCriticalSection(&g_lock);
            return ZL_ERR_EMFILE;
        }
        ZLWinSlot *ws = &g_windows[wslot_idx];
        uint8_t *saved_stage = ws->stage_pixels;
        size_t saved_cap = ws->stage_cap;
        memset(ws, 0, sizeof(*ws));
        ws->active = 1;
        ws->stage_pixels = saved_stage;
        ws->stage_cap = saved_cap;
        g_win_open_count++;
        LeaveCriticalSection(&g_lock);

        if (!ensure_ui_thread()) {
            EnterCriticalSection(&g_lock);
            ws->active = 0;
            if (g_win_open_count > 0U) g_win_open_count--;
            LeaveCriticalSection(&g_lock);
            return ZL_ERR_ENOMEM;
        }

        ZLWinCreateReq req;
        memset(&req, 0, sizeof(req));
        req.win_slot = wslot_idx;
        req.w = d.w;
        req.h = d.h;
        req.flags = d.flags;
        if (a2 > 0) {
            int n = MultiByteToWideChar(CP_UTF8, 0, (const char *)(uintptr_t)a1, (int)a2,
                                        req.title, (int)ZL_MAX_TITLE_BYTES);
            if (n > 0) req.title[n] = L'\0';
            else wcscpy(req.title, L"zerolang");
        } else {
            wcscpy(req.title, L"zerolang");
        }

        SendMessageW(g_ui_ctrl_hwnd, WM_ZL_CREATE_WIN, 0, (LPARAM)(uintptr_t)&req);
        if (!req.out_hwnd) {
            EnterCriticalSection(&g_lock);
            ws->active = 0;
            if (g_win_open_count > 0U) g_win_open_count--;
            LeaveCriticalSection(&g_lock);
            return ZL_ERR_ENOMEM;
        }

        EnterCriticalSection(&g_lock);
        ZLHandle *slot_ptr = NULL;
        int64_t h = alloc_handle(ZL_HTAG_WINDOW, &slot_ptr);
        if (h < 0) {
            ws->active = 0;
            if (g_win_open_count > 0U) g_win_open_count--;
            LeaveCriticalSection(&g_lock);
            SendMessageW(g_ui_ctrl_hwnd, WM_ZL_DESTROY_WIN, 0, (LPARAM)(uintptr_t)req.out_hwnd);
            return h;
        }
        slot_ptr->hwnd = req.out_hwnd;
        slot_ptr->win_slot = wslot_idx;
        slot_ptr->win_w = d.w;
        slot_ptr->win_h = d.h;
        ws->hwnd = req.out_hwnd;
        ws->logical_w = d.w;
        ws->logical_h = d.h;
        ws->fb_w = req.out_fb_w;
        ws->fb_h = req.out_fb_h;
        ws->scale_num = req.out_scale_num;
        ws->refresh_mhz = req.out_refresh_mhz;
        ws->state_flags = ZL_STATE_FOCUSED | (req.out_fullscreen ? ZL_STATE_FULLSCREEN : 0U);
        LeaveCriticalSection(&g_lock);
        return h;
    }
    case 34: { /* host_win_destroy(win_h) */
        EnterCriticalSection(&g_lock);
        ZLHandle *s = resolve_handle(a0, ZL_HTAG_WINDOW);
        ZLWinSlot *ws = win_slot_for_handle_locked(s);
        if (!s || !ws) {
            LeaveCriticalSection(&g_lock);
            return ZL_ERR_EBADF;
        }
        HWND destroy_hwnd = ws->hwnd;
        int was_locked = ws->cursor_locked;
        ws->cursor_locked = 0;
        ws->hwnd = NULL;
        ws->stage_w = 0;
        ws->stage_h = 0;
        ws->stage_stride = 0;
        ws->stage_flags = 0;
        ws->active = 0;
        if (g_win_open_count > 0U) g_win_open_count--;
        if (g_gpu_open && g_gpu_win_slot == s->win_slot) {
            zl_gpu_destroy(&g_gpu_ctx);
            g_gpu_open = 0;
            g_gpu_win_slot = -1;
            for (int gi = 0; gi < ZL_HANDLE_CAP; gi++) {
                if (g_handles[gi].used && g_handles[gi].tag == ZL_HTAG_GPU) retire_handle_slot(&g_handles[gi]);
            }
        }
        s->win_slot = -1;
        retire_handle_slot(s);
        LeaveCriticalSection(&g_lock);
        if (g_ui_ctrl_hwnd && destroy_hwnd) SendMessageW(g_ui_ctrl_hwnd, WM_ZL_DESTROY_WIN, (WPARAM)was_locked, (LPARAM)(uintptr_t)destroy_hwnd);
        return 0;
    }
    case 35: { /* host_win_info(win_h, out[96]) */
        if (!guest_range_writable(a1, sizeof(ZLWinInfo))) return ZL_ERR_EFAULT;
        EnterCriticalSection(&g_lock);
        ZLHandle *s = resolve_handle(a0, ZL_HTAG_WINDOW);
        ZLWinSlot *ws = win_slot_for_handle_locked(s);
        if (!s || !ws) {
            LeaveCriticalSection(&g_lock);
            return ZL_ERR_EBADF;
        }
        ZLWinInfo out;
        memset(&out, 0, sizeof(out));
        out.fb_w_px = ws->fb_w;
        out.fb_h_px = ws->fb_h;
        out.logical_w = ws->logical_w;
        out.logical_h = ws->logical_h;
        out.scale_num = ws->scale_num;
        out.refresh_mHz = ws->refresh_mhz;
        out.state_flags = ws->state_flags;
        out.win_gen = s->gen;
        out.last_submitted_id = ws->submitted_id;
        out.last_presented_id = ws->presented_id;
        out.dropped_frames = ws->dropped_frames;
        out.last_present_ns = ws->last_present_ns;
        out.vblank_period_ns = ws->refresh_mhz > 0 ? (uint32_t)(1000000000000ULL / ws->refresh_mhz) : 16666667U;
        memcpy(out.key_bitmap, ws->key_bitmap, 32U);
        ws->state_flags &= ~ZL_STATE_RESIZED;
        LeaveCriticalSection(&g_lock);
        memcpy((void *)(uintptr_t)a1, &out, sizeof(out));
        return 0;
    }
    case 36: { /* host_win_present(win_h, desc[32], pixels, pixel_bytes) */
        if (!guest_range_readable(a1, sizeof(ZLPresentDesc))) return ZL_ERR_EFAULT;
        ZLPresentDesc d;
        memcpy(&d, (const void *)(uintptr_t)a1, sizeof(d));
        if (d.w == 0 || d.h == 0 || d.w > 16384U || d.h > 16384U ||
            d.stride < d.w * 4U || (d.stride & 3U) != 0 || (d.flags & ~ZL_PRESENT_ALL_MASK) != 0) {
            return ZL_ERR_EINVAL;
        }
        uint64_t need = (uint64_t)d.stride * (uint64_t)d.h;
        if (need > ZL_MAX_FB_BYTES || need > a3) return ZL_ERR_EINVAL;
        if (!guest_range_readable(a2, need)) return ZL_ERR_EFAULT;

        EnterCriticalSection(&g_lock);
        ZLHandle *s = resolve_handle(a0, ZL_HTAG_WINDOW);
        ZLWinSlot *ws = win_slot_for_handle_locked(s);
        if (!s || !ws) {
            LeaveCriticalSection(&g_lock);
            return ZL_ERR_EBADF;
        }
        if ((size_t)need > ws->stage_cap) {
            uint8_t *nb = (uint8_t *)realloc(ws->stage_pixels, (size_t)need);
            if (!nb) {
                LeaveCriticalSection(&g_lock);
                return ZL_ERR_ENOMEM;
            }
            ws->stage_pixels = nb;
            ws->stage_cap = (size_t)need;
        }
        memcpy(ws->stage_pixels, (const void *)(uintptr_t)a2, (size_t)need);
        ws->stage_w = d.w;
        ws->stage_h = d.h;
        ws->stage_stride = d.stride;
        ws->stage_flags = d.flags;
        uint32_t sid = ++ws->submitted_id;
        ws->stage_sid = sid;
        HWND present_hwnd = ws->hwnd;
        LeaveCriticalSection(&g_lock);

        if (g_ui_ctrl_hwnd && present_hwnd) {
            if (d.flags & ZL_PRESENT_WAIT_VSYNC) {
                SendMessageW(g_ui_ctrl_hwnd, WM_ZL_PRESENT, 0, (LPARAM)(uintptr_t)present_hwnd);
            } else {
                PostMessageW(g_ui_ctrl_hwnd, WM_ZL_PRESENT, 0, (LPARAM)(uintptr_t)present_hwnd);
            }
        }
        return 0;
    }
    case 37: { /* host_win_set_title(win_h, title, title_len) */
        if (a2 > ZL_MAX_TITLE_BYTES) return ZL_ERR_EINVAL;
        if (a2 > 0 && !guest_range_readable(a1, a2)) return ZL_ERR_EFAULT;
        EnterCriticalSection(&g_lock);
        ZLHandle *s = resolve_handle(a0, ZL_HTAG_WINDOW);
        ZLWinSlot *ws = win_slot_for_handle_locked(s);
        HWND target_hwnd = ws ? ws->hwnd : NULL;
        LeaveCriticalSection(&g_lock);
        if (!s || !ws) return ZL_ERR_EBADF;
        wchar_t title[ZL_MAX_TITLE_BYTES + 1];
        memset(title, 0, sizeof(title));
        if (a2 > 0) {
            int n = MultiByteToWideChar(CP_UTF8, 0, (const char *)(uintptr_t)a1, (int)a2,
                                        title, (int)ZL_MAX_TITLE_BYTES);
            if (n > 0) title[n] = L'\0';
        }
        if (g_ui_ctrl_hwnd && target_hwnd) SendMessageW(g_ui_ctrl_hwnd, WM_ZL_SET_TITLE, (WPARAM)(uintptr_t)target_hwnd, (LPARAM)(uintptr_t)title);
        return 0;
    }
    case 38: { /* host_win_set_mode(win_h, mode_op, val) */
        EnterCriticalSection(&g_lock);
        ZLHandle *s = resolve_handle(a0, ZL_HTAG_WINDOW);
        ZLWinSlot *ws = win_slot_for_handle_locked(s);
        int wslot = s ? s->win_slot : -1;
        LeaveCriticalSection(&g_lock);
        if (!s || !ws) return ZL_ERR_EBADF;
        uint32_t bit = 0;
        if (a1 == 1ULL) bit = ZL_SUBOP_CURSOR_SHAPE;
        else if (a1 == 2ULL) bit = ZL_SUBOP_FULLSCREEN;
        else if (a1 == 3ULL) bit = ZL_SUBOP_CURSOR_LOCK;
        else if (a1 == 4ULL) bit = ZL_SUBOP_CLOSE_ACK;
        else return ZL_ERR_EINVAL;
        if ((g_sub_op_mask & bit) == 0) return ZL_ERR_EPERM;
        ZLModeReq req;
        req.win_slot = wslot;
        req.op = (uint32_t)a1;
        req.val = (uint32_t)a2;
        req.ok = 0;
        if (g_ui_ctrl_hwnd) SendMessageW(g_ui_ctrl_hwnd, WM_ZL_SET_MODE, 0, (LPARAM)(uintptr_t)&req);
        return req.ok ? 0 : ZL_ERR_EINVAL;
    }
    case 39: { /* host_input_poll(win_h, out, max) */
        uint32_t max_n = a2 > (uint64_t)ZL_INPUT_CAP ? ZL_INPUT_CAP : (uint32_t)a2;
        if (max_n > 0 && !guest_range_writable(a1, (uint64_t)max_n * sizeof(ZLInputEvent))) return ZL_ERR_EFAULT;
        EnterCriticalSection(&g_lock);
        ZLHandle *s = resolve_handle(a0, ZL_HTAG_WINDOW);
        ZLWinSlot *ws = win_slot_for_handle_locked(s);
        if (!s || !ws) {
            LeaveCriticalSection(&g_lock);
            return ZL_ERR_EBADF;
        }
        uint32_t n = ws->input_count < max_n ? ws->input_count : max_n;
        uint16_t lost = (ws->state_flags & ZL_STATE_OVERFLOW) ? (uint16_t)ZL_MOD_LOST : 0U;
        ZLInputEvent *out = (ZLInputEvent *)(uintptr_t)a1;
        for (uint32_t i = 0; i < n; i++) {
            out[i] = ws->input_ring[ws->input_head];
            out[i].mods |= lost;
            ws->input_head = (ws->input_head + 1U) % ZL_INPUT_CAP;
            ws->input_count--;
        }
        if (n > 0) ws->state_flags &= ~ZL_STATE_OVERFLOW;
        if (ws->input_count == 0) ws->input_queued = 0;
        LeaveCriticalSection(&g_lock);
        return (int64_t)n;
    }
    case 40: { /* host_audio_open(desc[24]) */
        if (!guest_range_readable(a0, sizeof(ZLAudioDesc))) return ZL_ERR_EFAULT;
        ZLAudioDesc d;
        memcpy(&d, (const void *)(uintptr_t)a0, sizeof(d));
        if (d.sample_rate < 8000U || d.sample_rate > 192000U || d.channels != 2U ||
            (d.fmt != ZL_AUDIO_FMT_S16_LE && d.fmt != ZL_AUDIO_FMT_F32_LE) ||
            d.buf_frames < 64U || d.buf_frames > 65536U || d.reserved != 0) {
            return ZL_ERR_EINVAL;
        }
        EnterCriticalSection(&g_lock);
        if (g_audio_open_count >= g_max_audio_streams) {
            LeaveCriticalSection(&g_lock);
            return ZL_ERR_EMFILE;
        }
        ZLHandle *slot_ptr = NULL;
        int64_t h = alloc_handle(ZL_HTAG_AUDIO, &slot_ptr);
        if (h < 0) {
            LeaveCriticalSection(&g_lock);
            return h;
        }
        slot_ptr->audio_rate = d.sample_rate;
        slot_ptr->audio_bytes_per_frame = d.channels * (d.fmt == ZL_AUDIO_FMT_F32_LE ? 4U : 2U);
        slot_ptr->audio_cap_frames = d.buf_frames;
        slot_ptr->audio_queued_frames = 0;
        slot_ptr->audio_underruns = 0;
        slot_ptr->audio_played_frames = 0;
        slot_ptr->audio_last_ns = mono_ns();
        g_audio_open_count++;
        LeaveCriticalSection(&g_lock);
        return h;
    }
    case 41: { /* host_audio_write(audio_h, samples, byte_len) */
        if (a2 > ZL_IO_MAX_BYTES) return ZL_ERR_EINVAL;
        if (a2 > 0 && !guest_range_readable(a1, a2)) return ZL_ERR_EFAULT;
        EnterCriticalSection(&g_lock);
        ZLHandle *s = resolve_handle(a0, ZL_HTAG_AUDIO);
        if (!s || s->audio_bytes_per_frame == 0) {
            LeaveCriticalSection(&g_lock);
            return ZL_ERR_EBADF;
        }
        uint64_t now = mono_ns();
        drain_audio(s, now);
        uint32_t req_frames = (uint32_t)(a2 / (uint64_t)s->audio_bytes_per_frame);
        uint32_t avail = s->audio_cap_frames > s->audio_queued_frames
            ? (s->audio_cap_frames - s->audio_queued_frames) : 0U;
        uint32_t take = req_frames < avail ? req_frames : avail;
        if (s->audio_queued_frames == 0 && take > 0) s->audio_last_ns = now;
        s->audio_queued_frames += take;
        int64_t accepted = (int64_t)take * (int64_t)s->audio_bytes_per_frame;
        LeaveCriticalSection(&g_lock);
        return accepted;
    }
    case 42: { /* host_audio_status(audio_h, out[32]) */
        if (!guest_range_writable(a1, sizeof(ZLAudioStatus))) return ZL_ERR_EFAULT;
        EnterCriticalSection(&g_lock);
        ZLHandle *s = resolve_handle(a0, ZL_HTAG_AUDIO);
        if (!s) {
            LeaveCriticalSection(&g_lock);
            return ZL_ERR_EBADF;
        }
        drain_audio(s, mono_ns());
        ZLAudioStatus out;
        out.queued_frames = s->audio_queued_frames;
        out.cap_and_flags = (s->audio_cap_frames & 0x00ffffffU) | (ZL_AUDIO_NO_DEVICE << 24);
        out.underruns = s->audio_underruns;
        out.sample_rate = s->audio_rate;
        out.played_frames = s->audio_played_frames;
        out.device_latency_ns = 0ULL;
        LeaveCriticalSection(&g_lock);
        memcpy((void *)(uintptr_t)a1, &out, sizeof(out));
        return 0;
    }
    case 43: { /* host_audio_close(audio_h) */
        EnterCriticalSection(&g_lock);
        ZLHandle *s = resolve_handle(a0, ZL_HTAG_AUDIO);
        if (!s) {
            LeaveCriticalSection(&g_lock);
            return ZL_ERR_EBADF;
        }
        if (g_audio_open_count > 0U) g_audio_open_count--;
        retire_handle_slot(s);
        LeaveCriticalSection(&g_lock);
        return 0;
    }
    case 44: { /* host_timer_wait_until(win_h, deadline_ns, flags) */
        if (a2 & ~(uint64_t)(ZL_TIMER_WAKE_AUDIO | ZL_TIMER_WAKE_INPUT)) return ZL_ERR_EINVAL;
        EnterCriticalSection(&g_lock);
        ZLHandle *win = resolve_handle(a0, ZL_HTAG_WINDOW);
        ZLWinSlot *ws = win_slot_for_handle_locked(win);
        if (!win || !ws || !ws->hwnd) {
            LeaveCriticalSection(&g_lock);
            return ZL_ERR_EBADF;
        }
        int wake_in = (a2 & ZL_TIMER_WAKE_INPUT) != 0;
        int wake_au = (a2 & ZL_TIMER_WAKE_AUDIO) != 0;
        uint64_t now = mono_ns();
        while (!(ws->state_flags & ZL_STATE_CLOSE_REQ) &&
               !(wake_in && ws->input_queued) &&
               !(wake_au && any_audio_ready_locked(now)) &&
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
            if (wake_in || (wait_ns >= 2000000ULL)) {
                DWORD wait_ms = (DWORD)(wait_ns / 1000000ULL);
                if (wait_ms == 0U) wait_ms = 1U;
                if (wait_ms > 60000U) wait_ms = 60000U;
                SleepConditionVariableCS(&g_wake_cv, &g_lock, wait_ms);
            } else {
                LeaveCriticalSection(&g_lock);
                HANDLE tmr = CreateWaitableTimerExW(NULL, NULL, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
                if (!tmr) tmr = CreateWaitableTimerW(NULL, TRUE, NULL);
                if (tmr) {
                    LARGE_INTEGER due;
                    uint64_t delta_100ns = wait_ns / 100ULL;
                    if (delta_100ns == 0) delta_100ns = 1ULL;
                    due.QuadPart = -(LONGLONG)delta_100ns;
                    if (SetWaitableTimer(tmr, &due, 0, NULL, NULL, FALSE)) {
                        WaitForSingleObject(tmr, INFINITE);
                    }
                    CloseHandle(tmr);
                }
                EnterCriticalSection(&g_lock);
            }
            now = mono_ns();
        }
        now = mono_ns();
        uint64_t reason = 0;
        if (ws->state_flags & ZL_STATE_CLOSE_REQ) reason |= ZL_WAKE_CLOSE;
        if (wake_in && ws->input_queued) reason |= ZL_WAKE_INPUT;
        if (wake_au && any_audio_ready_locked(now)) reason |= ZL_WAKE_AUDIO;
        if (now >= a1 || reason == 0) reason |= ZL_WAKE_DEADLINE;
        LeaveCriticalSection(&g_lock);
        return (int64_t)reason;
    }
    case 45: /* host_dialog_open(win_h, filter_ptr, filter_len) */
    case 46: { /* host_dialog_save(win_h, filter_ptr, filter_len) */
        EnterCriticalSection(&g_lock);
        ZLHandle *win = resolve_handle(a0, ZL_HTAG_WINDOW);
        ZLWinSlot *ws = win_slot_for_handle_locked(win);
        HWND owner_hwnd = ws ? ws->hwnd : NULL;
        LeaveCriticalSection(&g_lock);
        if (!win || !ws || !g_ui_ctrl_hwnd) return ZL_ERR_EBADF;

        ZLDialogReq req;
        memset(&req, 0, sizeof(req));
        req.owner_hwnd = owner_hwnd;
        req.is_save = (slot == 46);
        SendMessageW(g_ui_ctrl_hwnd, WM_ZL_DIALOG, 0, (LPARAM)(uintptr_t)&req);
        if (!req.accepted || req.path[0] == L'\0') return ZL_ERR_ECANCELED;

        if (slot == 45) {
            HANDLE hf = CreateFileW(req.path, GENERIC_READ, FILE_SHARE_READ, NULL,
                                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf == INVALID_HANDLE_VALUE) return ZL_ERR_EIO;
            EnterCriticalSection(&g_lock);
            ZLHandle *s = NULL;
            int64_t h = alloc_handle(ZL_HTAG_FD, &s);
            if (h < 0) {
                LeaveCriticalSection(&g_lock);
                CloseHandle(hf);
                return h;
            }
            s->hfile = hf;
            LeaveCriticalSection(&g_lock);
            return h;
        } else {
            wchar_t tmp[MAX_PATH];
            int wn = _snwprintf(tmp, MAX_PATH, L"%ls.zltmp.%lu.%u",
                                req.path, (unsigned long)GetCurrentProcessId(), ++g_save_seq);
            if (wn <= 0 || wn >= MAX_PATH) return ZL_ERR_EINVAL;
            HANDLE hf = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf == INVALID_HANDLE_VALUE) return ZL_ERR_EIO;
            EnterCriticalSection(&g_lock);
            ZLHandle *s = NULL;
            int64_t h = alloc_handle(ZL_HTAG_SAVE_FILE, &s);
            if (h < 0) {
                LeaveCriticalSection(&g_lock);
                CloseHandle(hf);
                DeleteFileW(tmp);
                return h;
            }
            s->hfile = hf;
            wcsncpy(s->tmp_path, tmp, MAX_PATH - 1);
            wcsncpy(s->dst_path, req.path, MAX_PATH - 1);
            LeaveCriticalSection(&g_lock);
            return h;
        }
    }
    case 47: { /* host_gpu_init(win_h, desc[32]) */
        if (!g_gpu_enabled) return ZL_ERR_ENOSYS;
        if (!guest_range_readable(a1, ZL_GPU_INIT_DESC_BYTES)) return ZL_ERR_EFAULT;
        uint8_t desc[ZL_GPU_INIT_DESC_BYTES];
        memcpy(desc, (const void *)(uintptr_t)a1, sizeof(desc));
        uint32_t req_mem = zl_gpu_u32le(desc);
        uint32_t flags = zl_gpu_u32le(desc + 4U);
        if (flags != 0U) return ZL_ERR_EINVAL;
        for (size_t ri = 8U; ri < ZL_GPU_INIT_DESC_BYTES; ri += 4U) {
            if (zl_gpu_u32le(desc + ri) != 0U) return ZL_ERR_EINVAL;
        }
        EnterCriticalSection(&g_lock);
        ZLHandle *win = resolve_handle(a0, ZL_HTAG_WINDOW);
        ZLWinSlot *ws = win_slot_for_handle_locked(win);
        if (!win || !ws) {
            LeaveCriticalSection(&g_lock);
            return ZL_ERR_EBADF;
        }
        if (g_gpu_open) {
            LeaveCriticalSection(&g_lock);
            return ZL_ERR_EMFILE;
        }
        uint32_t sw_w = ws->fb_w > 0 ? ws->fb_w : win->win_w;
        uint32_t sw_h = ws->fb_h > 0 ? ws->fb_h : win->win_h;
        int irc = zl_gpu_init(&g_gpu_ctx, sw_w, sw_h, (uint64_t)req_mem, g_gpu_allow_shaders);
        if (irc != ZL_GPU_ERR_OK) {
            LeaveCriticalSection(&g_lock);
            return (int64_t)irc;
        }
        ZLHandle *s = NULL;
        int64_t h = alloc_handle(ZL_HTAG_GPU, &s);
        if (h < 0) {
            zl_gpu_destroy(&g_gpu_ctx);
            LeaveCriticalSection(&g_lock);
            return h;
        }
        g_gpu_open = 1;
        g_gpu_win_slot = win->win_slot;
        LeaveCriticalSection(&g_lock);
        return h;
    }
    case 48: { /* host_gpu_submit(gpu_h, stream, stream_len, out_result[32]) */
        if (!g_gpu_enabled) return ZL_ERR_ENOSYS;
        if (a2 == 0 || a2 > ZL_GPU_MAX_STREAM_BYTES) return ZL_ERR_EINVAL;
        if (!guest_range_readable(a1, a2) || !guest_range_writable(a3, ZL_GPU_SUBMIT_RES_BYTES)) return ZL_ERR_EFAULT;
        EnterCriticalSection(&g_lock);
        if (!resolve_handle(a0, ZL_HTAG_GPU) || !g_gpu_open) {
            LeaveCriticalSection(&g_lock);
            return ZL_ERR_EBADF;
        }
        ZLGpuSubmitResult res;
        memset(&res, 0, sizeof(res));
        int src = zl_gpu_submit(&g_gpu_ctx, (const uint8_t *)(uintptr_t)a1, (size_t)a2, &res);
        if (src != ZL_GPU_ERR_OK) {
            LeaveCriticalSection(&g_lock);
            return (int64_t)src;
        }
        HWND present_hwnd = NULL;
        ZLWinSlot *ws = (g_gpu_win_slot >= 0 && g_gpu_win_slot < (int)ZL_APP_V2_MAX_WINDOWS && g_windows[g_gpu_win_slot].active)
            ? &g_windows[g_gpu_win_slot] : NULL;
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
                ws->stage_stride = g_gpu_ctx.swapchain_w * 4U;
                ws->stage_flags = 0U;
                ws->stage_sid = ++ws->submitted_id;
                present_hwnd = ws->hwnd;
            }
        }
        LeaveCriticalSection(&g_lock);
        if (present_hwnd && g_ui_ctrl_hwnd) {
            PostMessageW(g_ui_ctrl_hwnd, WM_ZL_PRESENT, 0, (LPARAM)(uintptr_t)present_hwnd);
        }
        memcpy((void *)(uintptr_t)a3, &res, sizeof(res));
        return 0;
    }
    case 49: { /* host_gpu_readback(gpu_h, res_id, out_buf, byte_len) */
        if (!g_gpu_enabled) return ZL_ERR_ENOSYS;
        if (a1 > 0xffffffffULL || a3 > ZL_GPU_MAX_STREAM_BYTES) return ZL_ERR_EINVAL;
        if (a3 > 0 && !guest_range_writable(a2, a3)) return ZL_ERR_EFAULT;
        EnterCriticalSection(&g_lock);
        if (!resolve_handle(a0, ZL_HTAG_GPU) || !g_gpu_open) {
            LeaveCriticalSection(&g_lock);
            return ZL_ERR_EBADF;
        }
        int64_t rrc = zl_gpu_readback_range(&g_gpu_ctx, (uint32_t)a1, (uint8_t *)(uintptr_t)a2, (size_t)a3);
        LeaveCriticalSection(&g_lock);
        return rrc;
    }
    case 50: { /* host_gpu_destroy(gpu_h) */
        if (!g_gpu_enabled) return ZL_ERR_ENOSYS;
        EnterCriticalSection(&g_lock);
        ZLHandle *s = resolve_handle(a0, ZL_HTAG_GPU);
        if (!s) {
            LeaveCriticalSection(&g_lock);
            return ZL_ERR_EBADF;
        }
        zl_gpu_destroy(&g_gpu_ctx);
        g_gpu_open = 0;
        g_gpu_win_slot = -1;
        retire_handle_slot(s);
        LeaveCriticalSection(&g_lock);
        return 0;
    }
    default:
        return ZL_ERR_ENOSYS;
    }
}

#if defined(__clang__) || defined(__GNUC__)
/* Audited SysV-guest <-> Win64-host stack-switch trampoline (192 KiB guest <-> 1 MiB host). */
__asm__(
    ".text\n"
    ".globl zl_thunk_common\n"
    "zl_thunk_common:\n"
    "  popq %r11\n"                 /* slot index */
    "  pushq %rbx\n"
    "  pushq %rbp\n"
    "  pushq %r12\n"
    "  pushq %r13\n"
    "  pushq %r14\n"
    "  pushq %r15\n"
    "  movq %rsp, %rbx\n"           /* save guest rsp */
    "  movq g_host_stack_top(%rip), %rsp\n"
    "  andq $-16, %rsp\n"
    "  subq $48, %rsp\n"            /* 32 B Win64 shadow + 8 B 5th arg + 8 B align */
    /* Map SysV guest (rdi=a0, rsi=a1, rdx=a2, rcx=a3) -> Win64 (rcx=slot, rdx=a0, r8=a1, r9=a2, [rsp+32]=a3) */
    "  movq %rcx, 32(%rsp)\n"
    "  movq %rdx, %r9\n"
    "  movq %rsi, %r8\n"
    "  movq %rdi, %rdx\n"
    "  movq %r11, %rcx\n"
    "  cld\n"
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
    /* Win64 args: rcx=core_entry, rdx=ctx, r8=guest_sp, r9d=ftz.
     * Saves Win64 non-volatile GPRs, xmm6..xmm15, and original MXCSR; restores all on normal return. */
    "zl_enter_guest_x64:\n"
    "  pushq %rbx\n"
    "  pushq %rbp\n"
    "  pushq %rdi\n"
    "  pushq %rsi\n"
    "  pushq %r12\n"
    "  pushq %r13\n"
    "  pushq %r14\n"
    "  pushq %r15\n"
    "  subq $168, %rsp\n"           /* 160 B (xmm6..xmm15) + 8 B (saved host MXCSR + guest MXCSR) */
    "  movups %xmm6,   0(%rsp)\n"
    "  movups %xmm7,  16(%rsp)\n"
    "  movups %xmm8,  32(%rsp)\n"
    "  movups %xmm9,  48(%rsp)\n"
    "  movups %xmm10, 64(%rsp)\n"
    "  movups %xmm11, 80(%rsp)\n"
    "  movups %xmm12, 96(%rsp)\n"
    "  movups %xmm13,112(%rsp)\n"
    "  movups %xmm14,128(%rsp)\n"
    "  movups %xmm15,144(%rsp)\n"
    "  stmxcsr 160(%rsp)\n"         /* save caller MXCSR at [rsp+160] */
    "  movl 160(%rsp), %eax\n"
    "  andl $~0x8040, %eax\n"
    "  testl %r9d, %r9d\n"
    "  jz 1f\n"
    "  orl $0x8040, %eax\n"
    "1:\n"
    "  movl %eax, 164(%rsp)\n"
    "  ldmxcsr 164(%rsp)\n"
    "  movq %rsp, g_saved_host_rsp(%rip)\n"
    "  movq %rcx, %rax\n"           /* core_entry */
    "  movq %rdx, %rdi\n"           /* SysV guest arg0 = HostContext* */
    "  movq %r8, %rsp\n"            /* 192 KiB isolated guest stack */
    "  call *%rax\n"                /* safe normal return lands directly below */
    "  movq g_saved_host_rsp(%rip), %rsp\n"
    "  ldmxcsr 160(%rsp)\n"         /* restore caller MXCSR */
    "  movups   0(%rsp), %xmm6\n"
    "  movups  16(%rsp), %xmm7\n"
    "  movups  32(%rsp), %xmm8\n"
    "  movups  48(%rsp), %xmm9\n"
    "  movups  64(%rsp), %xmm10\n"
    "  movups  80(%rsp), %xmm11\n"
    "  movups  96(%rsp), %xmm12\n"
    "  movups 112(%rsp), %xmm13\n"
    "  movups 128(%rsp), %xmm14\n"
    "  movups 144(%rsp), %xmm15\n"
    "  addq $168, %rsp\n"
    "  popq %r15\n"
    "  popq %r14\n"
    "  popq %r13\n"
    "  popq %r12\n"
    "  popq %rsi\n"
    "  popq %rdi\n"
    "  popq %rbp\n"
    "  popq %rbx\n"
    "  ret\n"
);
#endif

extern void zl_thunk_common(void);
extern int zl_enter_guest_x64(void *core_entry, void *ctx, void *guest_sp, uint32_t ftz);

static void emit_x64_thunk(uint8_t *dst, int slot, int enabled) {
    memset(dst, 0xCC, 16);
    if (!enabled) {
        dst[0] = 0x0F; dst[1] = 0x0B; /* ud2 */
        return;
    }
    dst[0] = 0x6A;
    dst[1] = (uint8_t)slot;
    dst[2] = 0x48;
    dst[3] = 0xB8;
    uint64_t target = (uint64_t)(uintptr_t)&zl_thunk_common;
    memcpy(dst + 4, &target, 8);
    dst[12] = 0xFF;
    dst[13] = 0xE0;
}

static void init_win32_hardening(void) {
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (k32) {
        PFN_SetDefaultDllDirectories pDll =
            (PFN_SetDefaultDllDirectories)(void *)GetProcAddress(k32, "SetDefaultDllDirectories");
        if (pDll) pDll(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (u32) {
        PFN_SetProcessDpiAwarenessContext pDpi =
            (PFN_SetProcessDpiAwarenessContext)(void *)GetProcAddress(u32, "SetProcessDpiAwarenessContext");
        if (pDpi) pDpi(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

int main(void) {
    init_win32_hardening();
    InitializeCriticalSection(&g_lock);
    InitializeConditionVariable(&g_wake_cv);
    QueryPerformanceFrequency(&g_qpc_freq);

    /* 1. Fail-closed verification of pinned embedded PE payload ONLY. */
    uint8_t pinned_sha[32];
    for (int i = 0; i < 32; i++) pinned_sha[i] = g_pinned_payload_sha256[i];
    uint64_t pay_len = g_embedded_payload_len;
    if (is_unpinned32(pinned_sha) || pay_len < ZL_PAYLOAD_HDR_SIZE ||
        pay_len > sizeof(g_embedded_payload)) {
        fprintf(stderr, "zlapp: missing or unpinned embedded payload\n");
        return 2;
    }
    uint8_t *pay_buf = (uint8_t *)malloc((size_t)pay_len);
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
    int has_app_v2 = (hdr.flags & ZL_PAYLOAD_FLAG_APP_V2) != 0U;
    uint32_t max_win_cfg = 1U;
    uint32_t max_aud_cfg = 1U;
    int caps_ok = 1;
    if (!has_app_v2) {
        if (hdr.reserved != 0U) caps_ok = 0;
    } else {
        if ((hdr.reserved >> 16) != 0U) caps_ok = 0;
        max_win_cfg = hdr.reserved & 0xffU;
        max_aud_cfg = (hdr.reserved >> 8) & 0xffU;
        if (max_win_cfg < 1U || max_win_cfg > ZL_APP_V2_MAX_WINDOWS ||
            max_aud_cfg < 1U || max_aud_cfg > ZL_APP_V2_MAX_AUDIOS) {
            caps_ok = 0;
        }
    }
    uint32_t hi_allowed = has_gpu ? 0x7ffffU : 0x7fffU;
    if (memcmp(hdr.magic, "ZLAPPV1\0", 8) != 0 || hdr.version != 1U ||
        (hdr.flags & ~ZL_PAYLOAD_FLAGS_ALL) != 0 || (has_gpu_shader && !has_gpu) || !caps_ok ||
        (hdr.slot_mask_hi & ~hi_allowed) != 0 || (hdr.sub_op_mask & ~ZL_SUBOP_ALL) != 0 ||
        hdr.core_len == 0 || hdr.core_len > ZL_CORE_MAX_BYTES ||
        hdr.rodata_len > ZL_RODATA_MAX_BYTES ||
        ZL_PAYLOAD_HDR_SIZE + (uint64_t)hdr.core_len + (uint64_t)hdr.rodata_len != pay_len) {
        free(pay_buf);
        fprintf(stderr, "zlapp: invalid ZLAPPV1 header\n");
        return 2;
    }
    uint8_t body_sha[32];
    sha256_compute(pay_buf + ZL_PAYLOAD_HDR_SIZE, (size_t)(hdr.core_len + hdr.rodata_len), body_sha);
    if (!ct_memeq32(body_sha, hdr.body_sha256)) {
        free(pay_buf);
        fprintf(stderr, "zlapp: ZLAPPV1 body SHA-256 mismatch\n");
        return 2;
    }
    g_slot_mask = ((uint64_t)hdr.slot_mask_hi << 32) | (uint64_t)hdr.slot_mask_lo;
    g_sub_op_mask = hdr.sub_op_mask;
    g_gpu_enabled = has_gpu;
    g_gpu_allow_shaders = has_gpu_shader;
    g_app_abi_version = has_app_v2 ? 2U : 1U;
    g_max_windows = max_win_cfg;
    g_max_audio_streams = max_aud_cfg;

    /* 2. Reserve contiguous fixed `xplat-gui-v1` virtual layout with PAGE_NOACCESS guards. */
    SIZE_T total_span = (SIZE_T)(ZL_PAGE_SIZE + ZL_THUNKS_BYTES + ZL_CORE_MAX_BYTES +
                                 ZL_RODATA_MAX_BYTES + ZL_SCRATCH_BYTES + ZL_PAGE_SIZE);
    uint8_t *arena = (uint8_t *)VirtualAlloc(NULL, total_span, MEM_RESERVE, PAGE_NOACCESS);
    if (!arena) { free(pay_buf); return 3; }

    uint8_t *thunks_va  = arena + ZL_PAGE_SIZE;
    uint8_t *core_va    = thunks_va + ZL_THUNKS_BYTES;
    uint8_t *rodata_va  = core_va + ZL_CORE_MAX_BYTES;
    uint8_t *scratch_va = rodata_va + ZL_RODATA_MAX_BYTES;

    if (!VirtualAlloc(thunks_va, ZL_THUNKS_BYTES, MEM_COMMIT, PAGE_READWRITE) ||
        !VirtualAlloc(core_va, ZL_CORE_MAX_BYTES, MEM_COMMIT, PAGE_READWRITE) ||
        !VirtualAlloc(rodata_va, ZL_RODATA_MAX_BYTES, MEM_COMMIT, PAGE_READWRITE) ||
        !VirtualAlloc(scratch_va, ZL_SCRATCH_BYTES, MEM_COMMIT, PAGE_READWRITE)) {
        free(pay_buf);
        return 3;
    }

    memset(thunks_va, 0xCC, ZL_THUNKS_BYTES);
    for (int s = 0; s < ZL_MAX_SLOTS; s++) {
        emit_x64_thunk(core_va - (size_t)(16 * (s + 1)), s, (int)((g_slot_mask >> s) & 1ULL));
    }
    memcpy(core_va, pay_buf + ZL_PAYLOAD_HDR_SIZE, hdr.core_len);
    if (hdr.rodata_len > 0) {
        memcpy(rodata_va, pay_buf + ZL_PAYLOAD_HDR_SIZE + hdr.core_len, hdr.rodata_len);
    }
    free(pay_buf);

    DWORD old_prot = 0;
    if (!VirtualProtect(thunks_va, ZL_THUNKS_BYTES, PAGE_EXECUTE_READ, &old_prot) ||
        !VirtualProtect(core_va, ZL_CORE_MAX_BYTES, PAGE_EXECUTE_READ, &old_prot) ||
        !VirtualProtect(rodata_va, ZL_RODATA_MAX_BYTES, PAGE_READONLY, &old_prot)) {
        return 3;
    }

    /* 3. Map RO HostContext (4 KiB page with HostAppInfo at +64) + isolated guarded stacks. */
    uint8_t *ctx_page = (uint8_t *)VirtualAlloc(NULL, ZL_PAGE_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    uint8_t *gstack = (uint8_t *)VirtualAlloc(NULL, ZL_PAGE_SIZE + ZL_GUEST_STACK_SIZE + ZL_PAGE_SIZE, MEM_RESERVE, PAGE_NOACCESS);
    uint8_t *hstack = (uint8_t *)VirtualAlloc(NULL, ZL_PAGE_SIZE + ZL_HOST_STACK_SIZE + ZL_PAGE_SIZE, MEM_RESERVE, PAGE_NOACCESS);
    if (!ctx_page || !gstack || !hstack) return 3;
    if (!VirtualAlloc(gstack + ZL_PAGE_SIZE, ZL_GUEST_STACK_SIZE, MEM_COMMIT, PAGE_READWRITE) ||
        !VirtualAlloc(hstack + ZL_PAGE_SIZE, ZL_HOST_STACK_SIZE, MEM_COMMIT, PAGE_READWRITE)) {
        return 3;
    }

    g_rodata_base = (uint64_t)(uintptr_t)rodata_va;
    g_rodata_len = (uint64_t)hdr.rodata_len;
    g_scratch_base = (uint64_t)(uintptr_t)scratch_va;
    g_gstack_base = (uint64_t)(uintptr_t)(gstack + ZL_PAGE_SIZE);
    g_ctx_base = (uint64_t)(uintptr_t)ctx_page;

    /* Exact shared HOST_CONTEXT_LAYOUT (`src/xplat/host-abi.ts`):
     * +0 abi_version (u32), +4 flags (u32; bit 0 = FTZ_ACTIVE), +8 argc, +16 argv,
     * +24 envc, +32 envp, +40 scratch_ptr, +48 scratch_len, +56 reserved (0). */
    uint32_t ftz = (hdr.flags & ZL_PAYLOAD_FLAG_FTZ) ? 1U : 0U;
    uint32_t *ctx32 = (uint32_t *)ctx_page;
    uint64_t *ctx64 = (uint64_t *)ctx_page;
    ctx32[0] = 1U;                              /* +0: abi_version */
    ctx32[1] = ftz;                             /* +4: flags (bit 0 = FTZ_ACTIVE) */
    ctx64[1] = 0ULL;                            /* +8: argc */
    ctx64[2] = 0ULL;                            /* +16: argv_ptr */
    ctx64[3] = 0ULL;                            /* +24: envc */
    ctx64[4] = 0ULL;                            /* +32: envp_ptr */
    ctx64[5] = (uint64_t)(uintptr_t)scratch_va; /* +40: scratch_ptr */
    ctx64[6] = ZL_SCRATCH_BYTES;                /* +48: scratch_len */
    ctx64[7] = 0ULL;                            /* +56: reserved */
    /* HostAppInfo at +64 (shared `app-v1` layout, `native/app-template-macos.m`):
     * +64 app_version, +68 max_windows, +72 max_audios, +80 max_framebuffer_bytes,
     * +88 actual_rodata, +96 actual_code. Bytes +76..+79 stay zero, and +128 is where
     * host-placed argv/env tables begin, never the extension. */
    uint32_t app_ver = g_app_abi_version, max_win = g_max_windows, max_aud = g_max_audio_streams;
    uint64_t max_fb = ZL_MAX_FB_BYTES;
    uint64_t actual_ro = (uint64_t)hdr.rodata_len;
    uint64_t actual_code = (uint64_t)hdr.core_len;
    memcpy(ctx_page + 64, &app_ver, 4);
    memcpy(ctx_page + 68, &max_win, 4);
    memcpy(ctx_page + 72, &max_aud, 4);
    memcpy(ctx_page + 80, &max_fb, 8);
    memcpy(ctx_page + 88, &actual_ro, 8);
    memcpy(ctx_page + 96, &actual_code, 8);
    if (!VirtualProtect(ctx_page, ZL_PAGE_SIZE, PAGE_READONLY, &old_prot)) return 3;

    g_host_stack_top = (uint64_t)(uintptr_t)(hstack + ZL_PAGE_SIZE + ZL_HOST_STACK_SIZE);
    void *guest_sp = (void *)(gstack + ZL_PAGE_SIZE + ZL_GUEST_STACK_SIZE);

    int ret = zl_enter_guest_x64(core_va, ctx_page, guest_sp, ftz);
    if (g_ui_thread) {
        PostThreadMessageW(g_ui_tid, WM_QUIT, 0, 0);
        WaitForSingleObject(g_ui_thread, 2000U);
        CloseHandle(g_ui_thread);
    }
    return ret & 0xff;
}
