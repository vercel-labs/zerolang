/*
 * zerolang Linux x86-64 (linux-x86_64) `host-abi-app-v1` host runtime template.
 *
 * Strictly zero third-party dependencies: POSIX/libc only (C11, -Wall -Wextra -Werror).
 * - Executes ONLY an embedded ELF section payload (`.zlapp_payload`) whose SHA-256 matches
 *   the pinned 32-byte `.zlapp_pin` section. No `--payload` external file execution.
 * - Fails closed on reserved/unknown header flags, slot masks (>= 47), sub-op masks, or
 *   non-zero reserved header fields.
 * - Enforces single fixed `xplat-gui-v1` virtual layout with `PROT_NONE` guard pages,
 *   W^X `core` (`PROT_READ|PROT_EXEC`), RO `rodata` at `core + 0x40000`, `scratch` at
 *   `core + 0x140000`, RO `HostContext` (`+4` FTZ_ACTIVE, `+40/+48` scratch, `+64` HostAppInfo),
 *   and 192 KiB isolated guest stack <-> 1 MiB host stack trampoline restoring MXCSR on return.
 * - Validates guest pointer ranges on `host_read`/`host_write`, tracks live `host_mem_alloc`
 *   ranges (`<= 64 MiB`) with overflow-safe `host_mem_free`, enforces 64-bit tagged handle
 *   generation retirement without reuse, checks `audio_ready`/`input_ready` on slot 44 with
 *   canonical shared ABI bits, and checks `fsync` + `close` before atomic save `rename`.
 */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define ZL_PAGE_SIZE         4096ULL
#define ZL_THUNKS_BYTES      4096ULL
#define ZL_CORE_MAX_BYTES    0x40000ULL   /* 256 KiB */
#define ZL_RODATA_MAX_BYTES  0x100000ULL  /* 1 MiB */
#define ZL_SCRATCH_BYTES     0x10000ULL   /* 64 KiB, the length the verifier substitutes for HostContext+48 */
#define ZL_MAX_FB_BYTES      (64ULL * 1024ULL * 1024ULL)
#define ZL_GUEST_STACK_SIZE  (192ULL * 1024ULL)
#define ZL_HOST_STACK_SIZE   (1024ULL * 1024ULL)
#define ZL_MAX_SLOTS         47
#define ZL_ALLOC_CAP         128
#define ZL_ALLOC_BUDGET      (64ULL * 1024ULL * 1024ULL)
#define ZL_IO_MAX_BYTES      (1024ULL * 1024ULL)
#define ZL_HANDLE_CAP        64
#define ZL_HANDLE_MAX_GEN    0xffU
#define ZL_PAYLOAD_HDR_SIZE  72ULL
#define ZL_PAYLOAD_MAX_BYTES (ZL_PAYLOAD_HDR_SIZE + ZL_CORE_MAX_BYTES + ZL_RODATA_MAX_BYTES)
#define ZL_PAYLOAD_FLAG_FTZ  1U
#define ZL_SLOT_MASK_HI_ALL  0x7fffU /* slots 32..46 (15 bits); 47..63 forbidden */
#define ZL_SUB_OP_MASK_ALL   0x0fU   /* bits 0..3 */

/* Shared `app-v1` timer request and wake-reason bitmasks (matching `app-v1.ts` & macOS/Windows). */
#define ZL_TIMER_WAKE_AUDIO  (1U << 0)
#define ZL_TIMER_WAKE_INPUT  (1U << 1)
#define ZL_WAKE_DEADLINE     (1U << 0)
#define ZL_WAKE_AUDIO        (1U << 1)
#define ZL_WAKE_INPUT        (1U << 2)
#define ZL_WAKE_CLOSE        (1U << 3)

#define ZL_HTAG_FD           1U
#define ZL_HTAG_WINDOW       5U
#define ZL_HTAG_AUDIO        6U
#define ZL_HTAG_SAVE_FILE    9U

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
    int fd;
    char tmp_path[512];
    char dst_path[512];
    uint32_t win_w;
    uint32_t win_h;
    uint32_t fb_len;
    uint8_t *fb_pixels;
    uint32_t audio_cap_frames;
    uint32_t audio_queued_frames;
    uint32_t audio_bytes_per_frame;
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
static int g_guest_exit_code = 0;
static uint64_t g_rodata_base = 0;
static uint64_t g_rodata_len = 0;
static uint64_t g_scratch_base = 0;
static uint64_t g_gstack_base = 0;
static ZLAllocRec g_allocs[ZL_ALLOC_CAP];
static uint64_t g_alloc_bytes = 0;
static ZLHandle g_handles[ZL_HANDLE_CAP];
static int g_input_queued = 0;

static int range_within(uint64_t addr, uint64_t len, uint64_t base, uint64_t size) {
    if (base == 0 || size == 0 || addr < base) return 0;
    uint64_t off = addr - base;
    return off <= size && len <= size - off;
}

/* Fail-closed guest-owned buffer validation: prevents host stack/global overwrite or exfiltration. */
static int guest_range_writable(uint64_t addr, uint64_t len) {
    if (len == 0) return 1;
    if (range_within(addr, len, g_scratch_base, ZL_SCRATCH_BYTES)) return 1;
    if (range_within(addr, len, g_gstack_base, ZL_GUEST_STACK_SIZE)) return 1;
    for (int i = 0; i < ZL_ALLOC_CAP; i++) {
        if (g_allocs[i].live && range_within(addr, len, g_allocs[i].base, g_allocs[i].len)) {
            return 1;
        }
    }
    return 0;
}

static int guest_range_readable(uint64_t addr, uint64_t len) {
    if (len == 0) return 1;
    if (guest_range_writable(addr, len)) return 1;
    if (g_rodata_len > 0 && range_within(addr, len, g_rodata_base, g_rodata_len)) return 1;
    return 0;
}

static uint64_t mono_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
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

static void retire_handle_slot(ZLHandle *s) {
    s->used = 0;
    s->tag = 0;
    s->fd = -1;
    s->fb_pixels = NULL;
    s->fb_len = 0;
    memset(s->tmp_path, 0, sizeof(s->tmp_path));
    memset(s->dst_path, 0, sizeof(s->dst_path));
    if (s->gen >= ZL_HANDLE_MAX_GEN) {
        s->retired = 1;
    } else {
        s->gen += 1U;
    }
}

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
        a->audio_queued_frames = (drained >= a->audio_queued_frames)
            ? 0U : (uint32_t)(a->audio_queued_frames - drained);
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

/* ---- Host dispatch (executed on isolated 1 MiB host stack) ---- */
int64_t zl_host_dispatch(uint64_t slot, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    (void)a3;
    if (slot >= ZL_MAX_SLOTS || ((g_slot_mask >> slot) & 1ULL) == 0) {
        _exit(132); /* SIGILL-equivalent refusal for disabled slot */
    }
    switch (slot) {
    case 0: /* host_exit(code) */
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
            if (fs_rc != 0 || cl_rc != 0) {
                unlink(s->tmp_path);
                rc = -(fs_rc != 0 ? fs_err : cl_err);
            } else if (rename(s->tmp_path, s->dst_path) != 0) {
                int rn_err = errno;
                unlink(s->tmp_path);
                rc = -rn_err;
            }
        } else {
            if (close(s->fd) != 0) rc = -errno;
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
        g_allocs[free_i].live = 1;
        g_alloc_bytes += pg_len;
        return (int64_t)(uintptr_t)p;
    }
    case 5: { /* host_mem_free(ptr, len) */
        if (a0 == 0 || a1 == 0 || a1 > ZL_ALLOC_BUDGET) return -EINVAL;
        uint64_t pg_len = (a1 + ZL_PAGE_SIZE - 1ULL) & ~(ZL_PAGE_SIZE - 1ULL);
        for (int i = 0; i < ZL_ALLOC_CAP; i++) {
            if (g_allocs[i].live && g_allocs[i].base == a0) {
                if (pg_len != g_allocs[i].len) return -EINVAL;
                if (munmap((void *)(uintptr_t)g_allocs[i].base, (size_t)g_allocs[i].len) != 0) {
                    return -errno;
                }
                g_alloc_bytes -= g_allocs[i].len;
                g_allocs[i].base = 0;
                g_allocs[i].len = 0;
                g_allocs[i].live = 0;
                return 0;
            }
        }
        return -EINVAL;
    }
    case 6: /* host_clock_ns() */
        return (int64_t)mono_ns();
    case 44: { /* host_timer_wait_until(win_h, deadline_ns, flags) */
        if (a0 != 0 && !resolve_handle(a0, ZL_HTAG_WINDOW)) return -EBADF;
        if ((a2 & ~(uint64_t)(ZL_TIMER_WAKE_AUDIO | ZL_TIMER_WAKE_INPUT)) != 0) return -EINVAL;
        uint64_t now = mono_ns();
        int wake_au = (a2 & ZL_TIMER_WAKE_AUDIO) != 0;
        int wake_in = (a2 & ZL_TIMER_WAKE_INPUT) != 0;
        if (!(wake_in && g_input_queued) && !(wake_au && any_audio_ready(now)) && a1 > now) {
            uint64_t sec = a1 / 1000000000ULL;
            if (sec > (uint64_t)INT64_MAX) return -EINVAL;
            struct timespec ts;
            ts.tv_sec = (time_t)sec;
            ts.tv_nsec = (long)(a1 % 1000000000ULL);
            while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL) == EINTR) {}
        }
        now = mono_ns();
        uint64_t reason = 0;
        if (wake_au && any_audio_ready(now)) reason |= ZL_WAKE_AUDIO;
        if (wake_in && g_input_queued) reason |= ZL_WAKE_INPUT;
        if (now >= a1 || reason == 0) reason |= ZL_WAKE_DEADLINE;
        return (int64_t)reason;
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
    }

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
    if (memcmp(hdr.magic, "ZLAPPV1\0", 8) != 0 ||
        hdr.version != 1U ||
        (hdr.flags & ~ZL_PAYLOAD_FLAG_FTZ) != 0U ||
        (hdr.slot_mask_hi & ~ZL_SLOT_MASK_HI_ALL) != 0U ||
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
    uint8_t *rodata_va  = core_va + ZL_CORE_MAX_BYTES;      /* core + 0x40000 */
    uint8_t *scratch_va = rodata_va + ZL_RODATA_MAX_BYTES;  /* core + 0x140000 */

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
    (void)pack_handle;
    return ret & 0xff;
}
