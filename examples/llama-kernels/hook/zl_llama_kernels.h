#pragma once
#if defined(__has_include)
#  if __has_include("zl_llama_kernel_dir.h")
#    include "zl_llama_kernel_dir.h"
#  endif
#endif
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

// Zero-overhead 16-row repacked Q4_0 block (288 B == 16 * 18 B).
typedef struct {
    uint16_t d[16];     // FP16 scales for 16 output rows
    uint8_t  qs[256];   // 4 x 64-byte ZMM chunks of unsigned 4-bit nibbles
} zl_block_q4_0x16_u4_t;

// Zero-overhead 16-row repacked Q8_0 block (544 B == 16 * 34 B).
// Weights are stored with ^0x80 (+128) bias at load time to avoid runtime sign flips.
typedef struct {
    uint16_t d[16];       // FP16 scales for 16 output rows
    uint8_t  qs_u8[512];  // 8 x 64-byte ZMM chunks of unsigned (w ^ 0x80) bytes
} zl_block_q8_0x16_u8_t;

// 40-byte canonical Q8_0 activation block (shared by Q4_0 with -8*sum_y and Q8_0 with -128*sum_y).
typedef struct {
    int32_t y32[8];
    float   dy;
    int32_t bias_sum_y;
} zl_act_q8_0_40_t;

#ifdef __cplusplus
static_assert(sizeof(zl_block_q4_0x16_u4_t) == 288, "zl_block_q4_0x16_u4_t == 288");
static_assert(sizeof(zl_block_q8_0x16_u8_t) == 544, "zl_block_q8_0x16_u8_t == 544");
static_assert(sizeof(zl_act_q8_0_40_t) == 40, "zl_act_q8_0_40_t == 40");
#endif

typedef void (*zl_gemv_q4_0_repack16x2_fn)(
    const zl_block_q4_0x16_u4_t * W0,
    const zl_block_q4_0x16_u4_t * W1,
    const zl_act_q8_0_40_t * act,
    float * out0,
    float * out1,
    uint64_t nb);

typedef void (*zl_gemv_q8_0_repack16x2_fn)(
    const zl_block_q8_0x16_u8_t * W0,
    const zl_block_q8_0x16_u8_t * W1,
    const zl_act_q8_0_40_t * act,
    float * out0,
    float * out1,
    uint64_t nb);

#ifdef __cplusplus
}
#endif

static const uint8_t ZL_Q4_0_EXPECTED_SHA256[32] = {
    0x9b, 0xbb, 0x15, 0x0f, 0xff, 0x45, 0x8f, 0xbf,
    0x01, 0x28, 0x99, 0x9b, 0xc3, 0x98, 0xb7, 0xe3,
    0x6e, 0xfb, 0x3c, 0x11, 0x6b, 0xf6, 0x19, 0x2a,
    0xc0, 0x6f, 0x5d, 0xd8, 0x89, 0x14, 0x82, 0xf2
};

static const uint8_t ZL_Q8_0_EXPECTED_SHA256[32] = {
    0x22, 0x32, 0x6e, 0xd0, 0xa2, 0x63, 0x88, 0x6b,
    0xbf, 0xbc, 0xc4, 0xfa, 0xf7, 0x37, 0xc6, 0x7a,
    0xfb, 0xec, 0x74, 0x68, 0x38, 0x61, 0x51, 0x4a,
    0x14, 0xe4, 0xf6, 0xda, 0x53, 0x8f, 0x78, 0xc8
};

static inline uint32_t zl_rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }

static void zl_sha256(const uint8_t * data, size_t len, uint8_t out[32]) {
    static const uint32_t K[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t H[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    size_t padded = ((len + 9u + 63u) / 64u) * 64u;
    uint8_t * buf = (uint8_t *)calloc(1, padded);
    if (!buf) abort();
    memcpy(buf, data, len);
    buf[len] = 0x80u;
    uint64_t bitlen = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; ++i) buf[padded - 1u - (size_t)i] = (uint8_t)(bitlen >> (8 * i));

    for (size_t off = 0; off < padded; off += 64u) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = ((uint32_t)buf[off + (size_t)i * 4u + 0u] << 24) |
                   ((uint32_t)buf[off + (size_t)i * 4u + 1u] << 16) |
                   ((uint32_t)buf[off + (size_t)i * 4u + 2u] <<  8) |
                   ((uint32_t)buf[off + (size_t)i * 4u + 3u]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = zl_rotr32(w[i - 15], 7) ^ zl_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = zl_rotr32(w[i - 2], 17) ^ zl_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = zl_rotr32(e, 6) ^ zl_rotr32(e, 11) ^ zl_rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = h + S1 + ch + K[i] + w[i];
            uint32_t S0 = zl_rotr32(a, 2) ^ zl_rotr32(a, 13) ^ zl_rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        H[0] += a; H[1] += b; H[2] += c; H[3] += d;
        H[4] += e; H[5] += f; H[6] += g; H[7] += h;
    }
    free(buf);
    for (int i = 0; i < 8; ++i) {
        out[i * 4 + 0] = (uint8_t)(H[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(H[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(H[i] >>  8);
        out[i * 4 + 3] = (uint8_t)(H[i] >>  0);
    }
}

static inline int zl_hex_nibble(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

static size_t zl_parse_hex_file(const char * path, uint8_t * dst, size_t max_bytes) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "FATAL: cannot open verified kernel hex file: %s\n", path);
        abort();
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 65536) {
        fprintf(stderr, "FATAL: kernel hex file must be a regular file <= 64 KiB: %s\n", path);
        close(fd);
        abort();
    }
    FILE * f = fdopen(fd, "rb");
    if (!f) {
        close(fd);
        abort();
    }
    size_t count = 0;
    char line[4096];
    while (fgets(line, sizeof(line), f)) {
        char * semi = strchr(line, ';');
        if (semi) *semi = '\0';
        char * p = line;
        // Skip optional leading offset ruler (`0000: ...`)
        char * colon = strchr(p, ':');
        if (colon) {
            int only_hex_ws = 1;
            for (char * q = p; q < colon; ++q) {
                if (*q != ' ' && *q != '\t' && zl_hex_nibble(*q) < 0) { only_hex_ws = 0; break; }
            }
            if (only_hex_ws) p = colon + 1;
        }
        while (*p) {
            while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
            if (!*p) break;
            int hi = zl_hex_nibble(p[0]);
            int lo = p[1] ? zl_hex_nibble(p[1]) : -1;
            if (hi < 0 || lo < 0 || count >= max_bytes) {
                fprintf(stderr, "FATAL: invalid hex byte in %s\n", path);
                fclose(f);
                abort();
            }
            dst[count++] = (uint8_t)((hi << 4) | lo);
            p += 2;
        }
    }
    fclose(f);
    return count;
}

static void * zl_load_verified_hex_wx(
    const char * env_name,
    const char * default_filename,
    size_t expected_len,
    const uint8_t expected_sha256[32])
{
    char path_buf[4096];
    const char * path = getenv(env_name);
    if (!path || !path[0]) {
        int n = 0;
#ifdef ZL_DEFAULT_KERNEL_DIR
        n = snprintf(path_buf, sizeof(path_buf), "%s/%s", ZL_DEFAULT_KERNEL_DIR, default_filename);
#else
        n = snprintf(path_buf, sizeof(path_buf), "examples/llama-kernels/kernels/%s", default_filename);
#endif
        if (n <= 0 || (size_t)n >= sizeof(path_buf)) {
            fprintf(stderr, "FATAL: kernel path exceeds buffer size\n");
            abort();
        }
        path = path_buf;
    }

    uint8_t raw[4096];
    size_t got = zl_parse_hex_file(path, raw, sizeof(raw));
    if (got != expected_len) {
        fprintf(stderr, "FATAL: %s decoded to %zu bytes, expected %zu\n", path, got, expected_len);
        abort();
    }
    uint8_t digest[32];
    zl_sha256(raw, got, digest);
    if (memcmp(digest, expected_sha256, 32) != 0) {
        fprintf(stderr, "FATAL: SHA-256 mismatch loading verified kernel %s\n", path);
        abort();
    }

    long ps = sysconf(_SC_PAGESIZE);
    size_t map_len = (size_t)(ps > 0 ? ps : 4096);
    while (map_len < got) map_len *= 2u;

    void * page = mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        fprintf(stderr, "FATAL: mmap failed for %s\n", path);
        abort();
    }
    memcpy(page, raw, got);
    if (mprotect(page, map_len, PROT_READ | PROT_EXEC) != 0) {
        fprintf(stderr, "FATAL: mprotect(RX) failed for %s\n", path);
        abort();
    }
    return page;
}
