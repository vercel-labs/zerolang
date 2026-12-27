#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define MOD_ADLER 65521u
#define NMAX 5552u
#define ZERO_LEAF_MAX_INPUT 4096u

typedef uint32_t (*adler32_fn)(const uint8_t *buf, size_t len);

static uint32_t adler32_zero_chunked(adler32_fn leaf, const uint8_t *data, size_t len) {
    if (len <= ZERO_LEAF_MAX_INPUT) {
        return leaf(data, len);
    }
    uint32_t s1 = 1u;
    uint32_t s2 = 0u;
    size_t pos = 0;
    while (pos < len) {
        size_t rem = len - pos;
        size_t chunk = rem < ZERO_LEAF_MAX_INPUT ? rem : ZERO_LEAF_MAX_INPUT;
        uint32_t c = leaf(data + pos, chunk);
        uint32_t c1 = c & 0xffffu;
        uint32_t c2 = c >> 16;
        uint64_t sum2 = (uint64_t)s2 + (uint64_t)c2
            + (uint64_t)chunk * ((uint64_t)s1 + MOD_ADLER - 1u);
        s1 = (uint32_t)(((uint64_t)s1 + (uint64_t)c1 + MOD_ADLER - 1u) % MOD_ADLER);
        s2 = (uint32_t)(sum2 % MOD_ADLER);
        pos += chunk;
    }
    return (s2 << 16) | s1;
}

static int host_has_avx2(void) {
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    return __builtin_cpu_supports("avx2") != 0;
#else
    return 0;
#endif
}

static uint32_t adler32_scalar(const uint8_t *data, size_t len) {
    uint32_t s1 = 1u;
    uint32_t s2 = 0u;
    size_t pos = 0;
    while (pos < len) {
        size_t rem = len - pos;
        size_t chunk = rem < NMAX ? rem : NMAX;
        size_t end = pos + chunk;
        while (pos < end) {
            s1 += data[pos];
            s2 += s1;
            pos++;
        }
        s1 %= MOD_ADLER;
        s2 %= MOD_ADLER;
    }
    return (s2 << 16) | s1;
}

static adler32_fn load_zero_leaf(const char *path, size_t *mapped_len) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror("fopen leaf");
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long sz = ftell(f);
    if (sz <= 0 || sz > 65536) {
        fclose(f);
        return NULL;
    }
    rewind(f);
    long ps = sysconf(_SC_PAGESIZE);
    size_t page_unit = ps > 0 ? (size_t)ps : 4096u;
    size_t page_sz = (((size_t)sz + page_unit - 1u) / page_unit) * page_unit;
    void *mem = mmap(NULL, page_sz, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        fclose(f);
        return NULL;
    }
    if (fread(mem, 1, (size_t)sz, f) != (size_t)sz) {
        munmap(mem, page_sz);
        fclose(f);
        return NULL;
    }
    fclose(f);
    if (mprotect(mem, page_sz, PROT_READ | PROT_EXEC) != 0) {
        munmap(mem, page_sz);
        return NULL;
    }
    *mapped_len = page_sz;
    return (adler32_fn)mem;
}

static uint8_t *make_payload(size_t size) {
    uint8_t *buf = (uint8_t *)malloc(size > 0 ? size : 1);
    if (!buf) return NULL;
    uint64_t state = 0x9e3779b97f4a7c15ULL;
    for (size_t i = 0; i < size; i++) {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        buf[i] = (uint8_t)(state >> 56);
    }
    return buf;
}

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static volatile uint32_t g_sink = 0;

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s diff <leaf.bin> | bench <host|zero> <leaf.bin> <size> <iters>\n", argv[0]);
        return 2;
    }
    const char *cmd = argv[1];
    if (strcmp(cmd, "diff") == 0) {
        size_t mapped = 0;
        adler32_fn zfn = host_has_avx2() ? load_zero_leaf(argv[2], &mapped) : adler32_scalar;
        if (!zfn) return 1;
        const uint8_t wiki[] = "Wikipedia";
        uint32_t w_host = adler32_scalar(wiki, 9);
        uint32_t w_zero = adler32_zero_chunked(zfn, wiki, 9);
        if (w_host != 0x11e60398u || w_zero != 0x11e60398u) {
            fprintf(stderr, "Wikipedia mismatch: host=%#x zero=%#x\n", w_host, w_zero);
            if (mapped > 0) munmap((void *)zfn, mapped);
            return 1;
        }
        const size_t sizes[] = {
            0, 1, 9, 31, 32, 33, 63, 64, 65,
            4095, 4096, 4097, 5552, 5553, 65536, 1048576, 4194304
        };
        size_t count = sizeof(sizes) / sizeof(sizes[0]);
        for (size_t i = 0; i < count; i++) {
            uint8_t *buf = make_payload(sizes[i]);
            if (!buf) {
                if (mapped > 0) munmap((void *)zfn, mapped);
                return 1;
            }
            uint32_t h = adler32_scalar(buf, sizes[i]);
            uint32_t z = adler32_zero_chunked(zfn, buf, sizes[i]);
            free(buf);
            if (h != z) {
                fprintf(stderr, "mismatch at size=%zu: host=%#x zero=%#x\n", sizes[i], h, z);
                if (mapped > 0) munmap((void *)zfn, mapped);
                return 1;
            }
        }
        printf("ok %zu\n", count + 1);
        if (mapped > 0) munmap((void *)zfn, mapped);
        return 0;
    }

    if (strcmp(cmd, "bench") == 0 && argc >= 6) {
        const char *mode = argv[2];
        const char *leaf_path = argv[3];
        size_t size = (size_t)strtoull(argv[4], NULL, 10);
        size_t iters = (size_t)strtoull(argv[5], NULL, 10);
        size_t mapped = 0;
        adler32_fn zfn = host_has_avx2() ? load_zero_leaf(leaf_path, &mapped) : adler32_scalar;
        if (!zfn) return 1;
        uint8_t *payload = make_payload(size);
        if (!payload) {
            if (mapped > 0) munmap((void *)zfn, mapped);
            return 1;
        }
        int use_zero = strcmp(mode, "zero") == 0;
        uint32_t warm_acc = 0;
        for (size_t w = 0; w < 4; w++) {
            warm_acc ^= use_zero ? adler32_zero_chunked(zfn, payload, size) : adler32_scalar(payload, size);
        }
        g_sink = warm_acc;
        uint64_t t0 = now_ns();
        uint32_t last = 0;
        for (size_t i = 0; i < iters; i++) {
            last = use_zero ? adler32_zero_chunked(zfn, payload, size) : adler32_scalar(payload, size);
            g_sink = last;
        }
        uint64_t t1 = now_ns();
        printf("%s %u %llu %llu\n", mode, last,
               (unsigned long long)(t1 - t0),
               (unsigned long long)((uint64_t)size * (uint64_t)iters));
        free(payload);
        if (mapped > 0) munmap((void *)zfn, mapped);
        return 0;
    }

    fprintf(stderr, "invalid arguments\n");
    return 2;
}
