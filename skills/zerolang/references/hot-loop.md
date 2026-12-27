# Hot-loop replacement from C and Rust hosts

Complete runnable reference in the zerolang repository: `examples/hot-loop` (`hosts/c/adler32.c`, `hosts/rust/adler32.rs`, `bench.py`, `run.sh`).

## Verified input bound and chunking

`zero verify-leaf` statically verifies `0 <= len <= 4096` bytes (`profile.maxInputBytes = 4096`) under default leaf profiles (`zerolang-leaf-v1`, `zerolang-simd-v1`, `zerolang-avx2-v1`, `zerolang-avx512-v1`, `zerolang-leaf-arm64-v1`, `zerolang-neon-arm64-v1`). To keep every host call inside the statically verified domain on multi-megabyte inputs, chunk at `<= 4096` bytes in the host and combine chunk results (for Adler-32, RFC 1950 `adler32_combine`; for associative reductions like sums or counts, add chunk results). For multi-argument or output-buffer signatures, write a `zerolang-contract-v2` file and verify with `--contract contract.json` (see `references/catalog.md`).

## C host (`W^X` loader + AVX2 guard)

Compile with `-O3 -std=c11 -Wall -Wextra` (add `<time.h>` if timing with `clock_gettime`). Pass bytes read from `fn.bin` (via `fopen`/`fread` or an embedded byte array), and call `munmap(mem_out, mapped_out)` on teardown:

```c
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef uint32_t (*leaf_fn)(const uint8_t *buf, size_t len);

static int host_has_avx2(void) {
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    return __builtin_cpu_supports("avx2") != 0;
#else
    return 0;
#endif
}

static leaf_fn load_leaf(const uint8_t *code, size_t len, void **mem_out, size_t *mapped_out) {
    long ps = sysconf(_SC_PAGESIZE);
    size_t page = ps > 0 ? (size_t)ps : 4096u;
    size_t sz = ((len + page - 1u) / page) * page;
    void *mem = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return NULL;
    memcpy(mem, code, len);
    if (mprotect(mem, sz, PROT_READ | PROT_EXEC) != 0) { munmap(mem, sz); return NULL; }
    *mem_out = mem;
    *mapped_out = sz;
    leaf_fn fn;
    memcpy(&fn, &mem, sizeof(fn));
    return fn;
}
```

## Rust host (`W^X` loader + AVX2 guard)

Compiles with bare `rustc -O` (no external crates; Rust 1.82+ `unsafe extern "C"`):

```rust
type LeafFn = extern "C" fn(*const u8, usize) -> u32;

unsafe extern "C" {
    fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: isize) -> *mut u8;
    fn mprotect(addr: *mut u8, len: usize, prot: i32) -> i32;
    fn munmap(addr: *mut u8, len: usize) -> i32;
}
```

Guard with `std::arch::is_x86_feature_detected!("avx2")`, map `PROT_READ | PROT_WRITE` (`1 | 2`) with `MAP_PRIVATE | MAP_ANONYMOUS` (`0x02 | 0x20`), copy packed bytes, call `mprotect` with `PROT_READ | PROT_EXEC` (`1 | 4`), transmute to `LeafFn`, and chunk with `data.chunks(4096)`. Keep the scalar implementation as fallback when AVX2 is absent, and `munmap` in `Drop`.

## Build, diff, and paired benchmark checklist

- Build step: run `zero verify-leaf` + `zero pack` in `Makefile`/`CMakeLists.txt`/`build.rs` into a build dir (never commit `.bin` or compiled binaries); embed bytes with `include_bytes!` or a generated C array if shipping a single binary.
- Diff: compare host vs zerolang across `0, 1, 31, 32, 33, 63, 64, 65, 4095, 4096, 4097` bytes and multi-MiB buffers plus canonical test vectors.
- Benchmark: release flags (`-O3` / `rustc -O`), warm-up iterations, `volatile` sink / `std::hint::black_box`, verify output on every run, A/A control (`host` vs `host`, centered near `1.00×`), 30 randomized interleaved fresh-process pairs, report geometric-mean `N× faster` with 95% CI (never bare ratios).
- Profiling deployed leaves: log `(uintptr_t)mem` once at startup, capture `perf record` + `perf script > samples.txt`, and run `zero profile --file fn.hex --perf-input samples.txt --load-va <hex>`.
