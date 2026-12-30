# regex/myers_search_dist@0.0.0

## x86_64

Compute the exact minimum Levenshtein edit distance of any substring of `[text, text + text_len)` to the pattern compiled into `peq` (`256 × u64` LE = `2048` bytes from `regex/myers_peq_init`) using Myers's (1999) O(N) bit-parallel algorithm (`1 <= pat_len <= 64`). Returns `0..pat_len`, or `-1` if `pat_len == 0` or `pat_len > 64`.

- ABI: `rdi = peq` (read, 2048 bytes, align 8), `rsi = pat_len` (`1..64`), `rdx = text` (read, span `rcx`), `rcx = text_len` -> `rax = min_dist` (`-1` or `0..pat_len`).

## arm64

Myers (1999) O(N) bit-parallel approximate substring edit distance search.

- ABI: `x0 = peq` (read, 2048 bytes, align 8), `x1 = pat_len` (`1..64`), `x2 = text` (read, span `x3`), `x3 = text_len` -> `x0 = min_dist`.

## wasm32

Myers (1999) O(N) bit-parallel approximate substring edit distance search using native 64-bit bit-vectors.

- ABI: `(peq: i32, pat_len: i32, text: i32, text_len: i32) -> min_dist: i32`.
