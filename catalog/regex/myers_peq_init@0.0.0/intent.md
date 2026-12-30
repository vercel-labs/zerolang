# regex/myers_peq_init@0.0.0

## x86_64

Build the 256-entry 64-bit pattern-equality bitmask table `peq_out[0..256)` (`2048` bytes, little-endian `u64`) for Myers's (1999) bit-parallel approximate string search from `[pat, pat + pat_len)`. For each `i` in `0..pat_len-1`, sets bit `i` in `peq_out[pat[i]]`. Returns `0` on success, or `-1` if `pat_len == 0` or `pat_len > 64`.

- ABI: `rdi = pat` (read, span `rsi`), `rsi = pat_len` (`1..64`), `rdx = peq_out` (write, 2048 bytes, align 8) -> `rax = status` (`0 | -1`).

## arm64

Build the 256×u64 Myers pattern-equality bitmask table (`2048` bytes) from `[pat, pat + pat_len)`.

- ABI: `x0 = pat` (read, span `x1`), `x1 = pat_len` (`1..64`), `x2 = peq_out` (write, 2048 bytes, align 8) -> `x0 = status` (`0 | -1`).

## wasm32

Build the 256×u64 Myers pattern-equality bitmask table (`2048` bytes) from `[pat, pat + pat_len)`.

- ABI: `(pat: i32, pat_len: i32, peq_out: i32) -> status: i32` (`0 | -1`).
