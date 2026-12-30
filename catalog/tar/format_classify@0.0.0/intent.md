# tar/format_classify@0.0.0

Classify a 512-byte tar header `[hdr, hdr + len)` into its archive format family:
- `1` = POSIX USTAR (`"ustar\000"` at `257..265`, typeflag not `'x'`/`'g'`)
- `2` = POSIX.1-2001 PAX extended header (`"ustar\000"` and typeflag `'x'` or `'g'` at offset 156)
- `3` = GNU tar (`"ustar  \0"` at `257..265`)
- `4` = V7 old-style tar (`hdr[257..263]` all zero and `hdr[0] != 0`)
- `0` = short (`len < 512`) or unrecognized format

- ABI (x86_64): `rdi = hdr` (readable, span `rsi`), `rsi = len` -> `rax = fmt` (`0..4`).
- ABI (arm64): `x0 = hdr` (readable, span `x1`), `x1 = len` -> `x0 = fmt` (`0..4`).
- ABI (wasm32): `(hdr: i32, len: i32) -> i32` (`0..4`).
