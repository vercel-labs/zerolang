# tar/octal_format@0.0.0

Format an unsigned integer `val` (`u32`, `0..4294967295`) into a fixed-width (`width` in `2..12`) zero-padded NUL-terminated POSIX tar ASCII octal field in `out[0..width)` (`width - 1` octal digits `'0'..'7'` followed by `0x00`). Returns `width` on success, or `-1` (failing closed without writing `out`) if `width < 2`, `width > 12`, `out_len < width`, or `val >= 2^(3*(width - 1))`.

- ABI (x86_64): `rdi = val`, `rsi = out` (writable, span `rdx`), `rdx = out_len`, `rcx = width` -> `rax = written` (`-1` or `2..12`).
- ABI (arm64): `x0 = val`, `x1 = out` (writable, span `x2`), `x2 = out_len`, `x3 = width` -> `x0 = written` (`-1` or `2..12`).
- ABI (wasm32): `(val: i32, out: i32, out_len: i32, width: i32) -> i32` (`-1` or `2..12`).
