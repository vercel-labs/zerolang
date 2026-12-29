# utf8/first_non_ascii_off@0.0.0

## x86_64

Return the 0-based byte offset of the first non-ASCII byte (`>= 0x80`) in `[buf, buf + len)`, or `-1` if pure ASCII.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = off` (`-1` or `0..len-1`).
- Edge cases: `""` -> `-1`; `"abc"` -> `-1`; `"café"` -> `3`; `"€"` -> `0`; `"ab\x7f\x80"` -> `3`.

## arm64

Return the 0-based byte offset of the first non-ASCII byte (`>= 0x80`) in `[buf, buf + len)`, or `-1` if pure ASCII.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = off` (`-1` or `0..len-1`).
- Edge cases: `""` -> `-1`; `"abc"` -> `-1`; `"café"` -> `3`; `"€"` -> `0`; `"ab\x7f\x80"` -> `3`.
