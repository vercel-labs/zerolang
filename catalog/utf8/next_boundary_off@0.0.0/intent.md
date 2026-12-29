# utf8/next_boundary_off@0.0.0

## x86_64

Return the byte offset of the next UTF-8 character boundary after index `0` in `[buf, buf + len)` (`0` if empty, else smallest `i` in `1..len` where `i == len` or `buf[i]` is not a UTF-8 continuation byte `0x80..0xbf`).

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = next_off` (`0..len`).
- Edge cases: `""` -> `0`; `"ab"` -> `1`; `"éa"` (2-byte) -> `2`; `"€x"` (3-byte) -> `3`; `"🚀!"` (4-byte) -> `4`; truncated 2-byte `"\xe2\x82"` -> `2`.

## arm64

Return the byte offset of the next UTF-8 character boundary after index `0` in `[buf, buf + len)` (`0` if empty, else smallest `i` in `1..len` where `i == len` or `buf[i]` is not a UTF-8 continuation byte `0x80..0xbf`).

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = next_off` (`0..len`).
- Edge cases: `""` -> `0`; `"ab"` -> `1`; `"éa"` (2-byte) -> `2`; `"€x"` (3-byte) -> `3`; `"🚀!"` (4-byte) -> `4`; truncated 2-byte `"\xe2\x82"` -> `2`.
