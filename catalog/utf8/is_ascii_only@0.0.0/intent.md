# utf8/is_ascii_only@0.0.0

## x86_64

Return `1` if every byte in `[buf, buf + len)` is pure 7-bit ASCII (`<= 0x7f`), else `0` (vacuously `1` on empty).

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = is_ascii` (`0 | 1`).
- Edge cases: `""` -> `1`; `"hello\x7f\x00"` -> `1`; `0x80` -> `0`; `"café"` -> `0`.

## arm64

Return `1` if every byte in `[buf, buf + len)` is pure 7-bit ASCII (`<= 0x7f`), else `0` (vacuously `1` on empty).

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = is_ascii` (`0 | 1`).
- Edge cases: `""` -> `1`; `"hello\x7f\x00"` -> `1`; `0x80` -> `0`; `"café"` -> `0`.
