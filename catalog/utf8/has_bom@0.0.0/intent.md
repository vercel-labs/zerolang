# utf8/has_bom@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` begins with the 3-byte UTF-8 Byte Order Mark (`0xEF 0xBB 0xBF`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = has_bom` (`0 | 1`).
- Edge cases: `EF BB BF` -> `1`; `EF BB BF 61` -> `1`; `EF BB` (2 bytes) -> `0`; `EF BB BE` -> `0`; `"abc"` -> `0`; empty -> `0`.

## arm64

Return `1` if `[buf, buf + len)` begins with the 3-byte UTF-8 Byte Order Mark (`0xEF 0xBB 0xBF`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = has_bom` (`0 | 1`).
- Edge cases: `EF BB BF` -> `1`; `EF BB BF 61` -> `1`; `EF BB` (2 bytes) -> `0`; `EF BB BE` -> `0`; `"abc"` -> `0`; empty -> `0`.
