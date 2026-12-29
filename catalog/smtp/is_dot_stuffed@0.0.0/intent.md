# smtp/is_dot_stuffed@0.0.0

## x86_64

Return `1` if `len >= 2` and `[buf, buf + 2)` is `".."` (RFC 5321 §4.5.2 DATA transparency dot-stuffed line), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = stuffed` (`0 | 1`).
- Edge cases: `"."` (1 byte)->`0`; `"..foo"`->`1`; `".\r\n"`->`0`; `"Hello"`->`0`.

## arm64

Return `1` if `len >= 2` and `[buf, buf + 2)` is `".."` (RFC 5321 §4.5.2 DATA transparency dot-stuffed line), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = stuffed` (`0 | 1`).
- Edge cases: `"."` (1 byte)->`0`; `"..foo"`->`1`; `".\r\n"`->`0`; `"Hello"`->`0`.
