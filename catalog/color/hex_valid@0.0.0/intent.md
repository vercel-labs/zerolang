# color/hex_valid@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` is a valid CSS Color Level 4 §5.2 hex color notation (`#RGB`, `#RGBA`, `#RRGGBB`, or `#RRGGBBAA`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `"#f0a"`, `"#f0a8"`, `"#1a2b3c"`, `"#1A2B3CFF"` -> `1`; `"#12"`, `"#12345"`, `"#1234567"`, `"1a2b3c"`, `"#123g56"`, `""` -> `0`.

## arm64

Return `1` if `[buf, buf + len)` is a valid CSS Color Level 4 §5.2 hex color notation (`#RGB`, `#RGBA`, `#RRGGBB`, or `#RRGGBBAA`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `"#f0a"`, `"#f0a8"`, `"#1a2b3c"`, `"#1A2B3CFF"` -> `1`; `"#12"`, `"#12345"`, `"#1234567"`, `"1a2b3c"`, `"#123g56"`, `""` -> `0`.
