# http/header_val_valid@0.0.0

## x86_64

Return `1` if every byte in `[buf, buf + len)` is a valid RFC 9110 §5.5 HTTP header field-value byte (HTAB `0x09`, SP `0x20`, VCHAR `0x21..0x7E`, or `obs-text` `0x80..0xFF`), rejecting CR, LF, NUL, other C0 controls, and DEL `0x7F` to prevent header injection.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `""` -> `1`; `"text/html; charset=utf-8"` -> `1`; HTAB and `obs-text` -> `1`; CR, LF, NUL, DEL -> `0`.

## arm64

Return `1` if every byte in `[buf, buf + len)` is a valid RFC 9110 §5.5 HTTP header field-value byte (HTAB `0x09`, SP `0x20`, VCHAR `0x21..0x7E`, or `obs-text` `0x80..0xFF`), rejecting CR, LF, NUL, other C0 controls, and DEL `0x7F` to prevent header injection.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `""` -> `1`; `"text/html; charset=utf-8"` -> `1`; HTAB and `obs-text` -> `1`; CR, LF, NUL, DEL -> `0`.
