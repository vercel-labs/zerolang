# ssh/is_ident_v2@0.0.0

## x86_64

Return `1` if `len >= 8` and `[buf, buf + 8)` matches the RFC 4253 §4.2 SSH-2.0 identification banner prefix `"SSH-2.0-"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `"SSH-2.0"` (7 bytes)->`0`; `"SSH-2.0-OpenSSH_9.6\r\n"`->`1`; `"SSH-1.99-"`->`0`.

## arm64

Return `1` if `len >= 8` and `[buf, buf + 8)` matches the RFC 4253 §4.2 SSH-2.0 identification banner prefix `"SSH-2.0-"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `"SSH-2.0"` (7 bytes)->`0`; `"SSH-2.0-OpenSSH_9.6\r\n"`->`1`; `"SSH-1.99-"`->`0`.
