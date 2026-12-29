# ssh/is_ident_compat@0.0.0

## x86_64

Return `1` if `len >= 9` and `[buf, buf + 9)` matches the RFC 4253 §5.1 compatibility banner prefix `"SSH-1.99-"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `"SSH-1.99"` (8 bytes)->`0`; `"SSH-1.99-Cisco"`->`1`; `"SSH-2.0-"`->`0`; `"SSH-1.5-"`->`0`.

## arm64

Return `1` if `len >= 9` and `[buf, buf + 9)` matches the RFC 4253 §5.1 compatibility banner prefix `"SSH-1.99-"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `"SSH-1.99"` (8 bytes)->`0`; `"SSH-1.99-Cisco"`->`1`; `"SSH-2.0-"`->`0`; `"SSH-1.5-"`->`0`.
