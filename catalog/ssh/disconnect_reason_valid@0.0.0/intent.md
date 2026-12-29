# ssh/disconnect_reason_valid@0.0.0

## x86_64

Return `1` if `code` (`u32`) is a standard RFC 4253 §11.1 `SSH_DISCONNECT_*` reason code (`1..15`), else `0`.

- ABI: `rdi = code` (`u32`) -> `rax = valid` (`0 | 1`).
- Edge cases: `0`->`0`; `1`, `11` (`BY_APPLICATION`), `15` -> `1`; `16`, `0xffffffff` -> `0`.

## arm64

Return `1` if `code` (`u32`) is a standard RFC 4253 §11.1 `SSH_DISCONNECT_*` reason code (`1..15`), else `0`.

- ABI: `x0 = code` (`u32`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `0`->`0`; `1`, `11` (`BY_APPLICATION`), `15` -> `1`; `16`, `0xffffffff` -> `0`.
