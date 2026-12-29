# h2/setting_id_valid@0.0.0

## x86_64

Return `1` if `id` (`0..65535`) is a core RFC 9113 §6.5.2 HTTP/2 SETTINGS identifier (`1..6`), else `0`.

- ABI: `rdi = id` (`0..65535`) -> `rax = valid` (`0 | 1`).
- Edge cases: `1..6` -> `1`; `0`, `7`, `65535` -> `0`.

## arm64

Return `1` if `id` (`0..65535`) is a core RFC 9113 §6.5.2 HTTP/2 SETTINGS identifier (`1..6`), else `0`.

- ABI: `x0 = id` (`0..65535`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `1..6` -> `1`; `0`, `7`, `65535` -> `0`.
