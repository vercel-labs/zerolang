# h2/setting_id_valid@0.0.0

Return `1` if `id` (`0..65535`) is a core RFC 9113 §6.5.2 HTTP/2 SETTINGS identifier (`1..6`), else `0`.

- ABI: `rdi = id` (`0..65535`) -> `rax = valid` (`0 | 1`).
- Edge cases: `1..6` -> `1`; `0`, `7`, `65535` -> `0`.
