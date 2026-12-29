# cli/env_key_valid@0.0.0

## x86_64

Return `1` if `[key, key + len)` is a valid POSIX environment variable name matching `^[A-Za-z_][A-Za-z0-9_]*$`, else `0`.

- ABI: `rdi = key` (read-only span, align 1), `rsi = len` (`0..profile.max_input_bytes`) -> `rax`: `1` if valid POSIX env key, else `0`.
- Edge cases: `""` -> `0`; `"PATH"` -> `1`; `"_"` -> `1`; `"_foo_123"` -> `1`; `"0ABC"` -> `0`; `"A=B"` -> `0`; `"A-B"` -> `0`; `"["`, `` "`" ``, `"{"`, `"@"` -> `0`.

## arm64

Return `1` if `[key, key + len)` is a valid POSIX environment variable name matching `^[A-Za-z_][A-Za-z0-9_]*$`, else `0`.

- ABI: `x0 = key` (read-only span, align 1), `x1 = len` (`0..profile.max_input_bytes`) -> `x0`: `1` if valid POSIX env key, else `0`.
- Edge cases: `""` -> `0`; `"PATH"` -> `1`; `"_"` -> `1`; `"_foo_123"` -> `1`; `"0ABC"` -> `0`; `"A=B"` -> `0`; `"A-B"` -> `0`; `"["`, `` "`" ``, `"{"`, `"@"` -> `0`.
