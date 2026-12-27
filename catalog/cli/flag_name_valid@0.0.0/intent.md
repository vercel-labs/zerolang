# cli/flag_name_valid@0.0.0

Return `1` if `[name, name + len)` is a valid POSIX/GNU CLI flag name (without leading dashes) matching `^[A-Za-z][A-Za-z0-9_-]*$`, else `0`.

- ABI: `rdi = name` (read-only span, align 1), `rsi = len` (`0..profile.max_input_bytes`) -> `rax`: `1` if valid CLI flag name, else `0`.
- Edge cases: `""` -> `0`; `"v"` -> `1`; `"verbose"` -> `1`; `"max-retries"` -> `1`; `"max_depth2"` -> `1`; `"-foo"` -> `0`; `"_foo"` -> `0`; `"1foo"` -> `0`; `"foo=1"` -> `0`.
