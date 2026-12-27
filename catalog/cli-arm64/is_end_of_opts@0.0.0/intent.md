# cli-arm64/is_end_of_opts@0.0.0

Return `1` if `[arg, arg + len)` is the exact POSIX end-of-options terminator `"--"` (`len == 2`, `arg[0] == '-'`, `arg[1] == '-'`), else `0`.

- ABI: `x0 = arg` (read-only span, align 1), `x1 = len` (`0..profile.max_input_bytes`) -> `x0`: `1` if `arg == "--"`, else `0`.
- Edge cases: `"--"` -> `1`; `""` -> `0`; `"-"` -> `0`; `"---"` -> `0`; `"--foo"` -> `0`; `"-a"` -> `0`; `"a-"` -> `0`.
