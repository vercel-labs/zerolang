# cli/is_end_of_opts@0.0.0

Return `1` if `[arg, arg + len)` is the exact POSIX end-of-options terminator `"--"` (`len == 2`, `arg[0] == '-'`, `arg[1] == '-'`), else `0`.

- ABI: `rdi = arg` (read-only span, align 1), `rsi = len` (`0..profile.max_input_bytes`) -> `rax`: `1` if `arg == "--"`, else `0`.
- Edge cases: `"--"` -> `1`; `""` -> `0`; `"-"` -> `0`; `"---"` -> `0`; `"--foo"` -> `0`; `"-a"` -> `0`; `"a-"` -> `0`.
