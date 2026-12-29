# cli/long_flag_name_len@0.0.0

## x86_64

Measure the valid flag name length (`^[A-Za-z][A-Za-z0-9_-]*`) following a leading `"--"` prefix in `[arg, arg + len)`, stopping at `'='` or end-of-slice, or return `-1` if malformed.

- ABI: `rdi = arg` (readable, span `rsi`), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = name_len` (`-1` or `1..len-2`).
- Edge cases: `"--verbose"` -> `7`; `"--port=8080"` -> `4`; `"--max-retries=3"` -> `11`; `"--a"` -> `1`; `"--"` -> `-1`; `"--=1"` -> `-1`; `"-v"` -> `-1`; `"--1bad"` -> `-1`; `"--a.b=1"` -> `-1`.

## arm64

Measure the valid flag name length (`^[A-Za-z][A-Za-z0-9_-]*`) following a leading `"--"` prefix in `[arg, arg + len)`, stopping at `'='` or end-of-slice, or return `-1` if malformed.

- ABI: `x0 = arg` (readable, span `x1`), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = name_len` (`-1` or `1..len-2`).
- Edge cases: `"--verbose"` -> `7`; `"--port=8080"` -> `4`; `"--max-retries=3"` -> `11`; `"--a"` -> `1`; `"--"` -> `-1`; `"--=1"` -> `-1`; `"-v"` -> `-1`; `"--1bad"` -> `-1`; `"--a.b=1"` -> `-1`.
