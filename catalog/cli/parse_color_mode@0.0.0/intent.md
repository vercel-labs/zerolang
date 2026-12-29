# cli/parse_color_mode@0.0.0

## x86_64

Parse a CLI `--color` mode value `[arg, arg + len)` case-insensitively: `0` for `"never"`, `1` for `"auto"`, `2` for `"always"`, or `-1` otherwise.

- ABI: `rdi = arg` (readable, span `rsi`), `rsi = len` -> `rax = mode` (`-1..2`).
- Edge cases: `"never"`/`"NEVER"` -> `0`; `"auto"`/`"Auto"` -> `1`; `"always"`/`"ALWAYS"` -> `2`; `""`, `"aut"`, `"never1"`, `"alwayz"` -> `-1`.

## arm64

Parse a CLI `--color` mode value `[arg, arg + len)` case-insensitively: `0` for `"never"`, `1` for `"auto"`, `2` for `"always"`, or `-1` otherwise.

- ABI: `x0 = arg` (readable, span `x1`), `x1 = len` -> `x0 = mode` (`-1..2`).
- Edge cases: `"never"`/`"NEVER"` -> `0`; `"auto"`/`"Auto"` -> `1`; `"always"`/`"ALWAYS"` -> `2`; `""`, `"aut"`, `"never1"`, `"alwayz"` -> `-1`.
