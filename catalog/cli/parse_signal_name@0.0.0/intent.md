# cli/parse_signal_name@0.0.0

## x86_64

Parse a core POSIX signal name `[arg, arg + len)` case-insensitively with optional `"SIG"` prefix (`HUP`->`1`, `INT`->`2`, `KILL`->`9`, `TERM`->`15`), or return `-1` if unknown.

- ABI: `rdi = arg` (readable, span `rsi`), `rsi = len` -> `rax = signum` (`-1`, `1`, `2`, `9`, or `15`).
- Edge cases: `"HUP"`/`"sighup"` -> `1`; `"INT"`/`"SigInt"` -> `2`; `"KILL"`/`"SIGKILL"` -> `9`; `"TERM"`/`"sigterm"` -> `15`; `""`, `"SIG"`, `"SIGABRT"`, `"TERMX"` -> `-1`.

## arm64

Parse a core POSIX signal name `[arg, arg + len)` case-insensitively with optional `"SIG"` prefix (`HUP`->`1`, `INT`->`2`, `KILL`->`9`, `TERM`->`15`), or return `-1` if unknown.

- ABI: `x0 = arg` (readable, span `x1`), `x1 = len` -> `x0 = signum` (`-1`, `1`, `2`, `9`, or `15`).
- Edge cases: `"HUP"`/`"sighup"` -> `1`; `"INT"`/`"SigInt"` -> `2`; `"KILL"`/`"SIGKILL"` -> `9`; `"TERM"`/`"sigterm"` -> `15`; `""`, `"SIG"`, `"SIGABRT"`, `"TERMX"` -> `-1`.
