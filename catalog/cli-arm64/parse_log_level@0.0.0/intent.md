# cli-arm64/parse_log_level@0.0.0

Parse a CLI log-level name `[arg, arg + len)` case-insensitively: `0` (`"debug"`), `1` (`"info"`), `2` (`"warn"`), `3` (`"error"`), `4` (`"fatal"`), or `-1` otherwise.

- ABI: `x0 = arg` (readable, span `x1`), `x1 = len` -> `x0 = level` (`-1..4`).
- Edge cases: `"debug"`/`"DEBUG"` -> `0`; `"info"` -> `1`; `"WARN"` -> `2`; `"Error"` -> `3`; `"fatal"` -> `4`; `""`, `"trace"`, `"warning"`, `"err"` -> `-1`.
