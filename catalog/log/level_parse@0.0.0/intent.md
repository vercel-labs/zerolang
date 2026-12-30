# log/level_parse@0.0.0

## x86_64

Parse an ASCII case-insensitive structured log level name in `[buf, buf + len)` to canonical numeric severity: `"trace" -> 0`, `"debug" -> 10`, `"info" -> 20`, `"warn"` / `"warning" -> 30`, `"err"` / `"error" -> 40`, `"fatal"` / `"crit" -> 50`, else `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = level` (`-1..50`).

## arm64

Same case-insensitive log level parser.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = level` (`-1..50`).

## wasm32

Same case-insensitive log level parser.

- ABI: `export "level_parse" (buf: i32, len: i32) -> i32` (`-1..50`).
