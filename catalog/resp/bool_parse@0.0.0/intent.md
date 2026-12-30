# resp/bool_parse@0.0.0

## x86_64

Parse a 4-byte Redis RESP3 boolean frame at `[buf, buf + len)`: return `1` for `"#t\r\n"`, `0` for `"#f\r\n"`, or `-1` if `len < 4` or malformed.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = val` (`-1`, `0`, or `1`).

## arm64

Parse RESP3 boolean `"#t\r\n"` -> `1`, `"#f\r\n"` -> `0`, else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = val` (`-1`, `0`, or `1`).

## wasm32

Parse RESP3 boolean `"#t\r\n"` -> `1`, `"#f\r\n"` -> `0`, else `-1`.
