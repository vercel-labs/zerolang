# resp/array_len_parse@0.0.0

## x86_64

Parse a Redis RESP array header at `[buf, buf + len)`: return `-1` for null array `"*-1\r\n"`, `0..999999999` for `"*<1..9 digits>\r\n"`, or `-2` if malformed, incomplete, or >9 digits.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = alen` (`-2`, `-1`, or `0..999999999`).

## arm64

Parse a RESP array header at `[buf, buf + len)` -> `-1` (`*-1\r\n`), `0..999999999`, or `-2`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = alen` (`-2`, `-1`, or `0..999999999`).

## wasm32

Parse a RESP array header at `[buf, buf + len)` -> `-1`, `0..999999999`, or `-2`.
