# resp/int_parse_u32@0.0.0

## x86_64

Parse a non-negative Redis RESP integer frame `":<1..9 digits>\r\n"` at `[buf, buf + len)`: return `0..999999999`, or `-1` if `len < 4`, missing leading `':'`, non-digit, >9 digits, or missing `"\r\n"`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = val` (`-1` or `0..999999999`).

## arm64

Parse a non-negative RESP integer frame `":<1..9 digits>\r\n"` -> `0..999999999`, or `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = val` (`-1` or `0..999999999`).

## wasm32

Parse a non-negative RESP integer frame `":<1..9 digits>\r\n"` -> `0..999999999`, or `-1`.
