# resp/bulk_len_parse@0.0.0

## x86_64

Parse a RESP bulk string header at `[buf, buf + len)`: return `-1` for null bulk `"$-1\r\n"`, `0..999999999` for `"$<1..9 digits>\r\n"`, or `-2` if malformed, incomplete, or >9 digits.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = blen` (`-2`, `-1`, or `0..999999999`).
- Edge cases: `"$-1\r\n"`->`-1`; `"$0\r\n\r\n"`->`0`; `"$5\r\nhello\r\n"`->`5`; `"$999999999\r\n"`->`999999999`; `"$1000000000\r\n"`->`-2`; `"$-2\r\n"`->`-2`; `"$5\n"`->`-2`.

## arm64

Parse a RESP bulk string header at `[buf, buf + len)`: return `-1` for null bulk `"$-1\r\n"`, `0..999999999` for `"$<1..9 digits>\r\n"`, or `-2` if malformed, incomplete, or >9 digits.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = blen` (`-2`, `-1`, or `0..999999999`).
- Edge cases: `"$-1\r\n"`->`-1`; `"$0\r\n\r\n"`->`0`; `"$5\r\nhello\r\n"`->`5`; `"$999999999\r\n"`->`999999999`; `"$1000000000\r\n"`->`-2`; `"$-2\r\n"`->`-2`; `"$5\n"`->`-2`.
