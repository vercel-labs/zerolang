# resp/simple_str_len@0.0.0

## x86_64

Validate a Redis RESP Simple String frame `"+<payload>\r\n"` at `[buf, buf + len)` (rejecting bare `\r` or `\n` inside the payload) and return the payload byte length (`0..len-3`), or `-1` if `len < 3`, missing leading `'+'`, containing bare CR/LF, or missing `"\r\n"`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = slen` (`-1` or `0..len-3`).

## arm64

Validate a RESP Simple String frame `"+<payload>\r\n"` and return payload length, or `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = slen` (`-1` or `0..len-3`).

## wasm32

Validate a RESP Simple String frame `"+<payload>\r\n"` and return payload length, or `-1`.
