# pem/pem_line_len@0.0.0

## x86_64

Return the byte offset (`0..len`) of the first CR (`0x0d`) or LF (`0x0a`) line terminator in `[buf, buf + len)`, or `len` if no line break occurs.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = line_len` (`0..profile.max_input_bytes`).

## arm64

Return byte offset (`0..len`) of first CR or LF in `[buf, buf + len)`, else `len`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = line_len` (`0..profile.max_input_bytes`).

## wasm32

Return byte offset (`0..len`) of first CR or LF in `[buf, buf + len)`, else `len`.
