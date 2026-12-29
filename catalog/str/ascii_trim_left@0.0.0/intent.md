# str/ascii_trim_left@0.0.0

## x86_64

Return the 0-based byte offset of the first non-ASCII-whitespace byte (`' '` `0x20` and `0x09..0x0D`) in `[buf, buf + len)`, or `len` if all bytes are ASCII whitespace.

- ABI: `rdi = buf`, `rsi = len` -> `rax = offset (0..len)`.

## arm64

Return the 0-based byte offset of the first non-ASCII-whitespace byte (`' '` `0x20` and `0x09..0x0D`) in `[buf, buf + len)`, or `len` if all bytes are ASCII whitespace.

- ABI: `x0 = buf`, `x1 = len` -> `x0 = offset (0..len)`.

## wasm32

Return the 0-based byte offset of the first non-ASCII-whitespace byte (`' '` `0x20` and `0x09..0x0D`) in `[buf, buf + len)`, or `len` if all bytes are ASCII whitespace.

- ABI: `(i32 buf, i32 len) -> i32 offset` (WebAssembly32 linear memory).
