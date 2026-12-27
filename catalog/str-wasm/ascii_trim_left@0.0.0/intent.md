# str-wasm/ascii_trim_left

Return the 0-based byte offset of the first non-ASCII-whitespace byte (`' '` `0x20` and `0x09..0x0D`) in `[buf, buf + len)`, or `len` if all bytes are ASCII whitespace.

- ABI: `(i32 buf, i32 len) -> i32 offset` (WebAssembly32 linear memory).
