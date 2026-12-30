# cbor/head_len@0.0.0

## x86_64

Return the total byte length (`1`, `2`, `3`, `5`, or `9`) of a well-formed RFC 8949 CBOR data item head at `[buf, buf + len)`, or `0` if empty, ill-formed, or truncated.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = hlen` (`0..9`).
- Edge cases: `""`->`0`; `0x17`->`1`; `0x18 0x64`->`2`; `0x18` (truncated)->`0`; `0x19 0x01 0x00`->`3`; `0xfa 00 00 00 00`->`5`; `0xfb` + 8 bytes ->`9`; `0x1c` (reserved)->`0`; `0x1f` (ill-formed indef uint)->`0`; `0x9f`->`1`; `0xff`->`1`.

## arm64

Return the total byte length (`1`, `2`, `3`, `5`, or `9`) of a well-formed RFC 8949 CBOR data item head at `[buf, buf + len)`, or `0` if empty, ill-formed, or truncated.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = hlen` (`0..9`).
- Edge cases: `""`->`0`; `0x17`->`1`; `0x18 0x64`->`2`; `0x18` (truncated)->`0`; `0x19 0x01 0x00`->`3`; `0xfa 00 00 00 00`->`5`; `0xfb` + 8 bytes ->`9`; `0x1c` (reserved)->`0`; `0x1f` (ill-formed indef uint)->`0`; `0x9f`->`1`; `0xff`->`1`.

## wasm32

Return total byte length (`1`, `2`, `3`, `5`, `9`) of well-formed RFC 8949 CBOR head at `buf[0..len-1]`, or `0` if empty, truncated, or ill-formed.

- ABI: `(buf: i32, len: i32) -> hlen: i32`.
