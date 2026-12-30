# mpack/ext_header_len@0.0.0

## x86_64

Return the total header byte length (format + length field + 1-byte ext type, excluding payload) for MessagePack extension formats: `2` (`0xd4..0xd8`), `3` (`0xc7`), `4` (`0xc8`), `6` (`0xc9`), else `0`.

- ABI: `rdi = b` (`0..255`) -> `rax = hlen` (`0..6`).

## arm64

- ABI: `x0 = b` -> `x0 = hlen`.

## wasm32

- ABI: `(b: i32) -> hlen: i32`.
