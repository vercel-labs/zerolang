# mpack/fixext_payload_len@0.0.0

## x86_64

Return the fixed payload length (`1`, `2`, `4`, `8`, or `16`) for MessagePack `fixext` format bytes (`0xd4..0xd8`), else `-1`.

- ABI: `rdi = b` (`0..255`) -> `rax = plen` (`-1 | 1..16`).

## arm64

- ABI: `x0 = b` -> `x0 = plen`.

## wasm32

- ABI: `(b: i32) -> plen: i32`.
