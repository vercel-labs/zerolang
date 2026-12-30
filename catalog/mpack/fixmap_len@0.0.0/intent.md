# mpack/fixmap_len@0.0.0

## x86_64

Return the inline key-value pair count (`0..15`) if MessagePack format byte `b` (`0..255`) is a `fixmap` (`0x80..0x8f`), else `-1`.

- ABI: `rdi = b` (`0..255`) -> `rax = mlen` (`-1` or `0..15`).
- Edge cases: `0x80` -> `0`; `0x82` -> `2`; `0x8f` -> `15`; `0x7f`, `0x90` -> `-1`.

## arm64

Return the inline key-value pair count (`0..15`) if MessagePack format byte `b` (`0..255`) is a `fixmap` (`0x80..0x8f`), else `-1`.

- ABI: `x0 = b` (`0..255`) -> `x0 = mlen` (`-1` or `0..15`).
- Edge cases: `0x80` -> `0`; `0x82` -> `2`; `0x8f` -> `15`; `0x7f`, `0x90` -> `-1`.

## wasm32

Return inline length (`0..15`) if `b` is in `0x80..0x8f`, else `-1`.

- ABI: `(b: i32) -> mlen: i32`.
