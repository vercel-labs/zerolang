# mpack/fixarray_len@0.0.0

## x86_64

Return the inline element count (`0..15`) if MessagePack format byte `b` (`0..255`) is a `fixarray` (`0x90..0x9f`), else `-1`.

- ABI: `rdi = b` (`0..255`) -> `rax = alen` (`-1` or `0..15`).
- Edge cases: `0x90` -> `0`; `0x93` -> `3`; `0x9f` -> `15`; `0x8f`, `0xa0` -> `-1`.

## arm64

Return the inline element count (`0..15`) if MessagePack format byte `b` (`0..255`) is a `fixarray` (`0x90..0x9f`), else `-1`.

- ABI: `x0 = b` (`0..255`) -> `x0 = alen` (`-1` or `0..15`).
- Edge cases: `0x90` -> `0`; `0x93` -> `3`; `0x9f` -> `15`; `0x8f`, `0xa0` -> `-1`.

## wasm32

Return inline length (`0..15`) if `b` is in `0x90..0x9f`, else `-1`.

- ABI: `(b: i32) -> alen: i32`.
