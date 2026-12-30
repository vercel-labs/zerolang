# mpack/is_fixint@0.0.0

## x86_64

Return `1` if MessagePack format byte `b` (`0..255`) is a positive fixint (`0x00..0x7f`) or negative fixint (`0xe0..0xff`), else `0`.

- ABI: `rdi = b` (`0..255`) -> `rax = valid` (`0 | 1`).
- Edge cases: `0x00`, `0x7f`, `0xe0`, `0xff` -> `1`; `0x80`, `0xc0`, `0xdf` -> `0`.

## arm64

Return `1` if MessagePack format byte `b` (`0..255`) is a positive fixint (`0x00..0x7f`) or negative fixint (`0xe0..0xff`), else `0`.

- ABI: `x0 = b` (`0..255`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `0x00`, `0x7f`, `0xe0`, `0xff` -> `1`; `0x80`, `0xc0`, `0xdf` -> `0`.

## wasm32

Return `1` if `b` is a positive (`0x00..0x7f`) or negative (`0xe0..0xff`) fixint, else `0`.

- ABI: `(b: i32) -> valid: i32`.
