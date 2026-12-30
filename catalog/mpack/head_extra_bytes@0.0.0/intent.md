# mpack/head_extra_bytes@0.0.0

## x86_64

Return the number of fixed header argument bytes immediately following MessagePack format byte `b` (`0..255`), or `-1` for reserved `0xc1` (never used).

- ABI: `rdi = b` (`0..255`) -> `rax = extra` (`-1`, `0`, `1`, `2`, `3`, `4`, `5`, `8`).

## arm64

- ABI: `x0 = b` -> `x0 = extra`.

## wasm32

- ABI: `(b: i32) -> extra: i32`.
