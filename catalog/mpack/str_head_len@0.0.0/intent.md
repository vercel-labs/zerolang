# mpack/str_head_len@0.0.0

## x86_64

Return minimal MessagePack string header byte length (`1`, `2`, `3`, or `5`) for string byte length `len` (`u32`).

- ABI: `rdi = len` (`u32`) -> `rax = hlen` (`1..5`).

## arm64

- ABI: `x0 = len` -> `x0 = hlen`.

## wasm32

- ABI: `(len: i32) -> hlen: i32`.
