# cbor/tag_is_standard@0.0.0

## x86_64

Return `1` if `tag` (`u64`) is an RFC 8949 Table 3 standard CBOR tag (`0..5`, `21..24`, `32..34`, `36`, `55799`), else `0`.

- ABI: `rdi = tag` (`u64`) -> `rax = is_std` (`0 | 1`).

## arm64

- ABI: `x0 = tag` -> `x0 = is_std`.

## wasm32

- ABI: `(tag: i64) -> is_std: i32`.
