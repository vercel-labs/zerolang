# cbor/arg_encoded_len@0.0.0

## x86_64

Return deterministic RFC 8949 §4.2.1 head byte length (`1`, `2`, `3`, `5`, or `9`) needed to encode unsigned argument `val` (`u64`).

- ABI: `rdi = val` (`u64`) -> `rax = hlen` (`1..9`).

## arm64

- ABI: `x0 = val` -> `x0 = hlen`.

## wasm32

- ABI: `(val: i64) -> hlen: i32`.
