# cbor/arg_addl_info@0.0.0

## x86_64

Return deterministic RFC 8949 §4.2.1 5-bit additional info (`0..27`) for unsigned argument `val` (`u64`).

- ABI: `rdi = val` (`u64`) -> `rax = ai` (`0..27`).

## arm64

- ABI: `x0 = val` -> `x0 = ai`.

## wasm32

- ABI: `(val: i64) -> ai: i32`.
