# bson/avro_zigzag_enc_u32@0.0.0

## x86_64

Apache Avro / Protobuf 32-bit ZigZag encode: `((n << 1) ^ (n >>s 31)) mod 2^32`.

- ABI: `rdi = n` (`u32` two's-complement `i32`) -> `rax = z` (`u32`).

## arm64

- ABI: `x0 = n` -> `x0 = z`.

## wasm32

- ABI: `(n: i32) -> z: i32`.
