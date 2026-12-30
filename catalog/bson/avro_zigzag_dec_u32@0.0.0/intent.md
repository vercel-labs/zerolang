# bson/avro_zigzag_dec_u32@0.0.0

## x86_64

Apache Avro / Protobuf 32-bit ZigZag decode: `((z >>u 1) ^ -(z & 1)) mod 2^32`.

- ABI: `rdi = z` (`u32`) -> `rax = n` (`u32` two's-complement `i32`).

## arm64

- ABI: `x0 = z` -> `x0 = n`.

## wasm32

- ABI: `(z: i32) -> n: i32`.
