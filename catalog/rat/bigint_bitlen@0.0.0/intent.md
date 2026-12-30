# rat/bigint_bitlen@0.0.0

Return the exact bit length (`0..8 * len`) of an arbitrary-precision little-endian unsigned BigInt `[a, a + len)` (`0` if all bytes are `0x00`, else `8 * msb_idx + floor(log2(a[msb_idx])) + 1`).

- ABI (x86_64): `rdi = a` (read, span `rsi`), `rsi = len` -> `rax = bitlen` (`0..8 * len`).
- ABI (arm64): `x0 = a` (read, span `x1`), `x1 = len` -> `x0 = bitlen` (`0..8 * len`).
- ABI (wasm32): `(a: i32, len: i32) -> i32` (`0..8 * len`).
