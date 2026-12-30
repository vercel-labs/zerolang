# cose/key_op_valid@0.0.0

## x86_64

Return `1` if `op` is a defined RFC 9052 §7.1 COSE `key_ops` value (`1..10`), else `0`.

- ABI: `rdi = op` (`0..255`) -> `rax = result` (`0 | 1`).

## arm64

- ABI: `x0 = op` -> `x0 = result`.

## wasm32

- ABI: `(op: i32) -> result: i32`.
