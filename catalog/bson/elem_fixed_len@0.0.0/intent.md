# bson/elem_fixed_len@0.0.0

## x86_64

Return the fixed payload byte length for a BSON v1.1 element type tag `t` (`0` for undefined/null/maxkey/minkey, `1` for bool, `4` for int32, `8` for double/datetime/timestamp/int64, `12` for ObjectId, `16` for decimal128), or `-1` for variable-length or invalid types.

- ABI: `rdi = t` (`0..255`) -> `rax = len` (`-1 | 0..16`).

## arm64

- ABI: `x0 = t` -> `x0 = len`.

## wasm32

- ABI: `(t: i32) -> len: i32`.
