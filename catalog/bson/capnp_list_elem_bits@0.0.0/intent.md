# bson/capnp_list_elem_bits@0.0.0

## x86_64

Map a 3-bit Cap'n Proto list pointer element-size code (`0..7`) to its element bit width (`0, 1, 8, 16, 32, 64, 64`), or `-1` for code `7` (inline composite).

- ABI: `rdi = code` (`0..7`) -> `rax = bits` (`-1 | 0..64`).

## arm64

- ABI: `x0 = code` -> `x0 = bits`.

## wasm32

- ABI: `(code: i32) -> bits: i32`.
