# coap/opt_ext_encoded_size@0.0.0

## x86_64

Return RFC 7252 §3.1 extended byte count required to encode an option delta or length `val` (`0..12`->`0`, `13..268`->`1`, `269..65804`->`2`, `>65804`->`-1`).

- ABI: `rdi = val` (`u32`) -> `rax = extra` (`-1 | 0..2`).

## arm64

- ABI: `x0 = val` -> `x0 = extra`.

## wasm32

- ABI: `(val: i32) -> extra: i32`.
