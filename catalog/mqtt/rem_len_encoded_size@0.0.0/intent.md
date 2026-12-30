# mqtt/rem_len_encoded_size@0.0.0

## x86_64

Return the minimal MQTT v5.0 §1.5.5 Variable Byte Integer encoded length (`1..4`) for `val`, or `0` if `val > 268435455`.

- ABI: `rdi = val` (`u32`) -> `rax = nbytes` (`0..4`).

## arm64

- ABI: `x0 = val` -> `x0 = nbytes`.

## wasm32

- ABI: `(val: i32) -> nbytes: i32`.
