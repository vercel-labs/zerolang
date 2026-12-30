# cose/pgp_new_len_bytes@0.0.0

## x86_64

Return RFC 4880 §4.2.2 new-format body length octet count for first byte `lb` (`0..191`->`1`, `192..223`->`2`, `224..254`->`0` partial body, `255`->`5`).

- ABI: `rdi = lb` (`0..255`) -> `rax = nbytes` (`0..5`).

## arm64

- ABI: `x0 = lb` -> `x0 = nbytes`.

## wasm32

- ABI: `(lb: i32) -> nbytes: i32`.
