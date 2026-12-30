# cose/pgp_old_len_bytes@0.0.0

## x86_64

Return RFC 4880 §4.2.1 old-format length-field byte count (`1`, `2`, `4`, or `0` for indeterminate) when `0x84 <= b0 <= 0xbf`, else `-1`.

- ABI: `rdi = b0` (`0..255`) -> `rax = nbytes` (`-1 | 0..4`).

## arm64

- ABI: `x0 = b0` -> `x0 = nbytes`.

## wasm32

- ABI: `(b0: i32) -> nbytes: i32`.
