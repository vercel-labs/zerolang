# cose/hdr_label_is_std@0.0.0

## x86_64

Return `1` if `label` is an RFC 9052 §3.1 common COSE header parameter label (`1..6`: alg, crit, content_type, kid, IV, Partial_IV), else `0`.

- ABI: `rdi = label` (`0..255`) -> `rax = result` (`0 | 1`).

## arm64

- ABI: `x0 = label` -> `x0 = result`.

## wasm32

- ABI: `(label: i32) -> result: i32`.
