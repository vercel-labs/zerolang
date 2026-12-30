# coap/opt_ext_extra_bytes@0.0.0

## x86_64

Return the RFC 7252 §3.1 extended byte count for a 4-bit option delta/length nibble `nib` (`0..12`->`0`, `13`->`1`, `14`->`2`, `15`->`-1`).

- ABI: `rdi = nib` (`0..15`) -> `rax = extra` (`-1 | 0..2`).

## arm64

- ABI: `x0 = nib` -> `x0 = extra`.

## wasm32

- ABI: `(nib: i32) -> extra: i32`.
