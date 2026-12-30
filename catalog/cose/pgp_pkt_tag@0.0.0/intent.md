# cose/pgp_pkt_tag@0.0.0

## x86_64

Extract the RFC 4880 §4.2 OpenPGP packet tag from header byte `b0` (`0` if `b0 < 0x80`, `b0 & 63` for new format `b0 >= 0xc0`, `(b0 >> 2) & 15` for old format `0x80..0xbf`).

- ABI: `rdi = b0` (`0..255`) -> `rax = tag` (`0..63`).

## arm64

- ABI: `x0 = b0` -> `x0 = tag`.

## wasm32

- ABI: `(b0: i32) -> tag: i32`.
