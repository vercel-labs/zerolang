# sqlite-arm64/encoding_kind@0.0.0

Classify an SQLite 3 §1.3.18 text encoding field (`u32`): `1`=UTF-8, `2`=UTF-16le, `3`=UTF-16be, else `0`.

- ABI: `x0 = enc` (`u32`) -> `x0 = kind` (`0..3`).
- Edge cases: `0`->`0`; `1..3`->`1..3`; `4`, `0xffffffff`->`0`.
