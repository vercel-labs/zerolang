# sqlite/btree_page_kind@0.0.0

## x86_64

Classify an SQLite 3 §1.6 B-tree page type byte (`0..255`): `1`=interior index (`0x02`), `2`=interior table (`0x05`), `3`=leaf index (`0x0a`), `4`=leaf table (`0x0d`), else `0`.

- ABI: `rdi = pt` (`0..255`) -> `rax = kind` (`0..4`).
- Edge cases: `0x02`->`1`, `0x05`->`2`, `0x0a`->`3`, `0x0d`->`4`; `0x00`, `0x01`, `0xff` -> `0`.

## arm64

Classify an SQLite 3 §1.6 B-tree page type byte (`0..255`): `1`=interior index (`0x02`), `2`=interior table (`0x05`), `3`=leaf index (`0x0a`), `4`=leaf table (`0x0d`), else `0`.

- ABI: `x0 = pt` (`0..255`) -> `x0 = kind` (`0..4`).
- Edge cases: `0x02`->`1`, `0x05`->`2`, `0x0a`->`3`, `0x0d`->`4`; `0x00`, `0x01`, `0xff` -> `0`.
