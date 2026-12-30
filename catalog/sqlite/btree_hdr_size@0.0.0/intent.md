# sqlite/btree_hdr_size@0.0.0

## x86_64

Return the SQLite 3 §1.6 B-tree page header byte size for page type byte `pt`: `12` for interior pages (`0x02`, `0x05`), `8` for leaf pages (`0x0a`, `0x0d`), else `0`.

- ABI: `rdi = pt` (`0..255`) -> `rax = size` (`0 | 8 | 12`).

## arm64

Same SQLite 3 B-tree page header size lookup.

- ABI: `x0 = pt` (`0..255`) -> `x0 = size` (`0 | 8 | 12`).

## wasm32

Same SQLite 3 B-tree page header size lookup.

- ABI: `export "btree_hdr_size" (pt: i32) -> i32` (`0 | 8 | 12`).
