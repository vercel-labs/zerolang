# sqlite/btree_right_child@0.0.0

## x86_64

Read the 32-bit big-endian right-most child page number (`page[8..12]`, 1-based) from an interior SQLite 3 §1.6 B-tree page (`page[0] == 0x02 || page[0] == 0x05`, `len >= 12`). Returns `1..4294967295`, or `-1` if truncated, leaf/invalid page type, or page number `0`.

- ABI: `rdi = page` (readable, span `rsi`), `rsi = len` -> `rax = child_pgno` (`-1` or `1..4294967295`).

## arm64

Same SQLite 3 interior B-tree right-most child page reader.

- ABI: `x0 = page` (readable, span `x1`), `x1 = len` -> `x0 = child_pgno` (`-1` or `1..4294967295`).

## wasm32

Same SQLite 3 interior B-tree right-most child page reader (returns `i64` so full unsigned `u32` range `1..4294967295` is distinct from `-1`).

- ABI: `export "btree_right_child" (page: i32, len: i32) -> i64`.
