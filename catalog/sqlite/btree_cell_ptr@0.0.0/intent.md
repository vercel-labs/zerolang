# sqlite/btree_cell_ptr@0.0.0

## x86_64

Read and validate the `idx`-th 16-bit big-endian cell offset from an SQLite 3 §1.6 B-tree page `[page, page + len)`. Checks valid page type (`0x02`, `0x05`, `0x0a`, `0x0d`), `len >= hdr_size`, `idx < cell_count`, `arr_end = hdr_size + 2 * cell_count <= len`, and `arr_end <= cell_off < len`. Returns the cell byte offset (`8..65535`), or `-1` on any invalid or out-of-range input.

- ABI: `rdi = page` (readable, span `rsi`), `rsi = len`, `rdx = idx` -> `rax = cell_off` (`-1..65535`).

## arm64

Same SQLite 3 B-tree cell pointer lookup.

- ABI: `x0 = page` (readable, span `x1`), `x1 = len`, `x2 = idx` -> `x0 = cell_off` (`-1..65535`).

## wasm32

Same SQLite 3 B-tree cell pointer lookup.

- ABI: `export "btree_cell_ptr" (page: i32, len: i32, idx: i32) -> i32` (`-1..65535`).
