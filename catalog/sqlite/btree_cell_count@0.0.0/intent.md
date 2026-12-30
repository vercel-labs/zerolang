# sqlite/btree_cell_count@0.0.0

## x86_64

Parse and validate the 16-bit big-endian cell count (`page[3..5]`) of an SQLite 3 §1.6 B-tree page `[page, page + len)`. Checks valid page type (`0x02`, `0x05`, `0x0a`, `0x0d`), `len >= hdr_size` (`8` for leaf, `12` for interior), and `hdr_size + 2 * count <= len`. Returns `0..32767`, or `-1` on invalid/truncated page.

- ABI: `rdi = page` (readable, span `rsi`), `rsi = len` -> `rax = count` (`-1..32767`).

## arm64

Same SQLite 3 B-tree page cell count reader.

- ABI: `x0 = page` (readable, span `x1`), `x1 = len` -> `x0 = count` (`-1..32767`).

## wasm32

Same SQLite 3 B-tree page cell count reader.

- ABI: `export "btree_cell_count" (page: i32, len: i32) -> i32` (`-1..32767`).
