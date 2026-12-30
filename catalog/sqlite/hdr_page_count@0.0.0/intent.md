# sqlite/hdr_page_count@0.0.0

## x86_64

Read the SQLite 3 §1.3.6 in-header database size in pages (big-endian `u32` at `buf[28..32]`) from a valid 100-byte SQLite 3 header `[buf, buf + len)`. Returns `0..4294967295`, or `-1` if `len < 100` or the 16-byte header magic does not match.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = pages` (`-1..4294967295`).

## arm64

Same SQLite 3 header page count reader.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = pages` (`-1..4294967295`).

## wasm32

Same SQLite 3 header page count reader (returns `i64` so full unsigned `u32` range `0..4294967295` is distinct from `-1`).

- ABI: `export "hdr_page_count" (buf: i32, len: i32) -> i64`.
