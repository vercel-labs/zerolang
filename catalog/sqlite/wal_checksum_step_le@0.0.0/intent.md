# sqlite/wal_checksum_step_le@0.0.0

## x86_64

Compute one SQLite 3 §4.2 cumulative Write-Ahead Log (WAL) checksum pass (little-endian `u32` words) over all complete 8-byte blocks in `[buf, buf + len)` (`end = len & ~7`). Takes initial `(s0, s1)` packed in `init_s01 = s0 | (s1 << 32)` and returns updated `(s0' | (s1' << 32))`, applying `s0 += x0 + s1; s1 += x1 + s0` (mod `2^32`) for each 8-byte pair `(x0, x1)`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len`, `rdx = init_s01` (`u64`) -> `rax = out_s01` (`u64`).

## arm64

Same SQLite 3 §4.2 little-endian WAL checksum step.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len`, `x2 = init_s01` (`u64`) -> `x0 = out_s01` (`u64`).

## wasm32

Same SQLite 3 §4.2 little-endian WAL checksum step.

- ABI: `export "wal_checksum_step_le" (buf: i32, len: i32, init_s01: i64) -> i64`.
