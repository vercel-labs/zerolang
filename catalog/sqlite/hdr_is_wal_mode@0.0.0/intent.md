# sqlite/hdr_is_wal_mode@0.0.0

## x86_64

Inspect the SQLite 3 §1.3.3 file format write and read versions (`buf[18]`, `buf[19]`) from a valid 100-byte header `[buf, buf + len)`: returns `1` for WAL mode (`2, 2`), `0` for rollback journal mode (`1, 1`), or `-1` on invalid header or unsupported version pair.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = mode` (`-1 | 0 | 1`).

## arm64

Same SQLite 3 WAL-mode header detector.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = mode` (`-1 | 0 | 1`).

## wasm32

Same SQLite 3 WAL-mode header detector.

- ABI: `export "hdr_is_wal_mode" (buf: i32, len: i32) -> i32` (`-1 | 0 | 1`).
