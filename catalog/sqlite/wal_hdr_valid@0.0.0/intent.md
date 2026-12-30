# sqlite/wal_hdr_valid@0.0.0

## x86_64

Validate an SQLite 3 §4.1 32-byte Write-Ahead Log (WAL) file header `[buf, buf + len)`: checks `len >= 32`, big-endian magic (`0x377f0682` = little-endian checksums -> returns `1`, `0x377f0683` = big-endian checksums -> returns `2`), format version `3007000` (`buf[4..8]` BE), and valid page size (`buf[8..12]` BE power of two in `512..65536`). Returns `1`, `2`, or `0` if invalid.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = endian_kind` (`0 | 1 | 2`).

## arm64

Same SQLite 3 WAL header validator.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = endian_kind` (`0 | 1 | 2`).

## wasm32

Same SQLite 3 WAL header validator.

- ABI: `export "wal_hdr_valid" (buf: i32, len: i32) -> i32` (`0 | 1 | 2`).
