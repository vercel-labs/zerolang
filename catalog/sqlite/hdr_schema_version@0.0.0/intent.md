# sqlite/hdr_schema_version@0.0.0

## x86_64

Read and validate the SQLite 3 §1.3.10 schema format number (big-endian `u32` at `buf[44..48]`, valid range `1..4`) from a valid 100-byte SQLite 3 header `[buf, buf + len)`. Returns `1..4`, or `-1` on invalid header or unsupported schema format.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = fmt` (`-1` or `1..4`).

## arm64

Same SQLite 3 schema format reader.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = fmt` (`-1` or `1..4`).

## wasm32

Same SQLite 3 schema format reader.

- ABI: `export "hdr_schema_version" (buf: i32, len: i32) -> i32` (`-1` or `1..4`).
