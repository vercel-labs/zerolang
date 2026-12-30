# sqlite/hdr_usable_size@0.0.0

## x86_64

Compute the SQLite 3 §1.3.4 usable page size (`page_size - reserved_bytes`) from a valid 100-byte database header `[buf, buf + len)` (`reserved_bytes = buf[20]`). Validates header magic, page size (`512..65536` power of two with raw `1 => 65536`), and `usable >= 480`; returns `480..65536` or `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = usable` (`-1` or `480..65536`).

## arm64

Same SQLite 3 usable page size computation.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = usable` (`-1` or `480..65536`).

## wasm32

Same SQLite 3 usable page size computation.

- ABI: `export "hdr_usable_size" (buf: i32, len: i32) -> i32` (`-1` or `480..65536`).
