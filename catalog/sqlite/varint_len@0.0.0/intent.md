# sqlite/varint_len@0.0.0

## x86_64

Measure the encoded byte length (`1..9`) of an SQLite 3 §2.1 big-endian Huffman varint starting at `buf[0]` in `[buf, buf + len)`. First 8 bytes use bit 7 (`0x80`) as continuation flag; the 9th byte uses all 8 bits unconditionally. Returns `1..9`, or `-1` if the buffer is empty or truncated before the terminating byte.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = nbytes` (`-1` or `1..9`).

## arm64

Same SQLite 3 varint length scanner.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = nbytes` (`-1` or `1..9`).

## wasm32

Same SQLite 3 varint length scanner.

- ABI: `export "varint_len" (buf: i32, len: i32) -> i32` (`-1` or `1..9`).
