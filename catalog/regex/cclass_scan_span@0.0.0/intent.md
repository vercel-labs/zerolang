# regex/cclass_scan_span@0.0.0

## x86_64

Scan `[text, text + len)` and return the length (`0..len`) of the longest leading prefix of bytes belonging to the 256-bit (32-byte) compiled character-class bitmap `[bitmap, bitmap + 32)`.

- ABI: `rdi = bitmap` (readable, 32 bytes), `rsi = text` (readable, span `rdx`), `rdx = len` -> `rax = span_len` (`0..len`).

## arm64

Scan `[text, text + len)` and return the length (`0..len`) of the longest leading prefix matching the 32-byte character-class bitmap.

- ABI: `x0 = bitmap` (readable, 32 bytes), `x1 = text` (readable, span `x2`), `x2 = len` -> `x0 = span_len` (`0..len`).

## wasm32

Scan `[text, text + len)` and return the length (`0..len`) of the longest leading prefix matching the 32-byte character-class bitmap.

- ABI: `(bitmap: i32, text: i32, len: i32) -> span_len: i32` (`0..len`).
