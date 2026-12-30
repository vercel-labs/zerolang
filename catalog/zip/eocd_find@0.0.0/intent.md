# zip/eocd_find@0.0.0

Scan `[buf, buf + len)` backwards from `len - 22` down to `0` for the rightmost valid PKWARE ZIP End of Central Directory record (`buf[off..off+4] == "PK\x05\x06"` and `off + 22 + u16le(buf[off+20..off+22]) == len`). Returns the EOCD byte offset `off`, or `-1` if `len < 22` or no valid EOCD is found.

- ABI (x86_64): `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = off` (`-1` or `0..len-22`).
- ABI (arm64): `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = off` (`-1` or `0..len-22`).
- ABI (wasm32): `(buf: i32, len: i32) -> i32` (`-1` or `0..len-22`).
