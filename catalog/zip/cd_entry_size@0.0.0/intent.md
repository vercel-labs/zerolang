# zip/cd_entry_size@0.0.0

Validate a PKWARE ZIP Central Directory file header `[buf, buf + len)` (`len >= 46`, signature `"PK\x01\x02"`, and `total <= len`) and return its total record byte length `46 + u16le(buf[28..30]) + u16le(buf[30..32]) + u16le(buf[32..34])` (`46..196651`), or `-1` if short, bad signature, or truncated.

- ABI (x86_64): `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = total` (`-1` or `46..196651`).
- ABI (arm64): `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = total` (`-1` or `46..196651`).
- ABI (wasm32): `(buf: i32, len: i32) -> i32` (`-1` or `46..196651`).
