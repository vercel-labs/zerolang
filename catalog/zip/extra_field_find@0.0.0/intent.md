# zip/extra_field_find@0.0.0

Scan a PKWARE ZIP extra-field TLV sequence `[buf, buf + len)` (records of `(u16le header_id, u16le data_size, data[data_size])`) for `target_id` (`u16`, `0..65535`). Fails closed on truncated headers or payloads (`off + 4 + data_size > len`), returning the byte offset `off` of the first matching TLV record header, or `-1` if not found or malformed.

- ABI (x86_64): `rdi = buf` (readable, span `rsi`), `rsi = len`, `rdx = target_id` (`0..65535`) -> `rax = off` (`-1` or `0..len-4`).
- ABI (arm64): `x0 = buf` (readable, span `x1`), `x1 = len`, `x2 = target_id` (`0..65535`) -> `x0 = off` (`-1` or `0..len-4`).
- ABI (wasm32): `(buf: i32, len: i32, target_id: i32) -> i32` (`-1` or `0..len-4`).
