# zip/zip64_eocd_loc_parse@0.0.0

Validate a 20-byte PKWARE ZIP64 End of Central Directory Locator `[buf, buf + len)` (`len >= 20`, signature `"PK\x06\x07"`, and non-negative 63-bit offset `(buf[15] & 0x80) == 0`) and return the 64-bit relative offset of the ZIP64 EOCD record `u64le(buf[8..16])`, or `UINT64_MAX` (`0xffffffffffffffff`) if short, invalid signature, or bit 63 set.

- ABI (x86_64): `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = eocd64_off` (`u64`, `0..0x7fffffffffffffff` or `UINT64_MAX`).
- ABI (arm64): `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = eocd64_off` (`u64`, `0..0x7fffffffffffffff` or `UINT64_MAX`).
- ABI (wasm32): `(buf: i32, len: i32) -> i64` (`0..0x7fffffffffffffff` or `-1`).
