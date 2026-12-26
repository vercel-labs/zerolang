# compress-arm64/deflate_stored_hdr_check@0.0.0

Validate an RFC 1951 §3.2.4 byte-aligned stored DEFLATE block header at `[buf, buf + len)` (BTYPE=00, zero padding bits, `LEN ^ NLEN == 0xFFFF`, `5 + LEN <= len`). Returns `LEN` (`0..len-5`), or `-1` if invalid or truncated.

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `buf`, `x1` = `len` -> `x0` = `payload_len`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 88 bytes.
- Parity counterpart of `compress/deflate_stored_hdr_check@0.0.0`.
