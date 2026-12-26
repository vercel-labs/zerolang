# compress-arm64/zlib_hdr_valid@0.0.0

Validate an RFC 1950 zlib stream header at `[buf, buf + len)`: checks CM=8 (DEFLATE), CINFO<=7, `((CMF<<8)|FLG) % 31 == 0`, and FDICT length. Returns `2` (standard header), `6` (with 4-byte FDICT), or `0` if invalid or truncated.

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `buf`, `x1` = `len` -> `x0` = `hdr_len`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 104 bytes.
- Parity counterpart of `compress/zlib_hdr_valid@0.0.0`.
