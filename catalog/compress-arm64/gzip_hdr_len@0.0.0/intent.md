# compress-arm64/gzip_hdr_len@0.0.0

Validate a fixed-size RFC 1952 gzip header (`1F 8B 08`, flags using only FTEXT/FHCRC/FEXTRA with no NUL-terminated FNAME/FCOMMENT) at `[buf, buf + len)` and return its exact byte length (`>= 10`), or `-1` if invalid, unsupported flags, or truncated.

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `buf`, `x1` = `len` -> `x0` = `hdr_len`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 128 bytes.
- Parity counterpart of `compress/gzip_hdr_len@0.0.0`.
