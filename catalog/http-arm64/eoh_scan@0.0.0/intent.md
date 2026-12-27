# http-arm64/eoh_scan@0.0.0

Scan HTTP/1.x headers in `[buf, buf + len)` for the first `\r\n\r\n` (`0D 0A 0D 0A`) end-of-headers delimiter. Returns the 0-based byte offset immediately after `\r\n\r\n` (`4..len`), or `-1` if absent.

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `buf`, `x1` = `len` -> `x0` = `body_offset`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 116 bytes.
- Parity counterpart of `http/eoh_scan@0.0.0`.
