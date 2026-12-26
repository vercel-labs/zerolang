# time-arm64/rfc3339_date_valid@0.0.0

Validate that `[buf, buf + len)` is an exact 10-byte RFC 3339 full-date (`YYYY-MM-DD`) with valid month (`01..12`) and Gregorian day range including leap-year February 29. Returns `1` if valid, `0` otherwise.

- ABI: AAPCS64 `zerolang-neon-arm64-v1` (`x0` = `buf`, `x1` = `len` -> `x0` = `valid`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 348 bytes.
- Parity counterpart of `time/rfc3339_date_valid@0.0.0`.
