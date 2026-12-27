# time-arm64/iso8601_format_date@0.0.0

Formats a proleptic Gregorian civil date `(year, month, day)` as 10-byte ASCII ISO 8601 `YYYY-MM-DD` into a caller-owned writable buffer.

- Straight-line, zero stack bytes, zero callee-saved registers modified.
- Accepts arbitrary 1-byte alignment in writable memory regions (`[scratch, arena, framebuf, stack]`).
