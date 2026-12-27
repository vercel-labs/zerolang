# time-arm64/iso8601_fmt_offset@0.0.0

Formats a signed UTC offset in seconds (`-86340..86340`, two's-complement 64-bit) as 6-byte ASCII ISO 8601 `±HH:MM` into a caller-owned writable buffer.

- Straight-line, zero stack bytes, zero callee-saved registers modified.
