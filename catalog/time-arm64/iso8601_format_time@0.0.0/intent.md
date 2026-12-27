# time-arm64/iso8601_format_time@0.0.0

Formats a wall-clock time `(hour, minute, second)` as 8-byte ASCII ISO 8601 `HH:MM:SS` into a caller-owned writable buffer.

- Straight-line, zero stack bytes, zero callee-saved registers modified.
- Supports leap second `60` and accepts arbitrary 1-byte alignment in writable memory regions.
