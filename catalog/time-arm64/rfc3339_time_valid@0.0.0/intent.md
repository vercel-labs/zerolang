# time-arm64/rfc3339_time_valid@0.0.0

Validates an 8-byte ASCII RFC 3339 `HH:MM:SS` time string (`00..23`, `00..59`, `00..60` including leap second), returning `1` when valid and `0` otherwise.

- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
- Accepts arbitrary 1-byte alignment in any readable memory region and bounds-checks `len == 8` before loading bytes `[0, 8)`.
