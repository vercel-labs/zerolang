# time-arm64/iso8601_parse_time@0.0.0

Parses an 8-byte ASCII ISO 8601 / RFC 3339 `HH:MM:SS` time string (`00..23`, `00..59`, `00..60`) into seconds since midnight (`0..86400`), returning `-1` on invalid input.

- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
- Bounds-checks `len == 8` before loading bytes `[0, 8)`.
