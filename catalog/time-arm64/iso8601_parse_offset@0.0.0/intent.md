# time-arm64/iso8601_parse_offset@0.0.0

Parses an ASCII ISO 8601 / RFC 3339 timezone offset (`Z`, `z`, or `±HH:MM` with `HH` in `00..23` and `MM` in `00..59`) into signed offset seconds (`-86340..+86340`), returning `-86400` on invalid input.

- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
- Bounds-checks `len == 1` or `len == 6` before memory loads.
