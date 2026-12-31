# json/write_null@0.0.0

Write the RFC 8259 JSON literal `null` (4 bytes) into `[dst, dst + cap)`.

- Returns `4` on success, or `-1` if `cap < 4` (leaving `dst` unchanged).
- Straight-line, zero stack bytes, zero side effects outside `[dst, dst + 4)`.
