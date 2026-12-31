# json/write_bool@0.0.0

Write the RFC 8259 JSON boolean literal `true` (4 bytes, when `val != 0`) or `false` (5 bytes, when `val == 0`) into `[dst, dst + cap)`.

- Returns `4` or `5` on success, or `-1` if `cap` is insufficient (leaving `dst` unchanged).
- Straight-line, zero stack bytes, zero side effects outside `[dst, dst + written)`.
