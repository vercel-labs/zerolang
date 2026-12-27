# uuid-arm64/variant AArch64 convention

- `x0`: non-null readable pointer (`span_bytes >= 16`, `align >= 1`).
- Returns variant code (`0` NCS, `1` RFC 9562, `2` Microsoft, `3` reserved) zero-extended in `x0`.
- Clobbers: x0, flags. Preserves: x1..x30, sp.
