# uuid-arm64/parse AArch64 convention

- `x0`: non-null readable pointer (`span_bytes >= 36`, `align >= 1`).
- `x1`: non-null writable pointer (`span_bytes >= 16`, `align >= 1`, disjoint from `x0`).
- Returns `0` in `x0` on valid RFC 9562 UUID string (writing 16 bytes to `dst`), else `1`.
- Clobbers: x0, x2, x3, x4, x5, x6, flags. Preserves: x1, x7..x30, sp.
