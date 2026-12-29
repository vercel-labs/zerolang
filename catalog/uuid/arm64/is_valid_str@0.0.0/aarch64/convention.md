# uuid-arm64/is_valid_str AArch64 convention

- `x0`: non-null readable pointer (`span_bytes == x1`, `align >= 1`).
- `x1`: unsigned 64-bit buffer length (`0..profile.max_input_bytes`).
- Returns `1` if `len == 36` and `buf[0..36)` is a valid RFC 9562 UUID string, else `0`, in `x0`.
- Clobbers: x0, x2, x3, x4, x5, flags. Preserves: x1, x6..x30, sp.
