# net-arm64/ipv6_parse_full AArch64 convention

- `x0`: non-null writable pointer (`regions: [scratch, arena, framebuf, stack]`, `span_bytes >= 16`, disjoint from `x1`).
- `x1`: non-null readable pointer (`span_bytes >= x2`, disjoint from `x0`).
- `x2`: unsigned 64-bit input byte length (`0..profile.max_input_bytes`).
- Returns `16` in `x0` on valid 39-byte uncompressed IPv6 input, or `-1` on invalid syntax.
- Clobbers: x0, x3, x4, x5, x6, x7, flags. Preserves: x1, x2, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.
