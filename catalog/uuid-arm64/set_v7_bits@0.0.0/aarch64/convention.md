# uuid-arm64/set_v7_bits AArch64 convention

- `x0`: non-null read-write pointer (`span_bytes >= 16`, `align >= 1`, writable regions `[scratch, arena, framebuf, stack]`).
- Mutates `buf[6]` (`(buf[6] & 0x0f) | 0x70`) and `buf[8]` (`(buf[8] & 0x3f) | 0x80`).
- Returns `0` in `x0`.
- Clobbers: x0, x1. Preserves: x2..x30, sp, flags.
