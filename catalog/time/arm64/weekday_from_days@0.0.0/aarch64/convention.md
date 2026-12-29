# time-arm64/weekday_from_days AArch64 convention

- `x0`: 64-bit two's-complement days since `1970-01-01` (`-1505000000..1505000000`).
- Returns weekday (`0` = Sunday .. `6` = Saturday) zero-extended in `x0`.
- Clobbers: x0, x1, x2, x3, flags. Preserves: x4..x30, sp.
