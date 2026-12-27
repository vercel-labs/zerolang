# cron-arm64/matches_5field AArch64 convention

- `x0`: sched (ptr).
- `x1`: minute (int).
- `x2`: hour (int).
- `x3`: dom (int).
- `x4`: month (int).
- `x5`: dow (int).
- Returns `matches` in `x0`.
- Clobbers: x0, x6, x7. Preserves: x1, x2, x3, x4, x5, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp, flags.
