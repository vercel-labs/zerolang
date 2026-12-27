# cli-arm64/getopt_short_arg_off AArch64 convention

- ABI: `x0 = arg` (readable, span `x1`), `x1 = len`, `x2 = flag` (`0..255`) -> `x0 = arg_off` (`-1`, `0`, or `2..len-1`).
- Clobbers: x0, x3, x4, flags. Preserves: x1, x2, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.
