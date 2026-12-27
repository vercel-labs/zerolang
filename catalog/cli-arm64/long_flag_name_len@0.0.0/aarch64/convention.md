# cli-arm64/long_flag_name_len AArch64 convention

- ABI: `x0 = arg` (readable, span `x1`), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = name_len` (`-1` or `1..len-2`).
- Clobbers: x0, x2, x3, x4, flags. Preserves: x1, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.
