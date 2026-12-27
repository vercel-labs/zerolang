# jwt-arm64/decoded_len AArch64 convention

- ABI: `x0 = b64url_len` (`0..max_input_bytes`) -> `x0 = decoded_len` (`-1` or `0..max_input_bytes`).
- Clobbers: x0, x1, x2, flags. Preserves: x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.
