# path-arm64/first_component_len AArch64 convention

- ABI: `x0 = path` (readable, span `x1`), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = comp_len` (`0..len`).
- Side-effect class: `pure`.
- Clobbers: x0, x2, x3, flags. Preserves: x1, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.
