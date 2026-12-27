# path-arm64/win_to_posix_slashes AArch64 convention

- ABI: `x0 = dst` (writable, span `x2`), `x1 = src` (readable, span `x2`, disjoint from `x0`), `x2 = len` -> `x0 = written` (`len`).
- Side-effect class: `mem_write`.
- Clobbers: x0, x3, x4, flags. Preserves: x1, x2, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.
