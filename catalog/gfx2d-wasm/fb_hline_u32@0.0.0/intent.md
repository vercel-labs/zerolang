# gfx2d-wasm/fb_hline_u32@0.0.0

Fills `len` consecutive 32-bit BGRX8888 pixels starting at 4-byte-aligned linear-memory offset `dst` with `color`, returning `len` on success or `0` without writing when unaligned, `len == 0`, `len > 8192`, or out of bounds.
