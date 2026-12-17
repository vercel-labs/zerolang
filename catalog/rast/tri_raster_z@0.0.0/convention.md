# rast/tri_raster_z@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 929 bytes, no `rodata.bin`.
- Inputs: `rdi` (`rgba_buf`, `u32[]` RGBA8 write), `rsi` (`zbuf`, `f32[]` readwrite), `rdx` (`fb_dims_v1`: 16 B, `w, h`), `rcx` (`screen_tri_v1`: 96 B, 3 vertices of `(x, y, z, inv_w)` and `(r, g, b, a)`).
- Returns: `eax` (`pixels_written`).
- Clobbers: `rax`, `rdx`, `r8`..`r10`, `xmm0`..`xmm15`, `flags`.
- Stack: 112 bytes.
