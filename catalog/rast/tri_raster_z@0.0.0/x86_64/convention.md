# rast/tri_raster_z@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 979 bytes, no `rodata.bin`.
- Inputs: `rdi` (`rgba_buf`, `w * h * 4` B write), `rsi` (`zbuf`, `w * h * 4` B readwrite), `rdx` (`screen_tri_v1`: 96 B, 3 vertices of `(x, y, z, inv_w)` and `(r, g, b, a)`), `ecx` (`w`, `0..8192`), `r8d` (`h`, `0..8192`).
- Returns: `eax` (`pixels_written`).
- Clobbers: `rax`, `rcx`, `rdx`, `r8`..`r10`, `xmm0`..`xmm15`, `flags`.
- Stack: 112 bytes.
