# rast/clip_tri_frustum@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 132 bytes, no `rodata.bin`.
- Inputs: `rdi` (`tri_clip_v1`: 48 B, 3 clip-space `vec4f` vertices), `rsi` (`verts_out`: 64 B, up to 4 clipped `vec4f` vertices).
- Returns: `eax` (`out_vert_count`: 0, 3, or 4).
- Clobbers: `rax`, `rcx`, `rdx`, `r8`..`r11`, `xmm0`..`xmm4`, `xmm7`, `flags`.
- Stack: 0 bytes.
