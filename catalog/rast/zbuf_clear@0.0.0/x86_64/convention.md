# rast/zbuf_clear@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 44 bytes, no `rodata.bin`.
- Inputs: `rdi` (`zbuf`, 16-byte aligned `f32[]`), `esi` (`count_pixels`), `xmm0` (`clear_depth` as `f32`).
- Returns: `rax` (`zbuf` pointer alias).
- Clobbers: `rax`, `rcx`, `rsi`, `xmm0`, `flags`.
- Stack: 0 bytes.
