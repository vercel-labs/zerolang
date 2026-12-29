# shade/noise_grad_3d@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 758 bytes, no `rodata.bin`.
- Inputs: `xmm0` (`p`, `vec4f`), `edi` (`seed`, `u32`).
- Returns: `xmm0` (`(val, dval/dx, dval/dy, dval/dz)` as `vec4f`).
- Clobbers: `rax`, `rcx`, `rdx`, `r9`..`r11`, `xmm0`..`xmm15`, `flags`.
- Stack: 80 bytes.
