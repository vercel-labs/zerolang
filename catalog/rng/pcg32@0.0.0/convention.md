# rng/pcg32@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 94 bytes, `rodata: null`.
- Inputs: `rdi` (`state`, `pcg32_v1`, 16 B readwrite aligned 8).
- Returns: `rax` (`bits`, `u32` zero-extended), `xmm0` (`unit_f32` in `[0, 1)`).
- Clobbers: `rax`, `rcx`, `rdx`, `r8`, `r9`, `xmm0`, `xmm1`, `flags`.
- Stack: 0 bytes.
