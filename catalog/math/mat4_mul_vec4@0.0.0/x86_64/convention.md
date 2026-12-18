# math/mat4_mul_vec4@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 50 bytes, `rodata: null`.
- Inputs: `rdi` (`mat`, 64 B aligned 16, read), `xmm0` (`v`, `vec4f`).
- Returns: `xmm0` (`out`, `vec4f`).
- Clobbers: `xmm0`, `xmm1`, `xmm2`. Preserves all GPRs and `flags`.
- Stack: 0 bytes.
