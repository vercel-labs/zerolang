# shade/brdf_lambert@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 49 bytes, no `rodata.bin`.
- Inputs: `xmm0` (`albedo`, `vec4f`), `xmm1` (`N`, `vec4f`), `xmm2` (`L`, `vec4f`).
- Returns: `xmm0` (`radiance`, `vec4f`).
- Clobbers: `rax`, `xmm0`, `xmm1`, `xmm3`, `flags`.
- Stack: 0 bytes.
