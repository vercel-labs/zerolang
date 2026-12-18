# shade/fresnel_schlick@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 60 bytes, no `rodata.bin`.
- Inputs: `xmm0` (`F0`, `vec4f`), `xmm1` (`cos_theta`, `f32`).
- Returns: `xmm0` (`F`, `vec4f`).
- Clobbers: `rax`, `xmm0`..`xmm5`, `flags`.
- Stack: 0 bytes.
