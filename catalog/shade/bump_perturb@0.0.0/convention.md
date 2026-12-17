# shade/bump_perturb@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 112 bytes, no `rodata.bin`.
- Inputs: `xmm0` (`N`, unit `vec4f`), `xmm1` (`grad_h`, `vec4f`), `xmm2` (`strength`, `f32`).
- Returns: `xmm0` (`N_perturbed`, unit `vec4f` with lane 3 zero).
- Clobbers: `rax`, `xmm0`..`xmm5`, `flags`.
- Stack: 0 bytes.
