# math/vec3_reflect@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 39 bytes, `rodata: null`.
- Inputs: `xmm0` (`incident`, `vec4f`), `xmm1` (`normal`, `vec4f`).
- Returns: `xmm0` (`reflected`, `vec4f`).
- Clobbers: `xmm0`, `xmm2`, `xmm3`. Preserves all GPRs and `flags`.
- Stack: 0 bytes.
