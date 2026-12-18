# math/vec3_cross@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 28 bytes, `rodata: null`.
- Inputs: `xmm0` (`a`, `vec4f`), `xmm1` (`b`, `vec4f`).
- Returns: `xmm0` (`cross`, `vec4f`).
- Clobbers: `xmm0`, `xmm2`, `xmm3`. Preserves all GPRs, `flags`, `xmm1`, `xmm4`..`xmm15`.
- Stack: 0 bytes.
