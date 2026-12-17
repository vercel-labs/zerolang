# math/vec3_dot@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 22 bytes, `rodata: null`.
- Inputs: `xmm0` (`a`, `vec4f`), `xmm1` (`b`, `vec4f`).
- Returns: `xmm0` lane 0 (`dot`, `f32`).
- Clobbers: `xmm0`, `xmm2`. Preserves all GPRs, `flags`, `xmm1`, `xmm3`..`xmm15`.
- Stack: 0 bytes.
