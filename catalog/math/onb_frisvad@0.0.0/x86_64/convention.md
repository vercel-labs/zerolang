# math/onb_frisvad@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 153 bytes, `rodata: null`.
- Inputs: `xmm0` (`normal`, unit `vec4f`).
- Returns: `xmm0` (`tangent`, `vec4f`), `xmm1` (`bitangent`, `vec4f`).
- Clobbers: `rax`, `xmm0`..`xmm8`. Preserves `flags` and all other GPRs/XMMs.
- Stack: 0 bytes.
