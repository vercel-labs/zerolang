# math/mat4_perspective@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 86 bytes, `rodata: null`.
- Inputs: `rdi` (`dst`, 64 B aligned 16), `xmm0` (`tan_half_fov`), `xmm1` (`aspect`), `xmm2` (`znear`), `xmm3` (`zfar`).
- Returns: `rax` (`dst_out`, alias of `rdi`).
- Clobbers: `rax`, `xmm4`..`xmm7`. Preserves `flags` and `xmm0`..`xmm3`.
- Stack: 0 bytes.
