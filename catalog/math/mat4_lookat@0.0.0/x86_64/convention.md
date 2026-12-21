# math/mat4_lookat@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 297 bytes, `rodata: null`.
- Inputs: `rdi` (`dst`, 64 B aligned 16), `xmm0` (`eye`), `xmm1` (`target`), `xmm2` (`up`).
- Returns: `rax` (`dst_out`, alias of `rdi`).
- Clobbers: `rax`, `xmm1`..`xmm7`. Preserves `flags` and `xmm0`.
- Stack: 0 bytes.
