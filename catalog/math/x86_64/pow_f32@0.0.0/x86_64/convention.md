# math/pow_f32@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 234 bytes, `rodata.bin`: 64 bytes.
- Inputs: `rdi` (`consts`, pinned `rodata.bin`), `xmm0` (`base`, normal `f32` in `[2e-38, 1e38]`, or `<= 0`), `xmm1` (`exp`, finite `f32`).
- Returns: `xmm0` (`out`, `f32`).
- Clobbers: `rax`, `rcx`, `xmm0`, `xmm2`..`xmm5`, `flags`. Preserves `xmm1`.
- Stack: 0 bytes.
