# math/sincos_f32@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 179 bytes, `rodata.bin`: 64 bytes.
- Inputs: `rdi` (`consts`, pinned `rodata.bin`), `xmm0` (`rad`, `f32`).
- Returns: `xmm0` (`sin`, `f32`), `xmm1` (`cos`, `f32`).
- Clobbers: `rax`, `rcx`, `xmm0`..`xmm4`, `flags`.
- Stack: 0 bytes.
