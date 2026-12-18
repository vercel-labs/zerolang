# img/tonemap_agx@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 468 bytes, `rodata.bin`: 160 bytes.
- Inputs: `rdi` (`consts`, pinned `rodata.bin`), `xmm0` (`linear_rgb`, `vec4f`).
- Returns: `xmm0` (`mapped_rgb` in `[0, 1]`, lane 3 zero).
- Clobbers: `rax`, `rdx`, `xmm0`..`xmm10`, `flags`.
- Stack: 0 bytes.
