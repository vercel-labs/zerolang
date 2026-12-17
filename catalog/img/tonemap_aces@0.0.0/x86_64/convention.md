# img/tonemap_aces@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 51 bytes, `rodata.bin`: 96 bytes.
- Inputs: `rdi` (`consts`, pinned `rodata.bin`), `xmm0` (`linear_rgb`, `vec4f`).
- Returns: `xmm0` (`mapped_rgb` in `[0, 1]`, lane 3 zero).
- Clobbers: `xmm0`..`xmm3`, `flags`.
- Stack: 0 bytes.
