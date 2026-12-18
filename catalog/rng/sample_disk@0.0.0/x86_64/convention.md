# rng/sample_disk@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 185 bytes, `rodata.bin`: 96 bytes.
- Inputs: `rdi` (`consts`, pinned `rodata.bin`), `xmm0` (`u`, lanes 0..1 in `[0, 1)`).
- Returns: `xmm0` (`disk`, `(x, y, 0, 0)` with `x^2 + y^2 <= 1`).
- Clobbers: `rax`, `xmm0`..`xmm5`, `flags`.
- Stack: 0 bytes.
