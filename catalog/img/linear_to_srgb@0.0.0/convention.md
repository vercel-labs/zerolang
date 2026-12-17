# img/linear_to_srgb@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 261 bytes, `rodata.bin`: 96 bytes.
- Inputs: `rdi` (`src_rgba32f`, `n_pixels * 16` B), `rsi` (`dst_rgb8`, `n_pixels * 3` B), `edx` (`n_pixels`), `rcx` (`consts`, pinned `rodata.bin`).
- Returns: `rax` (`n_pixels`).
- Clobbers: `rax`, `rsi`, `rdi`, `r8`, `r9`, `xmm0`..`xmm15`, `flags`.
- Stack: 0 bytes.
