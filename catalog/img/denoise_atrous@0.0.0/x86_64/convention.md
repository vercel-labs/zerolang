# img/denoise_atrous@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 709 bytes, no `rodata.bin`.
- Inputs: `rdi` (`dst`, `n_pixels * 16` B write), `rsi` (`color_in`, `n_pixels * 16` B read), `rdx` (`normal_in`, `n_pixels * 16` B read), `rcx` (`depth_in`, `n_pixels * 16` B read), `r8` (`atrous_params_v1`, 32 B read), `r9d` (`n_pixels`, `0..16777216`).
- Bounds checks: rejects `n_pixels == 0`, `n_pixels > 16777216`, zero dimensions, `step == 0`, `step > 4096`, or `w * h > n_pixels` with overflow-free 64-bit checks.
- Returns: void.
- Clobbers: `rax`, `r9`..`r11`, `xmm0`..`xmm15`, `flags`.
- Stack: 96 bytes.
