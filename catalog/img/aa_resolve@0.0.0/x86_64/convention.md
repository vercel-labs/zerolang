# img/aa_resolve@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 203 bytes, no `rodata.bin`.
- Inputs: `rdi` (`src_hi`, `RGBA32F[]`), `rsi` (`dst_lo`, `RGBA32F[]`), `edx` (`w`, `0..4096`), `ecx` (`h`, `0..4096`), `r8d` (`scale`, `0..8`).
- Returns: `rax` (`dst_lo` pointer alias).
- Clobbers: `rax`, `r9`, `r10`, `xmm0`..`xmm2`, `flags`.
- Stack: 48 bytes.
