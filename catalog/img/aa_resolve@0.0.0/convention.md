# img/aa_resolve@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 203 bytes, no `rodata.bin`.
- Inputs: `rdi` (`src_hi`, `RGBA32F[]`), `rsi` (`dst_lo`, `RGBA32F[]`), `edx` (`w`), `ecx` (`h`), `r8d` (`scale`, e.g. 2 or 4).
- Returns: `rax` (`dst_lo` pointer alias).
- Clobbers: `rax`, `r9`, `r10`, `xmm0`..`xmm2`, `flags`.
- Stack: 48 bytes.
