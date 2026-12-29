# rng/sobol_2d@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 124 bytes, `rodata.bin`: 256 bytes.
- Inputs: `rdi` (`seed`, low 32 bits), `rsi` (`index`, low 32 bits), `rdx` (`dir_table`, pinned `rodata.bin`).
- Returns: `xmm0` (`uv`, lanes 0 and 1 in `[0, 1)`).
- Clobbers: `rax`, `rcx`, `r8`, `r9`, `r10`, `xmm0`..`xmm2`, `flags`.
- Stack: 0 bytes.
