# shade/mis_power@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 36 bytes, no `rodata.bin`.
- Inputs: `xmm0` (`pdf_a`, `f32`), `xmm1` (`pdf_b`, `f32`).
- Returns: `xmm0` (`weight`, `f32` in `[0, 1]`, upper lanes zero).
- Clobbers: `xmm0`..`xmm2`, `flags`.
- Stack: 0 bytes.
