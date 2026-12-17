# rng/sample_hemi_cos@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 429 bytes, `rodata.bin`: 96 bytes.
- Inputs: `rdi` (`consts`, pinned `rodata.bin`), `xmm0` (`u` in `[0, 1)^2`), `xmm1` (`normal`, unit `vec4f`).
- Returns: `xmm0` (`dir`, unit `vec4f`), `xmm1` (`pdf = dot(dir, normal) / pi`).
- Clobbers: `rax`, `xmm0`..`xmm13`, `flags`.
- Stack: 0 bytes.
