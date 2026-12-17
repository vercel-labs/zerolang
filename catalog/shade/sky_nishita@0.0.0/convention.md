# shade/sky_nishita@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 496 bytes, `rodata.bin`: 128 bytes.
- Inputs: `rdi` (`consts`, pinned `rodata.bin`), `xmm0` (`ray_dir`, unit `vec4f`), `xmm1` (`sun_dir`, unit `vec4f`).
- Returns: `xmm0` (`linear_rgb`, `vec4f` with lane 3 zero).
- Clobbers: `rax`, `xmm0`..`xmm15`, `flags`.
- Stack: 0 bytes.
