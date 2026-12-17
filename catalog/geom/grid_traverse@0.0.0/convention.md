# geom/grid_traverse@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 1072 bytes, no `rodata.bin`.
- Inputs: `rdi` (`grid_hdr_v1`, 64 B), `rsi` (`voxels` byte array), `rdx` (`ray_v1`, 48 B), `rcx` (`hit_v1`, 32 B out), `r8d` (`max_steps`, `0..65535`), `xmm0` (`tmax` as `f32`).
- Returns: `eax` (`1` on hit, `0` on miss).
- Clobbers: `rax`, `r8`..`r11`, `xmm0`..`xmm15`, `flags`.
- Stack: 112 bytes.
