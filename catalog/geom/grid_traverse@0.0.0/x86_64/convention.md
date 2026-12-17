# geom/grid_traverse@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 1171 bytes, no `rodata.bin`.
- Inputs: `rdi` (`grid3_hdr_v1`: 64 B), `rsi` (`voxels`: `voxel_bytes` B read), `rdx` (`ray3_v1`: 48 B), `rcx` (`hit3_v1`: 32 B write), `r8d` (`max_steps`, `0..65536`), `r9d` (`voxel_bytes`, `0..67108864`), `xmm0` (`tmax` `f32`).
- Bounds checks: rejects `max_steps == 0`, `voxel_bytes == 0`, `voxel_bytes > 67108864`, zero dimensions, or `nx * ny * nz > voxel_bytes` using overflow-free 64-bit checks, and guards every voxel index against `voxel_bytes` before reading `[rsi + rax]`.
- Returns: `eax` (`0` miss, `1` hit).
- Clobbers: `rax`, `r8`..`r11`, `xmm0`..`xmm15`, `flags`.
- Stack: 112 bytes.
