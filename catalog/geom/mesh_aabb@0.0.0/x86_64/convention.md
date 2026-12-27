# geom/mesh_aabb@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 197 bytes, no `rodata.bin`.
- Inputs: `rdi` (`positions`, `n_verts * 12` B read, packed `[f32; 3]`), `esi` (`n_verts`, `0..16777216`), `rdx` (`aabb_out`, 24 B write, `[min_x, min_y, min_z, max_x, max_y, max_z]`).
- Returns: `eax` (`1` if `n_verts > 0`, `0` if `n_verts == 0`).
- Clobbers: `rax`, `rcx`, `xmm0`..`xmm11`, `flags`.
- Stack: 0 bytes.
