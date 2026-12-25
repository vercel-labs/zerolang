# geom-arm64/mesh_aabb@0.0.0 convention

- Target: `linux-aarch64`, ISA profile `zerolang-neon-arm64-v1`, 340 bytes, no `rodata.bin`.
- Inputs: `x0` (`positions`, `n_bytes` B read, packed `[f32; 3]`), `x1` (`n_bytes`, `0..16777216`, must be `>= 12` and a multiple of 12), `x2` (`aabb_out`, 24 B write, `[min_x, min_y, min_z, max_x, max_y, max_z]`).
- Returns: `w0` (`1` if valid and non-empty, `0` if empty or truncated).
- Clobbers: `x0`, `x3`..`x6`, `v0`..`v7`, `v16`..`v21`, `flags`.
- Stack: 0 bytes.
