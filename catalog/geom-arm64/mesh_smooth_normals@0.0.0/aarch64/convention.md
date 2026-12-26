# geom-arm64/mesh_smooth_normals@0.0.0 convention

- Target: `linux-aarch64`, ISA profile `zerolang-neon-arm64-v1`, 1608 bytes, no `rodata.bin`.
- Inputs: `x0` (`positions`, `n_verts * 12` B read), `x1` (`indices`, `n_indices * 4` B read), `x2` (`normals_out`, `n_verts * 12` B readwrite), `x3` (`n_verts`, `0..1048576`), `x4` (`n_indices`, `0..6291456`).
- Returns: `w0` (`0` on success, `1` on invalid index count or out-of-bounds index).
- Clobbers: `x0`, `x5`..`x15`, `v0`..`v7`, `v16`..`v25`, `v30`, `v31`, `flags`.
- Stack: 0 bytes.
