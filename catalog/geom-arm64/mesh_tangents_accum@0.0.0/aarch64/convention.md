# geom-arm64/mesh_tangents_accum@0.0.0 convention

- Target: `linux-aarch64`, ISA profile `zerolang-neon-arm64-v1`, 1728 bytes, no `rodata.bin`.
- Inputs: `x0` (`positions`, `n_verts * 12` B read), `x1` (`uvs`, `n_verts * 8` B read), `x2` (`indices`, `n_indices * 4` B read), `x3` (`tan_bitan_out`, `n_verts * 24` B readwrite), `x4` (`n_verts`, `0..1048576`), `x5` (`n_indices`, `0..6291456`).
- Returns: `w0` (`0` on success, `1` on invalid index count or out-of-bounds index).
- Stack: 0 bytes.
