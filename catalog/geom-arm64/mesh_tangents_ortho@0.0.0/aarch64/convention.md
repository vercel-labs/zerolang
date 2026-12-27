# geom-arm64/mesh_tangents_ortho@0.0.0 convention

- Target: `linux-aarch64`, ISA profile `zerolang-neon-arm64-v1`, 608 bytes, no `rodata.bin`.
- Inputs: `x0` (`normals`, `n_verts * 12` B read), `x1` (`tan_bitan`, `n_verts * 24` B read), `x2` (`tangents_out`, `n_verts * 16` B write), `x3` (`n_verts`, `0..1048576`).
- Returns: `w0` (`0`).
- Stack: 0 bytes.
