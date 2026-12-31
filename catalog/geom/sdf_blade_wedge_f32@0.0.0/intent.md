# geom/sdf_blade_wedge_f32@0.0.0

Evaluates the signed distance field (SDF) of a tapered 3D knife blade wedge centered at the origin with length along `X` (`[-half_len_x, +half_len_x]`), height along `Y` (`[-half_height_y, +half_height_y]`, cutting edge at `-half_height_y`, spine at `+half_height_y`), linear thickness taper from `edge_half_z` to `spine_half_z`, bevel radius `bevel_r`, and exact wedge slope Lipschitz correction `1 / sqrt(1 + slope^2)`.

- `p_in`: readable 16-byte `[px, py, pz, unused]` query point.
- `blade_desc`: readable 32-byte `[half_len_x, half_height_y, spine_half_z, edge_half_z, bevel_r, reserved0, reserved1, reserved2]`.
- `dst_dist`: writable 4-byte `[signed_dist:f32]`.
- Returns `0` (`straight_line`, 0 stack bytes).
