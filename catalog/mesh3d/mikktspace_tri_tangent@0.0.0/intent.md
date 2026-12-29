# mesh3d/mikktspace_tri_tangent@0.0.0

## x86_64

Compute a MikkTSpace-compatible orthogonalized unit tangent vector (Q14) and handedness sign (+1 or -1) for one triangle (tri: 72B = 3 positions, 3 UVs, 1 vertex normal -> out: 16B = [tx, ty, tz, sign]) using exact 64-bit integer arithmetic and Gram-Schmidt orthogonalization. Returns 0 or -1 on degenerate UV/normal.

- ABI: System V AMD64 `zerolang-func-v2` (`rdi` = `out`, `rsi` = `tri` -> `rax` = `status`).
- Bounds: Fixed 72B input and 16B disjoint output; rejects positions/UVs outside [-4096..4096], normals outside [-16384..16384], zero UV determinant, or zero normal.
- Code size: 875 bytes.

## arm64

Compute a MikkTSpace-compatible orthogonalized unit tangent vector (Q14) and handedness sign (+1 or -1) for one triangle (tri: 72B = 3 positions, 3 UVs, 1 vertex normal -> out: 16B = [tx, ty, tz, sign]) using exact 64-bit integer arithmetic and Gram-Schmidt orthogonalization. Returns 0 or -1 on degenerate UV/normal.

- ABI: AAPCS64 `zerolang-func-arm64-v2` (`x0` = `out`, `x1` = `tri` -> `x0` = `status`).
- Bounds: Fixed 72B input and 16B disjoint output; rejects positions/UVs outside [-4096..4096], normals outside [-16384..16384], zero UV determinant, or zero normal.
- Code size: 752 bytes.
- Parity counterpart of `mesh3d/mikktspace_tri_tangent@0.0.0`.

## wasm32

Compute a MikkTSpace-compatible orthogonalized unit tangent vector (Q14) and handedness sign (+1 or -1) for one triangle (tri: 72B = 3 positions, 3 UVs, 1 vertex normal -> out: 16B = [tx, ty, tz, sign]) using exact 64-bit integer arithmetic and Gram-Schmidt orthogonalization. Returns 0 or -1 on degenerate UV/normal.

- Export: `mikktspace_tri_tangent` with signature `(i32 out, i32 tri) -> i32 status` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Fixed 72B input and 16B disjoint output; rejects positions/UVs outside [-4096..4096], normals outside [-16384..16384], zero UV determinant, or zero normal.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Code size: 992 bytes.
- Parity counterpart of `mesh3d/mikktspace_tri_tangent@0.0.0`.
