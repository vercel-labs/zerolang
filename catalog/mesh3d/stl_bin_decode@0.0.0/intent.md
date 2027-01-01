# mesh3d/stl_bin_decode@0.0.0

Strict binary STL 3D mesh decoder (`80`-byte header + `u32 LE` triangle count + `50`-byte triangle records). Validates full-width byte bounds (`84 + tri_count * 50 <= stl_len`) with zero overflow/wraparound and unpacks each 50-byte record into packed 36-byte vertex triples (`out_verts`) and 16-byte normal+attribute structs (`out_meta`).

## Signature
`(stl: ptr<u8>, stl_len: u64, out_verts: ptr<u8>, out_meta: ptr<u8>, max_tris: u64) -> i64`
- `stl` (`read`, `align: 1`, `stl_len`, `84..4096` bytes): binary STL payload.
- `stl_len`: `84..4096`.
- `out_verts` (`write`, `align: 4`, `2880` bytes): up to `80 × 36`-byte triangle vertex triples (`9 × u32` IEEE-754 f32 bits).
- `out_meta` (`write`, `align: 4`, `1280` bytes): up to `80 × 16`-byte triangle records (`3 × u32` normal f32 bits + `u32` zero-extended 16-bit attribute).
- `max_tris`: `1..80`.
- Returns decoded triangle count (`0..max_tris`) on success, or `-1` on truncated/oversized input or invalid `max_tris`.
