# video/vp8_hadamard_satd@0.0.0

Computes the exact 2D 4×4 Walsh-Hadamard Sum of Absolute Transformed Differences (`(sum |H * (src - pred) * H^T| + 1) >> 1`) over tightly packed `4×4`, `8×8`, or `16×16` blocks (`blk_size ∈ {4, 8, 16}`).

## Signature
`(src: ptr<u8>, pred: ptr<u8>, work: ptr<u8>, blk_size: u64) -> i64`
- `src`, `pred` (`read`, `align: 1`, `256` bytes each): tightly packed `blk_size × blk_size` u8 blocks.
- `work` (`readwrite`, `align: 4`, `64` bytes): `16 × i32` intermediate row-Hadamard scratch.
- `blk_size`: `4`, `8`, or `16`.
- Returns normalized SATD (`0..130560`) on success, or `-1` on invalid `blk_size`.
