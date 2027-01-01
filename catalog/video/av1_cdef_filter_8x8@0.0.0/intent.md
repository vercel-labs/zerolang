# video/av1_cdef_filter_8x8@0.0.0

AV1 §7.15.3 exact 8-bit Constrained Directional Enhancement Filter (CDEF) on an 8×8 block across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(out[64], src[144], cfg) -> 0 | -1`.
- `src[144]`: 12×12 `u8` patch (the 8×8 target block at rows `2..9`, cols `2..9`, stride 12, with 2-pixel border on all four sides).
- `out[64]`: 8×8 filtered `u8` output block (row-major).
- `cfg` (`u32`, upper 32 bits and reserved bits must be 0):
  - bits `0..2`: `dir` (`0..7`, AV1 §7.15.3 `Cdef_Directions`)
  - bits `8..11`: `pri_strength` (`0..15`; primary tap weights `(3,3)` if odd else `(4,2)`)
  - bits `16..19`: `sec_strength` (`0|1|2|4`; secondary tap weights `(2,1)` at `(dir±2)&7`)
  - bits `24..27`: `damping` (`3..6`).
- Implements exact AV1 §7.15.3 `constrain(diff, strength, damping)`, neighborhood `[min_p, max_p]` clamping, and asymmetric rounding `x + ((8 + sum - (sum < 0)) >> 4)`.
- Fails closed (`-1`) on invalid `sec_strength` (`3` or `> 4`), `damping` outside `3..6`, or nonzero reserved bits in `cfg`.
