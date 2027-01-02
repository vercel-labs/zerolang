# video/vp8_rc_qp_step@0.0.0

Deterministic pure-integer fixed-point VP8 CBR/CQ rate-control frame Q-index allocator (`0..127`). Updates a leaky-bucket VBV fullness model (`buf_cap = 1 << buf_shift`), computes the target quantizer index from buffer deficit without division or floating point, applies symmetric per-frame slew-rate damping (`±max_delta`), clamps to `[min_q, max_q]`, and increments `frame_idx`.

## Signature
`(state: ptr<u8>, actual_bits: u64) -> i64`
- `state` (`readwrite`, `align: 4`, `32` bytes = `8 × u32 LE`): `[0]=target_bits (1000..10_000_000)`, `[1]=buf_level (0..buf_cap)`, `[2]=buf_shift (10..26, buf_cap = 1 << buf_shift)`, `[3]=cur_q (0..127)`, `[4]=min_q (0..127)`, `[5]=max_q (min_q..127)`, `[6]=max_delta (1..32)`, `[7]=frame_idx`.
- `actual_bits`: encoded bits of the previous frame (`0..100_000_000`).
- Updates `state[1]` (`new_level`), `state[3]` (`next_q`), and `state[7]` (`frame_idx + 1`), and returns `next_q` (`0..127`), or `-1` on invalid state/parameters.
