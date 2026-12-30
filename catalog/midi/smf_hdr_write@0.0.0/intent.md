# midi/smf_hdr_write@0.0.0

Write a validated 14-byte Standard MIDI File `MThd` header into `dst[0..dst_len)`.

- Validates `dst_len >= 14`, `format in 0..2`, `ntracks in 1..65535` (with `ntracks == 1` when `format == 0`), and `division in 1..65535` (either PPQN `1..32767` or SMPTE with `fps in {-24, -25, -29, -30}` and `ticks_per_frame != 0`).
- Returns `14` on success, or `-1` on invalid parameters (failing closed without writing `dst`).
