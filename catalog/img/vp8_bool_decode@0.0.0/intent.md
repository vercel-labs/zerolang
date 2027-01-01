# img/vp8_bool_decode@0.0.0

Exact RFC 6386 §7.3 VP8 boolean arithmetic decoder (`split = 1 + (((range - 1) * prob) >> 8)`, 16-bit `value` accumulator, `range ∈ [128, 255]` renormalization, zero-padded end-of-partition refill) across `x86_64`, `arm64`, and `wasm32`. Shared 1:1 between Phase 1 Lossy WebP keyframe decode and Phase 4a VP8 video decode.

- Signature: `(in_buf, in_len, state_io[16], probs_in, n_cmds, out_bits) -> n_cmds | -1`
- `state_io[16]` (`4 × u32` LE): `[0] byte_pos`, `[4] value (0..65535)`, `[8] range (0 = auto-init from in_buf[0..1], else 128..255)`, `[12] bit_count (0..7)`.
- `probs_in[i]` (`1..255`, `n_cmds <= 65536`): decodes `n_cmds` boolean symbols sequentially into `out_bits[0..n_cmds-1]` (`0` or `1`) and updates `state_io`.
- Fails closed (`-1`) on `in_len > 1 MiB`, `n_cmds > 65536`, `range == 0 && in_len < 2`, `range != 0 && (range < 128 || range > 255)`, `bit_count > 7`, `byte_pos > in_len`, or `prob == 0`.
