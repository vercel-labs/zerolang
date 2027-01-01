# img/vp8_bool_encode@0.0.0

Exact RFC 6386 §7.2 VP8 boolean arithmetic encoder (`split = 1 + (((range - 1) * prob) >> 8)`, 32-bit `bottom` accumulator, `range ∈ [128, 255]` renormalization, backward carry propagation, and 4-byte RFC 6386 flush) across `x86_64`, `arm64`, and `wasm32`. Exact encoder dual of `img/vp8_bool_decode@0.0.0`.

- Signature: `(out_buf, out_cap, state_io[16], cmds_in, n_cmds, flags) -> byte_pos | -1`
- `state_io[16]` (`4 × u32` LE): `[0] byte_pos`, `[4] bottom`, `[8] range (0 = auto-init: byte_pos=0, bottom=0, range=255, bit_count=24; else 128..255)`, `[12] bit_count (1..24)`.
- `cmds_in` (`2 * n_cmds` bytes, `n_cmds <= 65536`): interleaved `[prob, bit]` pairs (`prob ∈ 1..255`, `bit ∈ 0..1`).
- `flags`: `0` = stream encode (keep coder state open for further calls or `img/vp8_coeff_tree_encode@0.0.0`), `1` = encode `n_cmds` symbols then flush 4 trailing bytes per RFC 6386 §7.2.
- Returns updated `byte_pos` (`0..out_cap`), or fails closed (`-1`) on `out_cap > 1 MiB`, `n_cmds > 65536`, `flags > 1`, invalid state, `prob == 0`, `bit > 1`, or output overflow.
