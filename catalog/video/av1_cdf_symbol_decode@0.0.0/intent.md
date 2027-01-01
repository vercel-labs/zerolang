# video/av1_cdf_symbol_decode@0.0.0

Exact AV1 Bitstream Specification §8.2 multi-symbol adaptive arithmetic entropy decoder (`read_symbol`, `EC_PROB_SHIFT=6`, `EC_MIN_PROB=4`), §8.2.4 range renormalization (with AV1 zero-bit end-of-tile padding), and §8.2.6 in-place CDF adaptation (`rate = 3 + (N > 3) + min(count >> 4, 2)`).

## Signature
`(buf: ptr<u8>, buf_len: u64, ec_state: ptr<u8>, cdf: ptr<u8>, n_syms: u64) -> i64`
- `buf` (`read`, `align: 1`, `buf_len` in `[1, 65536]`): AV1 tile entropy bitstream.
- `ec_state` (`readwrite`, `align: 4`, `24` bytes = `6 × u32`): `{ pos, rng (32768..65535), val (0..rng-1), bit_buf (0..255), bit_cnt (0..8), disable_cdf_update (0|1) }`.
- `cdf` (`readwrite`, `align: 2`, `36` bytes = `18 × u16`): increasing CDF `cdf[0..n_syms-1]` (`<= 32768`, `cdf[n_syms-1] = 32768`) followed by adaptation count `cdf[n_syms]` (`0..32`).
- `n_syms`: alphabet size in `[2, 16]`.
- Returns decoded `symbol ∈ [0, n_syms - 1]` on success, or `-1` on invalid state/parameters.
