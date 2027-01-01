# video/av1_symbol_decode@0.0.0

Exact AV1 §8.2 Daala EC range/symbol arithmetic decoder across `x86_64`, `arm64`, and `wasm32`:

- `init_symbol(in_len)` (AV1 §8.2.1): auto-initializes when `state_io.symbol_range == 0` (`SymbolRange = 32768`, 15-bit XOR-inverted `SymbolValue`, `SymbolMaxBits = 8 * in_len - 15`, MSB-first zero-padded refill).
- `read_symbol(cdf_io, n_syms)` (AV1 §8.2.2): decodes a symbol in `0..n_syms-1` (`n_syms` in `2..16`) using `EC_PROB_SHIFT = 6`, `EC_MIN_PROB = 4`, exact renormalization, and optional in-place adaptive CDF update (AV1 §8.2.4) unless `(flags | state_io.disable_cdf_update) & 1`.
- `read_bool()` (AV1 §8.2.3): when `flags & 2`, decodes an equiprobable 50/50 bit without reading or modifying `cdf_io`.
- Signature: `(in_buf, in_len, state_io[32], cdf_io[34], n_syms, flags) -> symbol | -1`.
- `state_io[32]` (`8 × u32` LE): `[0] byte_pos`, `[4] bit_pos (0..7)`, `[8] symbol_value (< symbol_range)`, `[12] symbol_range (0 = auto-init, else 32768..65535)`, `[16] symbol_max_bits (i32)`, `[20] disable_cdf_update`, `[24..28]` reserved.
- `cdf_io[34]` (`17 × u16` LE): `cdf[0..n_syms-1]` (cumulative probabilities in `0..32768`) and `cdf[n_syms]` (update count `0..32`).
- Fails closed (`-1`) on `in_len > 1048576`, `n_syms == 1 || n_syms > 16`, invalid `symbol_range`, `symbol_value >= symbol_range`, `bit_pos > 7`, `byte_pos > in_len`, `cdf[i] > 32768`, or non-monotonic CDF (`prev <= cur`).
