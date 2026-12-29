# ebml_vint_decode@0.0.0

Decode an RFC 8794 EBML variable-length integer (VINT, 1..8 bytes) from `src[0..len)` (`len` in `0..4096`). When `strip_marker == 0` (Element ID mode), preserves the leading marker bit; when `strip_marker == 1` (Data Size mode), clears the leading marker bit. Rejects `len == 0`, `strip_marker > 1`, leading byte `0x00`, or `vint_len > len` with `-1`. On success writes `[value_u64, vint_len_u64]` (16 bytes LE) to `out[0..16)` and returns `0`.
