# der/len_write@0.0.0

Encode an unsigned 32-bit length `val` (`0..4294967295`) in canonical X.690 §10.1 DER length format into `out[0..out_len)` (1 byte for `0..127`, `0x81 b0` for `128..255`, `0x82 b0 b1` for `256..65535`, `0x83 b0 b1 b2` for `65536..16777215`, `0x84 b0 b1 b2 b3` for `>= 16777216`). Returns `1..5` bytes written on success, or `-1` (leaving `out` untouched) if `out_len` is insufficient.

Pure memory-write leaf, 0 stack bytes.
