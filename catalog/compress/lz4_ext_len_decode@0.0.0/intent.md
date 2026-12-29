# lz4_ext_len_decode@0.0.0

Decode an LZ4 extended length field from `src[pos..src_len)` (`0 <= src_len, pos <= 4096`) given initial 4-bit nibble `base` (`0..15`). If `base < 15`, consumes 0 bytes and returns `base`. If `base == 15`, sums bytes while equal to `255` plus the terminating `< 255` byte and returns `(consumed << 32) | total_len`. Returns `UINT64_MAX` (`-1` as two's complement `0xffffffffffffffff`) if `pos > src_len` or the `0xFF` run is truncated.
