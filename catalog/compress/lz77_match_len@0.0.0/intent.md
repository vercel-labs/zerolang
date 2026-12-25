# compress/lz77_match_len

Compute the longest common byte-prefix length (`0..max_len`) between `[a, a + max_len)` and `[b, b + max_len)` (supporting overlapping LZ77 sliding-window spans).
