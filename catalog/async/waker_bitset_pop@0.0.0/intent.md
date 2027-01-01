# async/waker_bitset_pop@0.0.0

Pops the lowest set task bit from `bits[0 .. n_words)` (`u64[n_words]`, `0 <= n_words <= 64`), clears it in-place (`v & (v - 1)`), and returns `(word << 6) | ctz64(v)`, or `0xffffffff` if empty.
