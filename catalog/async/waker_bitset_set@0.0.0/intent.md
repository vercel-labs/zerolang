# async/waker_bitset_set@0.0.0

Sets waker bit `task_id` in `bits[0 .. n_words)` (`u64[n_words]`, `0 <= n_words <= 64`, supporting up to 4,096 tasks).

- Returns `1` if the bit transitioned `0 -> 1` (newly woken); returns `0` leaving memory unchanged if already set or `(task_id >> 6) >= n_words`.
