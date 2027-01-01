# sync/seqlock_step@0.0.0

Sequence lock write-begin / write-end transition (`even = published`, `odd = writer active`).

- `is_write_begin != 0`: transitions even `seq[0]` to `seq[0] + 1` (odd) and returns `1`; fails with `0` if already odd.
- `is_write_begin == 0`: transitions odd `seq[0]` to `seq[0] + 1` (even) and returns `1`; fails with `0` if already even.
