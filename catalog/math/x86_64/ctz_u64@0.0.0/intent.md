# math/ctz_u64

Count trailing zero bits in unsigned 64-bit `x` (`0..64`, returning `64` when `x == 0`), portable across all x86-64 CPUs without `tzcnt`/`bsf`.
