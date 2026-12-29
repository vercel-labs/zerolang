# rat/cmp_u32@0.0.0

## x86_64

Compare two unsigned 32-bit rational numbers `n1/d1` and `n2/d2` via overflow-free 64-bit cross-multiplication: `0` if `d1==0 || d2==0`, `1` if `<`, `2` if `==`, `3` if `>`.

- ABI: `rdi=n1, rsi=d1, rdx=n2, rcx=d2` (`u32`) -> `rax = ord` (`0..3`).
- Edge cases: zero denom -> `0`; `1/2 == 2/4` -> `2`; `1/3 < 1/2` -> `1`; `2/3 > 3/5` -> `3`; `(2^32-1)/(2^32-2) < (2^32-2)/(2^32-3)` -> `1`.

## arm64

Compare two unsigned 32-bit rational numbers `n1/d1` and `n2/d2` via overflow-free 64-bit cross-multiplication: `0` if `d1==0 || d2==0`, `1` if `<`, `2` if `==`, `3` if `>`.

- ABI: `x0=n1, x1=d1, x2=n2, x3=d2` (`u32`) -> `x0 = ord` (`0..3`).
- Edge cases: zero denom -> `0`; `1/2 == 2/4` -> `2`; `1/3 < 1/2` -> `1`; `2/3 > 3/5` -> `3`; `(2^32-1)/(2^32-2) < (2^32-2)/(2^32-3)` -> `1`.
