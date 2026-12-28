# timer/backoff_exp_cap@0.0.0

Compute overflow-safe exponential backoff delay `min(base * 2^attempt, cap)` over unsigned 32-bit inputs.

- ABI: `rdi = base`, `rsi = attempt`, `rdx = cap` (`u32`) -> `rax = delay` (`u32`).
- Edge cases: `base=0`->`0`; `attempt=0`->`min(base, cap)`; `attempt=3`->`base*8`; `attempt>=32` (with `base>0`)->`cap`; `base>cap`->`cap`.
