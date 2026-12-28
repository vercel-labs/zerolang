# chan/ring_free@0.0.0

Compute remaining free slots `cap - ((tail - head) mod 2^32)` in a bounded channel ring when `cap <= 0x7fffffff` and `used <= cap`, else `-1`.

- ABI: `rdi = head`, `rsi = tail`, `rdx = cap` (`u32`) -> `rax = free` (`-1 | 0..2147483647`).
- Edge cases: empty->`cap`; full->`0`; u32 counter wrap (`head=0xfffffffe, tail=2, cap=16`)->`12`; `used > cap` or `cap > 0x7fffffff` -> `-1`.
