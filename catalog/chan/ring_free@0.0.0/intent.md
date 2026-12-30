# chan/ring_free@0.0.0

## x86_64

Compute remaining free slots `cap - ((tail - head) mod 2^32)` in a bounded channel ring when `cap <= 0x7fffffff` and `used <= cap`, else `-1`.

- ABI: `rdi = head`, `rsi = tail`, `rdx = cap` (`u32`) -> `rax = free` (`-1 | 0..2147483647`).
- Edge cases: empty->`cap`; full->`0`; u32 counter wrap (`head=0xfffffffe, tail=2, cap=16`)->`12`; `used > cap` or `cap > 0x7fffffff` -> `-1`.

## arm64

Compute remaining free slots `cap - ((tail - head) mod 2^32)` in a bounded channel ring when `cap <= 0x7fffffff` and `used <= cap`, else `-1`.

- ABI: `x0 = head`, `x1 = tail`, `x2 = cap` (`u32`) -> `x0 = free` (`-1 | 0..2147483647`).
- Edge cases: empty->`cap`; full->`0`; u32 counter wrap (`head=0xfffffffe, tail=2, cap=16`)->`12`; `used > cap` or `cap > 0x7fffffff` -> `-1`.

## wasm32

Return `cap - ((tail - head) mod 2^32)` if `cap <= 0x7fffffff && used <= cap`, else `-1`.

- ABI: `(head: i32, tail: i32, cap: i32) -> free: i32`.
