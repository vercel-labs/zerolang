# chan/ring_used@0.0.0

## x86_64

Compute wrap-safe queued item count `(tail - head) mod 2^32` for a bounded channel ring when `used <= cap` and `used <= 0x7fffffff`, else `-1`.

- ABI: `rdi = head`, `rsi = tail`, `rdx = cap` (`u32`) -> `rax = used` (`-1 | 0..2147483647`).
- Edge cases: `head==tail`->`0`; normal `tail-head`->`k`; u32 counter wrap (`head=0xfffffffe, tail=2, cap=16`)->`4`; `used > cap` -> `-1`.

## arm64

Compute wrap-safe queued item count `(tail - head) mod 2^32` for a bounded channel ring when `used <= cap` and `used <= 0x7fffffff`, else `-1`.

- ABI: `x0 = head`, `x1 = tail`, `x2 = cap` (`u32`) -> `x0 = used` (`-1 | 0..2147483647`).
- Edge cases: `head==tail`->`0`; normal `tail-head`->`k`; u32 counter wrap (`head=0xfffffffe, tail=2, cap=16`)->`4`; `used > cap` -> `-1`.

## wasm32

Return `(tail - head) mod 2^32` if `used <= cap && used <= 0x7fffffff`, else `-1`.

- ABI: `(head: i32, tail: i32, cap: i32) -> used: i32`.
