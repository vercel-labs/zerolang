# chan/ring_mask@0.0.0

## x86_64

Return the ring index bitmask `cap - 1` (`0..0x7fffffff`) when `cap` (`u32`) is a power of two in `1..0x80000000`, else `-1`.

- ABI: `rdi = cap` (`u32`) -> `rax = mask` (`-1 | 0..2147483647`).
- Edge cases: `0`->`-1`; `1`->`0`; `64`->`63`; `3` (non-pow2)->`-1`; `0x80000000`->`0x7fffffff`; `0x80000001`->`-1`.

## arm64

Return the ring index bitmask `cap - 1` (`0..0x7fffffff`) when `cap` (`u32`) is a power of two in `1..0x80000000`, else `-1`.

- ABI: `x0 = cap` (`u32`) -> `x0 = mask` (`-1 | 0..2147483647`).
- Edge cases: `0`->`-1`; `1`->`0`; `64`->`63`; `3` (non-pow2)->`-1`; `0x80000000`->`0x7fffffff`; `0x80000001`->`-1`.

## wasm32

Return `cap - 1` if `cap` is a power of two in `1..0x80000000`, else `-1`.

- ABI: `(cap: i32) -> mask: i32`.
