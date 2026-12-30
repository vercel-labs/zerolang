# chan/ring_contig_read@0.0.0

## x86_64

Return the contiguous readable item count before ring wrap-around `min(used, cap - (head & (cap - 1)))` for a power-of-two ring (`cap` in `1..0x40000000`) when `used <= cap`, else `-1`.

- ABI: `rdi = head`, `rsi = tail`, `rdx = cap` (`u32`) -> `rax = contig` (`-1 | 0..2147483647`).

## arm64

- ABI: `x0 = head`, `x1 = tail`, `x2 = cap` -> `x0 = contig`.

## wasm32

- ABI: `(head: i32, tail: i32, cap: i32) -> contig: i32`.
