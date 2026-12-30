# chan/batch_clamp@0.0.0

## x86_64

Return the clamped batch transfer count `min(avail, min(want, limit))` over unsigned 32-bit integers.

- ABI: `rdi = avail`, `rsi = want`, `rdx = limit` (`u32`) -> `rax = count` (`u32`).

## arm64

- ABI: `x0 = avail`, `x1 = want`, `x2 = limit` -> `x0 = count`.

## wasm32

- ABI: `(avail: i32, want: i32, limit: i32) -> count: i32`.
