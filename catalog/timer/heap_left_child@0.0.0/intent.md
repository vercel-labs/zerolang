# timer/heap_left_child@0.0.0

## x86_64

Return the bounds-checked left-child index `2*idx + 1` in a 0-indexed binary timer heap of size `count`, or `-1` if out of range.

- ABI: `rdi = idx` (`0..2147483647`), `rsi = count` (`0..2147483647`) -> `rax = child` (`-1 | 1..2147483647`).

## arm64

- ABI: `x0 = idx`, `x1 = count` -> `x0 = child`.

## wasm32

- ABI: `(idx: i32, count: i32) -> child: i32`.
