# timer/heap_parent_idx@0.0.0

## x86_64

Return the parent index `(idx - 1) >> 1` in a 0-indexed binary timer heap, or `-1` when `idx == 0`.

- ABI: `rdi = idx` (`u32`) -> `rax = parent` (`-1 | 0..2147483647`).

## arm64

- ABI: `x0 = idx` -> `x0 = parent`.

## wasm32

- ABI: `(idx: i32) -> parent: i32`.
