# chan/ring_advance@0.0.0

## x86_64

Advance a power-of-two ring slot index by `delta`: `(idx + delta) & mask` (`u32`).

- ABI: `rdi = idx`, `rsi = delta`, `rdx = mask` (`u32`) -> `rax = next` (`u32`).

## arm64

- ABI: `x0 = idx`, `x1 = delta`, `x2 = mask` -> `x0 = next`.

## wasm32

- ABI: `(idx: i32, delta: i32, mask: i32) -> next: i32`.
