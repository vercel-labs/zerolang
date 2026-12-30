# timer/wheel_level@0.0.0

## x86_64

Select the hierarchical 4-level 64-slot timer wheel level (`0..3`) for tick delta: `<64`->`0`, `<4096`->`1`, `<262144`->`2`, else `3`.

- ABI: `rdi = delta` (`u64`) -> `rax = level` (`0..3`).

## arm64

- ABI: `x0 = delta` (`u64`) -> `x0 = level` (`0..3`).

## wasm32

- ABI: `(delta: i64) -> level: i32` (`0..3`).
