# timer/wheel_slot_at_level@0.0.0

## x86_64

Compute bucket slot `(tick >> (6 * level)) & 63` (`0..63`) in a 4-level 64-slot hierarchical timer wheel (`level` in `0..3`), returning `-1` if `level > 3`.

- ABI: `rdi = tick` (`u64`), `rsi = level` (`0..255`) -> `rax = slot` (`-1 | 0..63`).

## arm64

- ABI: `x0 = tick`, `x1 = level` -> `x0 = slot`.

## wasm32

- ABI: `(tick: i64, level: i32) -> slot: i32`.
