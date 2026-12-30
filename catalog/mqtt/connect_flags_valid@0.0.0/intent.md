# mqtt/connect_flags_valid@0.0.0

## x86_64

Validate MQTT v5.0 §3.1.2.3 CONNECT flags byte `f`: reserved bit 0 must be `0`, Will QoS `(f >> 3) & 3` must not be `3`, and when Will Flag `(f & 4)` is `0`, Will QoS and Will Retain must be `0`.

- ABI: `rdi = f` (`0..255`) -> `rax = valid` (`0 | 1`).

## arm64

- ABI: `x0 = f` -> `x0 = valid`.

## wasm32

- ABI: `(f: i32) -> valid: i32`.
