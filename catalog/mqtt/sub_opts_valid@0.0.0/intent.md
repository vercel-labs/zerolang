# mqtt/sub_opts_valid@0.0.0

## x86_64

Validate MQTT v5.0 §3.8.3.1 Subscription Options byte `opt`: reserved bits `6..7` must be `0`, Maximum QoS `(opt & 3)` must not be `3`, and Retain Handling `(opt >> 4) & 3` must not be `3`.

- ABI: `rdi = opt` (`0..255`) -> `rax = valid` (`0 | 1`).

## arm64

- ABI: `x0 = opt` -> `x0 = valid`.

## wasm32

- ABI: `(opt: i32) -> valid: i32`.
