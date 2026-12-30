# mqtt/connack_rc_is_error@0.0.0

## x86_64

Return `1` if MQTT v5.0 §2.4 Reason Code `rc` indicates an error (`rc >= 0x80`), else `0`.

- ABI: `rdi = rc` (`0..255`) -> `rax = is_err` (`0 | 1`).

## arm64

- ABI: `x0 = rc` -> `x0 = is_err`.

## wasm32

- ABI: `(rc: i32) -> is_err: i32`.
