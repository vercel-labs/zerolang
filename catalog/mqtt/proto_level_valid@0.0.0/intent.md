# mqtt/proto_level_valid@0.0.0

## x86_64

Return `1` if `level` is a recognized MQTT protocol version (`3`=v3.1, `4`=v3.1.1, `5`=v5.0), else `0`.

- ABI: `rdi = level` (`0..255`) -> `rax = valid` (`0 | 1`).

## arm64

- ABI: `x0 = level` -> `x0 = valid`.

## wasm32

- ABI: `(level: i32) -> valid: i32`.
