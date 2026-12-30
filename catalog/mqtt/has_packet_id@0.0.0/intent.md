# mqtt/has_packet_id@0.0.0

## x86_64

Return `1` if the MQTT v5.0 control packet byte `b0` requires a 2-byte Packet Identifier (`PUBACK..UNSUBACK` types `4..11`, or `PUBLISH` type `3` with `QoS in {1, 2}`), else `0`.

- ABI: `rdi = b0` (`0..255`) -> `rax = has_id` (`0 | 1`).

## arm64

- ABI: `x0 = b0` -> `x0 = has_id`.

## wasm32

- ABI: `(b0: i32) -> has_id: i32`.
