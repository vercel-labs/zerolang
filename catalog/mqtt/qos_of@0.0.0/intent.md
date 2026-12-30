# mqtt/qos_of@0.0.0

## x86_64

Return the 2-bit QoS (`0..2`) of an MQTT PUBLISH fixed-header byte (`b0 >> 4 == 3`), or `-1` if `b0` is not a PUBLISH packet or has malformed QoS `3`.

- ABI: `rdi = b0` (`0..255`) -> `rax = qos` (`-1 | 0 | 1 | 2`).
- Edge cases: `0x30`->`0`; `0x32`->`1`; `0x3d` (DUP+QoS2+RETAIN)->`2`; `0x36` (QoS3)->`-1`; `0x10` (CONNECT)->`-1`.

## arm64

Return the 2-bit QoS (`0..2`) of an MQTT PUBLISH fixed-header byte (`b0 >> 4 == 3`), or `-1` if `b0` is not a PUBLISH packet or has malformed QoS `3`.

- ABI: `x0 = b0` (`0..255`) -> `x0 = qos` (`-1 | 0 | 1 | 2`).
- Edge cases: `0x30`->`0`; `0x32`->`1`; `0x3d` (DUP+QoS2+RETAIN)->`2`; `0x36` (QoS3)->`-1`; `0x10` (CONNECT)->`-1`.

## wasm32

Return PUBLISH QoS (`0..2`) if `(b0 >> 4) == 3` and QoS != 3, else `-1`.

- ABI: `(b0: i32) -> qos: i32`.
