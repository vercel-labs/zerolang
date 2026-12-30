# mqtt/packet_type_valid@0.0.0

## x86_64

Return `1` if the 4-bit MQTT control packet type (`b0 >> 4`) is defined (`1..15`, excluding reserved `0`), else `0`.

- ABI: `rdi = b0` (`0..255`) -> `rax = valid` (`0 | 1`).
- Edge cases: `0x00`, `0x0f` -> `0`; `0x10`, `0xff` -> `1`.

## arm64

Return `1` if the 4-bit MQTT control packet type (`b0 >> 4`) is defined (`1..15`, excluding reserved `0`), else `0`.

- ABI: `x0 = b0` (`0..255`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `0x00`, `0x0f` -> `0`; `0x10`, `0xff` -> `1`.

## wasm32

Return `1` if `(b0 >> 4) >= 1`, else `0`.

- ABI: `(b0: i32) -> valid: i32`.
