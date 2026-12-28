# mqtt-arm64/packet_type@0.0.0

Extract the 4-bit OASIS MQTT control packet type (`b0 >> 4`, `0..15`) from fixed-header byte 0.

- ABI: `x0 = b0` (`0..255`) -> `x0 = ptype` (`0..15`).
- Edge cases: `0x10` (CONNECT)->`1`; `0x32` (PUBLISH QoS1)->`3`; `0xf0` (AUTH)->`15`; `0x0f`->`0`.
