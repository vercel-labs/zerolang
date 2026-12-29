# ws/opcode@0.0.0

## x86_64

Extract the 4-bit RFC 6455 §5.2 WebSocket opcode (`b0 & 0x0f`, `0..15`) from first frame byte `b0` (`0..255`).

- ABI: `rdi = b0` (`0..255`) -> `rax = op` (`0..15`).
- Edge cases: `0x81` -> `1` (text); `0x82` -> `2` (binary); `0x88` -> `8` (close); `0x89` -> `9` (ping); `0x8a` -> `10` (pong).

## arm64

Extract the 4-bit RFC 6455 §5.2 WebSocket opcode (`b0 & 0x0f`, `0..15`) from first frame byte `b0` (`0..255`).

- ABI: `x0 = b0` (`0..255`) -> `x0 = op` (`0..15`).
- Edge cases: `0x81` -> `1` (text); `0x82` -> `2` (binary); `0x88` -> `8` (close); `0x89` -> `9` (ping); `0x8a` -> `10` (pong).
