# ws/payload_len7@0.0.0

## x86_64

Extract the 7-bit RFC 6455 §5.2 Payload length indicator (`b1 & 0x7f`, `0..127`) from second frame byte `b1` (`0..255`).

- ABI: `rdi = b1` (`0..255`) -> `rax = len7` (`0..127`).

## arm64

Extract `b1 & 0x7f` (`0..127`).

- ABI: `x0 = b1` (`0..255`) -> `x0 = len7` (`0..127`).

## wasm32

Extract `b1 & 0x7f` (`0..127`).
