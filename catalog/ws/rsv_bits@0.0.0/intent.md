# ws/rsv_bits@0.0.0

## x86_64

Extract the 3-bit RFC 6455 §5.2 extension reserved field `RSV1..RSV3` (`(b0 >> 4) & 7`, `0..7`) from first frame byte `b0` (`0..255`).

- ABI: `rdi = b0` (`0..255`) -> `rax = rsv` (`0..7`).

## arm64

Extract `(b0 >> 4) & 7` (`0..7`).

- ABI: `x0 = b0` (`0..255`) -> `x0 = rsv` (`0..7`).

## wasm32

Extract `(b0 >> 4) & 7` (`0..7`).
