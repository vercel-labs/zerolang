# mqtt/publish_retain@0.0.0

## x86_64

Extract the PUBLISH RETAIN bit (`b0 & 1`) when packet type is PUBLISH (`3`), else `-1`.

- ABI: `rdi = b0` (`0..255`) -> `rax = retain` (`-1 | 0 | 1`).

## arm64

- ABI: `x0 = b0` -> `x0 = retain`.

## wasm32

- ABI: `(b0: i32) -> retain: i32`.
