# mqtt/publish_dup@0.0.0

## x86_64

Extract the PUBLISH DUP bit (`(b0 >> 3) & 1`) when packet type is PUBLISH (`3`), else `-1`.

- ABI: `rdi = b0` (`0..255`) -> `rax = dup` (`-1 | 0 | 1`).

## arm64

- ABI: `x0 = b0` -> `x0 = dup`.

## wasm32

- ABI: `(b0: i32) -> dup: i32`.
