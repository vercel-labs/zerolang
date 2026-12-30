# ws/is_masked@0.0.0

## x86_64

Return `1` if the RFC 6455 §5.2 `MASK` bit (`(b1 >> 7) & 1`) is set in second frame byte `b1` (`0..255`), else `0`.

- ABI: `rdi = b1` (`0..255`) -> `rax = masked` (`0 | 1`).

## arm64

Return `(b1 >> 7) & 1`.

- ABI: `x0 = b1` (`0..255`) -> `x0 = masked` (`0 | 1`).

## wasm32

Return `(b1 >> 7) & 1`.
