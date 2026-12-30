# ws/is_rsv1@0.0.0

## x86_64

Return `1` if the RFC 6455 §5.2 / RFC 7692 permessage-deflate `RSV1` bit (`(b0 >> 6) & 1`) is set in first frame byte `b0` (`0..255`), else `0`.

- ABI: `rdi = b0` (`0..255`) -> `rax = rsv1` (`0 | 1`).

## arm64

Return `(b0 >> 6) & 1`.

- ABI: `x0 = b0` (`0..255`) -> `x0 = rsv1` (`0 | 1`).

## wasm32

Return `(b0 >> 6) & 1`.
