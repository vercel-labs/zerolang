# ws/is_fin@0.0.0

## x86_64

Return `1` if the RFC 6455 §5.2 FIN bit (`b0 >> 7`) is set in first frame byte `b0` (`0..255`), else `0`.

- ABI: `rdi = b0` (`0..255`) -> `rax = fin` (`0 | 1`).
- Edge cases: `0x81` (FIN text), `0x88` (FIN close), `0xff` -> `1`; `0x01` (fragmented text), `0x7f` -> `0`.

## arm64

Return `1` if the RFC 6455 §5.2 FIN bit (`b0 >> 7`) is set in first frame byte `b0` (`0..255`), else `0`.

- ABI: `x0 = b0` (`0..255`) -> `x0 = fin` (`0 | 1`).
- Edge cases: `0x81` (FIN text), `0x88` (FIN close), `0xff` -> `1`; `0x01` (fragmented text), `0x7f` -> `0`.
