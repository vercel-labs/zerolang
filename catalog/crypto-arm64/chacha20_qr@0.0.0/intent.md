# crypto-arm64/chacha20_qr@0.0.0

## Behavior

Constant-time RFC 8439 ChaCha20 ARX quarter-round operating in-place on four 32-bit little-endian words at `[state, state + 16)` (`x0`), erasing secret scratch registers and flags before returning `0` in `x0`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = state` (readwrite 16 B) -> `x0 = 0`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 108 bytes (zerolang-leaf-arm64-v1).
- Stack depth: 0 bytes.
- Parity counterpart of `crypto/chacha20_qr@0.0.0`.
