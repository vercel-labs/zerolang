# codec-arm64/url_percent_valid@0.0.0

## Behavior

Return `1` if every `'%'` escape in `[buf, buf + len)` (`x0`, `x1`) is followed by two valid ASCII hex digits (`[0-9A-Fa-f]`, RFC 3986), else `0`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf`, `x1 = len` -> `x0 = 0 | 1`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 100 bytes (zerolang-leaf-arm64-v1).
- Stack depth: 0 bytes.
- Parity counterpart of `codec/url_percent_valid@0.0.0`.
