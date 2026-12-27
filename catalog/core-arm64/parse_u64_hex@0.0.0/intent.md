# core-arm64/parse_u64_hex@0.0.0

## Behavior

Strictly parses ASCII hexadecimal digits (`0-9`, `a-f`, `A-F`) from `buf[0 .. len-1]` (`x0`, `x1`) into an unsigned 64-bit integer, returning `val` in `x0`, status in `x1` (`0=OK, 1=EMPTY, 2=INVALID, 3=OVERFLOW`), and `consumed` index in `x2`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf`, `x1 = len` -> `x0 = val`, `x1 = status`, `x2 = consumed`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 136 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Parity counterpart of `core/parse_u64_hex@0.0.0`.
