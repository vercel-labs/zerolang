# core-arm64/parse_i64_dec@0.0.0

## Behavior

Strictly parses an optional leading `'+'`/`'-'` plus ASCII decimal digits from `buf[0 .. len-1]` (`x0`, `x1`) into a signed 64-bit integer, returning `val` in `x0`, status in `x1` (`0=OK, 1=EMPTY, 2=INVALID, 3=OVERFLOW`), and `consumed` index in `x2`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf`, `x1 = len` -> `x0 = val`, `x1 = status`, `x2 = consumed`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 204 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Parity counterpart of `core/parse_i64_dec@0.0.0`.
