# core-arm64/fmt_i64_dec@0.0.0

## Behavior

Formats a two's-complement signed 64-bit integer `val` (`x1`) as minimal ASCII decimal (`1..21` bytes, leading `'-'` for negatives including `INT64_MIN`, no NUL) into `dst` (`x0`), returning the byte count in `x0`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = dst` (write span 21 B), `x1 = val` -> `x0 = written` (`1..21`).
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 172 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Parity counterpart of `core/fmt_i64_dec@0.0.0`.
