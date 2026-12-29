# core-arm64/fmt_u64_dec@0.0.0

## Behavior

Formats an unsigned 64-bit integer `val` (`x1`) as minimal ASCII decimal (`1..20` bytes, no NUL) into `dst` (`x0`) using AArch64 `udiv`/`msub` and in-place digit reversal, returning the byte count in `x0`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = dst` (write span 20 B), `x1 = val` -> `x0 = written` (`1..20`).
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 148 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Parity counterpart of `core/fmt_u64_dec@0.0.0`.
