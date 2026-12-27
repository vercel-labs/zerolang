# core-arm64/strlen@0.0.0

## Behavior

Measures the length in bytes of a NUL-terminated string starting at `buf` (`x0`), bounded by `max_len` (`x1`).
Scans `buf[0 .. max_len-1]` left to right and returns in `x0` the index of the first `0x00` byte.
If no `0x00` byte appears within `max_len` bytes, returns `max_len` without reading past `buf[max_len-1]`.

## Edge-case rulings

- Bounded NUL scan (`strnlen` semantics): `zerolang-contract-v1` requires bounded `span_bytes`.
- `max_len == 0`: performs zero memory reads and returns `0`.
- `buf[0] == 0x00`: returns `0`.
- Multiple NUL bytes: stops at the first `0x00`.
- High-bit bytes (`0x80..0xff`) are non-NUL and counted normally.
- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf`, `x1 = max_len` -> `x0 = len`. Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.

## Resource limits

- Code size: 44 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Scan bound: `0 <= max_len <= profile.max_input_bytes` (4096 in v1).
