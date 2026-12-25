# core-arm64/strlen@0.0.0

## Behavior

Measures the length in bytes of a NUL-terminated string starting at `buf`, bounded by `max_len`.
Scans `buf[0 .. max_len-1]` for the first `0x00` byte and returns its 0-based index in `x0`.
If no `0x00` byte appears within `max_len` bytes, returns `max_len` without reading past
`buf[max_len-1]`.

## Edge-case rulings

- Bounded NUL scan (`strnlen` semantics): `zerolang-contract-v1` requires bounded `span_bytes`
  and `termination.max_iterations`, and `verify-leaf` rejects unbounded scans. Taking `max_len`
  in `x1` gives exact C `strlen` on any NUL-terminated string within `max_len` while remaining
  statically provable.
- `max_len == 0`: performs zero reads and returns `0`.
- Leading NUL (`buf[0] == 0x00`, `max_len >= 1`): returns `0`.
- Multiple NUL bytes: stops at the first `0x00`.
- High-bit bytes (`0x80..0xff`) are non-NUL and counted normally.
- Preserves all GPRs except `x0`.

## Non-goals

- Unbounded 1-argument `strlen` (cannot be bounded in `zerolang-contract-v1` or `verify-leaf`).

## Resource limits

- Code size: 22 bytes (<= 128-byte v1 range limit).
- Stack depth: 0 bytes.
- Scan bound: `0 <= max_len <= profile.max_input_bytes` (4096 in v1).
