# core/memset@0.0.0

## Behavior

Fills `dst[0 .. len-1]` with the low 8 bits of `rsi` (`sil`) and returns `dst` in `rax`.
For `len >= 8`, broadcasts `sil` across 8 bytes via multiplication by `0x0101010101010101` and
stores 8 bytes per iteration, then fills any remaining `len % 8` bytes with a 1-byte tail loop.

## Edge-case rulings

- `len == 0`: performs zero memory writes and returns `dst`.
- Only the low 8 bits of `rsi` are used (`0x00 .. 0xff`); upper bits of `rsi` are ignored.
- Unaligned `dst` is supported (`align: 1`).
- Bytes outside `dst[0 .. len-1]` are never modified.
- Input parameter registers (`rdi`, `rsi`, `rdx`) are preserved.

## Non-goals

- SIMD or `rep stosb` encodings.

## Resource limits

- Code size: 63 bytes (<= 128-byte v1 range limit).
- Stack depth: 0 bytes.
- Fill length: `0 <= len <= profile.max_copy_bytes` (4096 in v1).
