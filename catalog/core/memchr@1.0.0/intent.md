# core/memchr@1.0.0

## Behavior

Scans `buf[0 .. len-1]` left to right for the first occurrence of `(uint8_t)byte` (`dl`).
Returns a pointer `&buf[i]` in `rax` if found, or `0` (NULL) if absent.

## Edge-case rulings

- Parameter order follows the zerolang catalog span convention (`rdi = buf`, `rsi = len`,
  `rdx = byte`), matching `zerolang-leaf-v1` so the routine self-verifies directly under `verify-leaf`.
- `len == 0`: performs zero reads and returns `0`.
- Multiple occurrences: always returns the pointer to the first (lowest-index) match.
- NUL byte (`0x00`) and high-bit bytes (`0x80..0xff`) are matched like any other byte.
- Bytes past `buf[len-1]` are never read.
- Input parameter registers (`rdi`, `rsi`, `rdx`) are preserved.

## Non-goals

- Returning an index (use `core/find_byte` for bounded index return with `max_param` propagation).
- SIMD or `repne scasb` encodings.

## Resource limits

- Code size: 28 bytes (<= 128-byte v1 range limit).
- Stack depth: 0 bytes.
- Scan length: `0 <= len <= profile.max_input_bytes` (4096 in v1).
