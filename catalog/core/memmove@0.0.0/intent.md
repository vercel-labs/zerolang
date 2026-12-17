# core/memmove@0.0.0

## Behavior

Copies `len` bytes from `src[0 .. len-1]` into `dst[0 .. len-1]` as if through a temporary
buffer, returning `dst` in `rax`. Overlapping source and destination spans are handled safely
by copying forward when `dst < src` and backward when `dst > src` (both paths use 8-byte
register-buffered word loops plus a 1-byte tail loop).

## Edge-case rulings

- `len == 0` or `dst == src`: returns `dst` immediately with zero memory accesses.
- Forward overlap (`dst < src < dst + len`): each 8-byte load completes into `r8` before writing
  at `dst + rcx <= src + rcx - 1`, never clobbering unread bytes at `>= rcx + 8`.
- Backward overlap (`src < dst < src + len`): each 8-byte load completes into `r8` before
  writing at `dst + rcx >= src + rcx + 1`, never clobbering unread bytes at `< rcx`.
- Unaligned pointers are supported (`align: 1`).
- Input parameter registers (`rdi`, `rsi`, `rdx`) are preserved.

## Non-goals

- SIMD or `rep movsb` encodings.

## Resource limits

- Code size: 116 bytes (<= 128-byte v1 range limit).
- Stack depth: 0 bytes.
- Copy length: `0 <= len <= profile.max_copy_bytes` (4096 in v1).
