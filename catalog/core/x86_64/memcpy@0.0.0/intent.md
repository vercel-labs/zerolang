# core/memcpy@0.0.0

## Behavior

Copies `len` bytes from `src[0 .. len-1]` into `dst[0 .. len-1]` and returns `dst` in `rax`.
Bulk copies run 8 bytes per iteration using unaligned 64-bit loads and stores, followed by a
1-byte tail loop for `len % 8` remaining bytes.

## Edge-case rulings

- `len == 0`: performs zero memory reads or writes and returns `dst`.
- Unaligned `dst` and/or `src`: supported at any byte alignment (`align: 1`).
- Disjoint spans only: `dst` and `src` must not overlap (`disjoint_pairs: [["rdi", "rsi"]]`);
  callers with potentially overlapping buffers must use `core/memmove`.
- Bytes outside `dst[0 .. len-1]` are never modified.
- Input parameter registers (`rdi`, `rsi`, `rdx`) are preserved on return.

## Non-goals

- Overlapping copies (handled by `core/memmove`).
- SIMD or `rep movsb` encodings (excluded from `zerolang-leaf-v1`).

## Resource limits

- Code size: 54 bytes (<= 128-byte v1 range limit).
- Stack depth: 0 bytes.
- Copy length: `0 <= len <= profile.max_copy_bytes` (4096 in v1).
