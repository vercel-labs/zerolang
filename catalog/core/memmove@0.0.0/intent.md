# core/memmove@0.0.0

## x86_64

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

## arm64

## Behavior

Copies `len` (`x2`) bytes from `src[0 .. len-1]` (`x1`) into `dst[0 .. len-1]` (`x0`) as if through a temporary buffer, returning `dst` in `x0`.
Overlapping source and destination spans are handled safely by choosing forward byte copy when `dst < src` and backward byte copy when `dst > src`.

## Edge-case rulings

- `len == 0` or `dst == src`: returns `dst` immediately with zero memory accesses.
- `dst < src`: copies forward from index `0` up to `len - 1`, never overwriting unread source bytes.
- `dst > src`: copies backward from index `len - 1` down to `0`, never overwriting unread source bytes.
- Bytes outside `dst[0 .. len-1]` are never modified.
- ABI (`zerolang-leaf-arm64-v1`): `x0 = dst`, `x1 = src`, `x2 = len` -> `x0 = dst`. Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.

## Resource limits

- Code size: 80 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Copy length: `0 <= len <= profile.max_copy_bytes` (4096 in v1).

## wasm32

Copy `len` bytes from `src` to `dst` safely even when spans overlap, returning `dst`.

- Export: `memmove` with signature `(i32 dst, i32 src, i32 len) -> i32 dst_out` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: accepts any in-bounds spans `[dst, dst + len)` and `[src, src + len)` anywhere within the 65536-byte linear memory page with `len <= 4096`. If `len > 4096` or either span exceeds `65536` (including 32-bit wrap), performs zero writes and returns `0`.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Parity counterpart of `core/memmove@0.0.0`.
