# core/memcpy@0.0.0

## x86_64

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

## arm64

## Behavior

Copies `len` (`x2`) bytes from `src[0 .. len-1]` (`x1`) into `dst[0 .. len-1]` (`x0`) using a verified byte copy loop, returning `dst` in `x0`.

## Edge-case rulings

- `dst` and `src` must be disjoint per `contract.json` (`memory.disjoint_pairs`); use `core-arm64/memmove` for overlapping spans.
- `len == 0`: performs zero memory accesses and returns `dst`.
- Bytes outside `dst[0 .. len-1]` are never modified.
- ABI (`zerolang-leaf-arm64-v1`): `x0 = dst`, `x1 = src`, `x2 = len` -> `x0 = dst`. Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.

## Resource limits

- Code size: 32 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Copy length: `0 <= len <= profile.max_copy_bytes` (4096 in v1).

## wasm32

Copy `len` bytes from disjoint `src` to `dst` in linear memory and return `dst`.

- Export: `memcpy` with signature `(i32 dst, i32 src, i32 len) -> i32 dst_out` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: accepts any disjoint in-bounds spans `[dst, dst + len)` and `[src, src + len)` anywhere within the 65536-byte linear memory page with `len <= 4096`. If `len > 4096` or either span exceeds `65536` (including 32-bit wrap), performs zero writes and returns `0`.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Parity counterpart of `core/memcpy@0.0.0`.
