# core/memcmp@0.0.0

## x86_64

## Behavior

Compares `a[0 .. len-1]` and `b[0 .. len-1]` lexicographically as unsigned bytes.
Returns `0` if all `len` bytes match; otherwise returns `(int64_t)a[i] - (int64_t)b[i]`
(in `[-255, 255]`) at the smallest index `i` where `a[i] != b[i]`.
Skips matching 8-byte chunks in bulk, then drops to a 1-byte loop on the first differing
chunk or final tail to locate the exact first differing byte.

## Edge-case rulings

- `len == 0`: performs zero reads and returns `0`.
- Unsigned byte ordering: `0x80 > 0x7f` (returns `+1`), `0x00 - 0xff == -255`, `0xff - 0x00 == +255`.
- Identical or overlapping pointers `a` and `b` are valid (`disjoint_pairs: []`).
- Unaligned pointers are supported (`align: 1`).
- Input parameter registers (`rdi`, `rsi`, `rdx`) are preserved.

## Non-goals

- Constant-time cryptographic comparison (short-circuits on first mismatch).
- SIMD or `repe cmpsb` encodings.

## Resource limits

- Code size: 60 bytes (<= 128-byte v1 range limit).
- Stack depth: 0 bytes.
- Compare length: `0 <= len <= profile.max_input_bytes` (4096 in v1).

## arm64

## Behavior

Compares `a[0 .. len-1]` (`x0`) and `b[0 .. len-1]` (`x1`) lexicographically as unsigned bytes for `len` (`x2`) bytes.
Returns `0` in `x0` if all `len` bytes match, otherwise returns `(int64_t)a[i] - (int64_t)b[i]` at the smallest mismatch index `i`, in `[-255, 255]`.

## Edge-case rulings

- `len == 0`: performs zero memory reads and returns `0`.
- Unsigned byte comparison: `0xff > 0x00`, returning `+255` (not `-1`).
- Stops at the first mismatching byte without reading further.
- ABI (`zerolang-leaf-arm64-v1`): `x0 = a`, `x1 = b`, `x2 = len` -> `x0 = diff`. Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.

## Resource limits

- Code size: 52 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Compare length: `0 <= len <= profile.max_input_bytes` (4096 in v1).

## wasm32

Compare `a[0..len-1]` and `b[0..len-1]` lexicographically as unsigned bytes, returning `0` if all `len` bytes match or `(i32)a[i] - (i32)b[i]` (in `[-255, 255]`) at the first mismatch.

- Export: `memcmp` with signature `(i32 a, i32 b, i32 len) -> i32 diff` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: accepts any in-bounds spans `[a, a + len)` and `[b, b + len)` anywhere within the 65536-byte linear memory page with `len <= 4096`. If `len > 4096` or either span exceeds `65536` (including 32-bit wrap), fails closed by returning `-256` (outside `[-255, 255]`, never `0`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `core/memcmp@0.0.0`.
