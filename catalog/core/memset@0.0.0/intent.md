# core/memset@0.0.0

## x86_64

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

## arm64

## Behavior

Fills `dst[0 .. len-1]` (`x0`, `x2`) with the low 8 bits of `byte` (`w1[7:0]`) using a verified byte store loop, returning `dst` in `x0`.

## Edge-case rulings

- `len == 0`: performs zero memory writes and returns `dst`.
- High bits of `x1` above bit 7 are masked off (`and w1, w1, #0xff`).
- Bytes outside `dst[0 .. len-1]` are never modified.
- ABI (`zerolang-leaf-arm64-v1`): `x0 = dst`, `w1 = byte`, `x2 = len` -> `x0 = dst`. Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.

## Resource limits

- Code size: 32 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Fill length: `0 <= len <= profile.max_copy_bytes` (4096 in v1).

## wasm32

Fill `dst[0..len-1]` with `(uint8_t)byte` in linear memory and return `dst`.

- Export: `memset` with signature `(i32 dst, i32 byte, i32 len) -> i32 dst_out` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Parity counterpart of `core/memset@0.0.0`.
