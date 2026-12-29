# core/sort_u64@0.0.0

## x86_64

Sorts an array of `count` unsigned 64-bit integers in place in ascending unsigned order (`arr[0] <= arr[1] <= ... <= arr[count-1]`).

## Behavior

- Implements iterative in-place binary Heapsort (guaranteed `O(n log n)` worst-case time, `O(1)` auxiliary space, 0 stack bytes).
- For `count < 2`, returns immediately without touching `arr`.
- Uses unsigned 64-bit comparisons (`jae`), ordering `0 < 2^63 - 1 < 2^63 < 2^64 - 1`.
- Not stable (not observable on plain `uint64_t` keys).

## arm64

## Behavior

Sorts an array of `count` (`x1`) unsigned 64-bit integers at `arr` (`x0`) in place in ascending unsigned order using zero-stack selection sort.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = arr` (readwrite span `count * 8` B, 8-byte aligned), `x1 = count` -> `()`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 104 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Parity counterpart of `core/sort_u64@0.0.0`.

## wasm32

Sorts `count` unsigned 64-bit little-endian integers at `arr` in place in ascending unsigned order, returning `0` on success or `-1` on out-of-bounds inputs.

- Export: `sort_u64` with signature `(i32 arr, i32 count) -> i32 status` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts any in-bounds `[arr, arr + count*8)` within the 65536-byte linear memory page with `count <= 4096`. If `count > 4096` or `arr + count*8 > 65536` (including wrap), performs zero writes and fails closed with `-1`.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Parity counterpart of `core/sort_u64@0.0.0`.
