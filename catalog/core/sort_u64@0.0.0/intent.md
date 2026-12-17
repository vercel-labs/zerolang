# core/sort_u64@0.0.0

Sorts an array of `count` unsigned 64-bit integers in place in ascending unsigned order (`arr[0] <= arr[1] <= ... <= arr[count-1]`).

## Behavior

- Implements iterative in-place binary Heapsort (guaranteed `O(n log n)` worst-case time, `O(1)` auxiliary space, 0 stack bytes).
- For `count < 2`, returns immediately without touching `arr`.
- Uses unsigned 64-bit comparisons (`jae`), ordering `0 < 2^63 - 1 < 2^63 < 2^64 - 1`.
- Not stable (not observable on plain `uint64_t` keys).
