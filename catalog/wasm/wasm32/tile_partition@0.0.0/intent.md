# wasm/tile_partition@0.0.0

## Purpose

Compute the exact balanced partition boundary `b(i, n, nth) = floor(u64(i) * u64(n) / u64(nth))`
for splitting `n` work items (such as matrix rows or activation chunks) across `nth` worker
threads in WebAssembly without 32-bit multiplication overflow or division-by-zero traps.

## Behavior

On each call `tile_bound(i, n, nth)`:

1. If `nth == 0`, returns `0` without trapping.
2. If `i >=u nth`, returns `n` (clamping the upper boundary so `tile_bound(nth, n, nth) == n`).
3. Otherwise computes `floor((u64(i) * u64(n)) / u64(nth))` in unsigned 64-bit arithmetic and
   returns the exact `i32` result (guaranteed `<= n < 2^32`).

Worker `w` (`0 <= w < nth`) owns the half-open slice `[tile_bound(w, n, nth), tile_bound(w + 1, n, nth))`.
Across `w = 0 .. nth - 1`, those slices are pairwise disjoint, non-overlapping, and cover `[0, n)` exactly.

## Non-goals

- Does not touch linear memory, spawn workers, or synchronize shared state.
- Does not pack two boundaries into one return value; callers invoke `tile_bound(w, n, nth)` and
  `tile_bound(w + 1, n, nth)` to stay single-result under `wasm32` core ABI.
