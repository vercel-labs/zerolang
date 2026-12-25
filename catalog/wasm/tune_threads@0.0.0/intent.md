# wasm/tune_threads@0.0.0

## Behavior

Drive runtime thread-count tuning over a caller-supplied list of candidate thread counts in linear memory and keep the fastest count.

State block layout at `state_ptr` (8-byte aligned, `state_ptr <= 65256`, `24 + 4 * count` bytes):

- `+0` (`u32`): `count`, number of candidate thread counts (`1..64`)
- `+4` (`u32`): `index`, number of completed trials (`0..count`)
- `+8` (`u32`): `best_threads`, fastest thread count seen so far
- `+12` (`u32`): `done`, `0` while trying candidates and `1` once all candidates have been timed
- `+16` (`u64`): `best_ns`, fastest elapsed time in nanoseconds seen so far
- `+24 + 4 * i` (`u32`): `candidates[i]`, candidate thread count `i` for `0 <= i < count`

On each call `tune_threads_step(state_ptr, elapsed_ns)`:

1. If `state_ptr > 65256`, `(state_ptr & 7) != 0`, `count == 0`, or `count > 64`, return `0` without modifying memory.
2. If `index >= count`, set `done = 1` and return `best_threads`.
3. Otherwise record `elapsed_ns` for `candidates[index]`. If `index == 0` or `elapsed_ns < best_ns` (unsigned), update `best_threads = candidates[index]` and `best_ns = elapsed_ns`. Ties keep the earlier candidate so fewer threads win when timings match.
4. Store `index = index + 1`. If `index + 1 >= count`, set `done = 1` and return `best_threads`. Otherwise set `done = 0` and return `candidates[index + 1]` as the next thread count to try.

## Non-goals

- Does not measure wall-clock time or spawn workers directly. WebAssembly core and browser modules have no ambient clock or thread-spawn import, so the host times one run at the current thread count and feeds `elapsed_ns` into `tune_threads_step`.
- Does not dynamically grow linear memory or accept more than 64 candidates.

## Limits and rulings

- Target is `wasm32-browser` (`zerolang-wasm32-browser-v1`) with 1 page (65536 bytes) of unshared linear memory and zero host imports, so it runs on both browser main threads and workers.
- Straight-line O(1) execution per step with 0 loops and no traps on any input.
- Calling `tune_threads_step` again after `done == 1` is idempotent and keeps returning `best_threads`.
