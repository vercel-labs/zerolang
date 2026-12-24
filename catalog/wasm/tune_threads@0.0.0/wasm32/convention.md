# Calling Convention: wasm/tune_threads@0.0.0 (wasm32-browser)

- Export: `tune_threads_step(state_ptr: i32, elapsed_ns: i64) -> i32`
- Memory: exported unshared `memory` (`min = 1`, `max = 1`, 65536 bytes, flags `0x01`)
- State: 8-byte aligned `state_ptr <= 65256` holding `count`, `index`, `best_threads`, `done`, `best_ns`, and `candidates[0..count-1]`
- Output: next candidate thread count while probing, `best_threads` once `done == 1`, or `0` on invalid header or pointer
