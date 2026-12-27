# Calling Convention: wasm/tile_partition@0.0.0 (wasm32-browser)

- Export: `tile_bound(i: i32, n: i32, nth: i32) -> i32`
- Memory: exported unshared `memory` (`min = 1`, `max = 1`, 65536 bytes, flags `0x01`), untouched (`pure`)
- Inputs: unsigned 32-bit boundary index `i`, total item count `n`, worker count `nth`
- Output: `0` when `nth == 0`, `n` when `i >=u nth`, otherwise `floor(u64(i) * u64(n) / u64(nth))`
