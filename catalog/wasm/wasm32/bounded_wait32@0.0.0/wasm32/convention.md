# Calling Convention: wasm/bounded_wait32@0.0.0 (wasm32-browser-threads)

- Export: `bounded_wait32(addr: i32, expected: i32, timeout_ns: i32, max_retries: i32) -> i32`
- Memory: imported shared `env.memory` (`min = 1`, `max = 1`, 65536 bytes, flags `0x03`)
- Worker-only: must run on a worker thread (`[[CanBlock]] = true`), declare with `--worker-only`
- Output: `1` when `*addr != expected`, `0` when `max_retries` expires, `-1` (`0xffffffff`) when `addr > 65532` or `(addr & 3) != 0`
