# Calling Convention: shade-wasm/sdf_smin@0.0.0 (wasm32-core)

- Export: `sdf_smin(a: f32, b: f32, k: f32) -> f32`
- Memory: exported unshared `memory` (`min = 1`, `max = 1`, 65536 bytes, flags `0x01`), never accessed
- Formula: `kk = max(k, 1e-6); h = max(kk - |a - b|, 0) / kk; return min(a, b) - h*h*kk*0.25`
