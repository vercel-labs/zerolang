# chan/watermark_state@0.0.0

## x86_64

Classify channel queue backpressure watermark hysteresis: `3`=invalid (`low_wm > high_wm`), `2`=high_pressure (`used >= high_wm`), `0`=low_clear (`used <= low_wm`), `1`=mid_hold (`low_wm < used < high_wm`).

- ABI: `rdi = used`, `rsi = low_wm`, `rdx = high_wm` (`u32`) -> `rax = state` (`0..3`).

## arm64

- ABI: `x0 = used`, `x1 = low_wm`, `x2 = high_wm` -> `x0 = state`.

## wasm32

- ABI: `(used: i32, low_wm: i32, high_wm: i32) -> state: i32`.
