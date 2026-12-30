# rat/dec_rescale_ok@0.0.0

Decimal64 / `u64` scale-alignment overflow guard: return `1` if `val * 10^delta_scale` fits in an unsigned 64-bit integer without overflow (`val == 0`, or `delta_scale <= 19` and each decimal step `<= floor(UINT64_MAX / 10)`), else `0`.

- ABI (x86_64): `rdi = val` (`u64`), `rsi = delta_scale` (`u32`) -> `rax = ok` (`0 | 1`).
- ABI (arm64): `x0 = val` (`u64`), `x1 = delta_scale` (`u32`) -> `x0 = ok` (`0 | 1`).
- ABI (wasm32): `(val: i64, delta_scale: i32) -> i32` (`0 | 1`).
