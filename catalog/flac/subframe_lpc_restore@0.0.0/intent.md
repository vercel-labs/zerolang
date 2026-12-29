# flac/subframe_lpc_restore@0.0.0

Restore `count` signed 32-bit FLAC subframe samples in-place from `order` warm-up samples (`samples[0..order)`) and `count - order` residuals (`samples[order..count)`) using FIR LPC coefficients `coeffs[0..order)` and right-shift `qlp_shift`.

- Computes `samples[i] += (sum_{k=0..order-1} (i64)coeffs[k] * (i64)samples[i - 1 - k]) >> qlp_shift` with 64-bit signed accumulation and arithmetic right shift.
- Fails closed (`-1`) without modifying `samples` if `order == 0`, `order > 32`, `order > count`, or `qlp_shift > 31`; otherwise returns `count`.
