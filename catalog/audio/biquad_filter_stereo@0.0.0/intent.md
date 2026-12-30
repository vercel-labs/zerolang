# audio/biquad_filter_stereo@0.0.0

Applies an in-place Transposed Direct-Form II stereo biquad filter across `frames` interleaved float32 L/R sample pairs, updating `state`.

## wasm32

In-place Transposed Direct-Form II stereo biquad filter across `frames` (`<= 512`) interleaved float32 L/R pairs, updating `state` and returning `frames`.

- ABI: `(samples, coeffs, state, frames: i32) -> processed: i32`.
