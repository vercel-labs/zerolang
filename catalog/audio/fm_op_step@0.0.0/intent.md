# audio/fm_op_step@0.0.0

Phase-modulated `f32` FM oscillator block generator: reads `count` modulation samples from `mod_in` and a 16-byte state `{ u32 phase, u32 phase_inc, f32 mod_scale, f32 gain }`, evaluates a branchless `C^1` parabolic sine `4*t*(1 - |t|) * gain` on wrapped 32-bit phase `t = (i32)(phase + trunc_i32(mod_in[i] * mod_scale)) * 2^-31`, stores `dst[i]`, advances `phase += phase_inc`, writes back `state[0]`, and returns `dst`.

## wasm32

Phase-modulated float32 FM oscillator over `count` (`<= 1024`) samples using parabolic sine `4*t*(1-|t|)*gain`, updating `state[0]` and returning `dst`.

- ABI: `(dst, mod_in, state, count: i32) -> dst_out: i32`.
