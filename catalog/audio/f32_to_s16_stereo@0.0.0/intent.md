# audio/f32_to_s16_stereo@0.0.0

Clamps `count` float32 samples in `src` to `[-1.0, 1.0]`, scales by `32767.0`, and stores signed 16-bit LE PCM samples into `dst`, returning `count`.

## wasm32

Clamps `count` (`<= 1024`) float32 samples in `src` to `[-1.0, 1.0]`, scales by `32767.0`, and stores signed 16-bit LE PCM into `dst`, returning `count`.

- ABI: `(dst, src, count: i32) -> written: i32`.
