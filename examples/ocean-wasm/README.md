# ocean-wasm

Hand-authored WebAssembly (`wasm32-browser`, `7,197` bytes, zero imports, `v128` SIMD) open-ocean simulation paired with a minimal 136-line WebGPU draw pass (`ocean.wgsl`) matching `examples/ocean`. At startup, `ocean.wasm` caches the static initial JONSWAP + Phillips wave spectrum `h0(k)` in SoA arrays, precomputes the 256-entry base-4 `digitrev4` table, and bakes static Cloud/Foam (`256x256`) and Capillary (`128x128`) lookup textures into linear memory. Every frame, `step_frame` synthesizes two 256x256 wave cascades using quantized 10-second periodic dispersion with 4-wide `f32x4` SIMD spectrum synthesis, a zero-transpose 4-row `f32x4` SIMD fused radix-4 2D IFFT in L1 scratch memory, 4-wide `f32x4` SIMD spatial slopes and Jacobian folding/foam fields, L2-warm contiguous SIMD 32x32 conservative block height bounds, camera parameters, and the 64-byte GPU uniform block. `index.html` uploads the wave fields as hardware linear-filtered textures (core `rgba16float`/`rg16float` by default, or `rgba32float`/`rg32float` with `?f32=1` when `float32-filterable` is supported), and `ocean.wgsl` samples them to raymarch and shade water and sky.

## Install and quick start

Install `zero` from a release binary:

```sh
curl -fsSL https://zerolang.ai/install.sh | sh
```

Check the hex source, pack `ocean.wasm`, validate and statically verify every function, and trace an invocation on the built-in interpreter:

```sh
zero fmt --target wasm32-browser --file examples/ocean-wasm/src/wasm32/ocean.hex --check
zero lint-offsets --target wasm32-browser --file examples/ocean-wasm/src/wasm32/ocean.hex
zero lint --target wasm32-browser --file examples/ocean-wasm/src/wasm32/ocean.hex
zero pack --file examples/ocean-wasm/src/wasm32/ocean.hex --out examples/ocean-wasm/ocean.wasm
zero validate-wasm --wasm examples/ocean-wasm/ocean.wasm --target wasm32-browser --require-padded
zero verify-wasm-leaf --wasm examples/ocean-wasm/ocean.wasm --target wasm32-browser
zero trace --wasm examples/ocean-wasm/ocean.wasm --invoke buffer_table_ptr --fuel 1000 --max-steps 16 --json
```

The packed `ocean.wasm` (`7,197` bytes, `sha256:22b65111d026cea422f0ce2ffb476bfc68ec3444a09cead3cbc2e1f31ad3da97`) and optional multi-threaded `ocean-threads.wasm` (`8,261` bytes, `sha256:9e3a32b309c7df3e2951d6e4fdf6b944294c4e0cf087d1e9b4d35c97d96ea86a`, target `wasm32-browser-threads`) are committed next to `index.html`, so the example runs on any static host with no build step and the test fails if either binary drifts from its `.hex` source.

When the page is cross-origin isolated (`Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp`, enabling `SharedArrayBuffer`) and `navigator.hardwareConcurrency > 1`, `index.html` loads `ocean-threads.wasm`, spawns persistent `ocean-threads-worker.js` workers, and drives the embedded `tune_threads_step` routine (adapted from `catalog/wasm/tune_threads@0.0.0`) over `[1, 2, 4, ...]` workers to lock onto the fastest worker count (ties favor fewer workers). On single-core hosts, when `SharedArrayBuffer`/COOP-COEP is unavailable, or with `?threads=0`, `index.html` stays on single-threaded `ocean.wasm` (`1` worker, zero headers needed).

Verify the threads module directly:

```sh
zero fmt --target wasm32-browser-threads --file examples/ocean-wasm/src/wasm32/ocean-threads.hex --check
zero lint-offsets --target wasm32-browser-threads --file examples/ocean-wasm/src/wasm32/ocean-threads.hex
zero lint --target wasm32-browser-threads --file examples/ocean-wasm/src/wasm32/ocean-threads.hex
zero pack --file examples/ocean-wasm/src/wasm32/ocean-threads.hex --out examples/ocean-wasm/ocean-threads.wasm
zero validate-wasm --wasm examples/ocean-wasm/ocean-threads.wasm --target wasm32-browser-threads --require-padded
zero verify-wasm-leaf --wasm examples/ocean-wasm/ocean-threads.wasm --target wasm32-browser-threads --worker-only
```

Run the test:

```sh
zero test --scripts --dir examples/ocean-wasm
```

Serve `examples/ocean-wasm/` over localhost and open `index.html` in a WebGPU-capable browser (such as Chrome or Edge):

```sh
python3 -m http.server 8000 --directory examples/ocean-wasm
```

Then open `http://localhost:8000/`. The page fetches the committed `ocean.wasm`. The folder is a static site that deploys as is: set the Vercel Root Directory to `examples/ocean-wasm`, leave the build command empty, and set the output directory to `.`, with no headers or rewrites. The canvas fills its container at any aspect ratio via `ResizeObserver` (`viewport-fit=cover`, `touch-action: none`, no scroll or zoom), renders at `devicePixelRatio` capped at `2`, adapts camera framing so the horizon and sun stay framed on wide and tall portrait screens, scales internal resolution dynamically to hold 60 fps, shows a compact single-line auto-fading HUD (tap to expand details), and displays a fallback notice that names the cause when WebGPU is unavailable or the program files fail to load. Pass `?size=1080` (or `?w=W&h=H`) to lock dimensions, `?drs=0` to disable dynamic resolution scaling, or `?f32=1` to request `rgba32float`/`rg32float` textures when `float32-filterable` is available. Press `1`, `2`, or `3` to switch cameras (default, low close-up, aerial) and `Space` to pause or resume the 10-second loop.

## Exports and memory layout

The module exports one 256-page (`16 MiB`, `min = max = 256`) linear memory (`memory`) and three functions:

| Export | Signature | Description |
| --- | --- | --- |
| `memory` | `256` pages (`16 MiB`) | Fixed linear memory holding wave cascades, slopes, block bounds, baked LUTs, GPU uniforms, and static spectrum cache |
| `prepare` | `(time_sec: f32) -> i32` | Synthesizes both 256x256 SIMD FFT wave cascades, slopes, Jacobians, and 32x32 block bounds for `time_sec` (mod `10.0` s) |
| `step_frame` | `(w: i32, h: i32, time_ms: i32, flags: i32) -> i32` | Wraps `time_ms` mod `10,000` ms, runs `prepare`, selects camera from `flags`, writes the 64-byte WebGPU uniform block at `0x485100`, returns `0x485100` |
| `buffer_table_ptr` | `() -> i32` | Returns `0x485140`, pointing to nine `(offset: u32, byteLength: u32)` GPU upload descriptors |

`flags` bits match `examples/ocean`: bit `1` selects the low close-up camera and bit `2` selects the aerial camera.

| Buffer index | Address | Size | Contents |
| --- | --- | --- | --- |
| `0` (`uniforms`) | `0x485100` | `64` B | `width, height, time_sec, cap_shift, cam_y, pitch_sin, pitch_cos, focal, H_max, H_min, flags, base_haze` |
| `1` (`hD0`) | `0x180000` | `1,048,576` B | Cascade 0 `256x256` `vec4<f32>` `[h, Dx, Dz, J]` field (uploaded per frame) |
| `2` (`sl0`) | `0x280000` | `524,288` B | Cascade 0 `256x256` `vec2<f32>` `[sx, sz]` slopes (uploaded per frame) |
| `3` (`hD1`) | `0x300000` | `1,048,576` B | Cascade 1 `256x256` `vec4<f32>` `[h, Dx, Dz, J]` field (uploaded per frame) |
| `4` (`sl1`) | `0x400000` | `524,288` B | Cascade 1 `256x256` `vec2<f32>` `[sx, sz]` slopes (uploaded per frame) |
| `5` (`block_Hmax`) | `0x483000` | `4,096` B | Conservative 32x32 maximum wave height bounds |
| `6` (`block_Hmin`) | `0x484000` | `4,096` B | Conservative 32x32 minimum wave height bounds |
| `7` (`tLUT`) | `0x500000` | `1,048,576` B | Static `256x256` `vec4<f32>` Cloud (`r`) + Foam (`g`) FBM lookup texture (uploaded once) |
| `8` (`tCap`) | `0x600000` | `262,144` B | Static `128x128` `vec4<f32>` 2-octave capillary gradient lookup texture (uploaded once) |

FFT scratch buffers occupy `0x000000..0x17ffff` (`1.5 MiB`, SoA `re`/`im`) plus `0x640000..0x6bffff` (`512 KiB` pass-0 transposed scratch), L1 4-row SIMD FFT scratch sits at `0x486000..0x487fff` (`8 KiB`), the precomputed `bitrev8` table sits at `0x480800..0x480bff` (`1 KiB`), the 112-byte constant pool sits at `0x485980`, and the cached static SoA initial spectrum sits at `0xc00000..0xffffff` (`4 MiB`).

## Measured numbers

- Module size: `7,197` bytes (`3,444` bytes `gzip -9`, `14` functions, padded 5-byte LEB128 section and body headers, zero imports, `usesSimd: true`)
- Linear memory: `256` pages (`16,777,216` bytes fixed, zero growth)
- Static verification: all `14` functions pass `zero verify-wasm-leaf --target wasm32-browser` (`21/21` bounded loops)
- Seamless 10-second loop wrap (`t = 0 ms` vs `t = 10,000 ms`): `0` differing bytes across all `4,464,768` bytes of GPU upload buffers
- Numerical fidelity vs radix-2 reference at `t = 3.5 s`: `128.1 dB` PSNR (`hD0`), `124.8 dB` PSNR (`hD1`), `110–113 dB` PSNR (`sl0`/`sl1`), bit-exact `tLUT`/`tCap` and `block_Hmax`/`block_Hmin`
- Visual fidelity at `t = 3.5 s` (`1080x1080` WebGPU render vs `examples/ocean` x86-64 PNG, previous `5,970`-byte build, not re-measured for the `7,197`-byte build): `51.29` dB PSNR (`f32` textures, `0.21%` of pixels `> 5/255`) and `49.66` dB PSNR (`f16` textures, `0.35%` `> 5/255`)
- Chrome WebGPU on Apple M1 (previous `6,347`-byte build, not re-measured for the `7,197`-byte build, 8-core Apple M1 GPU, `apple / metal-3`, Chrome 159, `f16` default, 620+ frames, recorder off):
  - `1080x1080` (`540x540` pt at 2x, `100%` scale, `630` frames): `59.88` fps median (`60.00` fps mean, `56.18` fps worst 1%), `8.4` ms median Wasm `step_frame` (`8.6` ms p99)
  - Full Retina window (`1200x1050` pt at 2x, DRS `64%` -> `1536x1344`, `629` frames): `59.88` fps median (`59.91` fps mean, `54.95` fps worst 1%), `8.4` ms median Wasm `step_frame` (`8.6` ms p99)
  - Tall 9:16 window (`540x960` pt at 2x, `100%` scale -> `1080x1920`, `628` frames): `59.88` fps median (`60.00` fps mean, `58.48` fps worst 1%), `8.4` ms median Wasm `step_frame` (`8.6` ms p99)
- Single-core Wasm simulation (30 interleaved paired rounds × 25 frames, radix-4 `7,197`-byte build vs previous radix-2 `5,970`-byte build):
  - V8 / Node `v24.24.0` on 1 Intel Xeon vCPU @ 2.90 GHz: `2.682` ms median `step_frame` (`1.382× faster` than `3.707` ms, 95% CI `[1.373× faster, 1.391× faster]`)
  - Wasmtime `52.0.1` on 1 Intel Xeon vCPU @ 2.90 GHz: `3.229` ms median `step_frame` (`1.162× faster` than `3.753` ms, 95% CI `[1.160× faster, 1.166× faster]`)
  - V8 / Node `v24.10.0` on AMD EPYC 7R13 (Windows x64): `2.673` ms median `step_frame` (`1.322× faster` than `3.533` ms, 95% CI `[1.314× faster, 1.331× faster]`)
- Multi-threaded Wasm simulation (`ocean-threads.wasm`, `8,261` bytes / `4,028` bytes `gzip -9`, `19/19` verified functions, `24/24` bounded loops, `zero trace --detect-races` clean, `0` differing bytes across `W = 1, 2, 4` vs `ocean.wasm`, 30 interleaved paired rounds × 25 frames):
  - Single-thread shared-memory overhead (`W = 1` vs `ocean.wasm`): `1.008× slower` on V8 Linux (`2.706` ms vs `2.685` ms), Wasmtime `52.0.1` (`3.249` ms vs `3.222` ms), and V8 Windows (`2.689` ms vs `2.668` ms)
  - V8 / Node `v24.10.0` `worker_threads` on AMD EPYC 7R13 (2 physical cores / 4 logical threads, A/A check `1.002× faster`):
    - `W = 2`: `1.899` ms median (`1.857× faster` than radix-2 baseline `3.526` ms, `1.530× faster` than `W = 1` `2.687` ms)
    - `W = 4`: `1.550` ms median (`2.282× faster` than radix-2 baseline `3.537` ms, `1.693× faster` than radix-4 single-threaded `2.679` ms, `1.626× faster` than `W = 1` `2.694` ms)
  - V8 / Node `v24.24.0` on 1 Intel Xeon vCPU (oversubscribed): `W = 2` is `1.058× slower` and `W = 4` is `1.110× slower` than `W = 1`, confirming `tune_threads_step` keeps single-core hosts at `1` worker
