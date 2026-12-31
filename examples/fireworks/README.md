# fireworks

An 18-second New Year's Eve fireworks show over a city and its reflection in the water. It runs live in the browser with sound.

## Quick start

Serve the folder and open it in a browser with WebGPU, such as Chrome, Edge or Safari 26 or later:

```sh
python3 -m http.server 8000 --directory examples/fireworks
```

Open `http://localhost:8000/` and press **Start with sound**. The replay button appears when the show ends.

Python's server does not send the headers that threads need, so this runs on one thread. Add `?fps` to the address to see the frame rate.

## Deploy

The folder is a static site. In Vercel, set the Root Directory to `examples/fireworks`, leave the build command empty and set the output directory to `.`. `vercel.json` sends the two headers that let the page share memory between workers.

## How it works

`fireworks.wasm` runs the show. It moves the stars, the burst lights and the smoke, paints the skyline once and makes the whole soundtrack. `fireworks.wgsl` draws the result with WebGPU. The script in `index.html` loads both, uploads each frame's data and keeps the picture in time with the sound.

When the page can share memory, `fireworks-threads.wasm` splits the smoke between up to four workers. The picture is the same with any number of workers. The page falls back to one thread when it can't use threads, and shows a message when WebGPU is missing.

The picture is always the full 1080x1080 square, scaled to fit the window.

## Files

| Path | What it is |
| --- | --- |
| `src/wasm32/fireworks.hex` | Simulation, skyline and sound, 48 functions |
| `src/wasm32/fireworks-threads.hex` | The simulation step on shared memory, 35 functions |
| `src/aarch64/fireworks.hex` | The same simulation step for AArch64, 15 routines |
| `fireworks.wasm`, `fireworks-threads.wasm` | Packed from the two wasm32 sources |
| `fireworks.wgsl` | Draw passes |

Both wasm modules use a fixed 16 MiB of memory. Neither uses relaxed SIMD.

Threads need their own module. It imports shared memory and `fireworks.wasm` owns its memory, so one file can't be both.

## AArch64

`src/aarch64/fireworks.hex` holds 14 hand-written routines and `particle_step_trail_3d` from the catalog. Each routine sits at the offset its heading gives, because `step` and `sim` call the others.

The routines take a pointer to the 16 MiB show state in `x0`. The state has the same layout as the wasm memory, and its first 64 KiB starts as the tables in `fireworks.wasm`. Call `lattice` once, then `step` for each frame, then `blend` before drawing.

There is no AArch64 drawing, skyline or sound here, so the file does not make a picture on its own.

## Check it

```sh
zero verify-wasm-leaf --wasm examples/fireworks/fireworks.wasm --target wasm32-browser
zero verify-wasm-leaf --wasm examples/fireworks/fireworks-threads.wasm --target wasm32-browser-threads --worker-only
node --test examples/fireworks/tests/fireworks.test.ts
```

The test also verifies every AArch64 routine and checks that both `.wasm` files match their sources. It does not test the drawing.

After a change to a wasm32 source, pack it again:

```sh
zero pack --file examples/fireworks/src/wasm32/fireworks.hex --out examples/fireworks/fireworks.wasm
zero pack --file examples/fireworks/src/wasm32/fireworks-threads.hex --out examples/fireworks/fireworks-threads.wasm
```
