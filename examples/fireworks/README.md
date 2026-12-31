# fireworks

An 18-second New Year's Eve fireworks show over a city and its reflection in the water. It runs live in the browser with sound.

## Quick start

Serve the folder and open it in a browser with WebGPU, such as Chrome, Edge or Safari 26 or later:

```sh
python3 -m http.server 8000 --directory examples/fireworks
```

Open `http://localhost:8000/` and press **Play**. The city and the water move from the start. After the show the smoke drifts away, the button comes back, and you can play it again.

Python's server does not send the headers that threads need, so this runs on one thread. Add `?fps` to the address to see the frame rate.

## Deploy

The folder is a static site. In Vercel, set the Root Directory to `examples/fireworks`, leave the build command empty and set the output directory to `.`. `vercel.json` sends the two headers that let the page share memory between workers.

## How it works

`fireworks.wasm` runs the show. It moves the stars, the burst lights and the smoke, paints the skyline once and makes the whole soundtrack. `fireworks.wgsl` draws the result with WebGPU. The script in `index.html` loads both, uploads each frame's data and keeps the picture in time with the sound.

When the page can share memory, `fireworks-threads.wasm` splits the smoke between up to four workers. The picture is the same with any number of workers. The page falls back to one thread when it can't use threads, and shows a message when WebGPU is missing.

The picture fills the window at any shape, framed the same way as `ocean-wasm`. A wide window shows more sky, city and water at the sides. A tall one crops the sides a little and shows more above and below. The canvas is sized in device pixels, up to 2 for each CSS pixel, and dense screens get spark trails at twice the resolution. The skyline is painted for the middle square and continues mirrored past its ends.

The water is drawn straight to the canvas at its full resolution. Its ripples are smooth noise with no visible cells, and each reflection is averaged over the area that its pixel covers. Small crests on the ripples catch sharp glints, but only from light that stands out: city lamps and sparks, not smoke or sky.

At exactly 1080x1080 each canvas pixel is two by two scene pixels, so nothing above the water is resampled.

The city never stops. One clock runs from page load through every show, so the water does not jump. Between shows nothing is simulated: the wasm only passes on the frame number, and the shaders draw the city lights and the water.

## Files

| Path | What it is |
| --- | --- |
| `src/wasm32/fireworks.hex` | Simulation, skyline and sound, 48 functions |
| `src/wasm32/fireworks-threads.hex` | The simulation step on shared memory, 35 functions |
| `src/aarch64/fireworks.hex` | The whole show as an AArch64 Linux program, picture and sound |
| `project.json` | Where each routine sits in the AArch64 program, for `zero verify-elf` |
| `fireworks.wasm`, `fireworks-threads.wasm` | Packed from the two wasm32 sources |
| `fireworks.wgsl` | Draw passes |

Both wasm modules use a fixed 16 MiB of memory. Neither uses relaxed SIMD.

Threads need their own module. It imports shared memory and `fireworks.wasm` owns its memory, so one file can't be both.

## AArch64

`src/aarch64/fireworks.hex` is a static Linux program with no libc. It draws the 1,080 frames on the CPU and makes the soundtrack:

```sh
zero pack --file examples/fireworks/src/aarch64/fireworks.hex --out fireworks --executable
printf '\0\0\0\0\70\4\0\0\1\0\0\0' | ./fireworks > frames.rgb 3> sound.wav
```

Standard input takes three little-endian `u32` values: the first frame, the end frame and the step. Here they are 0, 1080 and 1. Frames go to standard output as raw 1080x1080 RGB, 60 a second, which is 3.8 GB for the whole show. The WAV goes to file descriptor 3, and only when the first frame is 0. Without `3>`, the program draws the picture and skips the sound.

To make a video, pipe the frames to FFmpeg:

```sh
printf '\0\0\0\0\70\4\0\0\1\0\0\0' | ./fireworks 3> sound.wav |
  ffmpeg -f rawvideo -pixel_format rgb24 -video_size 1080x1080 -framerate 60 -i - -i sound.wav -pix_fmt yuv420p fireworks.mp4
```

The picture is not the same as the live page, which draws with WebGPU.

The file is 19,776 bytes: 11,584 of code, 5,140 of tables, 288 of headers, and 2,764 of zeros that keep the tables off the executable pages. It used 178 MiB of memory in a full run, measured with 4 KiB pages.

## Check it

```sh
zero verify-wasm-leaf --wasm examples/fireworks/fireworks.wasm --target wasm32-browser
zero verify-wasm-leaf --wasm examples/fireworks/fireworks-threads.wasm --target wasm32-browser-threads --worker-only
zero verify-elf --elf fireworks --project examples/fireworks --layout standalone --max-bss-bytes 268435456
node --test examples/fireworks/tests/fireworks.test.ts
```

`verify-elf` checks the AArch64 program's layout, instructions, jumps, returns and system calls. It does not prove that memory accesses stay in bounds.

The test also checks that both `.wasm` files match their sources. On AArch64 Linux it runs the program and compares frame 0 and the soundtrack with known digests. It does not test the WebGPU drawing.

After a change to a wasm32 source, pack it again:

```sh
zero pack --file examples/fireworks/src/wasm32/fireworks.hex --out examples/fireworks/fireworks.wasm
zero pack --file examples/fireworks/src/wasm32/fireworks-threads.hex --out examples/fireworks/fireworks-threads.wasm
```
