# Intent: fireworks

## Purpose

Play an 18-second fireworks show over a city at night, with sound: live in a browser, and as frames and a WAV from an AArch64 Linux program.

In the browser, the simulation, the skyline and the sound run in WebAssembly (`wasm32-browser` with fixed-width `v128` SIMD and no host imports). A WebGPU draw pass (`fireworks.wgsl` and `index.html`) turns them into the picture. Every instruction in both modules comes from `src/wasm32/`, written by hand or copied unchanged from the catalog.

The AArch64 program (`src/aarch64/fireworks.hex`) is static, uses no libc and draws the whole picture on the CPU.

## Users

- Visitors to the hosted page, on a laptop or a phone
- Developers and agents who check hand-written WebAssembly and AArch64 with `zero`

## Behavior and priorities

1. The show is the same every time: 1,080 steps of 1/60 second, 66 star emissions and an 18-second stereo soundtrack at 48 kHz
2. The picture follows the sound. When a device falls behind, the page skips drawing but never skips a simulation step
3. The city and the water move from page load. The fireworks and the sound start only after the visitor presses Play
4. The smoke is lit by the bursts. After the last burst it fades to a faint glow from the city, then drifts away within 14 seconds. The picture never freezes, and Play comes back for as many shows as the visitor wants
5. The camera stands still. The picture fills the window at any shape with no bars and no stretching, framed as in `ocean-wasm`, and is drawn in device pixels up to 2 for each CSS pixel. At 1080x1080 each canvas pixel is two by two scene pixels, so nothing above the water is resampled. The water is smooth, with no cells, steps or single-pixel noise at any size, and small sharp glints on its crests reflect the city lights and the fireworks
6. The threaded module gives the same result as the single-threaded one with any number of workers
7. The page works on one thread without the cross-origin headers, and shows a message without WebGPU
8. Every function in both modules passes `zero verify-wasm-leaf`, and the AArch64 program passes `zero verify-elf`
9. The AArch64 program writes the same frames and the same WAV on every run. It writes the WAV to file descriptor 3, only when it draws frame 0
10. The address of the page can set the number of workers, but never more than four or the number of cores

## Out of scope

- Interaction with the fireworks, other shows or other lengths
- Drawing without WebGPU
- An AArch64 program that opens a window, plays sound or encodes video
- The same picture from the page and the AArch64 program

## Trade-offs

- Smoke is simulated only inside the square, so in wider or taller views it thins out near those edges
- The page does not lower its resolution on a slow GPU. It skips drawn frames instead
- Memory is fixed at 16 MiB. The sound, the skyline and the smoke use the same memory one after another
- The modules do not use relaxed SIMD, so the smoke can differ from the AArch64 program by rounding
- The AArch64 program holds its pages of tables and code apart, which costs 2,764 bytes of zeros
- `zero verify-elf` does not prove memory bounds in the AArch64 program
- `fireworks.wasm` and `fireworks-threads.wasm` are committed because the static page fetches them directly
