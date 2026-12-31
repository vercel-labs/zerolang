# Intent: fireworks

## Purpose

Play an 18-second fireworks show over a city at night, live in a browser, with sound.

The simulation, the skyline and the sound run in WebAssembly (`wasm32-browser` with fixed-width `v128` SIMD and no host imports). A WebGPU draw pass (`fireworks.wgsl` and `index.html`) turns them into the picture. Every instruction in both modules comes from `src/wasm32/`, written by hand or copied unchanged from the catalog.

## Users

- Visitors to the hosted page, on a laptop or a phone
- Developers and agents who check hand-written WebAssembly and AArch64 with `zero`

## Behavior and priorities

1. The show is the same every time: 1,080 steps of 1/60 second, 66 star emissions and an 18-second stereo soundtrack at 48 kHz
2. The picture follows the sound. When a device falls behind, the page skips drawing but never skips a simulation step
3. Sound starts only after the visitor presses the start button
4. The smoke is lit by the bursts. After the last burst it fades to a faint glow from the city
5. The full square picture is always visible, whatever the shape of the window
6. The threaded module gives the same result as the single-threaded one with any number of workers
7. The page works on one thread without the cross-origin headers, and shows a message without WebGPU
8. Every function in both modules passes `zero verify-wasm-leaf`, and every AArch64 routine passes `zero verify-leaf`

## Out of scope

- Interaction with the fireworks, other shows or other lengths
- Drawing without WebGPU
- An AArch64 program that draws or plays sound

## Trade-offs

- Memory is fixed at 16 MiB. The sound, the skyline and the smoke use the same memory one after another
- The modules do not use relaxed SIMD, so the smoke can differ from the AArch64 routines by rounding
- `fireworks.wasm` and `fireworks-threads.wasm` are committed because the static page fetches them directly
