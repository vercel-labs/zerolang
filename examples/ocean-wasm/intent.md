# Intent: ocean-wasm

## Purpose

Simulate the open ocean. Make the waves loop every 10 seconds with no visible jump.

The simulation runs in WebAssembly (`wasm32-browser` with fixed-width `v128` SIMD and zero host imports) paired with a minimal WebGPU draw pass (`ocean.wgsl` and `index.html`). Every byte of the WebAssembly module comes verbatim from `src/wasm32/ocean.hex` with no compiler, assembler, or code generator.

## Users

- Browser visitors viewing the hosted static page (`index.html` fetching `./ocean.wasm` and `./ocean.wgsl` with no build step)
- Developers and agents verifying WebAssembly formatting, offset linting, validation, static leaf verification, interpreter tracing, and V8 SIMD execution with `zero`

## Behavior and priorities

1. Deterministic bit-exact 10-second periodic wave loop across all nine GPU upload buffers (`step_frame` wraps `time_ms` modulo `10000` ms)
2. Zero host imports and fixed 256-page (`16 MiB`) linear memory so the module instantiates cleanly in any standard WebAssembly SIMD runtime
3. Static verification under `zero validate-wasm --require-padded` and `zero verify-wasm-leaf` across every defined function
4. Committed `ocean.wasm` kept byte-identical to `zero pack --file src/wasm32/ocean.hex` so static hosting works without a build step

## Out of scope

- Interactive wave editing, physics collisions, audio, or server-side rendering
- Dynamic memory growth or host-imported math libraries

## Trade-offs

- Fixed 256x256 cascades and prebaked lookup textures keep runtime memory flat and frame times predictable at the cost of fixed spatial resolution
- `ocean.wasm` is the one committed packed binary allowed in the repository because the static WebGPU page fetches it directly
