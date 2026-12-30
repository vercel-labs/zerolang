# phys/verlet_step_2d@0.0.0

## x86_64

Advances a 2D Verlet particle `(pos, prev)` in place using acceleration `acc` and float32 `dt^2` bits in `ecx`.

## arm64

Advances a 2D Verlet particle `(pos, prev)` in place using acceleration `acc` and float32 `dt^2` bits in `w3`.

## wasm32

Performs one 2D float32 Verlet integration step `next = 2*pos - prev + acc*dt^2`, updating `pos` and `prev` in place (`<= 61440`), returning `0`.

- ABI: `(pos: i32, prev: i32, acc: i32, dt2_bits: i32) -> ok: i32` (`wasm32-browser`, `mem_write`).
