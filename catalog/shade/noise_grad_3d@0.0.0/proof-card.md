# shade/noise_grad_3d@0.0.0 proof card

- Code size: 758 bytes (191 instructions, 1 loop, 80 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: matches reference 3D quintic gradient noise oracle and central finite-difference gradient check within `5e-4` across negative and positive coordinates.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
