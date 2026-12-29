# rng/pcg32@0.0.0 proof card

- Code size: 94 bytes (27 instructions, 0 loops, 0 stack bytes).
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: 50 consecutive outputs match O'Neill PCG-XSH-RR bit-for-bit.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
