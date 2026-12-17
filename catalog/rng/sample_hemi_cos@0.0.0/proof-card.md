# rng/sample_hemi_cos@0.0.0 proof card

- Code size: 429 bytes (116 instructions, 0 loops, 0 stack bytes) plus 96 bytes `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: 400 samples across poles and diagonal normals are unit length, upper hemisphere, and match `cos/pi` within `1e-5`.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
