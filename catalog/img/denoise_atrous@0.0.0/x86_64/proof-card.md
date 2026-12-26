# img/denoise_atrous@0.0.0 proof card

- Code size: 709 bytes (190 instructions, 4 loops, 96 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: preserves flat images, reduces variance on noisy flats, preserves sharp normal/depth edges, and passes contract-minimum guarded 1-pixel buffers and hostile overflowing dimensions.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
