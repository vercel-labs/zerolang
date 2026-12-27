# Hot-loop replacement example (C and Rust hosts)

This example pairs a verified 474-byte x86-64 AVX2 Adler-32 routine (`src/x86_64/adler32_avx2.hex`) with two host programs written in C and Rust. Both hosts load the exact packed bytes into a `W^X` memory page (`mmap` read-write, copy, then `mprotect` read-execute) and call the routine with the System V x86-64 ABI `(rdi = ptr, rsi = len) -> eax`. Because `zerolang-avx2-v1` statically verifies input lengths in `0..4096` bytes, both hosts chunk inputs larger than 4096 bytes into `<= 4096`-byte calls and combine chunk checksums with RFC 1950 `adler32_combine`.

No compiler or assembler produces any byte of `adler32_avx2.hex`.

## Requirements

- Linux x86-64 with AVX2 (`zero host-features` lists `zerolang-avx2-v1` with `run=true`)
- `zero` (from PATH, `dist/zero`, or `node src/cli.ts`)
- A C compiler (`clang` or `gcc`), `python3`, and optionally `rustc`

## One-command run

```sh
bash examples/hot-loop/run.sh
```

Pass `--quick` for a shorter smoke run. The script verifies and lints `adler32_avx2.hex`, checks RFC 1950 test vectors in `guest-exec`, packs the raw bytes into a temporary directory, compiles the C and Rust hosts, diffs outputs across 18 inputs from 0 bytes to 4 MiB against `zlib.adler32`, and runs randomized interleaved paired benchmarks with an A/A control and 95% confidence interval.
