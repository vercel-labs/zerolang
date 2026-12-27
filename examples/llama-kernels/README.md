# Verified `llama.cpp` quantized matmul kernels

Drop-in x86-64 AVX-512 VNNI `Q4_0` (517 bytes) and `Q8_0` (434 bytes) decode kernels for `llama.cpp`, authored directly as verified machine-code `.hex` leaves and loaded at runtime into W^X pages after SHA-256 verification.

## Quick start

Requirements: a Linux x86-64 host with AVX-512 VNNI, `gcc`/`g++`, `cmake`, `git`, `python3`, `curl`, and `node` (with `pnpm install` completed at the repository root).

Verify the `.hex` kernels and run the Tier-2 Z3 fragment proofs:

```sh
node examples/llama-kernels/verify.ts
```

Build stock and patched `llama.cpp` in a private per-user cache directory (`0700`), verify greedy token parity, and benchmark decode (`tg128`) and prefill (`pp512`):

```sh
bash examples/llama-kernels/bench.sh
```

Pass an existing GGUF model to skip downloading, or switch quantization (`q4_0` or `q8_0`):

```sh
bash examples/llama-kernels/bench.sh --model /path/to/Llama-3.2-1B-Instruct-Q4_0.gguf
bash examples/llama-kernels/bench.sh --quant q8_0 --pairs 10 --threads 8
```

To patch an existing `llama.cpp` checkout at the pinned commit without running benchmarks:

```sh
bash examples/llama-kernels/apply-patch.sh --llama-dir /path/to/llama.cpp
```

## How it works

Both kernels pack 16 consecutive output rows into contiguous 64-byte ZMM chunks at model load time using a zero-sign-flip unsigned weight representation (`Q4_0` unsigned 4-bit nibbles with `-8 * sum(y)` bias folding; `Q8_0` `^ 0x80` unsigned bytes with `-128 * sum(y)` bias folding). Tied embedding/output weights share one repacked copy via `GGML_OP_GET_ROWS`, avoiding weight duplication.

At runtime, the hook parses the `.hex` files directly, checks each kernel's SHA-256 digest against the verified contract digest, copies the bytes into an anonymous `PROT_READ | PROT_WRITE` page, and transitions it to `PROT_READ | PROT_EXEC` before executing. Decode runs entirely in the verified `.hex` kernels; prefill uses a 4-column tile over the same repacked layout.

## Measured quiet-host results

Measured on a dedicated bare-metal x86-64 Xeon host (8 physical cores pinned to one NUMA node, `GGML_OPENMP=OFF`, `REPACK=1`, fresh-process interleaved blocks after passing an A/A control):

| Quantization | Decode (`tg128`) vs. stock | Prefill (`pp512`) vs. stock | Load time vs. stock |
|---|---|---|---|
| `Q4_0` (517-byte verified `.hex`) | `1.24× faster` end-to-end (`1.42× faster` kernel) | `1.92× faster` | `1.16× faster` |
| `Q8_0` (434-byte verified `.hex`) | `1.33× faster` end-to-end | `2.58× faster` | `1.43× faster` |

## Runtime switches

- `ZL_LLAMA_KERNELS=0` disables the hook and falls back to stock `llama.cpp` in the same binary.
- `ZL_Q4_0_HEX` and `ZL_Q8_0_HEX` override the `.hex` kernel paths (still SHA-256 checked before execution).
- `ZL_LLAMA_TRACE=1` prints verified `.hex` call counts to `stderr` at process exit.
