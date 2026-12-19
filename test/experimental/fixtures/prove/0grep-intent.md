# 0grep

## Purpose and audience

`0grep` is a standalone drop-in replacement for ripgrep (`rg` 16.0.0) written directly as machine code in `.hex` files and verified with `zerolang`. There is no source language, compiler, assembler, linker, or external runtime library.

It is built for developers, scripts, CI pipelines, and tools that invoke `rg` across source trees, logs, and compressed streams and want a smaller, faster, memory-safe executable without changing flags or output parsers.

Target rollout order is Linux x86-64 first (`0grep.hex`, SSE2 baseline with runtime CPUID and OSXSAVE dispatch for SSSE3, AVX2, BMI2, and AVX-512BW, plus automatic fallback when `io_uring` is unavailable), then Linux arm64 (`0grep-arm64.hex`), then WebAssembly (`wasm/0grep-wasm.hex`).

## Behavior

On every supported option and input, `0grep` matches ripgrep 16.0.0 byte for byte on stdout and exit status:

- Searches stdin, explicit files, and directory trees, respecting `.gitignore`, `.ignore`, `.rgignore`, hidden files, and binary defaults as ripgrep 16.0.0 does.
- Supports fixed-string search (`-F`), multi-pattern search (`-e`, `-f`), byte and Unicode regular expressions, PCRE2-subset assertions and backreferences (`-P`), Unicode 16.0.0 simple/common case folding (`-i`), word and line anchors (`-w`, `-x`), inversion (`-v`), counts (`-c`, `--count-matches`), file lists (`-l`, `--files`), context (`-A`, `-B`, `-C`), replacements (`-r`), JSON output (`--json`), vimgrep, ANSI color, hyperlinks, text encodings (`-E`), preprocessors (`--pre`), and native Zstandard plus external archive decompression (`-z`).
- Exits `0` when at least one match is found without fatal error, `1` when no match is found, and `2` on invalid options, syntax errors, exceeded limits, or fatal I/O errors.
- Delivers higher throughput than ripgrep 16.0.0 on measured workloads (fixed literals, folded literals, line-numbered output, multi-pattern searches, Zstandard streams, and directory walks) in a smaller static executable (`351,975` bytes on Linux x86-64, split into `0x3e000` executable `LOAD[0]` and `0x17ee7` non-executable packed `LOAD[1]`).

## Priorities and trade-offs

1. Memory safety outranks every other goal. Never trade memory safety for speed. Every load, store, branch target, and stack access must stay inside proven readable or writable bounds, with strict `W^X` segments, a non-executable stack (`PT_GNU_STACK`), and fail-closed verification.
2. Byte-for-byte ripgrep 16.0.0 output and exit-code compatibility on supported features.
3. Runtime throughput and startup latency on measured workloads.
4. Small binary size and zero build-time or runtime external code dependencies.

When an optimization threatens bounds safety, portability, or exact ripgrep parity, keep the safe path until the faster path is proved safe and equivalent.

## Non-goals

- Linking external C or Rust libraries (`libpcre2`, `libzstd`, libc, or any dynamic loader `PT_INTERP`).
- Reproducing ripgrep internal panics or crashes (for example, inverted context edge cases with `-m`).
- Matching ripgrep wording verbatim for `--version`, `-h`, `--help`, `--debug`, `--trace`, or `--pcre2-version`, which describe `0grep` and report that the external PCRE2 library is absent.
- Full Unicode normalization, multi-code-point full case folding, or complete UAX #29 grapheme segmentation beyond the documented subsets.
- Sandboxing untrusted `--pre` executables or untrusted external archive decoders on `PATH`. Callers must supply trusted commands.
- Deterministic cross-file output order across parallel workers when `--sort` or `--sortr` is not set.

## Resource budgets

- Linux x86-64 image: static PIE ELF64, `0x3e000` bytes executable `LOAD[0]`, `0x17ee7` bytes read-only data `LOAD[1]`, zero dynamic relocations, `PROT_NONE` guard pages separating BSS and worker stacks.
- Pattern and list limits: up to `192` separate `-e`/`-f` literals, `2 MiB` aggregate limit for `-f`, `--in`, and `--in0` inputs, `1 MiB` for `RIPGREP_CONFIG_PATH`, and `1 MiB` for shared ignore data.
- Matcher limits: `64` states in the fast NFA, `8 MiB` non-executable token buffer with `256 KiB` backtracking stack and `10,000,000` step cap in the extended matcher, up to `1 MiB` per-worker lazy DFA cache, `4 MiB` JSON replacement cap per match, and `1` to `64` worker threads (`-j0`..`-j64`).
- WebAssembly target (`wasm32-browser`): fixed `16 MiB` (`256` pages) linear memory with zero growth and zero host imports.

## Edge-case rulings

- Empty inputs (`len == 0`) perform zero reads on the input buffer and produce no matches unless an empty-matching pattern applies under ripgrep rules.
- No SIMD scanner, prefilter, line counter, or scalar tail may read before `p` or at or past `p + len`. Any routine that uses wildcopy slack writes (such as Zstandard match expansion) must write only inside an explicitly reserved writable slack region.
- Default binary detection treats any `0x00` byte in the scanned region as binary unless `-a`/`--text` or `--binary` overrides it.
- Multiple matches on a line are located left to right from the smallest valid index. Line termination defaults to `\n`, switching to `\r\n` under `--crlf` and `\0` under `--null-data`.
- Stdin may be consumed at most once across `-f -`, `--in -`, `--in0 -`, and search operands. With no path operands, `0grep` walks `.` when stdin is a character device or already consumed.
- Later options override earlier conflicting switches (`-s` clears `-S`, a later `--context-separator` overrides `--no-context-separator`), and `--` ends option parsing.
- Case-insensitive search (`-i`) applies Unicode 16.0.0 simple/common folding on UTF-8 (including `ſ` and `K`) unless `--no-unicode` restricts matching to ASCII.
- Missing SIMD extensions or unavailable `io_uring` syscalls fall back cleanly to lower tiers with identical output.
