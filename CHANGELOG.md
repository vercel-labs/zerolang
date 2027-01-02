# Changelog

## 0.22.0

<!-- release:start -->

### Verifier and ISA support

- Admit AArch64 `clz` and `cls` as fixed-latency under `aarch64-dit-v2` (#2051)
- Preserve exact 64-bit immediates and make the x86-64 operand cross-check bidirectional (#2057)
- Add CFG dataflow for clobbers and modular/PAC support in `arm64-dit-check` and `fp-env` (#2058)
- Track ARM64 bitmask `mov`, CFG constants, and certified jump tables in `native-thread-entry` (#2054)
- Add native transfer parity, relational fact caps, and transfer verification conditions (#2055)
- Add `x64-scalar-leaf-v2` and `arm64-scalar-leaf-v2` certified scalar leaf fragments (#2060)
- Add shared native stack budgets and byte-interval spills (#2061)
- Support hoisted jump tables, ARM64 `lsl #2` dispatch, and standalone rodata, and update test literals for the new `CertifiedJumpTable` fields (#2056, #2075)
- Thread contexts through `leafFlow`, cache contract leaves, and serialize full `RecursionSpec` entries in the leaf cache (#2082, #2090)
- Add AArch64 parity, safe spills, and interval and log measures for recursion verification (#2059)
- Taint all 128 bits of AArch64 `vec4f` secret parameters (#2081)
- Expand audited Darwin and Win32 syscall catalogs, and add safe Linux filesystem, timer, and epoll syscalls to `arm64-emu` (#2084, #2086)
- Share the x86-64 `rep` string-op bounds helper (#2092)
- Verify ELF return-slot safety, CFG syscall constants, image caps, BSS tails, CPU gates, and RELRO (#2065, #2066)
- Extend `infer-contract` with ARM64 loops, spills, and multi-buffer routines (#2093)
- Add an ISA profile lattice, large-code profiles, and ARM64 `ldr` literal support (#2137)
- Decode and admit additional x86-64 instructions: SSE2 packed `f64x2`, `pinsrw`, and `phminposuw`, missing SSE2, SSSE3, SSE4.1, AVX2, and F16C integer and conversion ops, hardware crypto (`+aes`, `+pclmul`, `+sha`), AVX-512 EVEX broadcast, memory-source shifts, and core ops, BMI2, `shld`/`shrd`, `cbw`/`cwde`/`cdqe`, `cmc`, and non-locked `xadd`/`cmpxchg`, and ADX, `pdep`/`pext`, fences, `rcl`/`rcr`, and `push imm` (#2170, #2173, #2174, #2175, #2180, #2181)
- Decode and admit additional AArch64 instructions: LSE/LLSC pair and min/max atomics, barriers, `clrex`, `ldnp`/`stnp`, and `prfm`, opt-in CRC32 and crypto (`AES`, `PMULL`, `SHA1`, `SHA256`), and expanded baseline NEON plus `+dotprod` indexed, `+fp16`, `+bf16`, and `+i8mm` (#2179, #2192, #2198)
- Support callee-saved SIMD slots, 32-byte and 64-byte stack alignment, and ARM64 alignment checks (#2178)
- Unify Linux syscall tables and add flat-buffer memory effects (#2177)
- Add signed contract values, stack arguments, custom preserves, and sub-slice bounds (#2191)
- Add shared-measure ranked cycles, worst-case stack bounds, and secret-interface annotations in checked linking (#2196)
- Add multi-base pointer joins, single-base pointer subtraction and comparison, and nullable pointer returns (#2186)

### Prover

- Merge CFG join points, unify caps, and support 256-arm jump tables (#2077)
- Add WebAssembly SMT instruction and hint parity, and dynamic bases, wider atomics, and two-cell rely-guarantee for WebAssembly threads (#2087, #2088)
- Add side-channel summaries for ARM64 and WebAssembly with span erasure (#2098)
- Add Hoare callee summaries, bound receipts, and wider WebAssembly callees (#2083)
- Add AVX/FMA3 floating-point, NEON `cmode=15`, and stack argument support (#2080)
- Restrict `ret_exprs` to exit machine-state observations (#2121)
- Add wider unrolled folds, `u16`/`u65` linear integer arithmetic, concrete nonvacuity checks, spec `requires`, `u16` and signed types, and memory loads (#2085, #2139)
- Add standard floating-point witness lowering and cvc5 solver support (#2143)
- Discharge `row_neq` side conditions and replay non-floating-point cvc5 and Carcara proofs (#2200)

### WebAssembly verification

- Verify WebAssembly recursion caller bounds, SIMD arity, and tail cycles (#2074)
- Improve WebAssembly transfer precision, tnum alignment, strict kernel division, and non-underflowing range subtraction `maxMinusLen` preservation (#2091, #2096)
- Accept WebAssembly shared memory limit flags (#1990)
- Raise slot, local, work, and depth caps, support `wasm64` past 4 GiB, and replace the ownership wall-clock timer with a deterministic work counter (#2133, #2135)
- Add opt-in WASI grants, read-only ops, `wasm64-wasi`, and reference types (#2141)
- Add WebAssembly multi-memory decode and read-only data memory support (#2142)
- Support multi-cursor, pointer, `if`/`else`, nested, `br_table`, and `i64` loops (#2188)
- Add a WebAssembly Component Model binary decoder and core-module extractor (#2197)

### Foreign binaries, portable targets, and tooling

- Add 64-bit rulers in `parse-hex`, source targets, `fmt`, and `lint` (#2134)
- Add large layouts, CPU gates, Darwin signing, and Win32 unwind data in `xplat` (#2138)
- Add certified jump tables, `rep` string bounds, WTO, tail calls, and atomics in `xplat` (#2187)
- Add the ZLGPU2 command stream with indexed draws, UBOs, textures, and a 4K budget in `xplat` (#2195)
- Support patching `ET_EXEC` binaries, Linux ELF frames, presets, and fat Mach-O slices with opt-in ad-hoc resigning (#2132, #2136)
- Expand read-only ELF and WebAssembly syscall inventories (#2131)

### Fixes and security hardening

- Harden Mach-O verification and native patching, bound AArch64 mapping-symbol scans, and scan `$x`-marked AArch64 landing pads without indirect `br` (#1981)
- Harden verifier, prover, and patching checks across WebAssembly callee erasure preconditions, ELF return-slot proofs, x86-64 branch exit tracking, and reachable foreign call sites (#2111)
- Fix soundness gaps in receipts, native patching literal-alias and caller scans, and the verifier (#2144)
- Fix callee receipt seal fields and stale prover tests (#2160)

### Catalog

- Add 12 synchronization routines (`sync`) with full proofs and acquire/release atomic ordering (#1919)
- Add catalog routines for 3D clipping, depth-only raster, 4x MSAA resolve, SH9 irradiance, VP8 inter frames and WebM clusters, VP8 encoder and WebM muxer, CFF outlines and LCD/MSDF text, compound glyphs and variable fonts, FFT, Lanczos-3 and Gaussian blur, and vector stroker, booleans, antialiasing, and gradients (#2046, #2067, #2068, #2069, #2070, #2071, #2072)
- Add final register snapshots, larger buffers, and richer WebAssembly test cases to the catalog harness (#2089)
- Admit intra-bundle DAG calls and `bounded_recursion` in catalog verification (#2185)
- Add and strengthen full Z3 proofs across catalog areas (`anim`, `audio`, `buf`, `codec`, `color`, `compress`, `core`, `crypto`, `env`, `flac`, `font`, `geom`, `html`, `img`, `jpeg`, `jwt`, `log`, `mat`, `math`, `md`, `mesh3d`, `mime`, `mp3`, `music`, `ogg`, `pem`, `phys`, `png`, `rast`, `rng`, `shade`, `tex`, `time`, `url`, `vec2d`, and `video`) (#2045, #2047, #2049, #2050, #2052, #2053, #2062, #2063, #2064, #2073, #2076, #2078, #2079, #2094, #2095, #2097, #2099, #2100, #2101, #2102, #2103, #2104, #2105, #2106, #2107, #2108, #2109, #2110, #2112, #2113, #2114, #2115, #2116, #2117, #2118, #2119, #2120, #2122, #2123, #2124, #2125, #2126, #2127, #2128, #2129, #2130, #2140, #2145, #2146, #2147, #2148, #2149, #2150, #2151, #2153, #2154, #2155, #2156, #2157, #2158, #2159, #2161, #2162, #2164, #2165, #2166, #2167, #2169, #2182, #2183, #2203, #2204, #2205)

### Contributors

- @ctate

<!-- release:end -->

## 0.21.3

<!-- release:start -->

### Wasm verification

- The wasm verifier now accepts strided and SIMD copy loops, and bounds proved by a dominating guard instead of a mask on every access (#2043)

### Fixes and security hardening

- Check file-offset aliasing and unsymbolized branches in native patch target isolation, and sweep executable segment gaps in linear time under a bounded work cap (#1757)

### Catalog and examples

- Add new catalog routines for AV1 main-profile decode, AV1 intra-frame decode, AVIF still images, VP8 inter-frame decode, a VP8 inter encoder core, lossy and lossless WebP with VP8 coefficients, WebM demux and mux, DEFLATE compression, ICC color engines, ETC2/EAC, BC7 and BC6H block decoders, WOFF 1.0 headers, directories, SFNT table assembly and checksums, variable-font `avar`, `HVAR` and `STAT` routines, Arabic shaping and OpenType GSUB single and ligature routines, Unicode bidi (UAX #9), YAML parsing, async task tables with cancellation, wakers and timers, 128-bit SIMD vector kernels, LLM `rope_f32`, `silu_f32`, `swiglu_f32`, `rmsnorm_f32` and `softmax_row_f32` kernels, tiled G-buffer rasterizing with deferred PBR lighting, adaptive cubic flattening, dash split, SVG arcs and gradient stop LUTs, procedural audio voices, and certified 3D predicates with mesh loaders (#1558, #1874, #1877, #1896, #1911, #1927, #1975, #1991, #1992, #1993, #1994, #1997, #1998, #2003, #2010, #2011, #2013, #2019, #2026, #2032, #2038, #2042)
- Add arm64 ports for image, SDF, BVH, DDA and heightfield routines (#1828, #1899)
- Add and strengthen full Z3 proofs across catalog areas (`ansi`, `arch`, `audio`, `bgp`, `bidi`, `bmp`, `coap`, `codec`, `color`, `compress`, `core`, `cose`, `elf`, `endian`, `eth`, `fmt`, `font`, `geom`, `gzip`, `h2`, `html`, `img`, `jpeg`, `json`, `jwt`, `macho`, `math`, `md`, `mesh3d`, `midi`, `music`, `ogg`, `path`, `pdf`, `pem`, `phys`, `rast`, `regex`, `shade`, `sort`, `time`, `tls`, `toml`, `utf16`, `utf8`, `uuid`, `vec2d`, `video`, `wasm`, `wasmhdr`, `xml`, and `yaml`) (#1764, #1765, #1812, #1905, #1910, #1914, #1916, #1918, #1920, #1921, #1926, #1929, #1954, #1959, #1961, #1972, #1974, #1976, #1977, #1978, #1979, #1980, #1982, #1983, #1984, #1985, #1986, #1987, #1988, #1989, #1995, #1996, #1999, #2000, #2001, #2002, #2004, #2005, #2006, #2007, #2009, #2012, #2014, #2015, #2016, #2017, #2018, #2020, #2021, #2022, #2023, #2024, #2025, #2027, #2028, #2029, #2030, #2031, #2033, #2034, #2035, #2036, #2037, #2039, #2040, #2041, #2044)

### Contributors

- @ctate

<!-- release:end -->

## 0.21.2

<!-- release:start -->

### Fixes and security hardening

- Harden PE/COFF symbol, section, and syscall-inventory verification (#1934)
- Harden Mach-O 64-bit symbol, Darwin syscall, and patch verification checks (#1935)
- Harden native patch callsite and fuzzing gates, `equiv-orig` prover checks, `guest-exec` isolation, and AArch64 emulator checks (#1936)
- Fix main test failures in shadow IR and catalog search (#1947)

### Verify and prove more code

- Model WebAssembly `i32.clz` (`0x67`) in `zero prove --target wasm32` (#1915)
- Share verified `--callee` summaries across topological WebAssembly call graphs at arbitrary depth while rejecting cycles fail-closed (#1915)
- Merge short pure scalar `if`/`else` diamonds into hash-consed `ite` expressions with per-instruction interning, lane-backed `v128` refusal, relaxed-SIMD divergence preservation, and arm-body coverage attestation (#1915)

### Catalog and examples

- Add new catalog routines for an exact byte-level BPE tokenizer (`llm`), DEFLATE and zlib inflate (`compress`), PNG codec pipeline, JPEG core decode, FDCT, Huffman encoder, and progressive decode, GIF89a LZW, frame compositor, and QOI codec, VP8 keyframe core and WebP parsing, dielectric optics and procedural materials, water reflection, 2D light grid, and shell emitters, and arm64 ports for shade bump, noise, sky, denoise, triangle raster, and PNG writers (#1889, #1893, #1894, #1897, #1904, #1912, #1925, #1930, #1932, #1939, #1942)
- Raise size caps for 7 tiled and strided media routines (#1917)
- Add and strengthen full Z3 proofs across catalog areas (`audio`, `b58`, `buf`, `caption`, `cli`, `codec`, `color`, `compress`, `core`, `crypto`, `flac`, `font`, `grpc`, `hash`, `http`, `jwt`, `log`, `math`, `mem`, `mesh3d`, `mime`, `mp3`, `net`, `regex`, `riff`, `rng`, `sh`, `sort`, `sqlite`, `str`, `tex`, `time`, `url`, `utf8`, `uuid`, `vdb`, `vec2d`, `video`, and `ws`)
- Smooth the `fireworks` example near water and remove idle pulsing (#1895)

### Contributors

- @ctate

<!-- release:end -->

## 0.21.1

<!-- release:start -->

### Fixes and security hardening

- Link `bcrypt` in Windows release builds when the mbedtls archive is linked (#1871)
- Catch isolation branches that straddle symbol boundaries in foreign x86-64 and arm64 binaries, and harden native patch, wasm linking, and spec-strength checks
- Enforce empirical patch contracts, `vzeroupper` hygiene, `--struct-bounds`, AArch64 DIT preservation in side-channel checks, and signed reviewer waiver verification in `zero verify`
- Verify startup envelopes, checked linking, and WebAssembly module lifecycle checks in `zero verify-wasm-leaf`
- Update stale `catalog/geom` dependency digest pins after spec updates

### Native binary tools and patching

- Add Mach-O 64-bit verify, inspect, disassemble, and patch tools with macOS syscall rules, and PE32+/COFF verify, inspect, disassemble, and patch tools
- Add same-slot in-place ELF64 leaf patching, new-segment call-site retargeting, `zero prove --equiv-orig` for native patches, `--pe` and `--macho` symbol support in `zero prove` and `zero infer-contract`, and a `native-patch-fuzz` gate with tiered patch receipts
- Add `zero syscalls-inventory --wasm` for WASI capability auditing

### Verify and prove more code

- Add `--second-checker` to `zero verify-leaf`, hardware attestation checks in `zero verify-receipt`, LRAT replay for the evidence cache, mechanized fragment certificate checks in the assurance policy arbiter, and `kind:set` closure bundle verification
- Add AArch64 NEON widening multiply, `+dotprod` (`sdot`/`udot`), across-lanes guards, and NEON vector invariants in `zero prove`

### Catalog and examples

- Complete `wasm32` parity and add full Z3 functional proofs across catalog areas (including TLS 1.3, HTTP/2, QUIC, gRPC, MQTT, Redis RESP, PostgreSQL wire, SQLite 3, ASN.1 DER, CBOR, MessagePack, BSON/Avro/Cap'n Proto/FlatBuffers, Protocol Buffers, HTML5, Markdown, regex, SSH, PCAP, Ethernet, DNS, IP, logging, UTF-16, timers, and media/geometry routines)
- Add new catalog routines for float32 HDR image processing, volumetric smoke and curl advection, soft-body jiggle and SDF blade/CSG, SDF hex and 7-segment glyph fonts, and quantized/f32 LLM GEMM/GEMV micro-kernels
- Add the `fireworks` example with AArch64 support and interactive controls

### Contributors

- @ctate
- @Railly

<!-- release:end -->

## 0.21.0

<!-- release:start -->

### Catalog

- The catalog is grouped by area, with shared intent and per-architecture `x86_64`, `arm64` and `wasm32` subfolders
- New media routines: audio formats, containers, DSP, mixing and spatial audio, MIDI and captions, video, image effects and color, PNG, JPEG, GIF, WebP, OpenEXR, QOI and BMP/TGA, 2D vector graphics, typography, 3D assets, rendering and lighting, modeling and geometry, and physics
- New archive and compression routines: tar, zip, DEFLATE inflate, LZ4, Zstandard, Brotli, 7-Zip, RAR5 and RPM headers
- New protocol and format routines: IPv4/IPv6, TCP/UDP, QUIC, STUN, WireGuard, BGP-4, DHCPv4, SOCKS5, PostgreSQL wire, IMAP, POP3, FTP, IRC, Telnet, RTP/RTCP, EBML, FLV, COSE, OpenPGP, age, BSON, Avro, Cap'n Proto, FlatBuffers, Parquet, Arrow, Git objects and WebAssembly binaries
- New std lib routines: LEB128 and ZigZag varints, rational and decimal math, IEEE 754 classification, integer and float formatting, timer wheels, deadlines and backoff, bounded channels, and test assertions
- Cross-architecture parity tests for the media routines

### Portable targets and apps

- New `linux-aarch64` and `darwin-x86_64` portable targets
- Interactive GUI runtimes for app host ABI v1 on Linux, macOS and Windows, with a GPU runtime and native GPU host ABI in the app templates
- Reproducible app host template builder

### Verify and prove more code

- `zero prove` graduates from experimental, and adds `mechanized_certified` proof checking, an independent second spec checker, and a disk-backed evidence cache
- `verify-receipt` applies an assurance policy arbiter
- Verified scalar leaf fragments for arm64, wasm32 and wasm64, and a per-architecture executable-byte coverage census
- The verifier statically checks native clone and worker entry targets and stack bounds, the bounds of arbitrary loads in app code, pinned ELF startup envelopes and arm64 DIT preservation
- The decoders add AArch64 SVE `rdvl`, `blr`, and scalar SIMD conversions, and complete the x86-64 SSE2 opcode list
- Catalog loading enforces compiled-in audited syscall catalog pins, and xplat enforces host shim digest pins

### Run, fuzz and trace other binaries

- `zero fuzz --guided` adds coverage-guided fuzzing with scratch canaries
- New `zero inspect-elf` for foreign ELF64 files, with `--require-hardening`
- Opt-in WebAssembly wide arithmetic, runtime WASI imports in `zero fuzz --wasm` and `zero trace --wasm`, and size-limit flags for wasm modules and leaves

### Contributors

- @ctate

<!-- release:end -->

## 0.20.0

<!-- release:start -->

### Build and run portable programs on macOS, Windows and Linux

- `host-abi-v1` is sealed with 33 host slots across Linux, macOS and Windows
- Windows and macOS native launchers scrub host environment variables, restrict Windows DLL search to `System32`, and reject invalid Mach-O code-signature identifiers
- Pinned app image patchers support ELF, PE and Mach-O templates

### Run, fuzz and trace other binaries

- `zero run-elf`, `zero fuzz` and `zero trace-elf` add opt-in threads and guard heaps for dynamic PIE binaries
- `zero fuzz` adds stdout and exit oracles, counts panic exits as crashes, defaults dynamic PIE targets to the runtime-libc syscall set, and adds opt-in exhaustion crashes for `--wasm`
- `zero trace` supports Go `wasip1` modules, and `zero trace-elf` accepts `--stack-bytes` and `--allow-no-namespaces`
- `zero coverage --elf` and `zero verify-wasm-leaf` accept size-limit flags

### Catalog

- New verified x86-64 and arm64 routines: WebSocket frames, Protocol Buffers, MessagePack, CBOR, Base58, Bech32, ANSI/ECMA-48 escapes, GraphQL lexing, CommonMark/GFM, YAML, regex, shell lexing, unified diffs, URL character classes, UTF-8 boundaries and CSS colors

### Verify and prove more code

- The x86-64 and arm64 decoders add `cdqe`, `leave`, `notrack`, `pinsrw`, `66 90`, `vpextrq`, `vblendvpd`, shift-48 move-wide immediates and NEON widening ops, and the verifier handles `rustc -O` unrolled loops and checks that code never writes FP control state
- `zero prove` adds assurance policies, theory classification, evidence-carrying proof-cache bundles, strict DIMACS/LRAT and Ackermann/array certificate checks, Ed25519 reviewer-signed waivers, and canonical `statement_id` binding in `verify-receipt`

### Contributors

- @ctate
- @dberget

<!-- release:end -->

## 0.19.0

<!-- release:start -->

### Patch someone else's wasm

- `zero verify --patch-mode` checks a wasm module whose functions were replaced
- `zero wasm-patch-check` tells you when a patch no longer fits a new build
- `zero prove` proves wasm32 functions that call other functions

### Catalog

- New verified routines: networking (DNS, IP, HTTP, MIME), config and data (TOML, INI, dotenv, CSV, JSON, XML, SQL, email), IDs (UUID, ULID, JWT, SemVer, URL), encodings (UTF-8, Base32, hex, LEB128), hashing (SHA-256, CRC32, SipHash, XXH64), random generators, time and cron, paths, and CLI parsing

### Check binaries from other languages

- `verify-elf` audits dynamically linked and large binaries
- Stripped Go binaries get their function names back
- `run-elf`, `zero fuzz` and `zero trace-elf` run dynamically linked binaries
- Syscall reports follow calls into libc
- Atomics are accepted on x86-64 and arm64 (opt-in)

### Fixes

- Two holes in the verifier's memory-bounds checks are closed
- Bounds tracking is fixed across calls, memory growth and shared memory

### Contributors

- @ctate

<!-- release:end -->

## 0.18.2

<!-- release:start -->

### Features

- `catalog/` adds verified routines across the x86-64, AArch64, and wasm32 catalogs. AArch64 adds cli, str, and path bundles, utf8, crypto, codec, integer math, core hash, parse, format, sort, mem, buf, core byte, JSON, HTTP, time, IPv4, hex, compression, NEON byte scanning and comparison, NEON smooth vertex normals, and NEON mesh tangents. x86-64 adds smooth vertex normals. x86-64 and arm64 add mesh AABB routines. wasm32 adds cli, str, and path bundles, utf8, core hash, parse, format, sort, mem, buf, core byte, crypto, codec, integer math, JSON, HTTP, time, IPv4, compression, layernorm, im2col, gemm, SiLU, RMSNorm, softmax, SIMD128 byte scanning and comparison, SIMD128 quantized dot, Q4_K dot product, flash attention, `dot_q4_0_q8_0`, `dot_q8_0_q8_0`, and `tile_partition`. The catalog also adds routines for noise, sky, heightfield rays, and PNG output ([#928](https://github.com/vercel-labs/zerolang/pull/928), [#931](https://github.com/vercel-labs/zerolang/pull/931), [#954](https://github.com/vercel-labs/zerolang/pull/954), [#963](https://github.com/vercel-labs/zerolang/pull/963), [#973](https://github.com/vercel-labs/zerolang/pull/973), [#976](https://github.com/vercel-labs/zerolang/pull/976), [#978](https://github.com/vercel-labs/zerolang/pull/978), [#979](https://github.com/vercel-labs/zerolang/pull/979), [#980](https://github.com/vercel-labs/zerolang/pull/980), [#987](https://github.com/vercel-labs/zerolang/pull/987), [#988](https://github.com/vercel-labs/zerolang/pull/988), [#990](https://github.com/vercel-labs/zerolang/pull/990), [#1001](https://github.com/vercel-labs/zerolang/pull/1001), [#1002](https://github.com/vercel-labs/zerolang/pull/1002), [#1004](https://github.com/vercel-labs/zerolang/pull/1004), [#1013](https://github.com/vercel-labs/zerolang/pull/1013), [#1014](https://github.com/vercel-labs/zerolang/pull/1014), [#1022](https://github.com/vercel-labs/zerolang/pull/1022), [#1023](https://github.com/vercel-labs/zerolang/pull/1023), [#1034](https://github.com/vercel-labs/zerolang/pull/1034), [#1038](https://github.com/vercel-labs/zerolang/pull/1038), [#1040](https://github.com/vercel-labs/zerolang/pull/1040), [#1042](https://github.com/vercel-labs/zerolang/pull/1042), [#1044](https://github.com/vercel-labs/zerolang/pull/1044))
- The catalog clears its exceptions for `rast/clip_tri_frustum`, `geom/bvh_build_sah`, and `img/denoise_atrous`, and promotes `wasm/tile_partition` to Z3-proved ([#943](https://github.com/vercel-labs/zerolang/pull/943), [#944](https://github.com/vercel-labs/zerolang/pull/944), [#961](https://github.com/vercel-labs/zerolang/pull/961), [#997](https://github.com/vercel-labs/zerolang/pull/997))
- `zero catalog` finds the catalog from standalone binaries and documents `--catalog-dir`, uses live catalog discovery in the verifier suites and expands architecture aliases in catalog search, replaces module-global catalog caches with a per-invocation snapshot registry, caches catalog bundle verification in `zero verify` ([#959](https://github.com/vercel-labs/zerolang/pull/959), [#985](https://github.com/vercel-labs/zerolang/pull/985), [#1041](https://github.com/vercel-labs/zerolang/pull/1041), [#1045](https://github.com/vercel-labs/zerolang/pull/1045))
- New commands ship: `zero disassemble`, `zero trace-elf`, `zero profile --elf`, `zero symbols --extract`, and `zero test --diff` ([#950](https://github.com/vercel-labs/zerolang/pull/950), [#1031](https://github.com/vercel-labs/zerolang/pull/1031), [#1032](https://github.com/vercel-labs/zerolang/pull/1032), [#1054](https://github.com/vercel-labs/zerolang/pull/1054), [#1055](https://github.com/vercel-labs/zerolang/pull/1055))
- `zero verify-elf` verifies standalone ELF and `.hex` images ([#966](https://github.com/vercel-labs/zerolang/pull/966))
- Every command has per-command help, and `zero index` and `zero slice --with-disasm` show full decoded operands ([#929](https://github.com/vercel-labs/zerolang/pull/929), [#962](https://github.com/vercel-labs/zerolang/pull/962))
- `zero profile` adds a code-layout sensitivity check and a multi-core scheduling diagnostic, and `zero verify --jobs` runs verification in parallel ([#1007](https://github.com/vercel-labs/zerolang/pull/1007), [#1008](https://github.com/vercel-labs/zerolang/pull/1008), [#1021](https://github.com/vercel-labs/zerolang/pull/1021))
- The verifier adds an ISA profile capability lattice and cross-arch CPU feature gates, and the `zerolang-sse4-v1` profile covers SSE3, SSSE3, SSE4.1, SSE4.2, and crc32 ([#934](https://github.com/vercel-labs/zerolang/pull/934), [#1027](https://github.com/vercel-labs/zerolang/pull/1027), [#1035](https://github.com/vercel-labs/zerolang/pull/1035))
- The verifier adds a canonical Linux syscall catalog with a permanent deny-list and an execution policy intersection ([#936](https://github.com/vercel-labs/zerolang/pull/936))
- The x86-64 verifier decodes `adc` and admits `adc`, `sbb`, and register-only `bt`, `bts`, `btr`, and `btc`, and the decoder and oracle accept canonical 12-15 byte x86-64 multi-byte NOPs ([#1000](https://github.com/vercel-labs/zerolang/pull/1000), [#1006](https://github.com/vercel-labs/zerolang/pull/1006), [#1033](https://github.com/vercel-labs/zerolang/pull/1033))
- The AArch64 verifier propagates symbolic bounds and pointer provenance across ALU ops, supports `adrp` and `add` jump tables with read-only data pointers, admits carry arithmetic in the AArch64 function profile, adds v2 constant-time tables and a `bswap` profile, and both AArch64 decoders refuse CONSTRAINED UNPREDICTABLE exclusive stores ([#951](https://github.com/vercel-labs/zerolang/pull/951), [#957](https://github.com/vercel-labs/zerolang/pull/957), [#974](https://github.com/vercel-labs/zerolang/pull/974), [#986](https://github.com/vercel-labs/zerolang/pull/986), [#991](https://github.com/vercel-labs/zerolang/pull/991))
- The verifier adds a machine-width signed integer domain, data ranges, and project syscall commands, and it certifies ELF jump tables after flow analysis ([#941](https://github.com/vercel-labs/zerolang/pull/941), [#942](https://github.com/vercel-labs/zerolang/pull/942), [#969](https://github.com/vercel-labs/zerolang/pull/969), [#1003](https://github.com/vercel-labs/zerolang/pull/1003))
- `zero lint` adds register-width, x64 immediate, alignment, and foreign ELF symbol lints and lints arm64 clobbers of preserved registers ([#937](https://github.com/vercel-labs/zerolang/pull/937), [#1019](https://github.com/vercel-labs/zerolang/pull/1019))
- WebAssembly targets add strict wasm32 kernel profiles, data ranges and wasm64 project verification, opt-in bounded `memory.grow`, opt-in tail calls, opt-in Relaxed SIMD, opt-in bounded linear recursion certification, an opt-in threads race-freedom check, opt-in `mmap` and `munmap` mapping-liveness verification, `wasi_snapshot_preview1` support in `zero profile --wasm`, and opt-in WASI output directory and poll capabilities ([#940](https://github.com/vercel-labs/zerolang/pull/940), [#947](https://github.com/vercel-labs/zerolang/pull/947), [#948](https://github.com/vercel-labs/zerolang/pull/948), [#949](https://github.com/vercel-labs/zerolang/pull/949), [#977](https://github.com/vercel-labs/zerolang/pull/977), [#981](https://github.com/vercel-labs/zerolang/pull/981), [#992](https://github.com/vercel-labs/zerolang/pull/992), [#1012](https://github.com/vercel-labs/zerolang/pull/1012), [#1024](https://github.com/vercel-labs/zerolang/pull/1024), [#1030](https://github.com/vercel-labs/zerolang/pull/1030))
- `run-elf` gains loopback networking and `/output` writes, and the ELF syscall policy allows guarded `open(2)` and return-safe x86-64 direct calls to verified pure ranges, with seccomp argument guards and a `run-elf` grant policy ([#971](https://github.com/vercel-labs/zerolang/pull/971), [#1026](https://github.com/vercel-labs/zerolang/pull/1026), [#1036](https://github.com/vercel-labs/zerolang/pull/1036), [#1052](https://github.com/vercel-labs/zerolang/pull/1052))
- The AArch64 emulator adds stage 1 syscalls, traps `PROT_EXEC` `mmap` and `mprotect`, and guards `MAP_FIXED`, and a Linux guest-debug helper adds AArch64 emulator debug parity ([#932](https://github.com/vercel-labs/zerolang/pull/932), [#972](https://github.com/vercel-labs/zerolang/pull/972), [#1051](https://github.com/vercel-labs/zerolang/pull/1051))
- `zero trace` adds a sandboxed WASI preview1 runtime, and a browser WebAssembly host imports file carries effect checks ([#939](https://github.com/vercel-labs/zerolang/pull/939), [#998](https://github.com/vercel-labs/zerolang/pull/998))
- Verification is faster and cached. Hex source parsing is faster, `classOfMnemonic` is memoized, trusted span syscall proofs use memoized decode, and a lazy digest-verified per-span decode memo shares a single exceptions snapshot. `zero verify` caches verified leaf ranges, wasm module verification, and catalog bundle verification behind new verify cache infrastructure with bounded eviction work ([#982](https://github.com/vercel-labs/zerolang/pull/982), [#984](https://github.com/vercel-labs/zerolang/pull/984), [#999](https://github.com/vercel-labs/zerolang/pull/999), [#1020](https://github.com/vercel-labs/zerolang/pull/1020), [#1025](https://github.com/vercel-labs/zerolang/pull/1025), [#1041](https://github.com/vercel-labs/zerolang/pull/1041), [#1043](https://github.com/vercel-labs/zerolang/pull/1043), [#1046](https://github.com/vercel-labs/zerolang/pull/1046), [#1049](https://github.com/vercel-labs/zerolang/pull/1049))
- `ocean-wasm` runs multi-threaded and uses a fused radix-4 SIMD FFT with contiguous block bounds ([#967](https://github.com/vercel-labs/zerolang/pull/967), [#1029](https://github.com/vercel-labs/zerolang/pull/1029))
- Documentation covers AArch64 cross-page prefetching and loop alignment and write-safety patterns, and the zerolang skill adds a hot-loop replacement recipe with a C and Rust example ([#995](https://github.com/vercel-labs/zerolang/pull/995), [#996](https://github.com/vercel-labs/zerolang/pull/996), [#1010](https://github.com/vercel-labs/zerolang/pull/1010), [#1028](https://github.com/vercel-labs/zerolang/pull/1028))
- `zero lint`, `zero lint-offsets`, and `zero fmt` skip ELF64 headers and program headers in an image ([#1059](https://github.com/vercel-labs/zerolang/pull/1059))
- `zero verify` verifies placed catalog bundles in parallel and clamps `--jobs` on single-core hosts ([#1062](https://github.com/vercel-labs/zerolang/pull/1062))

### Fixes

- Twelve verifier and WASI security findings are fixed, and twelve verifier and sandbox security findings on main are fixed ([#1037](https://github.com/vercel-labs/zerolang/pull/1037), [#1056](https://github.com/vercel-labs/zerolang/pull/1056))
- Sandboxing and verifier bounds found on main are fixed, and sandboxing, frame, and path checks are fixed ([#993](https://github.com/vercel-labs/zerolang/pull/993), [#1015](https://github.com/vercel-labs/zerolang/pull/1015))
- `prove-arm64-callees` tests pass when Z3 is absent ([#1047](https://github.com/vercel-labs/zerolang/pull/1047))
- `applyInsn` normalizes state in place on its private copy only ([#983](https://github.com/vercel-labs/zerolang/pull/983))

### Experimental

- `zero prove` proves x86-64 `div`, `mul`, and `shlx` exactly, models WebAssembly SIMD128 integer ops, proves wasm unsigned `div` and `rem` and integer SIMD128, proves wasm kernels with opaque floating point, proves bounded jump-table dispatch with proof cache keys bound to tables, supports AArch64 `--callee` and `--callee-tail`, adds disjoint-regions and rely-guarantee shared-memory modes to wasm-threads, proves 64-bit shift-drain loops terminate, proves exact syscall numbers for catalog sys bundles, marks solver-free runs unproved, and speeds up core catalog proving and LIA translation ([#926](https://github.com/vercel-labs/zerolang/pull/926), [#945](https://github.com/vercel-labs/zerolang/pull/945), [#955](https://github.com/vercel-labs/zerolang/pull/955), [#958](https://github.com/vercel-labs/zerolang/pull/958), [#960](https://github.com/vercel-labs/zerolang/pull/960), [#975](https://github.com/vercel-labs/zerolang/pull/975), [#994](https://github.com/vercel-labs/zerolang/pull/994), [#1009](https://github.com/vercel-labs/zerolang/pull/1009), [#1011](https://github.com/vercel-labs/zerolang/pull/1011), [#1018](https://github.com/vercel-labs/zerolang/pull/1018), [#1048](https://github.com/vercel-labs/zerolang/pull/1048))
- `zero lsp` adds formatting, document symbols, completion, and a size quick-fix ([#1005](https://github.com/vercel-labs/zerolang/pull/1005))
- A standalone clobbers command lists clobbers for hex and ELF64 symbols ([#938](https://github.com/vercel-labs/zerolang/pull/938))
- `zero prove` models IEEE-754 floating point with a QF_FP foundation and SMT lowering for WebAssembly, x86-64, and arm64 ([#1060](https://github.com/vercel-labs/zerolang/pull/1060))

### Builds and releases

- Benchmark and evaluation suites add a full `verify` benchmark suite, an OS capability eval suite, tools eval benchmark manifests with suite selection, AX surface and hex latency gates in CI, a multi-threaded WebAssembly showcase benchmark harness, and a Bevy-style CPU mesh-loading benchmark with a hostile-asset safety demo ([#930](https://github.com/vercel-labs/zerolang/pull/930), [#933](https://github.com/vercel-labs/zerolang/pull/933), [#965](https://github.com/vercel-labs/zerolang/pull/965), [#970](https://github.com/vercel-labs/zerolang/pull/970), [#989](https://github.com/vercel-labs/zerolang/pull/989), [#1039](https://github.com/vercel-labs/zerolang/pull/1039))
- The AX surface check ignores the tool version, so a version-only release bump is not a surface change ([#1065](https://github.com/vercel-labs/zerolang/pull/1065))

### Contributors

- @ctate
- @monstercameron

<!-- release:end -->

## 0.18.1

<!-- release:start -->

### Fixes

- The x86-64 verifier puts `cmp r/m, r` operands in architectural order and preserves the entry seed when widening back edges into offset 0 ([#900](https://github.com/vercel-labs/zerolang/pull/900))
- `zero verify --layout standalone` and `zero test` honor `allowed_syscalls` in `project.json`, prove guest-memory bounds and read/write permissions for syscall buffer arguments, refuse undeclared, unmodeled, or unproved memory-touching syscalls, and clear flags and clobber the AArch64 `svc` return value ([#912](https://github.com/vercel-labs/zerolang/pull/912), [#916](https://github.com/vercel-labs/zerolang/pull/916))
- Core and read-only data bytes are validated before verification and packing, stack-frame and ABI checks separate memory `push` and `pop` from register spills, compute `pop [rsp + disp]` addresses from post-increment `rsp`, refuse register-indexed memory `bts`, `btr`, and `btc`, avoid 64-bit zero-extension assumptions on 16-bit `movzx`, apply AArch64 pre-index writeback displacement once, and guard AArch64 emulator page allocation against overwriting mapped or guard pages ([#902](https://github.com/vercel-labs/zerolang/pull/902), [#916](https://github.com/vercel-labs/zerolang/pull/916))
- The AArch64 verifier uses 16-byte entry stack alignment, the AArch64 decoder supports scalar reciprocal estimate instructions (`frecpe`, `frecps`, `frsqrte`, `frsqrts`), `zero index` reports routine clobber sets, and `zero lint` checks unaligned Q-register stack offsets, Newton-step register aliasing, clobbered registers across calls, commented immediates, memory offsets, and writeback markers ([#903](https://github.com/vercel-labs/zerolang/pull/903), [#904](https://github.com/vercel-labs/zerolang/pull/904), [#905](https://github.com/vercel-labs/zerolang/pull/905), [#906](https://github.com/vercel-labs/zerolang/pull/906))
- `guest-exec` treats a guest that already answered the requested call as returned during teardown, enables worker threads for leaves that declare `clone`, supports sealed read-execute code regions for function-pointer case arguments, reports refused syscall numbers, and counts worker thread instructions against the step and coverage budgets ([#892](https://github.com/vercel-labs/zerolang/pull/892), [#893](https://github.com/vercel-labs/zerolang/pull/893), [#896](https://github.com/vercel-labs/zerolang/pull/896))
- `zero run-elf`, `zero test`, `zero fuzz`, and `zero coverage` accept `--max-bss-bytes` from 1 MiB to 256 MiB while keeping the 1 MiB default ([#911](https://github.com/vercel-labs/zerolang/pull/911))

### Experimental

- `zero prove` emits `entry-witness` path coverage in sealed receipts for complete non-vacuous functional proofs so `zero coverage report` credits proved bytes and branch arms from live receipts, and enforces the total SMT output size budget (`prove-term-budget`) on entry-witness coverage queries across x86-64, AArch64, and WebAssembly ([#910](https://github.com/vercel-labs/zerolang/pull/910), [#916](https://github.com/vercel-labs/zerolang/pull/916), Fixes [#863](https://github.com/vercel-labs/zerolang/issues/863))

### Contributors

- @ctate
- @kaushal07wick
- @kvnloo
- @monstercameron

<!-- release:end -->

## 0.18.0

<!-- release:start -->

### Features

- `zero run-leaf` batches leaf cases and supports `--compact` output. `zero catalog` and `zero observe` also gain `--compact` output ([#876](https://github.com/vercel-labs/zerolang/pull/876))
- The command line supports `--compact` JSON output. `zero verify`, `zero run`, `zero lint`, `zero verify-leaf`, `zero run-leaf`, `zero catalog`, `zero observe`, and project commands all support `--compact` ([#875](https://github.com/vercel-labs/zerolang/pull/875), [#884](https://github.com/vercel-labs/zerolang/pull/884))
- `zero catalog` adds 13 constant‑time routines in `catalog/crypto/` (`chacha20_block`, `chacha20_quarter_round`, `poly1305_blocks`, `poly1305_finish`, `sha256_compress`, `sha256_round`, `aes128_enc_block`, `aes128_dec_block`, `aes192_enc_block`, `aes192_dec_block`, `aes256_enc_block`, `aes256_dec_block`, `aesni_key_expand` at `@0.0.0`) ([#877](https://github.com/vercel-labs/zerolang/pull/877))
- `zero catalog` adds nine codec routines in `catalog/codec/` (`hex_encode`, `hex_decode`, `url_encode`, `url_decode`, `base64_encode`, `base64_decode`, `csv_next_field`, `csv_skip_line`, `tsv_next_field` at `@0.0.0`) ([#868](https://github.com/vercel-labs/zerolang/pull/868))
- `zero catalog` adds eight buffer and sort routines in `catalog/buf/` (`bitset_set_range`, `bitset_clear_range`, `bitset_find_next`, `bitset_find_prev`, `index_of_min`, `index_of_max`, `sort_i64`, `sort_u64` at `@0.0.0`) and six memory and string routines in `catalog/mem/` (`memswap`, `memrchr`, `bsearch32`, `bsearch64`) and `catalog/str/` (`strrchr`, `strspn`) ([#866](https://github.com/vercel-labs/zerolang/pull/866), [#865](https://github.com/vercel-labs/zerolang/pull/865))
- `zero catalog` adds four path routines in `catalog/path/` (`basename_off`, `dirname_len`, `ext_off`, `has_dotdot` at `@0.0.0`) ([#860](https://github.com/vercel-labs/zerolang/pull/860))
- Public test suites support 64‑bit values (`i64`, `u64`) ([#873](https://github.com/vercel-labs/zerolang/pull/873))
- `zero index`, `zero search`, `zero slice`, and `--scope` produce stable output ([#856](https://github.com/vercel-labs/zerolang/pull/856))
- Homepage, documentation and README are updated ([#879](https://github.com/vercel-labs/zerolang/pull/879), [#880](https://github.com/vercel-labs/zerolang/pull/880), [#845](https://github.com/vercel-labs/zerolang/pull/845), [#842](https://github.com/vercel-labs/zerolang/pull/842), [#878](https://github.com/vercel-labs/zerolang/pull/878))

### Fixes

- `zero trace` provisions imported linear memories when linking WebAssembly modules ([#881](https://github.com/vercel-labs/zerolang/pull/881), Fixes [#858](https://github.com/vercel-labs/zerolang/issues/858))
- Foreign‑ABI proof bindings and `guest‑exec` deadlines are corrected ([#871](https://github.com/vercel-labs/zerolang/pull/871))
- `zero fmt` recomputes WebAssembly section sizes, body sizes and offset rulers ([#864](https://github.com/vercel-labs/zerolang/pull/864))
- Kernel‑enforced memory boundaries guard `guest‑exec` ([#851](https://github.com/vercel-labs/zerolang/pull/851))
- `catalog` sys‑path cases run in an isolated root on CI ([#862](https://github.com/vercel-labs/zerolang/pull/862))
- The built‑in AArch64 NEON verifier models `SADDLP`, `UADDLP`, `SADALP`, and `UADALP` ([#859](https://github.com/vercel-labs/zerolang/pull/859))
- Multi‑threaded Go binaries run under `guest‑exec` ([#857](https://github.com/vercel-labs/zerolang/pull/857))
- `--raw` output is added to `index`, `search` and `slice` ([#874](https://github.com/vercel-labs/zerolang/pull/874))

### Experimental

- `zero catalog show --out` writes formatted output to a file ([#867](https://github.com/vercel-labs/zerolang/pull/867))
- The zerolang skill is compacted ([#869](https://github.com/vercel-labs/zerolang/pull/869))

### Contributors

- @ctate
- @kvnloo
- @lahfir
- @vincentkoc

<!-- release:end -->

## 0.17.0

<!-- release:start -->

### Features

- WebAssembly Threads and Atomics support ships across four opt-in targets (`wasm32-core-threads`, `wasm32-browser-threads`, `wasm64-core-threads`, and `wasm64-browser-threads`) and four profiles (`zerolang-wasm32-threads-v1`, `zerolang-wasm32-browser-threads-v1`, `zerolang-wasm64-threads-v1`, and `zerolang-wasm64-browser-threads-v1`). `zero validate-wasm` dual-decodes and validates shared memory limits (`0x03`/`0x07` with explicit `max`) and all 67 `0xfe` atomic opcodes. `zero verify-wasm-leaf --wasm` verifies threads modules with 2-pass atomic alignment (`alignMod`), `atomic_only` memory sub-regions, unshared, browser, and bounded-timeout `wait` checks, `--assume-leaf-abi`, `--ptr-align`, `--worker-only`, and `race_freedom: "not-checked"`. Hex tools (`fmt`, `lint`, `lint-offsets`, `offset propose`) and `--experimental=hex-index` accept all four threads targets. The built-in WebAssembly interpreter executes all 67 `0xfe` atomic opcodes with a deterministic virtual wait budget and seeded interference injector across `zero trace`, `zero fuzz --wasm`, and `zero profile --wasm`. `zero trace` adds a cooperative multi-thread scheduler (`--workers`, `--thread-plan`, `--schedule`, `--schedule-seed`, `--quantum`, `--ns-per-step`, `--abort-on-trap`, `--main-thread-no-wait`) and sparse shared-memory conflict lint (`--detect-races`), with updated documentation, skill references, example, and threads coverage guard ([#773](https://github.com/vercel-labs/zerolang/pull/773), [#783](https://github.com/vercel-labs/zerolang/pull/783), [#785](https://github.com/vercel-labs/zerolang/pull/785), [#788](https://github.com/vercel-labs/zerolang/pull/788), [#792](https://github.com/vercel-labs/zerolang/pull/792), [#794](https://github.com/vercel-labs/zerolang/pull/794), [#795](https://github.com/vercel-labs/zerolang/pull/795), [#804](https://github.com/vercel-labs/zerolang/pull/804))
- `zero symbols --elf <path> [--match <substring>]` lists `STT_FUNC` and `STT_GNU_IFUNC` symbols inside a `linux-x86_64` or `linux-aarch64` ELF64 binary without spawning external tools, auditing `PT_LOAD` page mapping and `PT_DYNAMIC` relocations and reporting non-overlapping executable byte union counts. `zero verify-leaf`, `zero infer-contract`, and `zero --experimental=prove prove` accept `--elf <path> --symbol <name> [--symbol-va <va>]` to extract, verify, infer contracts for, and prove relocation-free ELF64 function symbols with `elf_symbol` provenance and `verification_subject_digest`. Companion checks add `pnpm run check:foreign` and `pnpm run bench:hex` ([#782](https://github.com/vercel-labs/zerolang/pull/782), [#808](https://github.com/vercel-labs/zerolang/pull/808))
- The x86-64 verifier dual-decodes SSE2 scalar double-precision instructions (`F2 0F` `movsd`, `addsd`, `subsd`, `mulsd`, `divsd`, `sqrtsd`, `minsd`, `maxsd`, `cmpsd`, `cvtsi2sd`, `cvttsd2si`, `cvtsd2si`, `cvtsd2ss`, `F3 0F 5A` `cvtss2sd`, and `66 0F` `movapd`, `movupd`, `movlpd`, `movhpd`, `ucomisd`, `comisd`, `andpd`, `andnpd`, `orpd`, `xorpd`). They are refused under `zerolang-leaf-v1` with `opcode-not-allowed` (`requiredProfile: "zerolang-simd-v1"`) and admitted under `zerolang-simd-v1` at the `havoc` lifting tier (`proveExact: false`) ([#811](https://github.com/vercel-labs/zerolang/pull/811))
- `zero mcp` serves verify, prove, test, lint, `offset propose`, and `hex-index` tools over stdio with per-stream output caps, concurrency limits, timeouts, process-group cleanup on cancellation or signals, absolute solver path resolution, and `wasm64` target and constant-time model parity with the CLI ([#740](https://github.com/vercel-labs/zerolang/pull/740), [#765](https://github.com/vercel-labs/zerolang/pull/765))
- `catalog/` adds six `linux-x86_64` bundles with Z3 functional proofs in two new domains: `catalog/cli/` (`opt_classify`, `opt_short_has`, `opt_split_eq`) and `catalog/utf8/` (`count_codepoints`, `decode_one`, `validate`), bringing the catalog to 108 bundles across 12 domains (89 `linux-x86_64` and 19 `linux-aarch64`, totaling 17,489 code bytes and 483 public cases, with 104 statically verified without exception and 4 pinned in `catalog/exceptions.json`). Catalog manifests separate `tests_digest` from `bundle_digest`, `guest-exec` and the `zerolang-catalog-cases-v2` runner support entry register overrides, vector registers (`xmm`), writable input buffers, post-image verification, multi-step stateful cases, fixed self-referential input addresses, and bounded per-case syscalls, and executable v2 public cases now cover 73 bundles across `core`, `math`, `geom`, `img`, `shade`, `rast`, `rng`, `cli`, `utf8`, `arena`, and `sys` (`close`, `mmap`, `munmap`). Bundle resolution is memoized per real path with sealed-file and legacy-file invalidation, verification reports structured diagnostics on call-site misuse, and `bench/catalog-stdlib/` and `bench/catalog-upgrade/` add catalog benchmark harnesses ([#766](https://github.com/vercel-labs/zerolang/pull/766), [#767](https://github.com/vercel-labs/zerolang/pull/767), [#769](https://github.com/vercel-labs/zerolang/pull/769), [#770](https://github.com/vercel-labs/zerolang/pull/770), [#780](https://github.com/vercel-labs/zerolang/pull/780), [#784](https://github.com/vercel-labs/zerolang/pull/784), [#786](https://github.com/vercel-labs/zerolang/pull/786), [#793](https://github.com/vercel-labs/zerolang/pull/793), [#796](https://github.com/vercel-labs/zerolang/pull/796), [#797](https://github.com/vercel-labs/zerolang/pull/797), [#798](https://github.com/vercel-labs/zerolang/pull/798), [#800](https://github.com/vercel-labs/zerolang/pull/800), [#801](https://github.com/vercel-labs/zerolang/pull/801), [#802](https://github.com/vercel-labs/zerolang/pull/802), [#803](https://github.com/vercel-labs/zerolang/pull/803), [#807](https://github.com/vercel-labs/zerolang/pull/807), [#809](https://github.com/vercel-labs/zerolang/pull/809), [#810](https://github.com/vercel-labs/zerolang/pull/810), [#812](https://github.com/vercel-labs/zerolang/pull/812))
- `guest-exec` runs several leaf calls in one guest process with per-call entry registers, architecture re-entry guards, and stepping in the active run mode ([#814](https://github.com/vercel-labs/zerolang/pull/814))

### Fixes

- Every CLI command refuses flags it does not read, exiting `2` with a usage error that names the flag before anything runs ([#701](https://github.com/vercel-labs/zerolang/pull/701))
- `zero fuzz` fails closed when guest runs terminate by `seccomp` or fail to execute target code ([#772](https://github.com/vercel-labs/zerolang/pull/772))
- `guest-exec` fixes Linux auxiliary vector `AT_PHENT`, segment-checked `AT_PHDR`, and standard `auxv` entries ([#805](https://github.com/vercel-labs/zerolang/pull/805))
- `zero pack` and gapped source-map helpers parse hex input once ([#733](https://github.com/vercel-labs/zerolang/pull/733))
- `examples/wc` records `--` so later arguments starting with `-` are treated as file operands rather than options, with unchanged code size ([#768](https://github.com/vercel-labs/zerolang/pull/768))
- `examples/ocean-wasm` redraws one frame when camera keys `1`, `2`, or `3` change while paused without advancing the simulation ([#764](https://github.com/vercel-labs/zerolang/pull/764))
- CI fixes five parity test drifts, fixes the workflow YAML parse error, updates Group C `sys/close` and `sys/munmap` case counts to match v2 cases, and runs every prove and side-channel test file with `--test-concurrency=1` ([#778](https://github.com/vercel-labs/zerolang/pull/778), [#787](https://github.com/vercel-labs/zerolang/pull/787), [#815](https://github.com/vercel-labs/zerolang/pull/815))

### Experimental

- `zero coverage` (experimental) adds out-of-band machine-code coverage (`zero test --coverage`, `zero fuzz --coverage`, `zero coverage report`, `zero coverage show`, `zero coverage export`, `zero coverage merge`, and one-step `zero coverage --project`) for `linux-aarch64` leaves and static ELF64 images on the built-in emulator and `linux-x86_64` leaves via `guest-exec --code --coverage` (`--max-coverage-steps`). It ships verified `zerolang-covmap-v1` maps, sealed `zerolang-covraw-v1` counters written through descriptor-anchored symlink-safe I/O, lineage-checked merges (`cov-merge-conflict`), LCOV 2.0 and JSON export, annotated hex listings, exact integer basis-point threshold gates (`--min`, `--min-bytes`, `--min-insns`, `--min-branches`, `--min-routines`, `--min-lines`, `--gate-require-passing-tests`), and byte- and CFG-pinned `coverage-exclusions.json` budgets. It fails closed on `--unverified`, executable-page modification (`cov-code-modified`), stale tests, and unwired targets (`cov-backend-unavailable`) ([#747](https://github.com/vercel-labs/zerolang/pull/747), [#748](https://github.com/vercel-labs/zerolang/pull/748), [#791](https://github.com/vercel-labs/zerolang/pull/791))
- `zero prove` adds opt-in shared-memory trap-safety proofs for `wasm32-threads` and `wasm64-threads` under `--concurrency-model interference-havoc`, replacing linear memory with a fresh unconstrained array before every dynamic read, rejecting memory-reading spec clauses (`prove-shared-mem-clause-unsupported`), requiring `--blocking-context worker` for `wait32`/`wait64`, requiring bounded non-negative wait timeouts, and downgrading havoc `SAT` to `UNKNOWN` unless replay reproduces a concrete trap (default `single-thread-atomics` covers unshared memory only, and `--mode side-channel` continues to refuse shared memory). WebAssembly lowering also models `memory.size` over `[min, max]` for externally visible memories ([#771](https://github.com/vercel-labs/zerolang/pull/771), [#799](https://github.com/vercel-labs/zerolang/pull/799))
- `zero prove` soundness and reduction-checker fixes enforce Skolem freshness and exact branch discharge across case splits in `reduction-check.ts`, check verified callee preconditions against `rsp` after `call` pushes its return address, model call fragment exits with their stack write and refuse interior exit offsets on `linux-aarch64`, and constrain vector splats to their declared width. Companion prover fixes use `decodeReachableX64` in `--smt-only` pre-checks for dead padding, preserve scalar defining assertions in `omitSelectsInTail`, handle direct `sl_mem == s0_mem` invariants in fold and `psadbw` loop and precall reductions, fix AVX2 `memchr32` and `vpmovmskb_drain` quantifier reduction and checker completeness, speed up AVX-512 `qfParts` reductions and decouple scalar bounds from 64-lane mask-split witness parts, wire four previously skipped Z3 test files into `test:prove`, raise the `zstd-wildcopy` negative-control timeout to 45 s, and stabilize the Bitwuzla timeout test and replay-gate patch matching ([#760](https://github.com/vercel-labs/zerolang/pull/760), [#766](https://github.com/vercel-labs/zerolang/pull/766), [#774](https://github.com/vercel-labs/zerolang/pull/774), [#775](https://github.com/vercel-labs/zerolang/pull/775), [#776](https://github.com/vercel-labs/zerolang/pull/776), [#777](https://github.com/vercel-labs/zerolang/pull/777), [#778](https://github.com/vercel-labs/zerolang/pull/778), [#779](https://github.com/vercel-labs/zerolang/pull/779), [#789](https://github.com/vercel-labs/zerolang/pull/789), [#790](https://github.com/vercel-labs/zerolang/pull/790), [#806](https://github.com/vercel-labs/zerolang/pull/806))

### Contributors

- @ctate
- @kvnloo
- @lahfir
- @vincentkoc

<!-- release:end -->

## 0.16.0

<!-- release:start -->

### Features

- `zero trace`, `zero fuzz --wasm`, `zero profile --wasm`, `zero fmt`, `zero lint`, `zero lint-offsets`, `zero offset propose`, `zero verify-wasm-leaf`, and `--experimental=hex-index` support `wasm64-core` and `wasm64-browser` Memory64 modules across 64-bit loads, stores, SIMD memory operations, data segments, `memory.size`, `memory.grow`, and bulk memory operations, with `--max-memory` capped at 4 GiB (64 MiB default unchanged), 32-bit address truncation removed from watchpoints and memory reads, three Memory64 templates (`wasm64-core`, `wasm64-core-simd`, `wasm64-browser`), Memory64 four-engine lockstep and V8 soundness fuzzing, and updated WebAssembly documentation, README, and `skills/zerolang` references ([#725](https://github.com/vercel-labs/zerolang/pull/725), [#730](https://github.com/vercel-labs/zerolang/pull/730), [#731](https://github.com/vercel-labs/zerolang/pull/731), [#739](https://github.com/vercel-labs/zerolang/pull/739))
- `catalog/sys-arm64/` adds seven audited AArch64 syscall bundles (`futex_wait`, `futex_wake`, `mmap_guarded`, `mprotect_guarded`, `seccomp_install`, `spawn_worker`, and `write_all` at `@0.0.0`), bringing the catalog to 102 bundles across 10 domains (83 `linux-x86_64` and 19 `linux-aarch64`, totaling 16,792 code bytes, with 98 statically verified without exception), and `zero verify-elf` refuses audited returns that overwrite `x30` ([#743](https://github.com/vercel-labs/zerolang/pull/743))
- Static PIE ELF64 templates `elf64-pie-bti-arm64` (128-byte `leaf_main` slot) and `elf64-pie-neon-bti-arm64` (3,840-byte `leaf_main` slot) ship for `linux-aarch64` with 64 KiB segment guard gaps and a `PT_GNU_PROPERTY` note declaring `GNU_PROPERTY_AARCH64_FEATURE_1_BTI | PAC` ([#744](https://github.com/vercel-labs/zerolang/pull/744))
- `zero verify-leaf` and `zero verify-elf` verify constant read-only jump tables on `linux-aarch64`, checking `adr` base loading, `uxtb`, bitmask, or `cmp` with `b.hs`/`b.hi` index bounds, `ldrsw` or `ldr` relative table entries, and plain `add` dispatch ([#745](https://github.com/vercel-labs/zerolang/pull/745))

### Fixes

- The built-in AArch64 emulator supports `futex` wait and wake semantics (validating finite `timespec` timeouts and advancing the guest clock during waits) and `clone` and `seccomp` syscall dispatch, with expanded coverage in `test/arm64-builtin-emu.test.ts` and `test/fuzz.test.ts` ([#741](https://github.com/vercel-labs/zerolang/pull/741))
- `zero lsp` reuses the cached document byte map across hover and diagnostic lookups ([#737](https://github.com/vercel-labs/zerolang/pull/737))
- CI enables `NODE_COMPILE_CACHE` within the verify job and runs `test/docs-examples.test.ts` under `ZERO_REQUIRE_Z3=1` in both Z3 proof jobs so documented `wasm32` and `wasm64` proof examples execute live on Z3 ([#738](https://github.com/vercel-labs/zerolang/pull/738), [#746](https://github.com/vercel-labs/zerolang/pull/746))

### Experimental

- `zero prove` adds a deterministic proof stability regression gate (`scripts/prove-stability-gate.ts`) and per-query `--rlimit` step limits, pins Bitwuzla 0.11.1 next to Z3 5.4.1 in CI, records solver step counts, and fails closed on any verdict flip or step-count growth above 10% against a 5-cold-run baseline ([#724](https://github.com/vercel-labs/zerolang/pull/724))
- `zerolang-proof-receipt-v2` freezes its JSON Schema (`docs/schemas/zerolang-prove-report-v2.schema.json`) and reference documentation (`docs/experimental/prove-report-v2.md`) with runtime validation, and extracts `REFUTED` counterexamples strictly from the unweakened condition or a verified strengthening ([#723](https://github.com/vercel-labs/zerolang/pull/723))
- `zero prove --target wasm64` adds Memory64 functional SMT proving (`wasm64-v1`: 64-bit linear memory, exact 66-bit load and store end checks, 65-bit `memory.fill` bounds, `i64` sub-word loads, stores, shifts, and `i64.ctz`, and SIMD128) and 64-bit constant-time verification under `wasm64-ct-v1` and `wasm64-ct-strict-v1` ([#732](https://github.com/vercel-labs/zerolang/pull/732))
- `zero prove --target linux-aarch64` adds loop hints, strided quantifier unrolling, `auto_frame`, `ret_exprs`, `entry_reg`, `--fragment-exit`, and `--smt-only` mode with SMT memory read and write bounds, return integrity (`x30`/`sp`), and 16-byte stack alignment checks ([#742](https://github.com/vercel-labs/zerolang/pull/742))
- `zero prove` adds x86-64 subtractive pointer-delta parameter and result bindings (`minus_reg`, `minus_param`), `entry_reg` and `forall_stride`/per-invariant `unroll` hints, exact `repne scasb` and `divU64` lifting, verified `--callee` and `--callee-tail` call summaries, and live Z3 proofs for all 18 0grep kernels (6 scalar kernels, `find_lf_sse2`, 7 AVX-512 kernels including `slim_teddy_4b_avx512`, `single_lit_icase_prefilter_avx2`, `count_lf_sse2`, `count_lf_avx2`, and `zstd_wildcopy_overlap`). Companion soundness fixes scope reduction case-split coverage to original VC symbols, infer `auto_frame` prologue constants across all incoming paths and split 128-bit SSE2 loads per lane (restoring the SSE2 catalog proofs and adding `prove-sse2.test.ts` and `prove-callee-div-soundness.test.ts` to CI prove jobs), substitute callee parameters at the call site inside stateful `frame_outside` bounds, preserve division trap-freedom obligations across cutpoints regardless of `auto_frame` and record `divU64` writes in `auto_frame`, enforce `minus_reg` bindings in callee entailment, retain callee and entailment evidence in receipts and cache keys, check callee private stack bounds against the caller's permitted stack, and require return-slot separation for all pointer parameters including read-only pointers ([#714](https://github.com/vercel-labs/zerolang/pull/714), [#729](https://github.com/vercel-labs/zerolang/pull/729), [#749](https://github.com/vercel-labs/zerolang/pull/749), [#752](https://github.com/vercel-labs/zerolang/pull/752))

### Contributors

- @ctate
- @kvnloo
- @vincentkoc

<!-- release:end -->

## 0.15.0

<!-- release:start -->

### Features

- `catalog/img/row_dirty_mask64@0.0.0` adds an 84-byte `linux-aarch64` NEON routine (`zerolang-neon-arm64-v1`) that compares two rows up to 4,096 bytes and returns a 64-bit dirty bitmask for 64-byte columns, bringing the catalog to 95 bundles (91 statically verified without exception). `zero catalog verify` verifies span-bounded AArch64 loops by extracting `cmp` flag facts, refining AArch64 branch conditions, tracking aligned `and #bitmask` bounds and `movz` immediates, refusing unproven register loop steps and out-of-range `SXTW` indices, and enforcing AAPCS64 callee-saved SIMD registers `v8` through `v15` ([#674](https://github.com/vercel-labs/zerolang/pull/674))
- Static PIE ELF64 templates `elf64-pie-avx2`, `elf64-pie-avx2-cet`, `elf64-pie-avx512`, `elf64-pie-avx512-cet`, and `elf64-pie-neon-arm64` ship with 3,840-byte `leaf_main` slots. The AVX2 templates carry the `x86-64-v3` `GNU_PROPERTY_X86_ISA_1_NEEDED` note and a pinned CPUID/OSXSAVE/XGETBV startup gate, and the AVX-512 templates carry the `x86-64-v4` note and a pinned CPUID/OSXSAVE/XGETBV(`0xe6`) gate ([#710](https://github.com/vercel-labs/zerolang/pull/710), [#713](https://github.com/vercel-labs/zerolang/pull/713), [#715](https://github.com/vercel-labs/zerolang/pull/715))
- `zerolang-avx512-v1` moves from `verify-only` to `full` scope for verification, projects, ELF64 images, and proving. `zero verify-elf` accepts `x86-64-v4` images carrying the matching `GNU_PROPERTY_X86_ISA_1_NEEDED` bit and pinned CPUID/XGETBV startup envelope, while continuing to refuse `vpmaskmovd`, `vpmaskmovq`, and `vpgather*` as `elf-isa-profile-violation` ([#713](https://github.com/vercel-labs/zerolang/pull/713))
- `wasm64-core` (`zerolang-wasm64-leaf-v1`, `zerolang-wasm64-simd-v1`) and `wasm64-browser` (`zerolang-wasm64-browser-v1`, up to 65,536 pages / 4 GiB) add WebAssembly Memory64 targets, dual decoding, cross-checking, and `zero validate-wasm` support (requiring explicit `--target wasm64-*` or a `wasm64` profile and refusing 32-bit memories as `memory-address-type-mismatch`, `table64`, shared memory, and multi-memory). Commands that do not yet support `wasm64` (`verify-wasm-leaf`, `trace`, `fuzz --wasm`, `profile --wasm`, `fmt`, `lint`, `lint-offsets`, `offset propose`, `hex-index`, `verify --project`, `prove`, and project commands) refuse `wasm64` inputs fail-closed ([#721](https://github.com/vercel-labs/zerolang/pull/721))
- The WebAssembly quick start adds a worked `zero prove` example over `add.wasm` (proving `i32.add` and refuting an edited `i32.or` module), verified in `test/docs-examples.test.ts` ([#718](https://github.com/vercel-labs/zerolang/pull/718))
- Documentation and skills are updated across the site, README, artifact contract, and `skills/zerolang` to match the current CLI, verifier, catalog, and prove surfaces ([#717](https://github.com/vercel-labs/zerolang/pull/717))

### Fixes

- `pnpm run build` skips building Linux `dist/guest-exec` with a one-line note on non-Linux hosts via `scripts/build-guest.ts` so `dist/zero` builds from source on macOS and other non-Linux platforms, and project and catalog case runners report missing `guest-exec` and WSL errors as `host-unavailable` ([#722](https://github.com/vercel-labs/zerolang/pull/722))
- `zero verify-elf` refuses projects whose range table exceeds `MAX_ELF_RANGES` before resolving catalog bundles and validates each named `id@version` bundle once even when placed in multiple ranges ([#711](https://github.com/vercel-labs/zerolang/pull/711))
- The parity CI job builds `dist/zero` once instead of rebuilding during the parity check, and the 0grep kernel prove test raises its Z3 timeout ([#708](https://github.com/vercel-labs/zerolang/pull/708))

### Experimental

- `zero prove` lifts and proves the AVX2 integer set at 128 and 256 bits (`zerolang-avx2-v1`: bitwise, compare, `vptest`, modular and saturating arithmetic, min and max, multiplies, in-lane shuffles, packs and unpacks, cross-lane permutes, `vinserti128` and `vextracti128`, immediate, register, and variable shifts, `vpmovmskb`, aligned and unaligned moves, broadcasts, and `vzeroupper`), BMI1 (`blsr`, `blsmsk`, `blsi`, `andn`), and 16/32/64-bit `tzcnt` and `lzcnt`, with `avx2-memchr32` and `avx2-vpmovmskb_drain` fixtures and real-CPU differential checks ([#710](https://github.com/vercel-labs/zerolang/pull/710))
- `zero prove` lifts and proves ARMv8.0-A Advanced SIMD (NEON) integer routines under `zerolang-neon-arm64-v1` (`ld1`, `st1`, `ld1r`, `shrn`, `shrn2`, `addp`, `xtn`, `xtn2`, `sli`, `sri`, `usra`, `ssra`, `tbl`, `tbx`, `cnt`, compares, reductions, shuffles, bitwise, arithmetic, and shifts) with three-way differential checks across the built-in `Arm64Cpu` emulator, the concrete IR evaluator, and 128-bit SMT-LIB2, plus real ARM64 CPU checks ([#715](https://github.com/vercel-labs/zerolang/pull/715))
- `zero prove` lifts and proves AVX-512 EVEX integer forms (128, 256, and 512 bits, unmasked, merging `{k1}`, and zeroing `{k1}{z}` with per-lane masked memory fault suppression), `k0` through `k7` opmask instructions, BMI2 `bzhi`, and `popcnt` under `zerolang-avx512-v1`, with real AVX-512 CPU differential and fault-suppression checks ([#713](https://github.com/vercel-labs/zerolang/pull/713))
- Constant-time and secret-erasure proofs cover SSE2, AVX2, and AVX-512 SIMD routines (`ct_memeq16`, `ct_memeq32`, `ct_memeq64`) under `x86_64-doitm-v1` and `x86_64-no-mul-v1`, binding `doitm_list_revision` (`2024-03`) into receipts and `latency_table_sha256` under `x86_64-doitm-v1`, modeling `vzeroupper` half-taint clearing, vector self-clearing (`vpsubw`, `vpsubd`, `vpsubq`, `kandn*`), vector stack spill erasure, and per-model `vpsllvd` shift-count latency, unrolling constant-bound vector spec quantifiers up to 64 lanes into QF_ABV, fixing 512-bit 128-bit-lane broadcast lowering, and adding SIMD alignment, SysV `mod16_8` stack residue, and width-scoped `tzcnt`/`lzcnt` regressions to `scripts/replay-gate.ts` ([#716](https://github.com/vercel-labs/zerolang/pull/716))
- Interprocedural side-channel analysis keys callee summaries by `(rangeId, entryOffset)` so an entry-0 summary is never reused for a call entering an interior offset ([#711](https://github.com/vercel-labs/zerolang/pull/711))

### Contributors

- @ctate
- @kvnloo
- @Railly

<!-- release:end -->

## 0.14.4

<!-- release:start -->

### Features

- A `zero prove` page documents the command, its modes, the contracts it checks, and the artifacts a proof emits ([#697](https://github.com/vercel-labs/zerolang/pull/697))

### Fixes

- `zero verify-elf` refuses an indirect jump, an indirect call, or a return that could reach a catalog or envelope syscall instruction. While the image holds the pinned envelope, an audited catalog syscall primitive, or a catalog placement whose bytes match its bundle, project code may contain no unresolved transfer, and a return is accepted only in a span entered by a direct `call` at offset 0 that issues no `syscall`, makes no call or memory write, and leaves the stack pointer alone, with or without `allowed_syscalls`. A catalog span whose bytes do not match its bundle is checked as project code, and a placement that cannot be resolved or matched is reported as the placement's own error ([#705](https://github.com/vercel-labs/zerolang/pull/705))
- A direct branch or call into a catalog or envelope span must land on its first byte, an `rt_sigaction` handler must be `SIG_DFL`, `SIG_IGN`, or behind a null act pointer with the frame base unchanged between the handler store and the call, and an authored `rt_sigreturn` is refused as `elf-syscall` ([#700](https://github.com/vercel-labs/zerolang/pull/700))
- A read-modify-write of the `rt_sigaction` `sa_handler` field is refused instead of being read as the field's value, because the write replaces the handler the verifier proved ([#698](https://github.com/vercel-labs/zerolang/pull/698))

### Experimental

- `zero prove` proves the SSE2 integer kernels `memchr_sse2`, `memcmp_sse2`, `strnlen_sse2`, and `pmovmskb_drain`, lifts every SSE2 integer form, and models `bsf`/`bsr` with a zero source ([#693](https://github.com/vercel-labs/zerolang/pull/693))
- Side-channel proofs cover wasm32: the `ct_memeq8-wasm32` fixture discharges a functional and constant-time proof in one run, and a secret `if`, `br_if`, `br_table`, load address, `div_u`, `f32.add`, `clz`, shift count, unerased local or global, and public return are refused ([#683](https://github.com/vercel-labs/zerolang/pull/683))
- Proof queries run on a pool of persistent solvers behind `--jobs`, with LPT scheduling, deterministic result order, and sibling cancellation ([#702](https://github.com/vercel-labs/zerolang/pull/702))
- The side-channel analysis models direct calls interprocedurally and tail and indirect jumps, with `ct-secret-indirect-branch`, `ct-secret-stack-not-erased`, and per-callee declassification ([#695](https://github.com/vercel-labs/zerolang/pull/695))
- Proof results are cached outside the repository, keyed on every soundness-relevant input, with a size cap, LRU eviction, and `--no-cache` and `--clear-cache` ([#699](https://github.com/vercel-labs/zerolang/pull/699))
- Bit-vector queries are simplified and lowered to integer arithmetic, with an independent check that the lowered query proves the same thing ([#694](https://github.com/vercel-labs/zerolang/pull/694))
- The side-channel prover admits `rol` and `ror` where the profile allows them and proves the ChaCha20 quarter round against the RFC 8439 vector ([#696](https://github.com/vercel-labs/zerolang/pull/696))
- Side-channel proofs cover linux-aarch64: the `ct_memeq-arm64` contract discharges a functional and constant-time proof in one run, with refusals for secret branches, addresses, division, `clz`, shift counts, and `fadd`, and erasure rules for partial writes, `ccmp` flags, AAPCS64 upper halves, and stack depth ([#704](https://github.com/vercel-labs/zerolang/pull/704))
- Verify and prove handle every modeled AVX2 integer form exactly, the SMT model agrees with the concrete evaluator over 256-bit state, a VEX.128 destination zeroes its upper 128 bits where the legacy SSE form preserves them, and the `avx2-memeq32` compare kernel proves under `zerolang-avx2-v1` ([#706](https://github.com/vercel-labs/zerolang/pull/706))
- The `sse2-pmovmskb_drain` fixture and its contract match the routine again, and the SSE2 prove test no longer times out ([#707](https://github.com/vercel-labs/zerolang/pull/707))

### Contributors

- @ctate

<!-- release:end -->

## 0.14.3

<!-- release:start -->

### Features

- `project.json` accepts an optional `allowed_syscalls` list of up to 128 canonical Linux syscall names on a native ELF target, refused as `project-invalid` on a `wasm32-*` target and for an unknown or duplicate name. `zero verify-elf` allows an authored `syscall` or `svc #0` site only when it starts a decoded syscall instruction, no span holds an indirect jump, an indirect call, or an uncontrolled return, every branch and call target lands on an instruction boundary, and the syscall-number register holds a statically proved constant whose name is in the list, and it refuses every other site as `elf-syscall`. `zero write`, `zero rollback`, and `zero catalog place` keep the field ([#675](https://github.com/vercel-labs/zerolang/pull/675))
- The verifier proves the alignment every memory access requires, from 2 to 64 bytes, across the stack, the RIP-relative constant segment, and pointer accesses, refuses an access it cannot prove as `unaligned-memory-access`, `zero catalog verify` checks alignment at final addresses, and `zero verify-elf` checks RIP-relative alignment at the address the image loads at ([#679](https://github.com/vercel-labs/zerolang/pull/679), [#680](https://github.com/vercel-labs/zerolang/pull/680), [#685](https://github.com/vercel-labs/zerolang/pull/685))
- `examples/pingpong` adds an HTTP/1.1 ping-pong server as a standalone Linux x86-64 static PIE written in hex, with specs, proofs, and tests ([#675](https://github.com/vercel-labs/zerolang/pull/675))
- `zero host-features` prints the host platform and architecture, the probe source, the supported ISA levels, and for each ISA profile whether this host can verify and run it, with the CPU features the host lacks ([#685](https://github.com/vercel-labs/zerolang/pull/685))
- `zero project-abi --project <dir> --abi <profile>` rewrites a raw-range project's `abi`, refusing a range capacity over the profile's limit as `capacity-overflow`, a verify-only profile as `profile-verify-only`, and an ELF project as `project-abi-elf-unsupported`, and `zero new --template elf64-pie-simd` starts a static PIE ELF64 image under `zerolang-simd-v1` ([#685](https://github.com/vercel-labs/zerolang/pull/685))

### Fixes

- WebAssembly decoding is bounded before it allocates, with limits of 16 MiB for a module slice, 50,000 locals per function, 262,144 locals and 1,000,000 instructions per module, 4096 nested control blocks, and 10,000 element segments, refused as `wasm-decode-limit` ([#676](https://github.com/vercel-labs/zerolang/pull/676))
- `zero create --abi zerolang-avx512-v1`, a project whose `abi` names that profile, and a functional proof of it refuse with `profile-verify-only`, a code no exception may waive, and a catalog contract accepts a float parameter or return under any vector `isa_profile` ([#678](https://github.com/vercel-labs/zerolang/pull/678))
- A 32-bit `bsf` or `bsr` whose source may be zero no longer reports a zero-extended destination in the verifier, because AMD preserves the destination including its high half there, `--experimental=prove` refuses an instruction that carries a 32-bit address-size override as `prove-unmodeled-insn`, and the Lean check refuses an SMT identifier or theorem name outside its identifier set as `lean-bad-ident` or `lean-bad-theorem-name` ([#688](https://github.com/vercel-labs/zerolang/pull/688))
- `zero verify-elf` applies the project's ISA profile to every authored span and every catalog span except a `syscall` instruction, whose site the syscall policy approves on its own, refuses AVX-512, mask-register, and gather instructions in an ELF image as `elf-isa-profile-violation`, requires the `GNU_PROPERTY_X86_ISA_1_NEEDED` bit for an image whose instructions need x86-64-v2 or x86-64-v3 as `elf-isa-note-missing`, and requires a pinned CPUID-checking startup envelope for those images as `elf-missing-cpu-gate` ([#685](https://github.com/vercel-labs/zerolang/pull/685))
- The run paths pass `guest-exec --require-isa` the CPU level the verified leaf needs, and `guest-exec` refuses a host below it as `cpu-feature-missing` ([#685](https://github.com/vercel-labs/zerolang/pull/685))

### Experimental

- `--experimental=prove` proves the 0grep scalar kernels `count_lf_scalar`, `decode_uleb128_u32`, `is_ascii_word_byte`, `memeq_ascii_icase`, `memeq_unaligned`, and `strlen_cstr`, and their proof fixtures ship in `test/experimental/fixtures/prove` ([#623](https://github.com/vercel-labs/zerolang/pull/623))
- `prove --smt-only` decodes an x86-64 routine with no contract and no profile, refuses privileged and unsupported instructions, and proves the memory bounds of every memory access on every exit path ([#623](https://github.com/vercel-labs/zerolang/pull/623), [#687](https://github.com/vercel-labs/zerolang/pull/687))
- `prove --solver portfolio` runs z3 and bitwuzla side by side on every eligible query and records the winner and the cancelled sibling, and `--crosscheck-solver` requires both solvers to agree, refusing a disagreement as `prove-solver-disagreement` ([#684](https://github.com/vercel-labs/zerolang/pull/684))
- The prover checks a proof result independently, with a `cvc5` Alethe proof checked by `carcara` and a quantifier-free VC translated to a Lean 4 `bv_decide` module, and each check fails closed on a hole, a trust step, or an invalid verdict ([#681](https://github.com/vercel-labs/zerolang/pull/681))
- The wasm verifier is fuzzed against the wasm interpreter on generated modules ([#676](https://github.com/vercel-labs/zerolang/pull/676))
- The side-channel prover reads the memory, flag, and register metadata the x86-64 decoder records, including condition-code forms, shift-count forms, and the `cwd`, `movhlps`, `movlhps`, and `vpslld` forms ([#682](https://github.com/vercel-labs/zerolang/pull/682))

### Contributors

- @ctate

<!-- release:end -->

## 0.14.2

<!-- release:start -->

### Features

- `zero run-elf` verifies the ELF image against `--project <dir>` before executing it, refuses runs with no project as `no-project`, and accepts `--unverified` to skip verification ([#673](https://github.com/vercel-labs/zerolang/pull/673))

### Fixes

- `guest-exec` backs writable `--output-dir` runs with a per-run `tmpfs` capped at 64 MiB and 256 inodes, refuses writable runs when that mount cannot be enforced, preserves restrictive file modes on export, rejects non-regular destination entries such as FIFOs without blocking, and bounds export time ([#672](https://github.com/vercel-labs/zerolang/pull/672))
- `guest-exec` unmaps and snapshots the supervisor metadata page before the guest starts, refuses Landlock-only `--fixture-dir` runs on Landlock ABI 1 and 2 kernels, and removes path-based metadata syscalls and `O_PATH` opens from seccomp when Landlock is the only filesystem boundary ([#672](https://github.com/vercel-labs/zerolang/pull/672))
- `zero run-elf` and `zero fuzz` check file size and read bounded chunks before allocating past `--max-code` or `--max-input`, and `zero verify-elf` reports executable padding in a single sorted sweep with a 4096-range cap ([#672](https://github.com/vercel-labs/zerolang/pull/672))
- The AArch64 prover includes zero-length pointer spans inside the private stack window, and x86-64 secret-erasure checks propagate entry secret pointee taint across allowed aliases ([#672](https://github.com/vercel-labs/zerolang/pull/672))
- The IR verifier checks `profile.maxLeafBytes` before decoding so oversized leaves report `capacity-overflow` under both verifiers ([#672](https://github.com/vercel-labs/zerolang/pull/672), [#673](https://github.com/vercel-labs/zerolang/pull/673))

### Experimental

- The IR-backed static verifier runs in shadow mode alongside the baseline verifier with Z3 transfer checks, lazy copy-on-write side-channel taint buffers, and AVX-512 opmask taint checks on masked memory accesses ([#661](https://github.com/vercel-labs/zerolang/pull/661))
- Catalog contract verification runs through the IR verifier in shadow mode, and `--experimental=prove` lowers x86-64 proofs from the verifier IR ([#665](https://github.com/vercel-labs/zerolang/pull/665))

### Contributors

- @ctate

<!-- release:end -->

## 0.14.1

<!-- release:start -->

### Fixes

- `zero new`, `zero write`, and `zero --version` work on Windows. The project path checks compare whole path components with the separator the platform uses, so a path inside the project no longer reads as outside it, and `--version` names the platform the binary runs on, such as `win32-x86_64`, where it printed the target before ([#659](https://github.com/vercel-labs/zerolang/pull/659))
- The docs build compiles the catalog page again ([#667](https://github.com/vercel-labs/zerolang/pull/667))

### Experimental

- Two-tier x86-64 and AArch64 IRs, with lifters and independent IR evaluators, are checked against the real CPU ([#648](https://github.com/vercel-labs/zerolang/pull/648), [#655](https://github.com/vercel-labs/zerolang/pull/655), [#658](https://github.com/vercel-labs/zerolang/pull/658))
- The verifier is fuzzed, and each past soundness fix is replayed against it ([#656](https://github.com/vercel-labs/zerolang/pull/656))
- `--experimental=prove` proves constant time and secret erasure for x86-64 routines ([#653](https://github.com/vercel-labs/zerolang/pull/653))
- `--experimental=prove` checks each proof reduction and records every solved query ([#662](https://github.com/vercel-labs/zerolang/pull/662))
- `zero verify --project` accepts `--bti-pac` for arm64 images and `--memory-subregions` for wasm32 projects, the help lists both flags, and `zero rollback` keeps the `memory_subregions` field the project pins ([#647](https://github.com/vercel-labs/zerolang/pull/647))
- The x86-64 primary and oracle decoders close the remaining parity gaps for 0grep ([#651](https://github.com/vercel-labs/zerolang/pull/651))

### Contributors

- @ctate
- @narmi924

<!-- release:end -->

## 0.14.0

<!-- release:start -->

### Features

- Static verifier for Linux AArch64, expanded instruction decoding and Linux AArch64 syscall primitives, stricter AArch64 loop and memory-access proofs, and PAC/BTI, stack-rule, and ELF guard hardening ([#593](https://github.com/vercel-labs/zerolang/pull/593), [#605](https://github.com/vercel-labs/zerolang/pull/605), [#607](https://github.com/vercel-labs/zerolang/pull/607), [#633](https://github.com/vercel-labs/zerolang/pull/633))
- Built-in AArch64 emulator ([#617](https://github.com/vercel-labs/zerolang/pull/617))
- `zero verify-elf` supports AArch64 and adds an arm64 PIE template, and `zero observe`, `zero lsp`, `zero branch-bytes`, `zero lint-offsets`, and `zero offset propose` / `preview` support AArch64 ([#624](https://github.com/vercel-labs/zerolang/pull/624), [#625](https://github.com/vercel-labs/zerolang/pull/625), [#626](https://github.com/vercel-labs/zerolang/pull/626), [#627](https://github.com/vercel-labs/zerolang/pull/627))
- Safe-by-default catalog verification verifies 90 of 94 catalog bundles with polynomial bounds, affine invariants, stack-slot tracking, SSE float bounds, arena provenance, and fail-closed loop certifiers, with the remaining 4 pinned in `catalog/exceptions.json` ([#618](https://github.com/vercel-labs/zerolang/pull/618))
- `zero verify`, `zero audit`, audited `exceptions.json` ledgers, ELF hardening checks, and whole-program fuzzing ([#601](https://github.com/vercel-labs/zerolang/pull/601), [#614](https://github.com/vercel-labs/zerolang/pull/614))
- `zero infer-contract` infers routine contracts ([#622](https://github.com/vercel-labs/zerolang/pull/622)), and `zero verify` re-verifies placed catalog bundles ([#632](https://github.com/vercel-labs/zerolang/pull/632))
- The decoder and verifier add AVX2 and AVX-512 support ([#621](https://github.com/vercel-labs/zerolang/pull/621)), constant jump-table verification ([#619](https://github.com/vercel-labs/zerolang/pull/619)), and declared bounded-recursion verification ([#620](https://github.com/vercel-labs/zerolang/pull/620))
- WebAssembly verification checks reference types ([#637](https://github.com/vercel-labs/zerolang/pull/637)) as well as memory sub-regions, WASI memory effects, indirect calls, and `memory.grow` ([#631](https://github.com/vercel-labs/zerolang/pull/631))
- The catalog uses `code.hex` as its source ([#638](https://github.com/vercel-labs/zerolang/pull/638)) and adds guarded syscall primitives and SSE2 string routines ([#635](https://github.com/vercel-labs/zerolang/pull/635))
- Manifest v2 adds routine, set, data, and program kinds, per-architecture `src/<arch>/` layout, and `zero test --scripts` ([#630](https://github.com/vercel-labs/zerolang/pull/630)), and the coreutils and showcase examples move to the program layout ([#642](https://github.com/vercel-labs/zerolang/pull/642), [#643](https://github.com/vercel-labs/zerolang/pull/643), [#644](https://github.com/vercel-labs/zerolang/pull/644))
- `.hex` files accept `#` comments and declared `le32` word order ([#606](https://github.com/vercel-labs/zerolang/pull/606)), and `zero skills` prints the shipped skill ([#609](https://github.com/vercel-labs/zerolang/pull/609))
- Opt-in `--experimental` command framework ([#608](https://github.com/vercel-labs/zerolang/pull/608)) with `--experimental=hex-index` (`index`, `search`, `slice`, and `--scope` checks) ([#610](https://github.com/vercel-labs/zerolang/pull/610)) and `--experimental=prove` (`spec-check`, `spec-fmt`, `spec-eval`, and SMT `prove` for x86-64 and wasm32 routines) ([#615](https://github.com/vercel-labs/zerolang/pull/615), [#616](https://github.com/vercel-labs/zerolang/pull/616), [#629](https://github.com/vercel-labs/zerolang/pull/629))
- Pinned verifier baseline, Z3 CI job, and prover verify gate ([#634](https://github.com/vercel-labs/zerolang/pull/634))

### Fixes

- Close verifier soundness gaps across x86-64, AArch64, and wasm32 ([#641](https://github.com/vercel-labs/zerolang/pull/641))
- Bound emulator, verifier, and tooling resource use ([#640](https://github.com/vercel-labs/zerolang/pull/640))
- Fix EVEX register decoding for `vpbroadcastb` from a GPR ([#636](https://github.com/vercel-labs/zerolang/pull/636))
- Refuse wasm tool runs when the `.hex` source does not match the module image ([#628](https://github.com/vercel-labs/zerolang/pull/628))
- Shell-quote paths in `zero fmt --check` suggestions ([#639](https://github.com/vercel-labs/zerolang/pull/639))
- Speed up the `ocean-wasm` module ([#602](https://github.com/vercel-labs/zerolang/pull/602))

### Documentation and site

- List WebAssembly as a target on the site and documentation ([#603](https://github.com/vercel-labs/zerolang/pull/603))

### Contributors

- @ctate

<!-- release:end -->

## 0.13.0

<!-- release:start -->

### Features

- `zero validate-wasm` validates a WebAssembly Core and SIMD module against a target and a profile, decodes it with a second independent decoder, and refuses a module the two disagree on ([#586](https://github.com/vercel-labs/zerolang/pull/586))
- `zero verify-wasm-leaf` proves wasm32 functions under a profile: the instruction allowlist, bounded loops, call tables, and 32-bit wrap bounds ([#588](https://github.com/vercel-labs/zerolang/pull/588))
- `zero trace` runs a `.wasm` module on the built-in interpreter and reports every step, the call graph, memory events, breakpoints, watchpoints, and the machine state at the stop ([#590](https://github.com/vercel-labs/zerolang/pull/590))
- The toolchain runs WebAssembly itself, on an interpreter with fuel, wall-clock, memory, and call-depth limits and no linked engine ([#581](https://github.com/vercel-labs/zerolang/pull/581))
- WebAssembly Core and SIMD decoding with magic, version, section, and padded LEB128 checks ([#583](https://github.com/vercel-labs/zerolang/pull/583))
- `zero fmt` and `zero lint` read a wasm32 hex source when `--target` names a wasm32 target, and `zero offset propose` computes the displacements a length change makes in a module ([#587](https://github.com/vercel-labs/zerolang/pull/587))
- wasm32 module templates with fixed-size function slots for `wasm32-core`, `wasm32-core-simd`, `wasm32-wasi`, and `wasm32-browser` ([#582](https://github.com/vercel-labs/zerolang/pull/582))
- wasm32 targets and profiles, the 18-function WASI preview1 allowlist, and target selection on the command line ([#575](https://github.com/vercel-labs/zerolang/pull/575))
- `zero fuzz --wasm` runs a module on generated input and shrinks each trap it reaches, and `zero profile --wasm` counts the steps of one run per function, opcode, and module byte offset ([#589](https://github.com/vercel-labs/zerolang/pull/589))
- AArch64 decoders and leaf ABI profiles ([#574](https://github.com/vercel-labs/zerolang/pull/574))
- `guest-exec` runs arm64 Linux ELFs, and a verified run is refused when the guest architecture differs from the verifier's ([#585](https://github.com/vercel-labs/zerolang/pull/585))
- An arm64 emulator backend for tests on x86-64 hosts, matched to Linux on real hardware ([#577](https://github.com/vercel-labs/zerolang/pull/577), [#584](https://github.com/vercel-labs/zerolang/pull/584))
- An architecture descriptor and static dispatch for the x86-64 tooling ([#578](https://github.com/vercel-labs/zerolang/pull/578))
- The verifier proves bounded SIMD memory accesses and cross-range tail calls ([#573](https://github.com/vercel-labs/zerolang/pull/573))
- `zero verify-elf` verifies the static PIE ELF64 envelope digest and the receipt pins it ([#572](https://github.com/vercel-labs/zerolang/pull/572))
- `zero new` starts a project from a template and `zero write` replaces a range's bytes ([#477](https://github.com/vercel-labs/zerolang/pull/477))
- The catalog adds verified BVH and 3D voxel grid routines ([#547](https://github.com/vercel-labs/zerolang/pull/547))
- `zero catalog verify` checks each bundle against its contract ([#568](https://github.com/vercel-labs/zerolang/pull/568))
- The catalog is grouped by item with per-architecture folders ([#570](https://github.com/vercel-labs/zerolang/pull/570))
- `zero lsp` and `zero observe` show verifier state and offset previews ([#580](https://github.com/vercel-labs/zerolang/pull/580))
- `examples/` adds the ocean example and the WebAssembly and WebGPU ocean example ([#579](https://github.com/vercel-labs/zerolang/pull/579), [#596](https://github.com/vercel-labs/zerolang/pull/596), [#597](https://github.com/vercel-labs/zerolang/pull/597))

### Fixes

- The leaf and catalog verifiers close soundness gaps ([#558](https://github.com/vercel-labs/zerolang/pull/558))
- `zero verify-elf` image checks are hardened ([#560](https://github.com/vercel-labs/zerolang/pull/560))
- Catalog span checks keep 16-byte stride alignment ([#571](https://github.com/vercel-labs/zerolang/pull/571))
- WebAssembly element decoding and bulk memory and table operations are bounded and resumed in place ([#591](https://github.com/vercel-labs/zerolang/pull/591))
- WebAssembly fmt and lint input handling is hardened ([#592](https://github.com/vercel-labs/zerolang/pull/592))
- Security Review findings on main are fixed ([#595](https://github.com/vercel-labs/zerolang/pull/595))
- A guest no longer outlives a helper that exits before the first stop ([#598](https://github.com/vercel-labs/zerolang/pull/598))

### Documentation and site

- WebAssembly pages cover install, quick start, the module commands, the hex tools, and fuzzing and profiling ([#599](https://github.com/vercel-labs/zerolang/pull/599))
- The wasm32 artifact contract's implementation status matches the build ([#599](https://github.com/vercel-labs/zerolang/pull/599))

### Contributors

- @ctate

<!-- release:end -->

## 0.12.0

<!-- release:start -->

### Features

- The decoder reads `lock`, VEX, EVEX, and additional SSE2 instructions, and the third-decoder cross-check covers those encodings ([#536](https://github.com/vercel-labs/zerolang/pull/536))
- The verifier builds a basic-block control-flow graph with dominators ([#533](https://github.com/vercel-labs/zerolang/pull/533))
- The verifier checks leaves against their contracts with multi-region pointers ([#535](https://github.com/vercel-labs/zerolang/pull/535))
- The verifier checks explicit stack frames, tracking stack-pointer writes, spills, and calls ([#542](https://github.com/vercel-labs/zerolang/pull/542))
- `verify-leaf` and `create` check branch and call annotations against their decoded targets, supporting labeled targets and refusing mismatches, unknown labels, and duplicate labels ([#493](https://github.com/vercel-labs/zerolang/pull/493))
- `zero verify-elf` verifies static ELF64 binaries and their system calls ([#537](https://github.com/vercel-labs/zerolang/pull/537))
- `zero write` replaces range bytes from a hex file, and projects support multiple ranges and an ELF64 template ([#532](https://github.com/vercel-labs/zerolang/pull/532))
- `zero catalog place` pins a verified catalog bundle into a project range ([#541](https://github.com/vercel-labs/zerolang/pull/541))
- `zero offset propose` computes displacement bytes for branch, call, and RIP-relative operands when a replacement changes length ([#534](https://github.com/vercel-labs/zerolang/pull/534))
- `zero fuzz` runs a static ELF64 program on generated `stdin` inputs in the isolated guest and maps crashes to hex source lines ([#526](https://github.com/vercel-labs/zerolang/pull/526))
- `zero fmt` formats hex files without changing their bytes, and `zero lint` checks rulers, branch comments, comment-to-instruction agreement, high-byte register traps, and advisory encoding and loop alignment findings ([#538](https://github.com/vercel-labs/zerolang/pull/538))
- `zero lsp` serves diagnostics, hover information, and label navigation over the Language Server Protocol ([#531](https://github.com/vercel-labs/zerolang/pull/531))
- The catalog adds a SIMD profile, floating-point contracts, and multi-region bundle verification ([#522](https://github.com/vercel-labs/zerolang/pull/522))
- The catalog adds CRC-32, Adler-32, PPM header, and stored PNG bundles ([#521](https://github.com/vercel-labs/zerolang/pull/521))
- The catalog adds worker spawn and futex wait and wake bundles ([#539](https://github.com/vercel-labs/zerolang/pull/539))
- The catalog adds random number and sampling routines (`pcg32`, `sobol_2d`, `sample_disk`, `sample_hemi_cos`) ([#524](https://github.com/vercel-labs/zerolang/pull/524))
- The catalog adds ray and signed-distance geometry routines (`ray_aabb`, `ray_tri`, `sdf_round_box`) ([#546](https://github.com/vercel-labs/zerolang/pull/546))
- The catalog adds physically based shading routines (`brdf_ggx_eval`, `brdf_ggx_sample`, `brdf_lambert`, `bump_perturb`, `fresnel_schlick`, `mis_power`, `noise_grad_3d`, `sky_nishita`) ([#548](https://github.com/vercel-labs/zerolang/pull/548))
- The catalog adds verified 3D rasterizer routines ([#549](https://github.com/vercel-labs/zerolang/pull/549))
- The catalog adds verified tone mapping, sRGB, and denoising routines, and `examples/` adds `render3d` ([#551](https://github.com/vercel-labs/zerolang/pull/551))
- `examples/` adds 23 standalone Linux command-line tools authored as hex bytes with tests ([#530](https://github.com/vercel-labs/zerolang/pull/530))
- The verifier adds a reverse-postorder worklist, integer register indices, and the 4 KiB `zerolang-func-v2` profile ([#555](https://github.com/vercel-labs/zerolang/pull/555))
- `zero create` accepts `--abi` and adds the 64 KiB `zerolang-module-v1` profile ([#562](https://github.com/vercel-labs/zerolang/pull/562))
- `zero edit` and `zero write` perform range-scoped incremental verification ([#553](https://github.com/vercel-labs/zerolang/pull/553))
- `zero verify-elf` accepts `--layout standalone` to verify multi-page and multi-segment ELF layouts without the v1 envelope ([#564](https://github.com/vercel-labs/zerolang/pull/564))
- `zero run-elf` adds `--output-dir` for bounded guest file writes, raises the stdout cap ceiling to 64 MiB, and reports `rss-limit-exceeded` by name ([#565](https://github.com/vercel-labs/zerolang/pull/565))
- `zero pack` writes raw binary files from hex files without assembly or relocation, filling ruler gaps with zeros and refusing malformed input ([#563](https://github.com/vercel-labs/zerolang/pull/563))
- Adds an x86-64 user-mode emulator for WebAssembly ([#529](https://github.com/vercel-labs/zerolang/pull/529))

### Fixes

- `trace-leaf --predict` validates each prediction step from `offset` and trace register fields, accepts bare-array and `{steps}` inputs on both runtimes, and refuses malformed steps with `predict-invalid` and exit code 2 ([#491](https://github.com/vercel-labs/zerolang/pull/491))
- The `mkdir` example applies setuid, setgid, and sticky bits passed with `-m` ([#543](https://github.com/vercel-labs/zerolang/pull/543))
- `guest-exec` validates ELF segment bounds, virtual address overlaps, program headers, and `MAX_ARGV` with checked arithmetic ([#550](https://github.com/vercel-labs/zerolang/pull/550))
- `guest-exec` stops disallowed syscalls under `ptrace` with `SECCOMP_RET_TRAP` so the parent kills the guest without triggering a kernel core dump ([#557](https://github.com/vercel-labs/zerolang/pull/557))
- `zero lsp` frames messages by raw UTF-8 byte length rather than character count ([#561](https://github.com/vercel-labs/zerolang/pull/561))
- `zero fuzz` restricts `--stdin-seed` to regular files with a size cap, and hex parsing caps total ruler gaps ([#559](https://github.com/vercel-labs/zerolang/pull/559))
- Project commands harden file writes, range checks, and receipt verification, and refuse a project spec whose ranges disagree with the sealed receipt ([#544](https://github.com/vercel-labs/zerolang/pull/544), [#489](https://github.com/vercel-labs/zerolang/pull/489))
- The `ls` example bounds buffer copies and the `mkdir` example uses pinned directory file descriptors ([#554](https://github.com/vercel-labs/zerolang/pull/554))
- File URL paths resolve on Windows and the POSIX executable mode check is skipped there ([#492](https://github.com/vercel-labs/zerolang/pull/492))

### Documentation and site

- The CLI reference is split into dedicated pages and a failure codes reference page is added ([#512](https://github.com/vercel-labs/zerolang/pull/512))
- Heading numbers are removed across the documentation pages ([#525](https://github.com/vercel-labs/zerolang/pull/525))
- The home page restores the listing arrows and plays the hero `0009` highlight once before holding it ([#527](https://github.com/vercel-labs/zerolang/pull/527), [#528](https://github.com/vercel-labs/zerolang/pull/528))

### Builds and releases

- The release workflow caches and verifies Zig downloads with pinned SHA-256 checksums ([#556](https://github.com/vercel-labs/zerolang/pull/556))
- The release workflow installs Zig with `vercel-labs/setup-zig`, cross-compiles `zero-win32-x64.exe` on Linux, and smoke-tests it on Windows before publishing ([#566](https://github.com/vercel-labs/zerolang/pull/566))

### Contributors

- @0xGenesi
- @ctate
- @saieshshirodkar
- @sha-riyat

<!-- release:end -->

## 0.11.0

<!-- release:start -->

### Features

- The decoder reads baseline SSE and SSE2 instructions, with XMM registers and 128-bit operand widths ([#518](https://github.com/vercel-labs/zerolang/pull/518))
- Decoding is separate from the leaf allowlist, so the decoder decodes and the profile decides what a leaf may use, and a refusal names `undecodable` or `opcode-not-allowed` ([#506](https://github.com/vercel-labs/zerolang/pull/506))
- The verifier checks every decoded instruction against a second decoder in the same process, and both decoders refuse an opcode that 64-bit mode does not encode ([#476](https://github.com/vercel-labs/zerolang/pull/476))
- A leaf's byte map gives every byte a source line, and a fault, a refusal, or a profile sample reports the line it landed on ([#498](https://github.com/vercel-labs/zerolang/pull/498))
- `zero run-elf` runs a static ELF64 program at the addresses its headers name ([#502](https://github.com/vercel-labs/zerolang/pull/502))
- `zero profile` maps `perf script` samples to the lines and labels of a hex file ([#501](https://github.com/vercel-labs/zerolang/pull/501))
- `zero lint-offsets` checks rulers and branch-target comments against the bytes, read-only ([#500](https://github.com/vercel-labs/zerolang/pull/500))
- `run-leaf`, `trace-leaf`, and `run-elf` take up to four hardware breakpoints and watchpoints, and each hit reports the registers at the stop, the `dr6` the parent read, and the source line ([#507](https://github.com/vercel-labs/zerolang/pull/507))
- A catalog routine carries a contract, so the verifier checks a direct call into it against the memory it reads and writes, the registers it clobbers, its stack use, and its system calls ([#454](https://github.com/vercel-labs/zerolang/pull/454))
- The catalog adds number, hashing, memory, string, system call, and bump arena routines ([#458](https://github.com/vercel-labs/zerolang/pull/458))
- Catalog routine versions start at 0.0.0 ([#495](https://github.com/vercel-labs/zerolang/pull/495))
- `zero test` and `zero receipt` require trap padding, so every byte after a range's used length up to its capacity is 0xCC ([#497](https://github.com/vercel-labs/zerolang/pull/497))
- The verifier keeps the bound a length guard establishes through the code that follows the guard ([#499](https://github.com/vercel-labs/zerolang/pull/499))
- The verifier proves a leaf that walks a pointer while a counter runs down, and a loop that counts down to zero ([#503](https://github.com/vercel-labs/zerolang/pull/503), [#508](https://github.com/vercel-labs/zerolang/pull/508))

### Fixes

- The guest takes its verdict from the tracer, and every reply records the isolation it used, a user namespace or a Landlock ruleset with no file system access, and at least one of the two holds ([#469](https://github.com/vercel-labs/zerolang/pull/469))
- A trap the guest raises is reported whatever its encoding, including `int $3` and `icebp` ([#469](https://github.com/vercel-labs/zerolang/pull/469))
- The receipt key lives in the evaluator's own home, at `~/.zerolang/key` or the file `ZEROLANG_KEY_FILE` names, and a key file inside a project is ignored ([#474](https://github.com/vercel-labs/zerolang/pull/474))
- The bounds pass refuses a `lea` whose operand is RIP-relative or has no base register ([#490](https://github.com/vercel-labs/zerolang/pull/490))
- A range whose offset plus capacity ends past the 1048576-byte image bound is refused, and a loaded project spec is checked for its shape ([#494](https://github.com/vercel-labs/zerolang/pull/494))
- `zero rollback` and `zero edit` refuse a symlinked working image ([#485](https://github.com/vercel-labs/zerolang/pull/485))

### Documentation and site

- The README, the install page, and the getting-started page are rewritten for the commands in this tree and the release install ([#513](https://github.com/vercel-labs/zerolang/pull/513))
- The verifier docs cover the proof core, calls and contracts, the ISA and the decoders, and the third decoder ([#515](https://github.com/vercel-labs/zerolang/pull/515))
- The program format docs are split, and runtime pages cover whole programs, leaves and tracing, and crash triage ([#511](https://github.com/vercel-labs/zerolang/pull/511))
- The routine catalog is split into four pages ([#514](https://github.com/vercel-labs/zerolang/pull/514))
- The examples page is expanded and a benchmarks page is added ([#516](https://github.com/vercel-labs/zerolang/pull/516))
- The home page shows interactive figures and measured data, and the speed comparisons to C are removed ([#509](https://github.com/vercel-labs/zerolang/pull/509), [#473](https://github.com/vercel-labs/zerolang/pull/473), [#475](https://github.com/vercel-labs/zerolang/pull/475), [#510](https://github.com/vercel-labs/zerolang/pull/510))
- The docs sidebar is grouped and two documentation components are added ([#505](https://github.com/vercel-labs/zerolang/pull/505))
- The site uses the new tagline ([#496](https://github.com/vercel-labs/zerolang/pull/496))
- The artifact contract, the docs, and the site use one set of terms for machine code and static linking ([#478](https://github.com/vercel-labs/zerolang/pull/478))

### Builds and releases

- `install.sh` installs the release binary: it detects the platform, downloads the matching asset and `CHECKSUMS.txt`, checks the SHA-256 digest, installs `zero` and the Linux guest helper, and builds from source only when `ZEROLANG_REF` is set ([#470](https://github.com/vercel-labs/zerolang/pull/470))
- The release body is the version's entry in `CHANGELOG.md`, taken from between its release markers, and the workflow refuses an entry that is missing, empty, or without a Contributors section ([#504](https://github.com/vercel-labs/zerolang/pull/504))
- The macOS release binaries are built on `macos-latest` ([#472](https://github.com/vercel-labs/zerolang/pull/472))
- The decoder is cross-checked against Zydis in CI ([#484](https://github.com/vercel-labs/zerolang/pull/484))
- scriptc is upgraded to 0.6.0 ([#517](https://github.com/vercel-labs/zerolang/pull/517))

### Contributors

- @ctate

<!-- release:end -->

## 0.10.0

### Features

- `zero` is one binary that serves the project commands and the leaf commands `verify-leaf`, `run-leaf` and `trace-leaf` ([#463](https://github.com/vercel-labs/zerolang/pull/463))
- `zero create` writes a project and publishes its first revision ([#463](https://github.com/vercel-labs/zerolang/pull/463))
- `zero observe` reads a range, its capacity and the receipt digest ([#463](https://github.com/vercel-labs/zerolang/pull/463))
- `zero edit` replaces bytes in a range and verifies the result before it publishes the revision ([#463](https://github.com/vercel-labs/zerolang/pull/463))
- `zero test` verifies every range and runs its public cases ([#463](https://github.com/vercel-labs/zerolang/pull/463))
- `zero revisions` lists the stored revisions, and `zero rollback` points a project at an earlier one ([#463](https://github.com/vercel-labs/zerolang/pull/463))
- `zero receipt` checks the current receipt against the project's artifacts ([#463](https://github.com/vercel-labs/zerolang/pull/463))
- The v1 artifact contract defines a program as hex bytes plus an intent file, with no compiler, assembler or linker ([#461](https://github.com/vercel-labs/zerolang/pull/461))
- The leaf verifier reads a leaf's control-flow graph once, with interval bounds and flag facts, and refuses a leaf that breaks a rule ([#450](https://github.com/vercel-labs/zerolang/pull/450))
- Leaves run in an isolated guest with capped limits, after the verifier accepts them ([#453](https://github.com/vercel-labs/zerolang/pull/453))
- The artifact contract documents the host command surface ([#465](https://github.com/vercel-labs/zerolang/pull/465))

### Fixes

- Flag facts keep byte-half identity, so a high-byte read no longer clears a fact it should keep ([#460](https://github.com/vercel-labs/zerolang/pull/460))
- The verifier keeps operand widths and signed bounds through partial writes and narrow counters ([#450](https://github.com/vercel-labs/zerolang/pull/450))
- The install script resolves a relative `ZEROLANG_PREFIX` before it changes directory ([#452](https://github.com/vercel-labs/zerolang/pull/452))

### Documentation and site

- The docs site describes what runs today, with a getting-started path and a measurements page ([#452](https://github.com/vercel-labs/zerolang/pull/452), [#464](https://github.com/vercel-labs/zerolang/pull/464))
- Every leaf example in the docs runs as a test ([#457](https://github.com/vercel-labs/zerolang/pull/457))
- The README states what a zerolang program is and what the verifier accepts ([#451](https://github.com/vercel-labs/zerolang/pull/451))
- The homepage has a new headline and subtitle, and the README badges are restored ([#466](https://github.com/vercel-labs/zerolang/pull/466), [#462](https://github.com/vercel-labs/zerolang/pull/462))
- The docs site uses Vercel Labs style social images ([#468](https://github.com/vercel-labs/zerolang/pull/468), [#471](https://github.com/vercel-labs/zerolang/pull/471))

### Builds and releases

- The release builds the binaries for Linux x64 and arm64 on glibc and musl, macOS arm64 and x64 and Windows x64, plus the static Linux guest helper, and publishes `CHECKSUMS.txt` beside them ([#467](https://github.com/vercel-labs/zerolang/pull/467))

### Contributors

- @ctate
- @Railly

New contributors: @Railly made their first contribution in [#433](https://github.com/vercel-labs/zerolang/pull/433).
