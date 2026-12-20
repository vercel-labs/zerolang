# Intent: ocean

## Purpose

Render a 1200x1200 lossless RGB PNG of a looping open-ocean scene from a standalone 16,384-byte hand-authored Linux x86-64 static `W^X` ELF64 executable (`src/x86_64/ocean.hex`). Every header byte and every x86-64/SSE2 instruction is authored directly without a compiler, assembler, or linked library.

## Users

- Developers and agents evaluating full-program Linux x86-64 authoring, formatting, linting, and isolated guest execution (`zero run-elf`)
- Visual and regression tests comparing seamless 10-second loop wraps (`t = 0.0 s` vs `t = 10.0 s`)

## Behavior and priorities

1. Exact 16,384-byte static `W^X` ELF64 image with read-only headers/constants, RX code, RW BSS, and non-executable stack
2. Bit-exact 10.0-second periodic wave synthesis using two 256x256 JONSWAP + Phillips cascades and in-place 2D IFFT
3. Compact streaming PNG output and low memory footprint (under the default 16 MiB `guest-exec` RSS limit)
4. Predictable stdin protocol: fewer than 16 bytes renders default `1200x1200` at `t = 0.0 s` to `ocean.png`, while 16 or more bytes supplies `width`, `height`, `time`, `flags`, and an optional NUL-terminated output path

## Out of scope

- Interactive windowing, GPU rendering, or dynamic library linking
- Supporting non-Linux or non-x86-64 hosts directly

## Trade-offs

- Fixed `16,384`-byte layout with `0xCC` trap padding keeps code and rodata addresses stable for hand authoring while remaining compact
- CPU raymarching favors self-contained reproducibility over real-time interactive frame rates
