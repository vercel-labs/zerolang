# render3d

Hand-authored x86-64 Linux static `W^X` ELF64 3D ray tracer composed from verified catalog routines. Renders a 32x32 4-SPP anti-aliased sphere over a checkered ground plane and sky gradient, applies ACES Filmic tone mapping and exact IEC 61966-2-1 sRGB conversion, encodes a lossless PNG in memory, and writes the PNG to stdout.

## Byte accounting

- Author-written code (`src/x86_64/caller.hex` at `0x401000`): 783 bytes (194 instructions)
- Unchanged catalog code (7 verified bundles at `0x401380..0x4019c8`): 1,194 bytes
  - `rng/pcg32@0.0.0` (94 B)
  - `rng/sample_disk@0.0.0` (185 B)
  - `img/tonemap_aces@0.0.0` (51 B)
  - `img/linear_to_srgb@0.0.0` (261 B)
  - `img/write_png_stored@0.0.0` (542 B)
  - `sys/write_all@0.0.0` (52 B)
  - `sys/exit@0.0.0` (9 B)
- Unchanged catalog `x86_64/rodata.bin` (3 tables at `0x402000..0x40215f`): 288 bytes
- Scene constants (`0x402180..0x40222f`): 176 bytes

## Running

```sh
zero test --scripts --dir examples/render3d
```
