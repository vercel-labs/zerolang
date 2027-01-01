# bidi/explicit_levels

Compute UAX #9 explicit directional embeddings, overrides, isolates, and X9 removal markers (Rules X1–X9, maximum depth 125, including `FSI` first-strong isolate lookahead).

## Interface
`explicit_levels(orig, len, para_level, out_cls, out_lvl, scratch) -> status`
- `orig`: read-only original bidi classes (`0..22`, length `len <= 65536`).
- `len`: paragraph length (`0..65536`).
- `para_level`: paragraph embedding level (`0` or `1`).
- `out_cls`: writable working bidi classes (`len` bytes), receives `orig` with active `LRO`/`RLO` overrides applied (`L=0` or `R=1`).
- `out_lvl`: writable embedding levels (`len` bytes), receives `0..125` or `0xFF` for X9-removed characters (`BN`, `LRE`, `RLE`, `LRO`, `RLO`, `PDF`).
- `scratch`: writable 512-byte scratch buffer (directional status stack: `stack_lvl[126]` at `+0`, `stack_ovr[126]` at `+128`, `stack_iso[126]` at `+256`).
- Returns `0`.
