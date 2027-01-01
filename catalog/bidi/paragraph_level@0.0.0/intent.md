# bidi/paragraph_level

Compute the UAX #9 paragraph embedding level (Rules P2 and P3) from a sequence of bidi classes (`0..22`).

## Interface
`paragraph_level(classes, len, mode) -> para_level`
- `classes`: read-only pointer to `len` bidi class bytes (`0..22`, as produced by `bidi/class_lookup`).
- `len`: sequence length (`0..4096`).
- `mode`:
  - `0`: explicit LTR (always returns `0`)
  - `1`: explicit RTL (always returns `1`)
  - `2`: auto-LTR (Rules P2/P3, skips isolate-initiated sequences `LRI`/`RLI`/`FSI`..matching `PDI`, returns `0` if no strong character is found)
  - `3`: auto-RTL (Rules P2/P3, returns `1` if no strong character is found)
- Returns `0` (LTR) or `1` (RTL).
