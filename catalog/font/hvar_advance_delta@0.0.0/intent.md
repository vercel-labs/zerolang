# font/hvar_advance_delta

Compute the signed advance-width variation delta (in font units) for glyph ID `gid` (`0..65535`)
from raw OpenType `HVAR` v1.0 table bytes (`buf`, `len`) and `axis_count` (`0..64`) normalized
`F2DOT14` axis coordinates `coords[0..axis_count]` (`i16` little-endian in `[-16384, +16384]`).

Validates the 20-byte `HVAR` v1.0 header, resolves `(outer, inner)` via `advanceWidthMappingOffset`
(`DeltaSetIndexMap` Format 0 or Format 1, 1–4 byte entries, clamping `gid >= mapCount` to the final
entry) or direct `(0, gid)` mapping when `advanceWidthMappingOffset == 0`, and evaluates the
embedded `ItemVariationStore` (v1, supporting 1/2/4-byte delta rows, `LONG_WORDS`, NULL subtable
offsets, multi-axis `VariationRegionList` scalars, and OpenType `otRound`). Returns `-2147483649`
(`-0x80000001`) on invalid or truncated tables or out-of-range inputs.
