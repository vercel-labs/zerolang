# bidi/l2_reorder

Apply UAX #9 Rule L2 visual reordering to a sequence of resolved embedding levels (`0..126`, or `0xFF` for X9-removed characters), producing the left-to-right visual index map `out_order[0..vis_len)` of logical character indices.

## Interface
`l2_reorder(levels, len, out_order) -> vis_len`
- `levels`: read-only pointer to `len` resolved embedding levels (`0..126`, `0xFF` = X9-removed).
- `len`: sequence length (`0..65536`).
- `out_order`: writable `u32[len]` output array (4-byte aligned, `len * 4` bytes) receiving logical indices in left-to-right visual order.
- Returns `vis_len` (`0..len`), the number of visible (non-`0xFF`) entries written to `out_order`.
