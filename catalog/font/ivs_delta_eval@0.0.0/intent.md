# font/ivs_delta_eval

Evaluate an OpenType `ItemVariationStore` (format 1, shared by `HVAR`, `VVAR`, `MVAR`, and `GDEF`)
for packed variation index `delta_set_idx = (outer << 16) | inner` and `axis_count` (`0..64`)
normalized `F2DOT14` coordinates `coords[0..axis_count]` (`i16` little-endian in `[-16384, +16384]`).

Supports 1- and 2-byte delta sets as well as `LONG_WORDS` (2- and 4-byte) `ItemVariationData`
subtables, NULL `itemVariationDataOffsets[outer]` (returns `0`), multi-axis `VariationRegionList`
scalar multiplication, and OpenType `otRound` (`(total_q14 + 8192) >> 14`). Returns `-2147483649`
(`-0x80000001`) if the table is malformed or truncated, `axis_count` mismatches the region list,
indices are out of bounds, `regionIndexCount > 256`, or any coordinate is outside `[-16384, +16384]`.
