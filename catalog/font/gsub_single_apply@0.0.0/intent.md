# font/gsub_single_apply

Apply an OpenType `GSUB` LookupType 1 (Single Substitution Format 1 delta or Format 2 glyph array,
with Coverage Format 1 or Format 2) big-endian subtable `(subtable, sub_len)` in-place to glyph IDs
`gids[0..count]` (`u32`, `count <= 256`) filtered by per-glyph feature tags `forms[0..count]` (`u8`).

When `target_form == 0`, substitutes every covered glyph; when `target_form != 0` (such as Arabic
contextual forms `1=isol`, `2=init`, `3=medi`, `4=fina`), substitutes only positions where
`forms[i] == target_form`.
Validates `count <= 256`, `6 <= sub_len <= 65536`, `substFormat` in `{1, 2}`, `coverageFormat` in
`{1, 2}`, `covCount <= 256`, and all table offsets/spans within `sub_len`.
Returns the number of glyphs substituted (`0..256`), or `-1` on invalid limits or malformed subtable.
