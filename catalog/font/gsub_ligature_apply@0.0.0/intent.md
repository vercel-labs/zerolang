# font/gsub_ligature_apply

Apply an OpenType `GSUB` LookupType 4 (Ligature Substitution Format 1, with Coverage Format 1 or
Format 2, 2..8 components per ligature) big-endian subtable `(subtable, sub_len)` in-place to
glyph IDs `gids[0..count]` (`u32`, `count <= 256`) and per-glyph feature forms `forms[0..count]`
(`u8`).

`flags` bit layout:
- bit 0 (`0x01`): `IgnoreMarks` — skip intervening glyphs with `forms[j] == 0` when matching
  ligature components `1..componentCount-1`, and move those skipped marks immediately after the
  emitted ligature glyph (matching OpenType LookupFlag `IgnoreMarks` / Arabic `rlig` Lam-Alef).
- bits 8..15 (`(flags >> 8) & 0xff`): optional `target_form` filter (`0` = apply at any position;
  `1..4` = initiate ligature matches only where `forms[i] == target_form`).

Validates `count <= 256`, `6 <= sub_len <= 65536`, `substFormat == 1`, `coverageFormat` in `{1, 2}`,
`covCount <= 256`, `ligatureCount <= 64`, `2 <= componentCount <= 8`, and all offsets/spans within
`sub_len`. Returns the compacted output length (`0..count`), or `-1` on invalid limits or malformed
subtable.
