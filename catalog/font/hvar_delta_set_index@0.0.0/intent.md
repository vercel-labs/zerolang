# font/hvar_delta_set_index

Look up item/glyph index `idx` in an OpenType `DeltaSetIndexMap` (Format 0 or Format 1,
used by `HVAR`, `VVAR`, and `MVAR`) and return the packed variation index `(outer << 16) | inner`
as a non-negative `i64` in `[0, 0xFFFFFFFF]`.

Supports 1-, 2-, 3-, and 4-byte big-endian map entries (`entrySize = ((entryFormat >> 4) & 3) + 1`),
inner index bit widths `1..16` (`innerBits = (entryFormat & 0x0F) + 1`), and OpenType clamping of
`idx >= mapCount` to the final entry `mapCount - 1`. Returns `-1` if the table is truncated,
uses an unknown format, has non-zero reserved `entryFormat` bits (`0xC0`), has `mapCount == 0`,
or decodes `outer > 65535`.
