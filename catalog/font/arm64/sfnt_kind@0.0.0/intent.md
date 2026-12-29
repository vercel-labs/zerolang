# font-arm64/sfnt_kind@0.0.0

Classify OpenType / TrueType SFNT table directory signature.

Returns `1` for TrueType (`00 01 00 00`), `2` for OpenType/CFF (`OTTO`), `3` for Apple TrueType (`true`) when `len >= 12`, else `0`.
