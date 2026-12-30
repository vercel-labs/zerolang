# font/sfnt_table_find

Locate a table record by its 4-byte big-endian tag `tag_be` in a TrueType/OpenType SFNT
offset table and directory `(buf, len)`.
Validates `len >= 12`, `1 <= numTables <= 256`, and `12 + numTables * 16 <= len`.
Returns `((offset & 0xffffffff) << 32) | length` when found (with `offset < 2^31`),
or `-1` if missing or malformed.
