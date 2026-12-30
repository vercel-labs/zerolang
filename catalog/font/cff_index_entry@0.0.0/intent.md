# font/cff_index_entry

Look up entry `idx` in a CFF1 INDEX structure `(buf, len)` per Adobe Technical Note #5176 §5.
Parses `count` (`u16`), `offSize` (`1..4`), and the 1-based big-endian `offSize`-byte offsets
`offset[idx]` and `offset[idx + 1]`. Validates `idx < count`, `1 <= off0 <= off1`, and
`dataBase + off1 <= len`.
Returns `(((dataBase + off0) & 0xffffffff) << 32) | (off1 - off0)`, or `-1` on invalid/OOB.
