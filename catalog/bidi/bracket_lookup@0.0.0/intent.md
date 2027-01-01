# bidi/bracket_lookup

Look up the Unicode 18.0.0 UAX #9 `Bidi_Paired_Bracket` and `Bidi_Paired_Bracket_Type` properties (with canonical equivalence `U+2329 == U+3008`, `U+232A == U+3009`) using a sealed 2-stage lookup trie (`2,176` bytes: `S1[1024]` u8 + `S2[18*64]` u8).

## Interface
`bracket_lookup(table, cp) -> brk`
- `table`: read-only pointer to the 2,176-byte 2-stage trie (`rodata.hex`).
- `cp`: Unicode code point (`0..0xFFFFFFFF`; values above `0xFFFF` return `0`).
- Returns `brk` in `0..129`:
  - `0`: not a paired bracket (`bpt = n`)
  - `2 * pid` (`pid in 1..64`): opening paired bracket (`bpt = o`)
  - `2 * pid + 1` (`pid in 1..64`): closing paired bracket (`bpt = c`), matching open bracket `brk - 1`.
