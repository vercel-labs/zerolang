# font/latin_ligature_sub

Substitute 2-glyph and 3-glyph Latin ligatures (such as `ffi`, `ffl`, `fi`, `fl`, `ff`)
from `inp[0..in_len]` (`u32`, `in_len <= 256`) into `out[0..out_cap]` (`u32`, `out_cap <= 256`)
using an ordered rule table `rules[0..num_rules]` (`num_rules <= 32`, each entry 4 × `u32`:
`[c0, c1, c2, lig_id]`; `c2 == 0` denotes a 2-glyph ligature, `c2 != 0` a 3-glyph ligature).
Returns the output length (`<= out_cap`), or `-1` on invalid limits or output overflow.
