# font/latin_shape_positions

Compute horizontal glyph x-positions `out_x[0..count]` (`i32`) and total advance width
for a shaped Latin glyph sequence `gids[0..count]` (`u32`, `count <= 256`) with per-glyph
advances `advances[0..count]` (`i32`) and an optional TrueType `kern` format 0 subtable
`(kern_buf, kern_len)` (`kern_len == 0` disables kerning; otherwise validates `kern_len >= 8`,
`nPairs <= 256`, and `8 + nPairs * 6 <= kern_len`).
Applies pair kerning between each adjacent `(gids[i], gids[i+1])` pair and returns total
`pen_x`, or `-2147483648` on invalid limits or malformed `kern` table.
