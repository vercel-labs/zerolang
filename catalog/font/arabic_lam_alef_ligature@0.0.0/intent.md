# font/arabic_lam_alef_ligature

Fold mandatory Arabic Lam-Alef sequences (`U+0644` LAM in `INIT(2)` or `MEDI(3)` form followed by
optional transparent Arabic combining marks and `U+0622`/`U+0623`/`U+0625`/`U+0627`) from
`in_cp[0..len]` (`u32`) and `in_forms[0..len]` (`u8`, `len <= 256`) into `out_cp[0..out_len]` and
`out_forms[0..out_len]`:
- `U+0644` + `U+0622` -> `U+FEF5` (`ISOL=1` when Lam was `INIT`) or `U+FEF6` (`FINA=4` when Lam was `MEDI`)
- `U+0644` + `U+0623` -> `U+FEF7` (`ISOL=1`) or `U+FEF8` (`FINA=4`)
- `U+0644` + `U+0625` -> `U+FEF9` (`ISOL=1`) or `U+FEFA` (`FINA=4`)
- `U+0644` + `U+0627` -> `U+FEFB` (`ISOL=1`) or `U+FEFC` (`FINA=4`)

Intervening transparent Arabic combining marks (`U+064B..U+065F`, `U+0670`, `U+0610..U+061A` with
form `0`) are preserved immediately after the emitted ligature glyph, matching OpenType `rlig`
`IgnoreMarks` behavior. Non-joining Lam (e.g. separated by `ZWNJ`, form `ISOL`/`FINA`) is not ligated.
Returns `out_len` (`0..len`), or `-1` if `len > 256`.
