# font/line_wrap_greedy

Compute the greedy UAX#14-subset line break index (`0..len`) for a sequence of `len`
(`<= 1024`) characters with UAX#14 classes `classes[0..len]` (`0=AL, 1=SP, 2=BK, 3=BA,
4=OP, 5=CL, 6=EX, 7=GL, 8=ID`, matching `font/uax14_break_class`) and glyph advances
`advances[0..len]` (`u32`) fitting within `max_width`.
- Honors mandatory breaks (`BK`), returning `i + 1`.
- Allows trailing spaces (`SP`) to hang past `max_width`.
- Breaks after `SP`/`BA`/`ID` or before `ID`, never after `OP`/`GL` or before `GL`/`CL`/`EX`/`SP`/`BK`.
- Falls back to emergency break (`max(1, i)`) if an unbreakable word exceeds `max_width`.
Returns `-1` if `len > 1024`.
