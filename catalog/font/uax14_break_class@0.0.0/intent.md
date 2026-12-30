# font/uax14_break_class

Classify a Unicode scalar value `cp` into a compact UAX#14 subset line-breaking class:
- `0` (`AL`): ordinary alphabetic / numeric / other
- `1` (`SP`): space (`U+0020`, `U+0009`)
- `2` (`BK`): mandatory break (`U+000A`, `U+000C`, `U+000D`, `U+0085`, `U+2028`, `U+2029`)
- `3` (`BA`): break after (`-`, `/`, `U+00AD`, `U+200B`, `U+2010`, `U+2013`, `U+2014`)
- `4` (`OP`): open punctuation (`(`, `[`, `{`, `«`, `‘`, `“`)
- `5` (`CL`): close punctuation (`)`, `]`, `}`, `»`, `’`, `”`)
- `6` (`EX`): no-break-before punctuation (`!`, `,`, `.`, `:`, `;`, `?`)
- `7` (`GL`): non-breaking glue (`U+00A0`, `U+2011`, `U+202F`, `U+2060`, `U+FEFF`)
- `8` (`ID`): CJK/Kana ideographic (`U+3040..U+30FF`, `U+4E00..U+9FFF`)
