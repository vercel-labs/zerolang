# font/arabic_joining_type

Look up the Unicode `ArabicShaping.txt` (Unicode 16.0) `Joining_Type` for a Unicode scalar value `cp`:
- `0` (`U`, `Non_Joining`): default (spaces, punctuation, digits, Latin, `U+0621` HAMZA, `U+200C` ZWNJ, etc.)
- `1` (`R`, `Right_Joining`): joins only to preceding character (Alef, Teh Marbuta, Dal/Thal, Reh/Zain, Waw, Yeh Barree, etc.)
- `2` (`D`, `Dual_Joining`): joins to both preceding and following characters (Beh..Yeh, Kashmiri Yeh, Farsi Yeh, etc.)
- `3` (`C`, `Join_Causing`): `U+0640` ARABIC TATWEEL, `U+0883..U+0885`, `U+200D` ZERO WIDTH JOINER
- `4` (`T`, `Transparent`): combining marks (`Mn`/`Me`/`Cf` not explicitly non-transparent in `ArabicShaping.txt`), including Harakat/Tashkil (`U+064B..U+065F`, `U+0670`, `U+0610..U+061A`, `U+061C`, `U+06D6..U+06DC`, `U+06DF..U+06E4`, `U+06E7..U+06E8`, `U+06EA..U+06ED`, `U+0897..U+089F`, `U+08CA..U+08E1`, `U+08E3..U+08FF`, `U+0300..U+036F`, `U+FE00..U+FE0F`)

Covers every codepoint in Arabic (`U+0600..U+06FF`), Arabic Supplement (`U+0750..U+077F`),
Arabic Extended-B (`U+0870..U+089F`), Arabic Extended-A (`U+08A0..U+08FF`), plus `U+200C`/`U+200D`
and common combining marks/variation selectors.
