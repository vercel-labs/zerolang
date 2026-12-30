# sql/op2_kind@0.0.0

Classify a 2-byte SQL compound operator at `[buf, buf + 2)` (`len >= 2`): `1` = `"<>"`, `2` = `"!="`, `3` = `"<="`, `4` = `">="`, `5` = `"||"`, `6` = `"::"`, `7` = `":="`, else `0`.
