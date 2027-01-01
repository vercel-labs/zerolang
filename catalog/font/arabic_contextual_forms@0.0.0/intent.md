# font/arabic_contextual_forms

Select Arabic contextual OpenType feature forms (`isol`/`init`/`medi`/`fina`) for a logical-order
joining-type run `jtypes[0..len]` (`u8`, `len <= 256`) into `out_forms[0..len]` (`u8`), implementing
Unicode Standard Section 9.2 Rules R1–R7 (single-pass HarfBuzz `arabic_joining` state machine).

Input joining-type codes (`jtypes[i]`):
- `0` (`U`): Non_Joining (values `> 5` are treated as `0`)
- `1` (`R`): Right_Joining
- `2` (`D`): Dual_Joining
- `3` (`C`): Join_Causing (Tatweel, ZWJ)
- `4` (`T`): Transparent (combining marks; skipped for joining context)
- `5` (`L`): Left_Joining

Output form codes (`out_forms[i]`):
- `0` (`NONE`): no contextual substitution (`U`, `C`, `T`)
- `1` (`ISOL`): isolated (`isol`)
- `2` (`INIT`): initial (`init`)
- `3` (`MEDI`): medial (`medi`)
- `4` (`FINA`): final (`fina`)

Returns `len` (`0..256`), or `-1` if `len > 256`.
