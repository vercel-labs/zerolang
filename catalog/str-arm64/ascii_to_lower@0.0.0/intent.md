# str-arm64/ascii_to_lower@0.0.0

Branchless ASCII lowercase byte conversion: maps `A..Z` (`0x41..0x5a`) to `a..z` (`0x61..0x7a`) and leaves all other low bytes (`ch & 0xff`) unchanged (`0..255`).

- Pure, straight-line, branchless leaf, 0 stack bytes, 0 callee-saved registers modified.
