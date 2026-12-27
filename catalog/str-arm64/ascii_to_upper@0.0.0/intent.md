# str-arm64/ascii_to_upper@0.0.0

Branchless ASCII uppercase byte conversion: maps `a..z` (`0x61..0x7a`) to `A..Z` (`0x41..0x5a`) and leaves all other low bytes (`ch & 0xff`) unchanged (`0..255`).

- Pure leaf, 0 stack bytes, 0 callee-saved registers modified.
