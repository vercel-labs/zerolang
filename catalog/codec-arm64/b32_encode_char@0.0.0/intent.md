# codec-arm64/b32_encode_char@0.0.0

Map a 5-bit unsigned value (`0..31`) to its RFC 4648 §6 Base32 ASCII symbol (`0..25 -> 'A'..'Z'`, `26..31 -> '2'..'7'`), returning `-1` for values `>= 32`.

- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
