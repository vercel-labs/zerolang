# ansi/is_c0_control@0.0.0

Return `1` if byte `ch` (`0..255`) is an ECMA-48 C0 control character (`0x00..0x1f`) or ASCII DEL (`0x7f`), else `0`.

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
