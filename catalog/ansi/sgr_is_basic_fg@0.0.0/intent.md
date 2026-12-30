# ansi/sgr_is_basic_fg@0.0.0

Return `1` if ANSI SGR parameter `code` (`0..255`) is a standard (`30..37`) or bright (`90..97`) foreground color code, else `0`.

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
