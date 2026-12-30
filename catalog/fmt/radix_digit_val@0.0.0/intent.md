# fmt/radix_digit_val@0.0.0

## x86_64

Decode ASCII digit `ch` (`0..255`) in base `radix` (`2..36`, case-insensitive `'0'..'9'`, `'a'..'z'`, `'A'..'Z'`), returning `0..35` (`< radix`) or `-1`.

- ABI: `rdi = ch`, `rsi = radix` (`0..255`) -> `rax = val` (`-1 | 0..35`).
- Edge cases: `('1', 2)`->`1`; `('2', 2)`->`-1`; `('F', 16)`->`15`; `('z', 36)`->`35`; invalid radix (`1`, `37`) or punctuation -> `-1`.

## arm64

Decode ASCII digit `ch` (`0..255`) in base `radix` (`2..36`, case-insensitive `'0'..'9'`, `'a'..'z'`, `'A'..'Z'`), returning `0..35` (`< radix`) or `-1`.

- ABI: `x0 = ch`, `x1 = radix` (`0..255`) -> `x0 = val` (`-1 | 0..35`).
- Edge cases: `('1', 2)`->`1`; `('2', 2)`->`-1`; `('F', 16)`->`15`; `('z', 36)`->`35`; invalid radix (`1`, `37`) or punctuation -> `-1`.

## wasm32

Decode ASCII digit `ch` (`0..255`) in base `radix` (`2..36`, case-insensitive `'0'..'9'`, `'a'..'z'`, `'A'..'Z'`), returning `0..35` (`< radix`) or `-1`.

- ABI: `(ch: i32, radix: i32) -> val: i32` (`-1 | 0..35`).
- Edge cases: `('1', 2)`->`1`; `('2', 2)`->`-1`; `('F', 16)`->`15`; `('z', 36)`->`35`; invalid radix (`1`, `37`) or punctuation -> `-1`.
