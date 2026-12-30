# regex/shorthand_match@0.0.0

## x86_64

Return `1` if byte `ch` (`0..255`) matches the RE2/PCRE ASCII shorthand character class `cls_id` (`0=\d`, `1=\D`, `2=\w`, `3=\W`, `4=\s`, `5=\S`, `6=\h` horizontal space, `7=\v` vertical space), else `0` (returns `0` for unknown `cls_id >= 8` or `ch >= 256`).

- ABI: `rdi = cls_id` (`0..7`), `rsi = ch` (`0..255`) -> `rax = matched` (`0 | 1`).
- Edge cases: `(0, '5')` -> `1`; `(1, '5')` -> `0`; `(2, '_')` -> `1`; `(2, 'Z')` -> `1`; `(3, '-')` -> `1`; `(4, '\t')` -> `1`; `(5, 'a')` -> `1`; `(6, ' ')` -> `1`; `(6, '\n')` -> `0`; `(7, '\r')` -> `1`; `(8, 'a')` -> `0`.

## arm64

Return `1` if byte `ch` (`0..255`) matches the RE2/PCRE ASCII shorthand character class `cls_id` (`0=\d`, `1=\D`, `2=\w`, `3=\W`, `4=\s`, `5=\S`, `6=\h`, `7=\v`), else `0`.

- ABI: `x0 = cls_id` (`0..7`), `x1 = ch` (`0..255`) -> `x0 = matched` (`0 | 1`).

## wasm32

Return `1` if byte `ch` (`0..255`) matches the RE2/PCRE ASCII shorthand character class `cls_id` (`0..7`), else `0`.

- ABI: `(cls_id: i32, ch: i32) -> matched: i32` (`0 | 1`).
