# utf16/is_low_surrogate@0.0.0

## x86_64

Return `1` if `u` (`0..65535`) is an RFC 2781 UTF-16 low (trailing) surrogate code unit (`0xdc00..0xdfff`), else `0`.

- ABI: `rdi = u` (`0..65535`) -> `rax = valid` (`0 | 1`).
- Edge cases: `0xdbff`->`0`; `0xdc00`, `0xdfff` -> `1`; `0xe000` -> `0`.

## arm64

Return `1` if `u` (`0..65535`) is an RFC 2781 UTF-16 low (trailing) surrogate code unit (`0xdc00..0xdfff`), else `0`.

- ABI: `x0 = u` (`0..65535`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `0xdbff`->`0`; `0xdc00`, `0xdfff` -> `1`; `0xe000` -> `0`.

## wasm32

Return `1` if `u` (`0..65535`) is in `0xdc00..0xdfff`, else `0`.

- ABI: `(u: i32) -> valid: i32` (`0 | 1`).
