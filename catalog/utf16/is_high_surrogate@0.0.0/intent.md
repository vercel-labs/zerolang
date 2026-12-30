# utf16/is_high_surrogate@0.0.0

## x86_64

Return `1` if `u` (`0..65535`) is an RFC 2781 UTF-16 high (leading) surrogate code unit (`0xd800..0xdbff`), else `0`.

- ABI: `rdi = u` (`0..65535`) -> `rax = valid` (`0 | 1`).
- Edge cases: `0xd7ff`->`0`; `0xd800`, `0xdbff` -> `1`; `0xdc00` (low surrogate) -> `0`.

## arm64

Return `1` if `u` (`0..65535`) is an RFC 2781 UTF-16 high (leading) surrogate code unit (`0xd800..0xdbff`), else `0`.

- ABI: `x0 = u` (`0..65535`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `0xd7ff`->`0`; `0xd800`, `0xdbff` -> `1`; `0xdc00` (low surrogate) -> `0`.

## wasm32

Return `1` if `u` (`0..65535`) is in `0xd800..0xdbff`, else `0`.

- ABI: `(u: i32) -> valid: i32` (`0 | 1`).
