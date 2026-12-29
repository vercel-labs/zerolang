# b58/encode_char@0.0.0

## x86_64

Encode a Base58 digit value `val` (`0..57`) to its Bitcoin Base58 ASCII byte (`0x31..0x7a`).

- ABI: `rdi = val` (`0..57`) -> `rax = ch` (`0x31..0x7a`).
- Edge cases: `0`->`'1'`, `8`->`'9'`, `9`->`'A'`, `16`->`'H'`, `17`->`'J'`, `21`->`'N'`, `22`->`'P'`, `32`->`'Z'`, `33`->`'a'`, `43`->`'k'`, `44`->`'m'`, `57`->`'z'`.

## arm64

Encode a Base58 digit value `val` (`0..57`) to its Bitcoin Base58 ASCII byte (`0x31..0x7a`).

- ABI: `x0 = val` (`0..57`) -> `x0 = ch` (`0x31..0x7a`).
- Edge cases: `0`->`'1'`, `8`->`'9'`, `9`->`'A'`, `16`->`'H'`, `17`->`'J'`, `21`->`'N'`, `22`->`'P'`, `32`->`'Z'`, `33`->`'a'`, `43`->`'k'`, `44`->`'m'`, `57`->`'z'`.
