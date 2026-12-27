# http/cookie_octet_valid@0.0.0

Return `1` if byte `ch` (`0..255`) is a valid RFC 6265 §4.1.1 `cookie-octet` (`0x21..0x7E` excluding `'"'`, `','`, `';'`, and `'\\'`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = valid` (`0 | 1`).
- Edge cases: `!` (`0x21`), `#` (`0x23`), `=`, `A`, `~` (`0x7e`) -> `1`; SP (`0x20`), `"` (`0x22`), `,` (`0x2c`), `;` (`0x3b`), `\` (`0x5c`), DEL (`0x7f`), `0x80` -> `0`.
