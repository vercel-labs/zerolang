# mime/is_tspecial@0.0.0

## x86_64

Return `1` if byte `ch` (`0..255`) is one of the 15 RFC 2045 §5.1 `tspecials` delimiters (`( ) < > @ , ; : \ " / [ ] ? =`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = is_tspecial` (`0 | 1`).
- Edge cases: `"`, `(`, `)`, `,`, `/`, `:`, `;`, `<`, `=`, `>`, `?`, `@`, `[`, `\`, `]` -> `1`; SP (`0x20`), `-`, `+`, `.`, `0`, `A`, `a`, `_`, `~`, `0x80` -> `0`.

## arm64

Return `1` if byte `ch` (`0..255`) is one of the 15 RFC 2045 §5.1 `tspecials` delimiters (`( ) < > @ , ; : \ " / [ ] ? =`), else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = is_tspecial` (`0 | 1`).
- Edge cases: `"`, `(`, `)`, `,`, `/`, `:`, `;`, `<`, `=`, `>`, `?`, `@`, `[`, `\`, `]` -> `1`; SP (`0x20`), `-`, `+`, `.`, `0`, `A`, `a`, `_`, `~`, `0x80` -> `0`.
