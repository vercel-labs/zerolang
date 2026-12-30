# csv/quote_kind@0.0.0

## x86_64

Classify a CSV/DSV quoting or escaping character `ch` (`0..255`):
- `1`: double quote `'"'` (`0x22`, RFC 4180)
- `2`: single quote `'\''` (`0x27`)
- `3`: backslash `'\\'` (`0x5C`)
- `0`: other

- ABI: `rdi = ch` (`0..255`) -> `rax = kind` (`0..3`).

## arm64

Classify `ch` (`0..255`) into `1` (`'"'`), `2` (`'\''`), `3` (`'\\'`), or `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = kind` (`0..3`).

## wasm32

Classify `ch` (`0..255`) into `1` (`'"'`), `2` (`'\''`), `3` (`'\\'`), or `0`.
