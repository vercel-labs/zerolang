# fmt/printf_spec_kind@0.0.0

## x86_64

Classify a standard `printf` conversion specifier byte (`0..255`): `1`=signed int (`d`,`i`), `2`=unsigned (`u`,`o`,`x`,`X`), `3`=float (`e`,`E`,`f`,`F`,`g`,`G`), `4`=text (`s`,`c`), `5`=pointer (`p`), `6`=literal percent (`%`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = kind` (`0..6`).
- Edge cases: `'d'`, `'i'`->`1`; `'X'`->`2`; `'f'`, `'G'`->`3`; `'s'`->`4`; `'p'`->`5`; `'%'`->`6`; `'z'`->`0`.

## arm64

Classify a standard `printf` conversion specifier byte (`0..255`): `1`=signed int (`d`,`i`), `2`=unsigned (`u`,`o`,`x`,`X`), `3`=float (`e`,`E`,`f`,`F`,`g`,`G`), `4`=text (`s`,`c`), `5`=pointer (`p`), `6`=literal percent (`%`), else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = kind` (`0..6`).
- Edge cases: `'d'`, `'i'`->`1`; `'X'`->`2`; `'f'`, `'G'`->`3`; `'s'`->`4`; `'p'`->`5`; `'%'`->`6`; `'z'`->`0`.

## wasm32

Classify a standard `printf` conversion specifier byte (`0..255`): `1`=signed int (`d`,`i`), `2`=unsigned (`u`,`o`,`x`,`X`), `3`=float (`e`,`E`,`f`,`F`,`g`,`G`), `4`=text (`s`,`c`), `5`=pointer (`p`), `6`=literal percent (`%`), else `0`.

- ABI: `(ch: i32) -> kind: i32` (`0..6`).
- Edge cases: `'d'`, `'i'`->`1`; `'X'`->`2`; `'f'`, `'G'`->`3`; `'s'`->`4`; `'p'`->`5`; `'%'`->`6`; `'z'`->`0`.
