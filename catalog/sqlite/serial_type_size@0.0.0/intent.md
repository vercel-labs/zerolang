# sqlite/serial_type_size@0.0.0

## x86_64

Return the payload byte size of an SQLite 3 §2.1 record serial type `st` (`0..65535`): `0..4`->`st`, `5`->`6`, `6..7`->`8`, `8..9`->`0`, `10..11`->`-1` (reserved), `>=12`->`(st - 12) >> 1` (BLOB/TEXT length).

- ABI: `rdi = st` (`u16`) -> `rax = nbytes` (`-1` or `0..32761`).
- Edge cases: `0`->`0`; `4`->`4`; `5`->`6`; `6`/`7`->`8`; `8`/`9`->`0`; `10`/`11`->`-1`; `12`/`13`->`0`; `20` (4B BLOB)->`4`; `21` (4B TEXT)->`4`.

## arm64

Return the payload byte size of an SQLite 3 §2.1 record serial type `st` (`0..65535`): `0..4`->`st`, `5`->`6`, `6..7`->`8`, `8..9`->`0`, `10..11`->`-1` (reserved), `>=12`->`(st - 12) >> 1` (BLOB/TEXT length).

- ABI: `x0 = st` (`u16`) -> `x0 = nbytes` (`-1` or `0..32761`).
- Edge cases: `0`->`0`; `4`->`4`; `5`->`6`; `6`/`7`->`8`; `8`/`9`->`0`; `10`/`11`->`-1`; `12`/`13`->`0`; `20` (4B BLOB)->`4`; `21` (4B TEXT)->`4`.
