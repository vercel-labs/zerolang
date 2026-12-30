# zip/dos_date_valid@0.0.0

Return `1` if `d` (`u16`, `0..65535`) is a valid MS-DOS packed 16-bit date (`year = (d >> 9) + 1980` in `1980..2107`, `month = (d >> 5) & 15` in `1..12`, `day = d & 31` in `1..days_in_month(year, month)` including leap year February 29 and non-leap 2100), else `0`.

- ABI (x86_64): `rdi = d` (`u16`) -> `rax = valid` (`0 | 1`).
- ABI (arm64): `x0 = d` (`u16`) -> `x0 = valid` (`0 | 1`).
- ABI (wasm32): `(d: i32) -> i32` (`0 | 1`).
