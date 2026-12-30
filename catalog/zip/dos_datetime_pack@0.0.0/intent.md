# zip/dos_datetime_pack@0.0.0

Pack calendar/clock fields `(year_off, month, day, hour, min, sec)` (`year_off = year - 1980` in `0..127`, `month` in `1..12`, `day` in `1..31`, `hour` in `0..23`, `min` in `0..59`, `sec` in `0..59`) into a 32-bit MS-DOS packed `(date << 16) | time` value (`(((year_off << 9) | (month << 5) | day) << 16) | ((hour << 11) | (min << 5) | (sec >> 1))`), or return `-1` if any field is out of range.

- ABI (x86_64): `rdi=year_off, rsi=month, rdx=day, rcx=hour, r8=min, r9=sec` -> `rax=packed` (`-1` or `0..4294967295`).
- ABI (arm64): `x0=year_off, x1=month, x2=day, x3=hour, x4=min, x5=sec` -> `x0=packed` (`-1` or `0..4294967295`).
- ABI (wasm32): `(year_off: i32, month: i32, day: i32, hour: i32, min: i32, sec: i32) -> i64` (`-1` or `0..4294967295`).
