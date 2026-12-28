# zip-arm64/dos_time_valid@0.0.0

Return `1` if `t` (`0..65535`) is a valid MS-DOS packed 16-bit time (`hours = t >> 11` in `0..23`, `mins = (t >> 5) & 63` in `0..59`, `sec2 = t & 31` in `0..29`), else `0`.

- ABI: `x0 = t` (`u16`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `00:00:00` (`0`) -> `1`; `23:59:58` (`0xbf7d`) -> `1`; `hours=24` -> `0`; `mins=60` -> `0`; `sec2=30` -> `0`.
