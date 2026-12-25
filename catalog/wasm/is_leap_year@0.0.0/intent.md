# wasm/is_leap_year

Return `1` if unsigned 32-bit Gregorian `year` is a leap year (`(year % 4 == 0 && year % 100 != 0) || year % 400 == 0`), or `0` otherwise. Pure zero-memory `wasm32-core` parity for `time/is_leap_year`.
