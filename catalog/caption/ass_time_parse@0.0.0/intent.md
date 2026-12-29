# caption/ass_time_parse@0.0.0

Parse a strict ASS/SSA subtitle timestamp `H:MM:SS.cc` (10 bytes) or `HH:MM:SS.cc` (11 bytes) from `buf[0..len)`.

- Validates exact length (`10` or `11`), `:` and `.` separators, decimal digits, `MM <= 59`, and `SS <= 59`.
- Converts centiseconds `cc` to milliseconds (`* 10`) and returns total milliseconds (`0..359999990`), or `-1` on malformed input.
