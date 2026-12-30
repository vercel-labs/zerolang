# ini/bool_parse@0.0.0

Parse a case-insensitive INI / `.env` boolean token in `[buf, buf + len)`:

- Returns `1` for `"1"`, `"true"`, `"yes"`, `"on"` (case-insensitive).
- Returns `0` for `"0"`, `"false"`, `"no"`, `"off"` (case-insensitive).
- Returns `-1` for any other token.

Straight-line (zero loops), zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
