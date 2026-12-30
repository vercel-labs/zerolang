# toml/basic_str_end@0.0.0

Scan a TOML v1.0.0 single-line basic string starting at `buf[0] == '"'` across `[buf, buf + len)`: backslash escapes the next byte (`\"`, `\\`, `\n`, `\t`, `\r`, `\b`, `\f`, `\u`, `\U`), allows HTAB, `0x20..0x7E`, and `0x80..0xFF`, rejects other control bytes and DEL `0x7F`, and returns the byte offset of closing `'"'` (`1..len - 1`), or `-1`.
