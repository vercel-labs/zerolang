# ini/unescape_dquote@0.0.0

Decode the interior body `[src, src + len)` of a double-quoted INI / `.env` value into disjoint `[dst, dst + len)`, expanding `\n` (`0x0a`), `\r` (`0x0d`), `\t` (`0x09`), `\0` (`0x00`), `\\`, `\"`, `\'`, and passing any other `\x` through as `x`.

- Returns the decoded byte length (`0..len`), or `-1` if `src` ends with a dangling unescaped `'\\'`.
- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
