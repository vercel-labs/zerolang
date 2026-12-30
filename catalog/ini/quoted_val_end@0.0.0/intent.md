# ini/quoted_val_end@0.0.0

Scan a single-quoted (`'...'`, literal) or double-quoted (`"..."`, supporting `\` escapes) INI / `.env` value starting at `val[0]` within `[val, val + len)`, returning the 0-based byte offset of the matching closing quote, or `-1` if unquoted, unterminated, or containing NUL/CR/LF.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
