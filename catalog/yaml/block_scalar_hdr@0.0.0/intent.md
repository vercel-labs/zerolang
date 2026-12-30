# yaml/block_scalar_hdr@0.0.0

Parse a YAML 1.2 §8.1.1 block scalar header at the start of `[buf, buf + len)`:
- Leading style indicator: `'|'` (`style = 1`, literal) or `'>'` (`style = 2`, folded).
- Optional chomping indicator (`'-'` -> `chomp = 1` strip, `'+'` -> `chomp = 2` keep, omitted -> `0` clip) and optional explicit indentation indicator (`'1'..'9'` -> `indent = 1..9`, omitted -> `0`) in either order, at most once each.
- Followed by EOF/CR/LF, or SP/HTAB followed by optional `#` comment or CR/LF/EOF.

Returns `(style << 8) | (chomp << 4) | indent` (`0x100..0x229`), or `-1` if invalid.
