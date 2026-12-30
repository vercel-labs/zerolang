# utf8/strip_bom_off@0.0.0

Return the byte offset past an optional leading UTF-8 BOM (`EF BB BF`) in `[buf, buf + len)`: `3` if present, else `0`.

- Pure read-only, straight-line, zero stack bytes.
