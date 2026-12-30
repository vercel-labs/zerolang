# toml/int_oct_valid@0.0.0

Return `1` if `[buf, buf + len)` is a valid TOML v1.0.0 octal integer (`0o` prefix followed by one or more octal digits `[0-7]` with optional `'_'` separators strictly between digits), else `0`.
