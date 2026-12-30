# toml/int_bin_valid@0.0.0

Return `1` if `[buf, buf + len)` is a valid TOML v1.0.0 binary integer (`0b` prefix followed by one or more binary digits `'0'`/`'1'` with optional `'_'` separators strictly between digits), else `0`.
