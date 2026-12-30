# toml/float_special_kind@0.0.0

Classify a strict lowercase TOML v1.0.0 special float token `[buf, buf + len)`: return `1` for `"inf"` or `"+inf"`, `2` for `"-inf"`, `3` for `"nan"` or `"+nan"`, `4` for `"-nan"`, and `0` otherwise.
