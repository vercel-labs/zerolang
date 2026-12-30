# html/is_unquoted_attr_val_char@0.0.0

Return `1` if byte `ch` (`0..255`) is permitted inside a WHATWG HTML5 §13.2.5.38 unquoted attribute value (any byte except `NUL`, ASCII whitespace `0x09`/`0x0a`/`0x0c`/`0x0d`/`0x20`, `"`, `'`, `<`, `=`, `>`, `` ` ``), else `0`.

Pure, straight-line, zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
