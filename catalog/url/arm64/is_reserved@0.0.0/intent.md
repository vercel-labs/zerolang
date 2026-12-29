# url-arm64/is_reserved@0.0.0

Classify whether an 8-bit unsigned byte is an RFC 3986 §2.2 URI reserved delimiter (`gen-delims` `:/?#[]@` or `sub-delims` `!$&'()*+,;=`).

- Returns `1` if `byte` is one of the 18 RFC 3986 reserved bytes, `0` otherwise.
- Pure, straight-line, constant-time 64-bit bitmask test, zero stack bytes, zero callee-saved registers modified.
