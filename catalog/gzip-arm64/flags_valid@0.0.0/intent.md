# gzip-arm64/flags_valid@0.0.0

Validate RFC 1952 GZIP header FLG byte reserved bits.

Returns `1` iff RFC 1952 §2.3.1 FLG byte `flg` has reserved bits 5..7 clear (`flg <= 0x1f`), else `0`.
