# imap/irc_line_kind@0.0.0

Classify RFC 2812 / IRCv3 message line prefix.

Classifies the leading byte of an IRC line (`len >= 1`): `1`=`@` (IRCv3 tags), `2`=`:` (prefix/source), `3`=`A..Z` (command), `4`=`0..9` (numeric), else `0`.

## wasm32

Classify IRC line prefix byte: `@->1, :->2, A..Z->3, 0..9->4, else 0`.

- ABI: `(buf: i32, len: i32) -> result: i32`.
