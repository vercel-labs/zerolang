# imap-arm64/irc_line_kind@0.0.0

Classify RFC 2812 / IRCv3 message line prefix.

Classifies the leading byte of an IRC line (`len >= 1`): `1`=`@` (IRCv3 tags), `2`=`:` (prefix/source), `3`=`A..Z` (command), `4`=`0..9` (numeric), else `0`.
