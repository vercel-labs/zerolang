# imap-arm64/pop3_status_kind@0.0.0

Classify RFC 1939 POP3 response status indicator.

Returns `1` for `+OK` (exact or followed by space/CR/LF), `2` for `-ERR` (exact or followed by space/CR/LF), else `0`.
