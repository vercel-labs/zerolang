# imap-arm64/telnet_is_iac_cmd@0.0.0

Detect RFC 854 Telnet IAC command prefix.

Checks whether `buf[0..len)` is at least 2 bytes, starts with IAC (`0xff`), and has standard Telnet command byte `buf[1]` in `0xf0..0xff` (`SE..IAC`).
