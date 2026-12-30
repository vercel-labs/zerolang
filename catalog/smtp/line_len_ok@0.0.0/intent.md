# smtp/line_len_ok@0.0.0

Validate an RFC 5321 §4.5.3.1.4/6 SMTP line length (`line_len`, including CRLF): returns `1` if `2 <= line_len <= 512` when `is_cmd != 0` (command/reply line) or `2 <= line_len <= 1000` when `is_cmd == 0` (DATA text line), else `0`.
