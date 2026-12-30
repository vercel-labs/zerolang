# smtp/is_final_reply@0.0.0

Return `1` if `len >= 4` and `[buf, buf + 4)` is a valid RFC 5321 §4.2.1 final SMTP reply line prefix (`200..559` followed by SP `0x20` or CR `0x0d`, not `'-'`), else `0`.
