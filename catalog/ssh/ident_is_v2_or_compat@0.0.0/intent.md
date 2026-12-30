# ssh/ident_is_v2_or_compat@0.0.0

Return `1` if `[buf, buf + len)` begins with either the RFC 4253 §4.2 SSH-2.0 banner prefix `"SSH-2.0-"` (`len >= 8`) or the RFC 4253 §5.1 compatibility banner prefix `"SSH-1.99-"` (`len >= 9`), else `0`.
