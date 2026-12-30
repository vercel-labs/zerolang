# tls/sni_hostname_span@0.0.0

Validate an RFC 6066 §3 TLS `server_name` (SNI) extension payload `[buf, buf + len)`: checks `len >= 6`, `u16be(buf[0..2]) == len - 2`, `buf[2] == 0` (`host_name`), `host_len = u16be(buf[3..5]) >= 1`, and `5 + host_len <= len`. Returns `host_len` (`1..len - 5`, with hostname bytes at `buf[5..5 + host_len)`), or `-1` if malformed.

Pure leaf, 0 stack bytes.
