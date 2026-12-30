# tls/client_hello_min_check@0.0.0

Validate the structural prefix of an RFC 8446 / 5246 TLS `ClientHello` handshake body `[buf, buf + len)`:
- `len >= 41`, legacy version `buf[0..2] == 0x0303`, 32-byte random at `buf[2..34)`
- `sid_len = buf[34] <= 32`, `pos = 35 + sid_len`, `pos + 4 <= len`
- `cs_len = u16be(buf[pos..pos+2]) >= 2` and even, `pos = pos + 2 + cs_len`, `pos + 2 <= len`
- `cm_len = buf[pos] >= 1`, `pos = pos + 1 + cm_len <= len`

Returns `pos` (`40..len`, the byte offset where optional extensions begin or end of body), or `-1` if malformed or truncated.

Pure leaf, 0 stack bytes.
